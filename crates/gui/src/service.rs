use crate::i18n::Lang;
use kablo_daemon::control::{ControlRequest, ControlResponse};
use std::io;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_SOCKET: &str = "/run/kablo/gui.sock";
#[cfg(windows)]
pub(crate) const DEFAULT_SOCKET: &str = kablo_platform_windows::GUI_PIPE_NAME;

pub(crate) const EXIT_IPC_TIMEOUT: Duration = Duration::from_millis(1500);
#[cfg(target_os = "linux")]
const SOCKET_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(windows)]
const SOCKET_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(50);
const DAEMON_EXIT_WAIT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum EndpointProbe {
    Ready,
    NotReady,
    PermissionDenied,
}

pub(crate) fn spawn_shutdown_worker(
    socket_path: std::path::PathBuf,
    ctx: eframe::egui::Context,
) -> io::Result<Receiver<io::Result<()>>> {
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("kablo-service-stop".to_string())
        .spawn(move || {
            let result = execute_shutdown_sequence(
                |request| {
                    crate::ipc::request_daemon_with_timeout(
                        &socket_path,
                        &request,
                        EXIT_IPC_TIMEOUT,
                    )
                },
                || wait_for_socket_closed(&socket_path),
                stop_service,
            );
            if let Err(error) = sender.send(result) {
                eprintln!("Kablo service stop result could not be delivered: {error}");
            }
            ctx.request_repaint();
        })?;
    Ok(receiver)
}

pub(crate) fn start_service_in_background(lang: Lang) -> io::Result<Receiver<io::Result<()>>> {
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("kablo-service-start".to_string())
        .spawn(move || {
            if let Err(error) =
                sender.send(ensure_service_available(Path::new(DEFAULT_SOCKET), lang))
            {
                eprintln!("Kablo service start result could not be delivered: {error}");
            }
        })?;
    Ok(receiver)
}

pub(crate) fn wait_for_socket_ready(
    socket_path: &Path,
    timeout: Duration,
    poll_interval: Duration,
    lang: Lang,
) -> io::Result<()> {
    let started = Instant::now();
    let deadline = started + timeout;
    loop {
        match probe_endpoint(socket_path) {
            EndpointProbe::Ready => return Ok(()),
            EndpointProbe::PermissionDenied => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    lang.ipc_permission_denied(),
                ));
            }
            EndpointProbe::NotReady => {}
        }
        #[cfg(target_os = "linux")]
        if socket_path == Path::new(DEFAULT_SOCKET) && is_systemd_service_failed() {
            return Err(io::Error::other(lang.service_failed_after_start()));
        }
        #[cfg(windows)]
        if socket_path == Path::new(DEFAULT_SOCKET)
            && started.elapsed() >= Duration::from_secs(1)
            && kablo_platform_windows::is_service_stopped()
        {
            return Err(io::Error::other(lang.service_failed_after_start()));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                lang.fmt_ipc_timeout(timeout.as_secs()),
            ));
        }
        thread::sleep(poll_interval);
    }
}

pub(crate) fn wait_for_socket_closed(socket_path: &Path) {
    let deadline = Instant::now() + DAEMON_EXIT_WAIT_TIMEOUT;
    while Instant::now() < deadline {
        if probe_endpoint(socket_path) != EndpointProbe::Ready {
            return;
        }
        thread::sleep(SOCKET_POLL_INTERVAL);
    }
}

#[cfg(target_os = "linux")]
fn resolve_system_binary(candidates: &[&'static str]) -> io::Result<&'static str> {
    for path in candidates {
        if std::fs::symlink_metadata(path).is_ok() {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "required system binary not found: {}",
            candidates.join(", ")
        ),
    ))
}

#[cfg(target_os = "linux")]
fn is_systemd_service_failed() -> bool {
    let Ok(systemctl) = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]) else {
        return false;
    };
    std::process::Command::new(systemctl)
        .args(["is-failed", "--quiet", "kablo.service"])
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(target_os = "linux")]
fn ensure_service_available(socket_path: &Path, lang: Lang) -> io::Result<()> {
    match probe_endpoint(socket_path) {
        EndpointProbe::Ready => return Ok(()),
        EndpointProbe::PermissionDenied => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                lang.ipc_permission_denied(),
            ));
        }
        EndpointProbe::NotReady => {}
    }
    let systemctl = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"])?;
    let active = std::process::Command::new(systemctl)
        .args(["is-active", "--quiet", "kablo.service"])
        .status()?
        .success();
    if !active {
        run_service_action("start")?;
    }
    wait_for_socket_ready(socket_path, SOCKET_WAIT_TIMEOUT, SOCKET_POLL_INTERVAL, lang)
}

#[cfg(windows)]
fn ensure_service_available(socket_path: &Path, lang: Lang) -> io::Result<()> {
    match probe_endpoint(socket_path) {
        EndpointProbe::Ready => return Ok(()),
        EndpointProbe::PermissionDenied => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                lang.ipc_permission_denied(),
            ));
        }
        EndpointProbe::NotReady => {}
    }
    kablo_platform_windows::start_service()?;
    wait_for_socket_ready(socket_path, SOCKET_WAIT_TIMEOUT, SOCKET_POLL_INTERVAL, lang)
}

#[cfg(target_os = "linux")]
fn probe_endpoint(socket_path: &Path) -> EndpointProbe {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixStream;

    let metadata = match fs::symlink_metadata(socket_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return EndpointProbe::PermissionDenied;
        }
        Err(_) => return EndpointProbe::NotReady,
    };
    if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o7777 != 0o660 {
        return EndpointProbe::NotReady;
    }
    match UnixStream::connect(socket_path) {
        Ok(_) => EndpointProbe::Ready,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            EndpointProbe::PermissionDenied
        }
        Err(_) => EndpointProbe::NotReady,
    }
}

#[cfg(windows)]
fn probe_endpoint(socket_path: &Path) -> EndpointProbe {
    let Some(name) = socket_path.to_str() else {
        return EndpointProbe::NotReady;
    };
    match kablo_platform_windows::probe_local_pipe(name) {
        Ok(true) => EndpointProbe::Ready,
        Ok(false) => EndpointProbe::NotReady,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            EndpointProbe::PermissionDenied
        }
        Err(_) => EndpointProbe::NotReady,
    }
}

pub(crate) fn execute_shutdown_sequence<F, W, S>(
    mut send: F,
    mut wait_closed: W,
    mut fallback_stop: S,
) -> io::Result<()>
where
    F: FnMut(ControlRequest) -> io::Result<ControlResponse>,
    W: FnMut(),
    S: FnMut() -> io::Result<()>,
{
    if let Err(error) = send(ControlRequest::LeaveRoom) {
        eprintln!("Kablo could not leave room before exit: {error}");
    }
    match send(ControlRequest::ShutdownIfIdle) {
        Ok(ControlResponse::Ok) => {
            wait_closed();
            Ok(())
        }
        Ok(other) => {
            eprintln!("Kablo daemon rejected idle shutdown: {other:?}");
            fallback_stop()
        }
        Err(error) => {
            eprintln!("Kablo daemon idle shutdown request failed: {error}");
            fallback_stop()
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn stop_service() -> io::Result<()> {
    run_service_action("stop")
}

#[cfg(windows)]
pub(crate) fn stop_service() -> io::Result<()> {
    kablo_platform_windows::stop_service().map(|_| ())
}

#[cfg(target_os = "linux")]
fn run_service_action(action: &str) -> io::Result<()> {
    let systemctl = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"])?;
    run_command(systemctl, &["--no-ask-password", action, "kablo.service"]).or_else(
        |system_error| {
            let pkexec = resolve_system_binary(&["/usr/bin/pkexec", "/bin/pkexec"])?;
            run_command(pkexec, &[systemctl, action, "kablo.service"]).map_err(|privilege_error| {
                io::Error::new(
                    privilege_error.kind(),
                    format!("{system_error}; pkexec: {privilege_error}"),
                )
            })
        },
    )
}

#[cfg(target_os = "linux")]
fn run_command(program: &str, args: &[&str]) -> io::Result<()> {
    let output = std::process::Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    let detail = detail.trim();
    let command = format!("{program} {}", args.join(" "));
    Err(io::Error::other(if detail.is_empty() {
        format!("{command} failed")
    } else {
        format!("{command} failed: {detail}")
    }))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SOCKET_WAIT_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn wait_for_socket_ready_retries_until_socket_appears() -> io::Result<()> {
        let seq = SOCKET_WAIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("kablo-gui-wait-{}-{seq}", std::process::id()));
        fs::create_dir(&dir)?;
        let socket_path = dir.join("gui.sock");
        let spawn_path = socket_path.clone();

        let creator = thread::spawn(move || -> io::Result<UnixListener> {
            thread::sleep(Duration::from_millis(80));
            let listener = UnixListener::bind(&spawn_path)?;
            fs::set_permissions(&spawn_path, fs::Permissions::from_mode(0o660))?;
            Ok(listener)
        });

        let wait_result = wait_for_socket_ready(
            &socket_path,
            Duration::from_secs(1),
            Duration::from_millis(20),
            Lang::En,
        );
        let listener = creator
            .join()
            .map_err(|_| io::Error::other("socket creator thread panicked"))??;
        drop(listener);
        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_dir(&dir);
        wait_result
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[test]
    fn shutdown_skips_service_stop_when_daemon_shuts_down_cleanly() -> io::Result<()> {
        let mut requests = Vec::new();
        let mut waited = false;
        let mut fallback_called = false;
        execute_shutdown_sequence(
            |request| {
                requests.push(request);
                Ok(ControlResponse::Ok)
            },
            || waited = true,
            || {
                fallback_called = true;
                Ok(())
            },
        )?;
        assert!(waited);
        assert!(!fallback_called);
        assert!(matches!(
            requests.as_slice(),
            [ControlRequest::LeaveRoom, ControlRequest::ShutdownIfIdle]
        ));
        Ok(())
    }

    #[test]
    fn shutdown_falls_back_to_service_stop_when_ipc_fails() {
        let mut requests = Vec::new();
        let mut fallback_called = false;
        let result = execute_shutdown_sequence(
            |request| {
                requests.push(request);
                Err(io::Error::other("daemon unavailable"))
            },
            || {},
            || {
                fallback_called = true;
                Err(io::Error::other("service stop failed"))
            },
        );
        assert!(fallback_called);
        assert!(result.is_err());
        assert!(matches!(
            requests.as_slice(),
            [ControlRequest::LeaveRoom, ControlRequest::ShutdownIfIdle]
        ));
    }
}
