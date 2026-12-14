#![forbid(unsafe_code)]

mod commands;

use commands::{run_logs, run_uninstall, run_verify, usage_error};
use kablo_daemon::{encode_ipc_request, IpcRequest};
use std::error::Error;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
const DEFAULT_SOCKET: &str = "/run/kablo/control.sock";
#[cfg(windows)]
const DEFAULT_SOCKET: &str = kablo_platform_windows::CONTROL_PIPE_NAME;
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut stderr = io::stderr().lock();
            match writeln!(stderr, "kablo: {error}") {
                Ok(()) | Err(_) => ExitCode::FAILURE,
            }
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let mut socket_path = std::env::var_os("KABLO_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
    let mut command_args = Vec::new();

    while let Some(argument) = args.next() {
        if argument == "--socket" {
            socket_path = PathBuf::from(args.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "--socket requires a path")
            })?);
        } else {
            command_args.push(argument);
        }
    }

    let mut command_args = command_args.into_iter();
    let command = command_args.next().ok_or_else(usage_error)?;
    match command.to_str() {
        Some("logs") => return run_logs(command_args),
        Some("verify") => return run_verify(command_args),
        Some("uninstall") => return run_uninstall(command_args),
        Some("--help" | "-h") => {
            println!(
                "Usage: kablo [--socket PATH] <fingerprint|peers|trust FINGERPRINT|revoke FINGERPRINT|forget FINGERPRINT|status|logs [--once] [-n LINES]|verify [--peer 10.99.X.Y]|uninstall [--purge]>"
            );
            return Ok(());
        }
        _ => {}
    }
    let request = match command.to_str() {
        Some("fingerprint") => IpcRequest::Fingerprint,
        Some("peers") => IpcRequest::Peers,
        Some("status") => IpcRequest::Status,
        Some("trust") => IpcRequest::Trust(read_selector(command_args.next())?),
        Some("revoke") => IpcRequest::Revoke(read_selector(command_args.next())?),
        Some("forget") => IpcRequest::Forget(read_selector(command_args.next())?),
        _ => return Err(usage_error().into()),
    };
    if command_args.next().is_some() {
        return Err(usage_error().into());
    }

    let response_bytes = send_ipc_request(&socket_path, encode_ipc_request(&request).as_bytes())?;
    let response = std::str::from_utf8(&response_bytes)?;
    validate_response(response)?;
    io::stdout().lock().write_all(response.as_bytes())?;
    Ok(())
}

fn read_selector(argument: Option<OsString>) -> Result<String, Box<dyn Error>> {
    let selector = argument
        .ok_or_else(usage_error)?
        .into_string()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "fingerprint is not UTF-8"))?;
    let hex = match selector.strip_prefix("sha256:") {
        Some(hex) => hex,
        None => selector.as_str(),
    };
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid fingerprint").into());
    }
    Ok(selector)
}

#[cfg(target_os = "linux")]
fn send_ipc_request(socket_path: &std::path::Path, payload: &[u8]) -> io::Result<Vec<u8>> {
    use kablo_daemon::{credentials_for_socket, peer_matches_socket_owner};
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;

    let metadata = fs::symlink_metadata(socket_path)?;
    if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o7777 != 0o660 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control socket must be a non-symlink Unix socket with mode 0660",
        ));
    }
    if socket_path == std::path::Path::new(DEFAULT_SOCKET) && metadata.uid() != 0 {
        let kablo_gid = kablo_daemon::tun_setup::lookup_group_gid("kablo")?;
        if metadata.gid() != kablo_gid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system control socket is not owned by root or kablo group",
            ));
        }
    }
    let mut stream = UnixStream::connect(socket_path)?;
    let credentials = credentials_for_socket(&stream)?;
    if !peer_matches_socket_owner(credentials, metadata.uid(), metadata.gid()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control socket peer credentials do not match socket owner",
        ));
    }
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    stream.write_all(payload)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    read_bounded_response(&mut stream)
}

#[cfg(windows)]
fn send_ipc_request(socket_path: &std::path::Path, payload: &[u8]) -> io::Result<Vec<u8>> {
    let pipe_name = socket_path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid Windows pipe name"))?;
    let mut stream = kablo_platform_windows::connect_local_pipe(pipe_name)?;
    stream.write_all(payload)?;
    stream.flush()?;
    read_bounded_response(&mut stream)
}

fn read_bounded_response<R: Read>(stream: &mut R) -> io::Result<Vec<u8>> {
    let mut response = Vec::new();
    stream
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut response)?;
    if response.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "daemon response too large",
        ));
    }
    Ok(response)
}

fn validate_response(response: &str) -> io::Result<()> {
    if !response.ends_with('\n') || response.contains('\r') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed daemon response",
        ));
    }
    let mut lines = response.lines();
    let Some(header) = lines.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty daemon response",
        ));
    };
    match header {
        "OK" => {
            if lines.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected data in daemon response",
                ));
            }
        }
        "PEERS" => {
            for line in lines {
                let mut fields = line.split('\t');
                let Some(fingerprint) = fields.next() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed peer entry in daemon response",
                    ));
                };
                let Some(trust) = fields.next() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed peer entry in daemon response",
                    ));
                };
                if fields.next().is_some()
                    || !valid_fingerprint(fingerprint)
                    || !matches!(trust, "untrusted" | "trusted" | "revoked")
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed peer entry in daemon response",
                    ));
                }
            }
        }
        _ if header.starts_with("STATUS\t") => {
            validate_single_value(header, "STATUS\t")?;
            if lines.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected data in daemon response",
                ));
            }
        }
        _ if header.starts_with("FINGERPRINT\t") => {
            let fingerprint = header.strip_prefix("FINGERPRINT\t").unwrap_or_default();
            if !valid_fingerprint(fingerprint) || lines.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed fingerprint response",
                ));
            }
        }
        _ if header.starts_with("ERROR\t") => {
            let reason = header.strip_prefix("ERROR\t").unwrap_or_default();
            if !matches!(
                reason,
                "invalid" | "unauthorized" | "not_found" | "storage_error"
            ) || lines.next().is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed error response",
                ));
            }
            return Err(io::Error::other(format!(
                "daemon rejected request: {reason}"
            )));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown daemon response",
            ))
        }
    }
    Ok(())
}

fn validate_single_value(header: &str, prefix: &str) -> io::Result<()> {
    let value = header
        .strip_prefix(prefix)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed daemon response"))?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed daemon response value",
        ));
    }
    Ok(())
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    let hex = match fingerprint.strip_prefix("sha256:") {
        Some(hex) => hex,
        None => return false,
    };
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}
