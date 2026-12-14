use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::net::Ipv4Addr;
use std::process::Command;

pub(crate) fn usage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: kablo [--socket PATH] <fingerprint|peers|trust FINGERPRINT|revoke FINGERPRINT|forget FINGERPRINT|status|logs|verify|uninstall>",
    )
}

pub(crate) fn run_logs<I: Iterator<Item = OsString>>(mut args: I) -> Result<(), Box<dyn Error>> {
    let mut follow = true;
    let mut lines: usize = 80;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-f" | "--follow") => follow = true,
            Some("--once" | "--no-follow") => follow = false,
            Some("-n" | "--lines") => {
                let raw = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "-n requires a line count")
                    })?;
                lines = raw.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid line count")
                })?;
                if lines == 0 || lines > 5000 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "line count must be between 1 and 5000",
                    )
                    .into());
                }
            }
            _ => return Err(usage_error().into()),
        }
    }
    run_platform_logs(lines, follow)
}

#[cfg(target_os = "linux")]
fn run_platform_logs(lines: usize, follow: bool) -> Result<(), Box<dyn Error>> {
    let can_read_system_journal = Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout == b"0\n")
        || Command::new("id").arg("-Gn").output().is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .any(|group| group == "systemd-journal" || group == "adm")
        });
    let lines_arg = lines.to_string();
    let mut cmd = if can_read_system_journal {
        Command::new("journalctl")
    } else {
        let mut sudo = Command::new("sudo");
        sudo.arg("journalctl");
        sudo
    };
    cmd.args(["-u", "kablo.service", "-n", &lines_arg, "--no-pager"]);
    if follow {
        cmd.arg("-f");
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("journalctl exited with status {status}")).into());
    }
    Ok(())
}

#[cfg(windows)]
fn run_platform_logs(lines: usize, follow: bool) -> Result<(), Box<dyn Error>> {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::thread;
    use std::time::Duration;

    const TAIL_SCAN_BYTES: u64 = 512 * 1024;
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    let log_path = std::path::PathBuf::from(program_data)
        .join("Kablo")
        .join("logs")
        .join("daemon.log");
    let mut file = File::open(&log_path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "could not open log file {} ({error}); start KabloService first",
                log_path.display()
            ),
        )
    })?;
    let file_len = file.metadata()?.len();
    let start = file_len.saturating_sub(TAIL_SCAN_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let mut offset = start.saturating_add(buf.len() as u64);
    let mut last_created = file.metadata().ok().and_then(|m| m.created().ok());
    let display_bytes = if start > 0 {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => buf.get(pos + 1..).unwrap_or(&[]),
            None => &[],
        }
    } else {
        buf.as_slice()
    };
    let text = String::from_utf8_lossy(display_bytes);
    let collected: Vec<&str> = text.lines().collect();
    let skip = collected.len().saturating_sub(lines);
    let mut stdout = io::stdout().lock();
    for line in collected.iter().skip(skip) {
        writeln!(stdout, "{line}")?;
    }
    stdout.flush()?;
    drop(stdout);
    if !follow {
        return Ok(());
    }
    let mut chunk = [0u8; 4096];
    loop {
        thread::sleep(Duration::from_millis(200));
        let meta = match std::fs::metadata(&log_path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        let current_len = meta.len();
        let current_created = meta.created().ok();
        let rotated = current_len < offset
            || (last_created.is_some()
                && current_created.is_some()
                && current_created != last_created);
        if rotated {
            match File::open(&log_path) {
                Ok(reopened) => {
                    file = reopened;
                    offset = 0;
                    last_created = current_created;
                }
                Err(_) => continue,
            }
        }
        if current_len > offset {
            if file.seek(SeekFrom::Start(offset)).is_err() {
                continue;
            }
            while let Ok(read) = file.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                offset = offset.saturating_add(read as u64);
                if let Some(slice) = chunk.get(..read) {
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(slice)?;
                    stdout.flush()?;
                }
            }
        }
    }
}

pub(crate) fn run_verify<I: Iterator<Item = OsString>>(mut args: I) -> Result<(), Box<dyn Error>> {
    let mut peer: Option<Ipv4Addr> = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--peer") => {
                let raw = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "--peer requires 10.99.X.Y")
                    })?;
                let ip = raw.parse::<Ipv4Addr>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid --peer IPv4 address")
                })?;
                if !ip.octets().starts_with(&[10, 99]) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--peer address must be inside 10.99.0.0/16",
                    )
                    .into());
                }
                peer = Some(ip);
            }
            _ => return Err(usage_error().into()),
        }
    }
    run_platform_verify(peer)
}

#[cfg(target_os = "linux")]
fn run_platform_verify(peer: Option<Ipv4Addr>) -> Result<(), Box<dyn Error>> {
    let mut cmd = Command::new("/usr/local/bin/kablo-verify");
    if let Some(ip) = peer {
        cmd.args(["--peer", &ip.to_string()]);
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(io::Error::other("verification failed").into());
    }
    Ok(())
}

#[cfg(windows)]
fn run_platform_verify(_peer: Option<Ipv4Addr>) -> Result<(), Box<dyn Error>> {
    Err(io::Error::other("kablo verify is currently Linux-only").into())
}

pub(crate) fn run_uninstall<I: Iterator<Item = OsString>>(args: I) -> Result<(), Box<dyn Error>> {
    let mut purge = false;
    for arg in args {
        match arg.to_str() {
            Some("--purge") => purge = true,
            _ => return Err(usage_error().into()),
        }
    }
    run_platform_uninstall(purge)
}

#[cfg(target_os = "linux")]
fn run_platform_uninstall(purge: bool) -> Result<(), Box<dyn Error>> {
    let script = "/usr/local/bin/kablo-uninstall";
    let is_root = Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout == b"0\n");
    let mut cmd = if is_root {
        Command::new(script)
    } else {
        let mut sudo = Command::new("sudo");
        sudo.arg(script);
        sudo
    };
    if purge {
        cmd.arg("--purge");
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("uninstall exited with status {status}")).into());
    }
    Ok(())
}

#[cfg(windows)]
fn run_platform_uninstall(purge: bool) -> Result<(), Box<dyn Error>> {
    if purge {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--purge is currently supported on Linux only",
        )
        .into());
    }
    let exe_dir = std::env::current_exe()?
        .parent()
        .map(std::path::Path::to_path_buf)
        .ok_or_else(|| io::Error::other("could not resolve kablo installation directory"))?;
    let script = exe_dir.join("uninstall.ps1");
    let meta = std::fs::symlink_metadata(&script)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "uninstall.ps1 must be a regular file in the Kablo installation directory",
        )
        .into());
    }
    // Run the locked %ProgramFiles%\Kablo\uninstall.ps1 directly via absolute System32 PowerShell
    // without staging a mutable script in %TEMP%. PowerShell loads and closes the .ps1 file before
    // executing, so once this process exits (-WaitForPid), Remove-Item removes the install folder.
    let system_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("SystemRoot environment variable is missing or invalid"))?;
    let powershell = system_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let pid = std::process::id();
    let status = Command::new(&powershell)
        .current_dir(&system_root)
        .env("KABLO_PS_EXE", &powershell)
        .env("KABLO_UNINSTALL_SCRIPT", &script)
        .env("KABLO_CALLER_PID", pid.to_string())
        .args([
            "-NoProfile",
            "-Command",
            "$ErrorActionPreference = 'Stop'; $q = [char]34; if ($env:KABLO_UNINSTALL_SCRIPT.Contains($q)) { throw 'Invalid script path' }; $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ($q + $env:KABLO_UNINSTALL_SCRIPT + $q), '-WaitForPid', $env:KABLO_CALLER_PID); try { Start-Process -FilePath $env:KABLO_PS_EXE -WorkingDirectory $env:SystemRoot -Verb RunAs -ArgumentList $psArgs | Out-Null; exit 0 } catch { Write-Error $_.Exception.Message; exit 1 }",
        ])
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("uninstall exited with status {status}")).into());
    }
    println!("Kablo uninstaller launched.");
    Ok(())
}
