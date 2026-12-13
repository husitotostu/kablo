#![cfg(target_os = "linux")]

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SOCKET_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> PathBuf {
    let sequence = SOCKET_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("kablo-cli-{}-{sequence}.sock", std::process::id()))
}

fn invoke(
    command: &[&str],
    response: &str,
) -> Result<(Output, String), Box<dyn std::error::Error>> {
    let path = socket_path();
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
    let response = response.to_string();
    let server = std::thread::spawn(move || -> io::Result<String> {
        let (mut stream, _) = listener.accept()?;
        let mut request = String::new();
        stream.read_to_string(&mut request)?;
        stream.write_all(response.as_bytes())?;
        Ok(request)
    });

    let output = Command::new(env!("CARGO_BIN_EXE_kablo"))
        .args(command)
        .arg("--socket")
        .arg(&path)
        .output()?;
    let request = server
        .join()
        .map_err(|_| io::Error::other("IPC test server thread failed"))??;
    fs::remove_file(path)?;
    Ok((output, request))
}

#[test]
fn cli_sends_all_supported_commands_over_verified_socket() -> Result<(), Box<dyn std::error::Error>>
{
    let fingerprint = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let (output, request) = invoke(&["fingerprint"], &format!("FINGERPRINT\t{fingerprint}\n"))?;
    assert!(output.status.success());
    assert_eq!(request, "FINGERPRINT\n");
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!("FINGERPRINT\t{fingerprint}\n")
    );

    let (output, request) = invoke(&["peers"], &format!("PEERS\n{fingerprint}\ttrusted\n"))?;
    assert!(output.status.success());
    assert_eq!(request, "PEERS\n");
    assert!(String::from_utf8(output.stdout)?.contains("\ttrusted\n"));

    let (output, request) = invoke(&["trust", fingerprint], "OK\n")?;
    assert!(output.status.success());
    assert_eq!(request, format!("TRUST {fingerprint}\n"));

    let (output, request) = invoke(&["revoke", fingerprint], "OK\n")?;
    assert!(output.status.success());
    assert_eq!(request, format!("REVOKE {fingerprint}\n"));

    let (output, request) = invoke(&["status"], "STATUS\tactive\n")?;
    assert!(output.status.success());
    assert_eq!(request, "STATUS\n");
    assert_eq!(String::from_utf8(output.stdout)?, "STATUS\tactive\n");
    Ok(())
}

#[test]
fn cli_rejects_control_socket_with_loose_permissions() -> Result<(), Box<dyn std::error::Error>> {
    let path = socket_path();
    let _listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    let output = Command::new(env!("CARGO_BIN_EXE_kablo"))
        .args(["status", "--socket"])
        .arg(&path)
        .output()?;
    fs::remove_file(path)?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("mode 0660"));
    Ok(())
}
