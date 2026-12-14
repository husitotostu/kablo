use kablo_daemon::control::{self, ControlRequest, ControlResponse};
use std::io;
use std::path::Path;
use std::time::Duration;

pub(crate) fn request_daemon(path: &Path, request: &ControlRequest) -> io::Result<ControlResponse> {
    let timeout = match request {
        ControlRequest::JoinRoom { .. } => Duration::from_secs(10),
        _ => Duration::from_secs(3),
    };
    request_daemon_with_timeout(path, request, timeout)
}

#[cfg(target_os = "linux")]
pub(crate) fn request_daemon_with_timeout(
    path: &Path,
    request: &ControlRequest,
    timeout: Duration,
) -> io::Result<ControlResponse> {
    use kablo_daemon::{credentials_for_socket, peer_matches_socket_owner};
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o7777 != 0o660 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon IPC socket must be a non-symlink Unix socket with mode 0660",
        ));
    }
    let mut stream = UnixStream::connect(path)?;
    let credentials = credentials_for_socket(&stream)?;
    if !peer_matches_socket_owner(credentials, metadata.uid(), metadata.gid()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon IPC peer credentials do not match socket owner",
        ));
    }
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    control::write_request(&mut stream, request)?;
    control::read_response(&mut stream)
}

#[cfg(windows)]
pub(crate) fn request_daemon_with_timeout(
    path: &Path,
    request: &ControlRequest,
    timeout: Duration,
) -> io::Result<ControlResponse> {
    let pipe_name = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid Windows pipe name"))?;
    let mut stream = kablo_platform_windows::connect_local_pipe(pipe_name)?;
    stream.set_timeout(timeout);
    control::write_request(&mut stream, request)?;
    control::read_response(&mut stream)
}
