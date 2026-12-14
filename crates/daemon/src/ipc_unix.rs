use crate::control;
use crate::ipc_protocol::{
    credentials_authorized, credentials_for_socket, encode_ipc_response, parse_ipc_request,
    process_ipc_request, IpcError, IpcRequest, IpcResponse,
};
use crate::storage::{IdentityStore, KnownPeers};
use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const IPC_DEADLINE: Duration = Duration::from_secs(5);
static STAGE_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn handle_ipc_stream(
    stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    identity: &IdentityStore,
    peers: &mut KnownPeers,
) -> io::Result<String> {
    handle_ipc_stream_with_group(stream, daemon_uid, daemon_gid, None, identity, peers)
}

pub fn handle_ipc_stream_with_group(
    stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: Option<u32>,
    identity: &IdentityStore,
    peers: &mut KnownPeers,
) -> io::Result<String> {
    dispatch_ipc_stream(stream, daemon_uid, daemon_gid, allowed_group_gid, |req| {
        process_ipc_request(req, identity, peers)
    })
}

pub fn handle_ipc_stream_with_locked_peers(
    stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: Option<u32>,
    identity: &IdentityStore,
    peers: &Arc<Mutex<KnownPeers>>,
) -> io::Result<String> {
    dispatch_ipc_stream(
        stream,
        daemon_uid,
        daemon_gid,
        allowed_group_gid,
        |req| match peers.lock() {
            Ok(mut guard) => process_ipc_request(req, identity, &mut guard),
            Err(_) => IpcResponse::Error(IpcError::Storage),
        },
    )
}

fn dispatch_ipc_stream(
    mut stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: Option<u32>,
    handler: impl FnOnce(IpcRequest) -> IpcResponse,
) -> io::Result<String> {
    let deadline = Instant::now() + IPC_DEADLINE;
    let response = match authenticate_and_read(
        &mut stream,
        daemon_uid,
        daemon_gid,
        allowed_group_gid,
        deadline,
    )? {
        Ok(Some(request)) => handler(request),
        Ok(None) => IpcResponse::Error(IpcError::Invalid),
        Err(error) => IpcResponse::Error(error),
    };
    write_ipc_response(&mut stream, response, deadline)
}

fn authenticate_and_read(
    stream: &mut UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: Option<u32>,
    deadline: Instant,
) -> io::Result<Result<Option<IpcRequest>, IpcError>> {
    stream.set_read_timeout(Some(IPC_DEADLINE))?;
    stream.set_write_timeout(Some(IPC_DEADLINE))?;
    let credentials = credentials_for_socket(stream)?;
    let group_authorized = match allowed_group_gid {
        Some(group_gid) => control::credentials_in_group(stream, credentials, group_gid)?,
        None => false,
    };
    if !credentials_authorized(credentials, daemon_uid, daemon_gid) && !group_authorized {
        return Ok(Err(IpcError::Unauthorized));
    }
    Ok(Ok(read_ipc_request(stream, deadline)?))
}

fn remaining_until(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "IPC deadline exceeded"))
}

fn write_ipc_response(
    stream: &mut UnixStream,
    response: IpcResponse,
    deadline: Instant,
) -> io::Result<String> {
    stream.set_write_timeout(Some(remaining_until(deadline)?))?;
    let encoded = encode_ipc_response(response);
    stream.write_all(encoded.as_bytes())?;
    Ok(encoded)
}

fn read_ipc_request(stream: &mut UnixStream, deadline: Instant) -> io::Result<Option<IpcRequest>> {
    let mut buffer = Zeroizing::new([0u8; 4096]);
    let mut length = 0usize;
    loop {
        stream.set_read_timeout(Some(remaining_until(deadline)?))?;
        let remaining = buffer
            .get_mut(length..)
            .filter(|slice| !slice.is_empty())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "IPC request exceeds buffer")
            })?;
        let read = stream.read(remaining)?;
        if read == 0 {
            return Ok(None);
        }
        length = length
            .checked_add(read)
            .ok_or_else(|| io::Error::other("IPC request length overflow"))?;
        let Some(received) = buffer.get(..length) else {
            return Err(io::Error::other("IPC request length exceeds buffer"));
        };
        if let Some(newline) = received.iter().position(|byte| *byte == b'\n') {
            if newline + 1 != length {
                return Ok(None);
            }
            let Some(request) = received.get(..newline) else {
                return Ok(None);
            };
            let request = match std::str::from_utf8(request) {
                Ok(request) => request,
                Err(_) => return Ok(None),
            };
            return Ok(parse_ipc_request(request));
        }
    }
}

pub fn install_unix_socket(socket_path: &Path) -> io::Result<UnixListener> {
    install_unix_socket_with_mode(socket_path, 0o600)
}

pub fn install_unix_socket_with_mode(socket_path: &Path, mode: u32) -> io::Result<UnixListener> {
    if mode != 0o600 && mode != 0o660 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported Unix socket permission mode",
        ));
    }
    let parent = socket_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "IPC socket path has no parent")
    })?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if !parent_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IPC socket parent is not a real directory",
        ));
    }
    let daemon_uid = fs::metadata("/proc/self")?.uid();
    if (parent_meta.uid() != daemon_uid && parent_meta.uid() != 0)
        || (parent_meta.permissions().mode() & 0o022 != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IPC socket parent directory must be owned by daemon/root and not group/world-writable",
        ));
    }
    remove_stale_unix_socket(socket_path)?;

    // Bind and chmod inside a private 0700 staging directory before publishing via
    // hard_link so the socket never exists at `socket_path` with looser permissions.
    let staging_dir = create_private_staging_dir(parent)?;
    let staged_socket = staging_dir.join("s");
    let bind_result = bind_and_publish_socket(&staged_socket, socket_path, mode);
    let _ = fs::remove_file(&staged_socket);
    let _ = fs::remove_dir(&staging_dir);
    let listener = bind_result?;

    let metadata = fs::symlink_metadata(socket_path)?;
    if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o7777 != mode {
        drop(listener);
        let _ = fs::remove_file(socket_path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unix socket mode does not match configured mode",
        ));
    }
    Ok(listener)
}

fn create_private_staging_dir(parent: &Path) -> io::Result<PathBuf> {
    for _ in 0..16 {
        let sequence = STAGE_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".k-{}-{sequence}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                if let Err(error) =
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700))
                {
                    let _ = fs::remove_dir(&candidate);
                    return Err(error);
                }
                let metadata = fs::symlink_metadata(&candidate)?;
                if !metadata.file_type().is_dir() || metadata.permissions().mode() & 0o7777 != 0o700
                {
                    let _ = fs::remove_dir(&candidate);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "IPC socket staging directory mode is not 0700",
                    ));
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate private socket staging directory",
    ))
}

fn bind_and_publish_socket(
    staged_socket: &Path,
    socket_path: &Path,
    mode: u32,
) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(staged_socket)?;
    fs::set_permissions(staged_socket, fs::Permissions::from_mode(mode))?;
    let staged_meta = fs::symlink_metadata(staged_socket)?;
    if !staged_meta.file_type().is_socket() || staged_meta.permissions().mode() & 0o7777 != mode {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staged Unix socket mode does not match configured mode",
        ));
    }
    fs::hard_link(staged_socket, socket_path)?;
    Ok(listener)
}

fn remove_stale_unix_socket(socket_path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(socket_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "IPC socket path exists and is not a Unix socket",
        ));
    }

    match UnixStream::connect(socket_path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "IPC socket already has an active listener",
        )),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            fs::remove_file(socket_path)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(prefix: &str) -> io::Result<PathBuf> {
        let sequence = TEST_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let parent =
            std::env::temp_dir().join(format!("{prefix}-{}-{sequence}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&parent)?;
        Ok(parent)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn group_ipc_listener_uses_mode_0660() -> io::Result<()> {
        let parent = temp_test_dir("kablo-socket")?;
        let path = parent.join("gui.sock");
        let listener = install_unix_socket_with_mode(&path, 0o660)?;
        let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o7777;
        assert_eq!(mode, 0o660);
        drop(listener);
        fs::remove_dir_all(parent)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recreates_listener_after_previous_listener_stops() -> io::Result<()> {
        let parent = temp_test_dir("kablo-restart")?;
        let path = parent.join("gui.sock");
        let first = install_unix_socket_with_mode(&path, 0o660)?;
        drop(first);

        let second = install_unix_socket_with_mode(&path, 0o660)?;
        drop(second);
        fs::remove_dir_all(parent)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_to_replace_active_listener() -> io::Result<()> {
        let parent = temp_test_dir("kablo-active")?;
        let path = parent.join("gui.sock");
        let listener = install_unix_socket_with_mode(&path, 0o660)?;
        let error = install_unix_socket_with_mode(&path, 0o660)
            .err()
            .ok_or_else(|| io::Error::other("active socket was unexpectedly replaced"))?;
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        drop(listener);
        fs::remove_dir_all(parent)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_to_replace_non_socket_path() -> io::Result<()> {
        let parent = temp_test_dir("kablo-non-socket")?;
        let path = parent.join("gui.sock");
        fs::write(&path, b"preserve")?;
        let error = install_unix_socket_with_mode(&path, 0o660)
            .err()
            .ok_or_else(|| io::Error::other("non-socket path was unexpectedly replaced"))?;
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(fs::read(&path)?, b"preserve");
        fs::remove_dir_all(parent)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_ipc_checks_peer_credentials_and_returns_local_fingerprint(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parent = temp_test_dir("kablo-ipc")?;
        let state_dir = parent.join("state");
        let identity = IdentityStore::open(&state_dir)?;
        let expected = format!("FINGERPRINT\t{}\n", identity.fingerprint());
        let mut peers = KnownPeers::open(&state_dir)?;

        let (mut client, server) = UnixStream::pair()?;
        let credentials = credentials_for_socket(&server)?;
        let server_thread = std::thread::spawn(move || {
            handle_ipc_stream(
                server,
                credentials.uid,
                credentials.gid,
                &identity,
                &mut peers,
            )
        });

        client.write_all(b"FINGERPRINT\n")?;
        client.shutdown(std::net::Shutdown::Write)?;
        let mut response = String::new();
        client.read_to_string(&mut response)?;
        assert_eq!(response, expected);
        assert_eq!(
            server_thread.join().map_err(|_| "IPC handler panicked")??,
            expected
        );
        fs::remove_dir_all(parent)?;
        Ok(())
    }
}
