#![cfg(target_os = "linux")]

use kablo_daemon::control::{self, ControlMessage, ControlRequest, ControlResponse};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_daemon::{
    credentials_for_socket, handle_ipc_stream_with_group, install_unix_socket_with_mode,
    peer_matches_socket_owner,
};
use kablo_platform_linux::supplementary_groups_for_socket;
use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_dir(prefix: &str) -> io::Result<PathBuf> {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    Ok(path)
}

fn find_unmatched_gid(primary_gid: u32, supplementary: &[u32]) -> u32 {
    let mut candidate = primary_gid.wrapping_add(1);
    while candidate == 0 || candidate == primary_gid || supplementary.contains(&candidate) {
        candidate = candidate.wrapping_add(1);
    }
    candidate
}

fn find_unmatched_uid(current_uid: u32) -> u32 {
    let candidate = current_uid.wrapping_add(1);
    if candidate == 0 {
        1
    } else {
        candidate
    }
}

#[test]
fn gui_ipc_rejects_unauthorized_local_user_via_so_peercred() -> Result<(), Box<dyn Error>> {
    let (mut client, server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&server)?;
    let groups = supplementary_groups_for_socket(&server)?;
    let unmatched_uid = find_unmatched_uid(creds.uid);
    let unmatched_gid = find_unmatched_gid(creds.gid, &groups);
    let (tx, rx) = mpsc::sync_channel::<ControlMessage>(1);

    let worker = std::thread::spawn(move || {
        control::serve_stream(server, unmatched_uid, unmatched_gid, unmatched_gid, &tx)
    });

    control::write_request(&mut client, &ControlRequest::GetStatus)?;
    let response = control::read_response(&mut client)?;
    let should_shutdown = worker.join().map_err(|_| "GUI IPC worker panicked")??;

    assert!(!should_shutdown);
    assert_eq!(response, ControlResponse::Error("unauthorized".to_string()));
    assert!(rx.try_recv().is_err());
    Ok(())
}

#[test]
fn gui_ipc_accepts_authorized_group_member_via_so_peercred() -> Result<(), Box<dyn Error>> {
    let (mut client, server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&server)?;
    let groups = supplementary_groups_for_socket(&server)?;
    let unmatched_uid = find_unmatched_uid(creds.uid);
    let unmatched_gid = find_unmatched_gid(creds.gid, &groups);
    let (tx, rx) = mpsc::sync_channel::<ControlMessage>(1);

    let worker = std::thread::spawn(move || {
        control::serve_stream(server, unmatched_uid, unmatched_gid, creds.gid, &tx)
    });

    control::write_request(&mut client, &ControlRequest::GetStatus)?;
    let message = rx.recv()?;
    assert!(matches!(message.request, ControlRequest::GetStatus));
    message
        .response
        .send(ControlResponse::Status(Box::default()))
        .map_err(|_| io::Error::other("failed to reply to GUI IPC"))?;

    let response = control::read_response(&mut client)?;
    let should_shutdown = worker.join().map_err(|_| "GUI IPC worker panicked")??;

    assert!(!should_shutdown);
    assert!(matches!(response, ControlResponse::Status(_)));
    Ok(())
}

#[test]
fn control_ipc_rejects_unauthorized_local_user_via_so_peercred() -> Result<(), Box<dyn Error>> {
    let dir = test_dir("kablo-peercred-cli")?;
    let state_dir = dir.join("state");
    let identity = IdentityStore::open(&state_dir)?;
    let mut peers = KnownPeers::open(&state_dir)?;

    let (mut client, server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&server)?;
    let groups = supplementary_groups_for_socket(&server)?;
    let unmatched_uid = find_unmatched_uid(creds.uid);
    let unmatched_gid = find_unmatched_gid(creds.gid, &groups);

    let worker = std::thread::spawn(move || {
        handle_ipc_stream_with_group(
            server,
            unmatched_uid,
            unmatched_gid,
            Some(unmatched_gid),
            &identity,
            &mut peers,
        )
    });

    let _ = client.write_all(b"FINGERPRINT\n");
    let _ = client.shutdown(std::net::Shutdown::Write);
    let mut buf = [0u8; 64];
    let n = client.read(&mut buf)?;
    let response = std::str::from_utf8(buf.get(..n).ok_or("short read slice")?)?;
    let server_response = worker.join().map_err(|_| "control IPC worker panicked")??;

    assert_eq!(response, "ERROR\tunauthorized\n");
    assert_eq!(server_response, "ERROR\tunauthorized\n");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn installed_socket_is_mode_0660_with_clean_staging_and_direct_owner_peercred(
) -> Result<(), Box<dyn Error>> {
    let dir = test_dir("kablo-direct-sock")?;
    let path = dir.join("gui.sock");
    let listener = install_unix_socket_with_mode(&path, 0o660)?;

    let entries = fs::read_dir(&dir)?
        .map(|entry| entry.map(|item| item.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    assert_eq!(entries.len(), 1);

    let metadata = fs::symlink_metadata(&path)?;
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o660);

    let accept_thread = std::thread::spawn(move || -> io::Result<()> {
        let (_stream, _) = listener.accept()?;
        Ok(())
    });
    let client = UnixStream::connect(&path)?;
    let peer_creds = credentials_for_socket(&client)?;
    assert!(peer_matches_socket_owner(
        peer_creds,
        metadata.uid(),
        metadata.gid()
    ));
    drop(client);
    accept_thread
        .join()
        .map_err(|_| "socket accept thread panicked")??;

    fs::remove_dir_all(dir)?;
    Ok(())
}
