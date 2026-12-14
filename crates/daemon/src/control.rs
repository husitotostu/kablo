use crate::control_io::execute_request;
#[cfg(target_os = "linux")]
use crate::control_io::{read_request_unix_deadline, IPC_FRAME_DEADLINE};
use crate::logging::DropSummary;
use kablo_crypto::RoomKeys;
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(windows)]
use std::io::{Read, Write};
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::SyncSender;
use std::sync::Mutex;
#[cfg(windows)]
use std::time::Duration;
use std::time::Instant;
use zeroize::Zeroizing;

pub use crate::control_io::{read_request, read_response, write_request, write_response};

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ControlRequest {
    GetStatus,
    JoinRoom {
        room_name: String,
        password: Zeroizing<String>,
        direct_peer: Option<SocketAddr>,
    },
    LeaveRoom,
    TrustPeer {
        selector: String,
    },
    RevokePeer {
        selector: String,
    },
    ForgetPeer {
        selector: String,
    },
    SetAllowedPorts {
        tcp: Vec<u16>,
        udp: Vec<u16>,
        confirm_sensitive: bool,
    },
    ShutdownIfIdle,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "result", content = "value", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok,
    Status(Box<DaemonStatus>),
    Error(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatus {
    pub room_name: Option<String>,
    pub local_ip: String,
    #[serde(default)]
    pub local_hostname: Option<String>,
    #[serde(default)]
    pub local_os: String,
    pub fingerprint: String,
    pub dht_state: String,
    pub dht_nodes: usize,
    pub peers: Vec<ControlPeer>,
    pub allowed_tcp: Vec<u16>,
    pub allowed_udp: Vec<u16>,
    pub allow_sensitive_ports: bool,
    pub drops: DropSummary,
    pub last_rekey_seconds_ago: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlPeer {
    pub virtual_ip: String,
    pub fingerprint: String,
    pub trust: String,
    pub state: String,
    pub last_handshake_seconds_ago: Option<u64>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bytes: u64,
}

pub struct ControlMessage {
    pub request: ControlRequest,
    pub prederived_keys: Option<RoomKeys>,
    pub response: SyncSender<ControlResponse>,
}

impl ControlMessage {
    pub fn new(request: ControlRequest, response: SyncSender<ControlResponse>) -> Self {
        Self {
            request,
            prederived_keys: None,
            response,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn serve_stream(
    stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: u32,
    commands: &SyncSender<ControlMessage>,
) -> io::Result<bool> {
    serve_stream_inner(
        stream,
        daemon_uid,
        daemon_gid,
        allowed_group_gid,
        commands,
        None,
    )
}

#[cfg(target_os = "linux")]
pub fn serve_stream_tracked(
    stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: u32,
    commands: &SyncSender<ControlMessage>,
    gui_clients: &AtomicUsize,
    last_gui_activity: &Mutex<Instant>,
) -> io::Result<bool> {
    serve_stream_inner(
        stream,
        daemon_uid,
        daemon_gid,
        allowed_group_gid,
        commands,
        Some((gui_clients, last_gui_activity)),
    )
}

#[cfg(target_os = "linux")]
fn serve_stream_inner(
    mut stream: UnixStream,
    daemon_uid: u32,
    daemon_gid: u32,
    allowed_group_gid: u32,
    commands: &SyncSender<ControlMessage>,
    tracker: Option<(&AtomicUsize, &Mutex<Instant>)>,
) -> io::Result<bool> {
    let deadline = Instant::now() + IPC_FRAME_DEADLINE;
    stream.set_read_timeout(Some(IPC_FRAME_DEADLINE))?;
    stream.set_write_timeout(Some(IPC_FRAME_DEADLINE))?;
    let credentials = crate::credentials_for_socket(&stream)?;
    let authorized = crate::credentials_authorized(credentials, daemon_uid, daemon_gid)
        || credentials_in_group(&stream, credentials, allowed_group_gid)?;
    if !authorized {
        write_response(
            &mut stream,
            &ControlResponse::Error("unauthorized".to_string()),
        )?;
        return Ok(false);
    }
    let request = match read_request_unix_deadline(&mut stream, deadline) {
        Ok(request) => request,
        Err(_) => {
            let _ = write_response(
                &mut stream,
                &ControlResponse::Error("invalid request".to_string()),
            );
            return Ok(false);
        }
    };
    let (response, should_shutdown) = execute_request(request, commands, tracker)?;
    write_response(&mut stream, &response)?;
    Ok(should_shutdown)
}

#[cfg(windows)]
pub fn serve_pipe_stream<S: Read + Write>(
    mut stream: S,
    commands: &SyncSender<ControlMessage>,
) -> io::Result<bool> {
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(_) => {
            let _ = write_response(
                &mut stream,
                &ControlResponse::Error("invalid request".to_string()),
            );
            return Ok(false);
        }
    };
    let (response, should_shutdown) = execute_request(request, commands, None)?;
    write_response(&mut stream, &response)?;
    Ok(should_shutdown)
}

#[cfg(windows)]
pub fn serve_pipe_stream_tracked(
    mut stream: kablo_platform_windows::TimeoutPipeStream,
    commands: &SyncSender<ControlMessage>,
    gui_clients: &AtomicUsize,
    last_gui_activity: &Mutex<Instant>,
) -> io::Result<bool> {
    stream.set_timeout(Duration::from_secs(10));
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(_) => {
            stream.reset_deadline();
            let _ = write_response(
                &mut stream,
                &ControlResponse::Error("invalid request".to_string()),
            );
            return Ok(false);
        }
    };
    let (response, should_shutdown) =
        execute_request(request, commands, Some((gui_clients, last_gui_activity)))?;
    stream.reset_deadline();
    write_response(&mut stream, &response)?;
    Ok(should_shutdown)
}

#[cfg(target_os = "linux")]
pub(crate) fn credentials_in_group(
    stream: &UnixStream,
    credentials: crate::PeerCredentials,
    allowed_gid: u32,
) -> io::Result<bool> {
    if credentials.gid == allowed_gid {
        return Ok(true);
    }
    let groups = kablo_platform_linux::supplementary_groups_for_socket(stream)?;
    Ok(is_in_allowed_group(credentials.gid, &groups, allowed_gid))
}

#[cfg(target_os = "linux")]
fn is_in_allowed_group(primary_gid: u32, supplementary_gids: &[u32], allowed_gid: u32) -> bool {
    primary_gid == allowed_gid || supplementary_gids.contains(&allowed_gid)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::time::Duration;

    fn exercise_peer_credentialed_request(request: ControlRequest) -> io::Result<ControlRequest> {
        let (mut client, server) = UnixStream::pair()?;
        let credentials = crate::credentials_for_socket(&server)?;
        let (commands_tx, commands_rx) = mpsc::sync_channel(1);
        let handler = std::thread::spawn(move || {
            serve_stream(
                server,
                credentials.uid,
                credentials.gid,
                credentials.gid,
                &commands_tx,
            )
        });
        write_request(&mut client, &request)?;
        let message = commands_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(io::Error::other)?;
        let received = message.request;
        message
            .response
            .send(ControlResponse::Ok)
            .map_err(|_| io::Error::other("IPC response channel closed"))?;
        let response = read_response(&mut client)?;
        if response != ControlResponse::Ok {
            return Err(io::Error::other(
                "IPC server returned an unexpected response",
            ));
        }
        handler
            .join()
            .map_err(|_| io::Error::other("IPC handler thread failed"))??;
        Ok(received)
    }

    #[test]
    fn framed_join_request_round_trips_password_in_zeroizing_storage() -> io::Result<()> {
        let (mut client, mut server) = UnixStream::pair()?;
        let writer = std::thread::spawn(move || {
            write_request(
                &mut client,
                &ControlRequest::JoinRoom {
                    room_name: "test-room".to_string(),
                    password: Zeroizing::new("long-enough-test-password".to_string()),
                    direct_peer: Some("127.0.0.1:51820".parse().map_err(io::Error::other)?),
                },
            )
        });
        let request = read_request(&mut server)?;
        writer
            .join()
            .map_err(|_| io::Error::other("writer thread failed"))??;
        match request {
            ControlRequest::JoinRoom {
                room_name,
                password,
                direct_peer,
            } => {
                assert_eq!(room_name, "test-room");
                assert_eq!(password.as_str(), "long-enough-test-password");
                assert_eq!(
                    direct_peer,
                    Some("127.0.0.1:51820".parse().map_err(io::Error::other)?)
                );
            }
            _ => return Err(io::Error::other("unexpected IPC request")),
        }
        Ok(())
    }

    #[test]
    fn status_response_round_trips() -> io::Result<()> {
        let (mut client, mut server) = UnixStream::pair()?;
        let status = DaemonStatus {
            room_name: None,
            local_ip: "10.99.1.2".to_string(),
            fingerprint: "sha256:example".to_string(),
            dht_state: "idle".to_string(),
            ..DaemonStatus::default()
        };
        let expected = ControlResponse::Status(Box::new(status));
        let writer_response = expected.clone();
        let writer = std::thread::spawn(move || write_response(&mut client, &writer_response));
        let actual = read_response(&mut server)?;
        writer
            .join()
            .map_err(|_| io::Error::other("writer thread failed"))??;
        assert_eq!(actual, expected);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authorizes_primary_and_secondary_groups_only() {
        assert!(is_in_allowed_group(1000, &[], 1000));
        assert!(is_in_allowed_group(1000, &[42, 1001], 1001));
        assert!(!is_in_allowed_group(1000, &[42, 1001], 1002));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_credentialed_ipc_accepts_room_lifecycle_and_port_commands() -> io::Result<()> {
        let joined = exercise_peer_credentialed_request(ControlRequest::JoinRoom {
            room_name: "lobby".to_string(),
            password: Zeroizing::new("long-enough-test-password".to_string()),
            direct_peer: None,
        })?;
        assert!(matches!(joined, ControlRequest::JoinRoom { .. }));

        assert!(matches!(
            exercise_peer_credentialed_request(ControlRequest::LeaveRoom)?,
            ControlRequest::LeaveRoom
        ));

        assert!(matches!(
            exercise_peer_credentialed_request(ControlRequest::SetAllowedPorts {
                tcp: vec![27015],
                udp: vec![27016],
                confirm_sensitive: false,
            })?,
            ControlRequest::SetAllowedPorts { .. }
        ));
        Ok(())
    }
}
