use crate::storage::{IdentityStore, KnownPeers, PeerRecord, StorageError};
#[cfg(target_os = "linux")]
use std::io;
#[cfg(windows)]
use std::io::{self, Read, Write};
#[cfg(windows)]
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "linux")]
pub fn credentials_for_socket(
    stream: &std::os::unix::net::UnixStream,
) -> io::Result<PeerCredentials> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials as PeerCredentialsOption};
    let credentials = getsockopt(stream, PeerCredentialsOption).map_err(io::Error::other)?;
    Ok(PeerCredentials {
        pid: credentials.pid(),
        uid: credentials.uid(),
        gid: credentials.gid(),
    })
}

pub fn credentials_authorized(
    credentials: PeerCredentials,
    daemon_uid: u32,
    daemon_gid: u32,
) -> bool {
    credentials.uid == 0 || (credentials.uid == daemon_uid && credentials.gid == daemon_gid)
}

pub fn peer_matches_socket_owner(
    credentials: PeerCredentials,
    owner_uid: u32,
    owner_gid: u32,
) -> bool {
    credentials.uid == owner_uid && credentials.gid == owner_gid
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcRequest {
    Fingerprint,
    Peers,
    Trust(String),
    Revoke(String),
    Forget(String),
    Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcResponse {
    Ok,
    Status(String),
    Fingerprint(String),
    Peers(Vec<PeerRecord>),
    Error(IpcError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcError {
    Invalid,
    Unauthorized,
    NotFound,
    Storage,
}

pub fn parse_ipc_request(input: &str) -> Option<IpcRequest> {
    let line = match input.strip_suffix('\n') {
        Some(line) => line,
        None => input,
    };
    if line.contains(['\n', '\r']) {
        return None;
    }
    match line {
        "FINGERPRINT" => Some(IpcRequest::Fingerprint),
        "PEERS" => Some(IpcRequest::Peers),
        "STATUS" => Some(IpcRequest::Status),
        _ => {
            if let Some(selector) = line.strip_prefix("TRUST ") {
                return valid_selector(selector).then(|| IpcRequest::Trust(selector.to_string()));
            }
            if let Some(selector) = line.strip_prefix("REVOKE ") {
                return valid_selector(selector).then(|| IpcRequest::Revoke(selector.to_string()));
            }
            if let Some(selector) = line.strip_prefix("FORGET ") {
                return valid_selector(selector).then(|| IpcRequest::Forget(selector.to_string()));
            }
            None
        }
    }
}

fn valid_selector(selector: &str) -> bool {
    let hex = match selector.strip_prefix("sha256:") {
        Some(hex) => hex,
        None => selector,
    };
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn encode_ipc_request(request: &IpcRequest) -> String {
    match request {
        IpcRequest::Fingerprint => "FINGERPRINT\n".to_string(),
        IpcRequest::Peers => "PEERS\n".to_string(),
        IpcRequest::Trust(selector) => format!("TRUST {selector}\n"),
        IpcRequest::Revoke(selector) => format!("REVOKE {selector}\n"),
        IpcRequest::Forget(selector) => format!("FORGET {selector}\n"),
        IpcRequest::Status => "STATUS\n".to_string(),
    }
}

pub fn encode_ipc_response(response: IpcResponse) -> String {
    match response {
        IpcResponse::Ok => "OK\n".to_string(),
        IpcResponse::Status(status) => format!("STATUS\t{status}\n"),
        IpcResponse::Fingerprint(fingerprint) => format!("FINGERPRINT\t{fingerprint}\n"),
        IpcResponse::Peers(peers) => {
            let mut output = String::from("PEERS\n");
            for peer in peers {
                output.push_str(&peer.fingerprint);
                output.push('\t');
                output.push_str(peer.state.as_str());
                output.push('\n');
            }
            output
        }
        IpcResponse::Error(error) => {
            let reason = match error {
                IpcError::Invalid => "invalid",
                IpcError::Unauthorized => "unauthorized",
                IpcError::NotFound => "not_found",
                IpcError::Storage => "storage_error",
            };
            format!("ERROR\t{reason}\n")
        }
    }
}

pub fn process_ipc_request(
    request: IpcRequest,
    identity: &IdentityStore,
    peers: &mut KnownPeers,
) -> IpcResponse {
    match request {
        IpcRequest::Fingerprint => IpcResponse::Fingerprint(identity.fingerprint().to_string()),
        IpcRequest::Peers => IpcResponse::Peers(peers.list()),
        IpcRequest::Status => IpcResponse::Status("active".to_string()),
        IpcRequest::Trust(selector) => match peers.trust(&selector) {
            Ok(_) => IpcResponse::Ok,
            Err(StorageError::PeerNotFound) => IpcResponse::Error(IpcError::NotFound),
            Err(_) => IpcResponse::Error(IpcError::Storage),
        },
        IpcRequest::Revoke(selector) => match peers.revoke(&selector) {
            Ok(_) => IpcResponse::Ok,
            Err(StorageError::PeerNotFound) => IpcResponse::Error(IpcError::NotFound),
            Err(_) => IpcResponse::Error(IpcError::Storage),
        },
        IpcRequest::Forget(selector) => match peers.forget(&selector) {
            Ok(_) => IpcResponse::Ok,
            Err(StorageError::PeerNotFound) => IpcResponse::Error(IpcError::NotFound),
            Err(_) => IpcResponse::Error(IpcError::Storage),
        },
    }
}

#[cfg(windows)]
pub fn handle_ipc_pipe_stream<S: Read + Write>(
    mut stream: S,
    identity: &IdentityStore,
    peers: &Arc<Mutex<KnownPeers>>,
) -> io::Result<String> {
    let mut buffer = Zeroizing::new([0u8; 4096]);
    let mut length = 0usize;
    let request = loop {
        let Some(remaining) = buffer.get_mut(length..) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC request exceeds buffer",
            ));
        };
        if remaining.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC request exceeds buffer",
            ));
        }
        let read = stream.read(remaining)?;
        if read == 0 {
            break None;
        }
        length = length
            .checked_add(read)
            .ok_or_else(|| io::Error::other("IPC request length overflow"))?;
        let Some(received) = buffer.get(..length) else {
            return Err(io::Error::other("IPC request length exceeds buffer"));
        };
        if let Some(newline) = received.iter().position(|byte| *byte == b'\n') {
            if newline + 1 != length {
                break None;
            }
            let Some(request_bytes) = received.get(..newline) else {
                break None;
            };
            break std::str::from_utf8(request_bytes)
                .ok()
                .and_then(parse_ipc_request);
        }
    };
    let response = match request {
        Some(request) => match peers.lock() {
            Ok(mut guard) => process_ipc_request(request, identity, &mut guard),
            Err(_) => IpcResponse::Error(IpcError::Storage),
        },
        None => IpcResponse::Error(IpcError::Invalid),
    };
    let encoded = encode_ipc_response(response);
    stream.write_all(encoded.as_bytes())?;
    stream.flush()?;
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::TrustState;

    #[test]
    fn parses_and_encodes_control_commands() {
        assert_eq!(
            parse_ipc_request("FINGERPRINT\n"),
            Some(IpcRequest::Fingerprint)
        );
        assert_eq!(parse_ipc_request("PEERS"), Some(IpcRequest::Peers));
        assert_eq!(parse_ipc_request("STATUS"), Some(IpcRequest::Status));
        assert_eq!(
            parse_ipc_request(
                "TRUST sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
            Some(IpcRequest::Trust(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string()
            ))
        );
        assert!(parse_ipc_request("TRUST short").is_none());
        assert!(parse_ipc_request("STATUS\nPEERS\n").is_none());
        assert_eq!(
            encode_ipc_request(&IpcRequest::Revoke("sha256:abc".to_string())),
            "REVOKE sha256:abc\n"
        );
    }

    #[test]
    fn authorizes_only_matching_uid_and_gid() {
        let peer = PeerCredentials {
            pid: 10,
            uid: 1000,
            gid: 1000,
        };
        assert!(credentials_authorized(peer, 1000, 1000));
        assert!(!credentials_authorized(peer, 0, 1000));
        assert!(!credentials_authorized(peer, 1000, 1001));
        assert!(credentials_authorized(
            PeerCredentials {
                pid: 1,
                uid: 0,
                gid: 0,
            },
            1000,
            1000
        ));
    }

    #[test]
    fn socket_owner_check_requires_exact_direct_owner_credentials() {
        let owner_uid = 1000;
        let owner_gid = 1000;
        assert!(peer_matches_socket_owner(
            PeerCredentials {
                pid: 10,
                uid: owner_uid,
                gid: owner_gid,
            },
            owner_uid,
            owner_gid
        ));
        assert!(peer_matches_socket_owner(
            PeerCredentials {
                pid: 1,
                uid: 0,
                gid: 0,
            },
            0,
            0
        ));
        assert!(!peer_matches_socket_owner(
            PeerCredentials {
                pid: 1,
                uid: 0,
                gid: 0,
            },
            owner_uid,
            owner_gid
        ));
        assert!(!peer_matches_socket_owner(
            PeerCredentials {
                pid: 1,
                uid: 0,
                gid: owner_gid,
            },
            owner_uid,
            owner_gid
        ));
        assert!(!peer_matches_socket_owner(
            PeerCredentials {
                pid: 11,
                uid: owner_uid + 1,
                gid: owner_gid,
            },
            owner_uid,
            owner_gid
        ));
        assert!(!peer_matches_socket_owner(
            PeerCredentials {
                pid: 12,
                uid: owner_uid,
                gid: owner_gid + 1,
            },
            owner_uid,
            owner_gid
        ));
        assert!(!peer_matches_socket_owner(
            PeerCredentials {
                pid: 13,
                uid: owner_uid + 1,
                gid: owner_gid + 1,
            },
            owner_uid,
            owner_gid
        ));
    }

    #[test]
    fn encodes_control_responses_without_peer_key_material() {
        let response = IpcResponse::Peers(vec![PeerRecord {
            fingerprint: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            public_key: [9u8; 32],
            state: TrustState::Trusted,
        }]);
        let encoded = encode_ipc_response(response);
        assert!(encoded.contains("\ttrusted\n"));
        assert!(!encoded.contains("09090909"));
    }
}
