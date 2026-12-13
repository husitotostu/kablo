use super::Runtime;
use crate::logging::DropReason;
use crate::storage::TrustState;
use std::env;
use std::error::Error;
#[cfg(target_os = "linux")]
use std::fs;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const PONG_MIN_INTERVAL: Duration = Duration::from_secs(1);

pub const CONTROL_PREFIX: u8 = 0x00;
pub const KEEPALIVE_PAYLOAD: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
pub const CONTROL_PEER_INFO: u8 = 0x01;
pub const CONTROL_PING: u8 = 0x02;
pub const CONTROL_PONG: u8 = 0x03;
pub const MAX_HOSTNAME_BYTES: usize = 63;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OsKind {
    #[default]
    Unknown = 0,
    Linux = 1,
    Windows = 2,
    MacOs = 3,
}

impl OsKind {
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Linux,
            2 => Self::Windows,
            3 => Self::MacOs,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::MacOs => "macOS",
            Self::Unknown => "Unknown",
        }
    }
}

pub fn local_os() -> OsKind {
    #[cfg(target_os = "linux")]
    {
        OsKind::Linux
    }
    #[cfg(target_os = "windows")]
    {
        OsKind::Windows
    }
    #[cfg(target_os = "macos")]
    {
        OsKind::MacOs
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        OsKind::Unknown
    }
}

pub fn local_hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Some(clean) = sanitize_local_hostname(&raw) {
                    return Some(clean);
                }
            }
        }
        env::var("HOSTNAME")
            .ok()
            .and_then(|raw| sanitize_local_hostname(&raw))
    }
    #[cfg(windows)]
    {
        env::var("COMPUTERNAME")
            .ok()
            .or_else(|| env::var("HOSTNAME").ok())
            .and_then(|raw| sanitize_local_hostname(&raw))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        env::var("HOSTNAME")
            .ok()
            .and_then(|raw| sanitize_local_hostname(&raw))
    }
}

fn is_forbidden_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

pub fn sanitize_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_HOSTNAME_BYTES {
        return None;
    }
    if trimmed.chars().any(is_forbidden_char) {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_local_hostname(raw: &str) -> Option<String> {
    let mut cleaned = String::new();
    for ch in raw.trim().chars() {
        if is_forbidden_char(ch) {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > MAX_HOSTNAME_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    sanitize_hostname(&cleaned)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFrame {
    Keepalive,
    PeerInfo {
        os: OsKind,
        hostname: Option<String>,
    },
    Ping(u64),
    Pong(u64),
    Unknown,
}

pub fn encode_control_frame(frame: &ControlFrame) -> Vec<u8> {
    match frame {
        ControlFrame::Keepalive | ControlFrame::Unknown => KEEPALIVE_PAYLOAD.to_vec(),
        ControlFrame::PeerInfo { os, hostname } => {
            let clean_name = hostname.as_deref().and_then(sanitize_hostname);
            let raw = clean_name.as_deref().map_or(&[][..], str::as_bytes);
            let len = u8::try_from(raw.len()).unwrap_or(0);
            let mut out = Vec::with_capacity(4 + usize::from(len));
            out.push(CONTROL_PREFIX);
            out.push(CONTROL_PEER_INFO);
            out.push(*os as u8);
            out.push(len);
            if let Some(slice) = raw.get(..usize::from(len)) {
                out.extend_from_slice(slice);
            }
            out
        }
        ControlFrame::Ping(token) => encode_ping_pong(CONTROL_PING, *token),
        ControlFrame::Pong(token) => encode_ping_pong(CONTROL_PONG, *token),
    }
}

fn encode_ping_pong(subtype: u8, token: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.push(CONTROL_PREFIX);
    out.push(subtype);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&token.to_be_bytes());
    out
}

pub fn decode_control_frame(plaintext: &[u8]) -> Option<ControlFrame> {
    if plaintext.first().copied() != Some(CONTROL_PREFIX) {
        return None;
    }
    if plaintext == KEEPALIVE_PAYLOAD {
        return Some(ControlFrame::Keepalive);
    }
    let Some(subtype) = plaintext.get(1).copied() else {
        return Some(ControlFrame::Unknown);
    };
    match subtype {
        CONTROL_PEER_INFO => match decode_peer_info(plaintext) {
            Some(frame) => Some(frame),
            None => Some(ControlFrame::Unknown),
        },
        CONTROL_PING => match decode_ping_pong(plaintext) {
            Some(token) => Some(ControlFrame::Ping(token)),
            None => Some(ControlFrame::Unknown),
        },
        CONTROL_PONG => match decode_ping_pong(plaintext) {
            Some(token) => Some(ControlFrame::Pong(token)),
            None => Some(ControlFrame::Unknown),
        },
        _ => Some(ControlFrame::Unknown),
    }
}

fn decode_peer_info(plaintext: &[u8]) -> Option<ControlFrame> {
    let os_code = *plaintext.get(2)?;
    let name_len = usize::from(*plaintext.get(3)?);
    if name_len > MAX_HOSTNAME_BYTES || plaintext.len() != 4 + name_len {
        return Some(ControlFrame::Unknown);
    }
    let os = OsKind::from_code(os_code);
    let hostname = if name_len == 0 {
        None
    } else {
        let name_bytes = plaintext.get(4..)?;
        let Ok(name_text) = std::str::from_utf8(name_bytes) else {
            return Some(ControlFrame::Unknown);
        };
        let Some(clean) = sanitize_hostname(name_text) else {
            return Some(ControlFrame::Unknown);
        };
        Some(clean)
    };
    Some(ControlFrame::PeerInfo { os, hostname })
}

fn decode_ping_pong(plaintext: &[u8]) -> Option<u64> {
    if plaintext.len() != 12 || plaintext.get(2..4) != Some(&[0, 0]) {
        return None;
    }
    let token_bytes = <[u8; 8]>::try_from(plaintext.get(4..12)?).ok()?;
    Some(u64::from_be_bytes(token_bytes))
}

impl Runtime {
    pub(crate) fn is_peer_revoked(&self, peer_ip: Ipv4Addr) -> bool {
        let Some(fingerprint) = self.sessions.get(&peer_ip).map(|s| s.fingerprint.as_str()) else {
            return false;
        };
        match self.peers.lock() {
            Ok(peers) => matches!(
                peers.trust_state(fingerprint),
                None | Some(TrustState::Revoked)
            ),
            Err(_) => true,
        }
    }

    pub(crate) fn apply_control_frame(
        &mut self,
        peer_ip: Ipv4Addr,
        frame: ControlFrame,
    ) -> Result<(), Box<dyn Error>> {
        if self.is_peer_revoked(peer_ip) {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let now = Instant::now();
        match frame {
            ControlFrame::Keepalive | ControlFrame::Unknown => Ok(()),
            ControlFrame::PeerInfo { os, hostname } => {
                if let Some(session) = self.sessions.get_mut(&peer_ip) {
                    session.peer_os = Some(os);
                    session.peer_hostname = hostname;
                    session.peer_info_received = true;
                }
                Ok(())
            }
            ControlFrame::Ping(token) => {
                let allow_pong = self.sessions.get_mut(&peer_ip).is_some_and(|session| {
                    let ready = session.last_pong_sent.is_none_or(|last| {
                        now.saturating_duration_since(last) >= PONG_MIN_INTERVAL
                    });
                    if ready {
                        session.last_pong_sent = Some(now);
                    }
                    ready
                });
                if allow_pong {
                    let reply = encode_control_frame(&ControlFrame::Pong(token));
                    self.send_to_peer(peer_ip, &reply)?;
                }
                Ok(())
            }
            ControlFrame::Pong(token) => {
                if let Some(session) = self.sessions.get_mut(&peer_ip) {
                    if let Some((expected, sent_at)) = session.pending_ping {
                        if expected == token {
                            let ms =
                                u32::try_from(now.saturating_duration_since(sent_at).as_millis())
                                    .unwrap_or(u32::MAX);
                            session.rtt_ms = Some(ms);
                            session.pending_ping = None;
                            session.missed_pings = 0;
                        }
                    }
                }
                Ok(())
            }
        }
    }

    pub(crate) fn send_peer_info(&mut self, peer_ip: Ipv4Addr) -> Result<(), Box<dyn Error>> {
        if self.is_peer_revoked(peer_ip) {
            return Ok(());
        }
        let frame = encode_control_frame(&ControlFrame::PeerInfo {
            os: self.local_os,
            hostname: self.local_hostname.clone(),
        });
        self.send_to_peer(peer_ip, &frame)
    }

    pub(crate) fn send_ping(&mut self, peer_ip: Ipv4Addr) -> Result<(), Box<dyn Error>> {
        if self.is_peer_revoked(peer_ip) {
            return Ok(());
        }
        let now = Instant::now();
        self.ping_counter = self.ping_counter.wrapping_add(1).max(1);
        let token = self.ping_counter;
        if let Some(session) = self.sessions.get_mut(&peer_ip) {
            if session.pending_ping.is_some() {
                session.missed_pings = session.missed_pings.saturating_add(1);
            }
            if session.rtt_ms.is_none() && session.missed_pings >= 2 {
                return Ok(());
            }
            session.pending_ping = Some((token, now));
            session.last_ping_sent = Some(now);
        }
        let frame = encode_control_frame(&ControlFrame::Ping(token));
        self.send_to_peer(peer_ip, &frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_control_frames_and_ignores_ip_packets() {
        assert_eq!(decode_control_frame(&[0x45, 0, 0, 20]), None);
        assert_eq!(
            decode_control_frame(&encode_control_frame(&ControlFrame::Keepalive)),
            Some(ControlFrame::Keepalive)
        );
        let info = ControlFrame::PeerInfo {
            os: OsKind::Linux,
            hostname: Some("alice-pc".to_string()),
        };
        assert_eq!(
            decode_control_frame(&encode_control_frame(&info)),
            Some(info)
        );
        let empty_name = ControlFrame::PeerInfo {
            os: OsKind::Windows,
            hostname: None,
        };
        assert_eq!(
            decode_control_frame(&encode_control_frame(&empty_name)),
            Some(empty_name)
        );
        assert_eq!(
            decode_control_frame(&encode_control_frame(&ControlFrame::Ping(42))),
            Some(ControlFrame::Ping(42))
        );
        assert_eq!(
            decode_control_frame(&encode_control_frame(&ControlFrame::Pong(99))),
            Some(ControlFrame::Pong(99))
        );
    }

    #[test]
    fn rejects_control_and_bidi_characters_in_hostnames() {
        assert_eq!(
            sanitize_hostname("gaming-pc"),
            Some("gaming-pc".to_string())
        );
        assert_eq!(sanitize_hostname("  "), None);
        assert_eq!(sanitize_hostname("bad\nname"), None);
        assert_eq!(sanitize_hostname("spoof\u{202E}txt"), None);
        assert_eq!(sanitize_hostname(&"a".repeat(MAX_HOSTNAME_BYTES + 1)), None);
        let malformed = [0x00, CONTROL_PEER_INFO, 1, 3, b'a', b'\n', b'b'];
        assert_eq!(
            decode_control_frame(&malformed),
            Some(ControlFrame::Unknown)
        );
    }

    #[test]
    fn handles_unknown_subtypes_and_truncates_oversized_local_hostname() {
        assert_eq!(
            decode_control_frame(&[0x00, 0x7f, 1, 2]),
            Some(ControlFrame::Unknown)
        );
        let long_local = "a".repeat(90);
        let cleaned = sanitize_local_hostname(&long_local);
        assert_eq!(cleaned.as_deref().map(str::len), Some(MAX_HOSTNAME_BYTES));
    }
}
