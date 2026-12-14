mod cookie;
mod data_plane;
pub mod dht_cache;
mod dht_loop;
mod dht_store;
mod event_loop;
mod flows;
mod handshake;
mod lifecycle;
mod maintenance;
pub mod peer_meta;
mod provisional;
mod session;

use crate::logging::{DropCounters, DropReason};
use crate::storage::{IdentityStore, KnownPeers, TrustState};
use chacha20poly1305::ChaCha20Poly1305;
use kablo_crypto::RoomKeys;
use kablo_dht::{CandidateLimiter, DhtNode};
use kablo_protocol::{demux, Demux, PacketType, COOKIE_PAYLOAD_LEN, MSG1_LEN};
use kablo_transport::{EphemeralLru, ReplayWindow, PENDING_LIMIT};
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
use std::collections::HashMap;
use std::error::Error;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub use cookie::new_cookie_key;
pub use dht_cache::{
    add_dht_node, dht_node_id, load_dht_cache, normalize_socket_addr, persist_dht_cache,
    DHT_NODE_TTL,
};
pub use event_loop::{
    try_reserve_tun_slot, RuntimeEvent, MAX_QUEUED_TUN, PACKET_POOL_CAPACITY,
    RUNTIME_EVENT_CAPACITY,
};
pub use peer_meta::{local_hostname, local_os, OsKind};

pub const MAX_PACKET_BYTES: usize = 4097;
pub const MAX_LOOP_BATCH: usize = 128;
pub const MAX_SESSIONS: usize = 64;
pub const MAX_PENDING: usize = PENDING_LIMIT;
pub const MAX_INBOUND_PENDING: usize = 32;
pub const MAX_DHT_PENDING: usize = 16;
pub const MAX_PENDING_PER_IP: usize = 4;
pub const MAX_PROVISIONAL_SESSIONS: usize = 64;
pub const MAX_DHT_TRANSACTIONS: usize = 256;
pub const MAX_DHT_TOKENS: usize = 512;
pub const MAX_OUTBOUND_FLOWS: usize = 4096;
pub const OUTBOUND_FLOW_TTL: Duration = Duration::from_secs(120);
pub const DHT_FAST_DISCOVERY_INTERVAL: Duration = Duration::from_secs(2);
pub const DHT_FAST_DISCOVERY_TICKS: u8 = 5;
pub const DHT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(5);
pub const DHT_LOOKUP_INTERVAL: Duration = Duration::from_secs(4 * 60);
pub const DHT_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(10);
pub const DHT_MAX_CONSECUTIVE_FAILURES: u8 = 3;
pub const EPHEMERAL_TTL: Duration = Duration::from_secs(65);
pub const OWN_EXTERNAL_ADDR_TTL: Duration = Duration::from_secs(15 * 60);
pub const MAX_REFLECTED_ADDRS: usize = 64;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct PacketBuf {
    bytes: Vec<u8>,
    len: usize,
    pool: Option<SyncSender<Vec<u8>>>,
}

impl PacketBuf {
    pub fn pooled(bytes: Vec<u8>, len: usize, pool: SyncSender<Vec<u8>>) -> Self {
        let len = len.min(bytes.len());
        Self {
            bytes,
            len,
            pool: Some(pool),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

impl Drop for PacketBuf {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            let bytes = std::mem::take(&mut self.bytes);
            let _ = pool.try_send(bytes);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingSource {
    Inbound,
    OutboundDirect,
    OutboundDht,
}

pub struct ProvisionalSession {
    pub peer_addr: SocketAddr,
    pub public_key: [u8; 32],
    pub peer_ip: Ipv4Addr,
    pub inbound_key: Zeroizing<[u8; 32]>,
    pub outbound_key: Zeroizing<[u8; 32]>,
    pub source: PendingSource,
    pub created: Instant,
}

pub struct PendingHandshake {
    pub(crate) state: snow::HandshakeState,
    pub(crate) ephemeral: [u8; 32],
    pub(crate) first_message: [u8; MSG1_LEN],
    pub(crate) started: Instant,
    pub(crate) last_retransmit: Instant,
    pub(crate) initiator: bool,
    pub(crate) cookie_retries: u8,
    pub(crate) last_cookie: Option<[u8; COOKIE_PAYLOAD_LEN]>,
    pub(crate) source: PendingSource,
}

#[derive(Default)]
pub struct RuntimeAux {
    pub broadcast_flows: HashMap<OutboundFlow, Instant>,
    pub closing_flows: std::collections::HashSet<OutboundFlow>,
    pub active_direct_peer: Option<SocketAddr>,
    pub direct_peer_last_attempt: Option<Instant>,
    pub socket_dual_stack: OnceLock<bool>,
    pub tun_in_flight: Option<Arc<AtomicUsize>>,
    pub roam_limiter: Option<CandidateLimiter>,
    pub cookie_limiter: Option<CandidateLimiter>,
    pub handshake_limiter: Option<CandidateLimiter>,
    pub prev_cookie_key: Option<Zeroizing<[u8; 32]>>,
    pub cookie_key_rotated_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutboundFlow {
    pub peer_ip: Ipv4Addr,
    pub protocol: u8,
    pub local_port: u16,
    pub remote_port: u16,
}

pub struct Session {
    pub peer_addr: SocketAddr,
    pub peer_ip: Ipv4Addr,
    pub fingerprint: String,
    pub inbound_key: Zeroizing<[u8; 32]>,
    pub outbound_key: Zeroizing<[u8; 32]>,
    pub(crate) inbound_cipher: ChaCha20Poly1305,
    pub(crate) outbound_cipher: ChaCha20Poly1305,
    pub(crate) previous_inbound: Option<(ChaCha20Poly1305, ReplayWindow, Instant)>,
    pub(crate) rekey_confirm_pending: bool,
    pub(crate) trust_state: Option<TrustState>,
    pub(crate) trust_revision: u64,
    pub(crate) replay: ReplayWindow,
    pub(crate) send_sequence: u64,
    pub(crate) packets: u64,
    pub created: Instant,
    pub last_received: Instant,
    pub last_sent: Instant,
    pub rekey_started: Option<Instant>,
    pub rekey_last_attempt: Option<Instant>,
    pub peer_hostname: Option<String>,
    pub peer_os: Option<OsKind>,
    pub peer_info_received: bool,
    pub peer_info_retries: u8,
    pub peer_info_last_sent: Option<Instant>,
    pub rtt_ms: Option<u32>,
    pub pending_ping: Option<(u64, Instant)>,
    pub last_ping_sent: Option<Instant>,
    pub missed_pings: u8,
    pub last_pong_sent: Option<Instant>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum DhtQueryKind {
    FindNode,
    GetPeers([u8; 20]),
    Announce,
}

#[derive(Clone, Copy)]
pub struct DhtTransaction {
    pub address: SocketAddr,
    pub(crate) kind: DhtQueryKind,
    pub(crate) started: Instant,
}

#[cfg(target_os = "linux")]
pub type TunWriter = File;
#[cfg(windows)]
pub type TunWriter = kablo_platform_windows::WintunPacketWriter;

pub struct Runtime {
    pub socket: UdpSocket,
    pub socket_is_ipv6: OnceLock<bool>,
    pub tun: TunWriter,
    pub local_ip: Ipv4Addr,
    pub local_hostname: Option<String>,
    pub local_os: OsKind,
    pub identity: Arc<IdentityStore>,
    pub peers: Arc<Mutex<KnownPeers>>,
    pub room_keys: Option<RoomKeys>,
    pub room_name: Option<String>,
    pub cookie_key: Zeroizing<[u8; 32]>,
    pub pending: HashMap<SocketAddr, PendingHandshake>,
    pub provisional_sessions: HashMap<SocketAddr, ProvisionalSession>,
    pub seen_ephemerals: EphemeralLru,
    pub sessions: HashMap<Ipv4Addr, Session>,
    pub session_addresses: HashMap<SocketAddr, Ipv4Addr>,
    pub candidate_limiter: CandidateLimiter,
    pub dht_node_limiter: CandidateLimiter,
    pub broadcast_limiter: BroadcastLimiter,
    pub port_filter: IncomingPortFilter,
    pub allowed_tcp: Vec<u16>,
    pub allowed_udp: Vec<u16>,
    pub allow_sensitive_ports: bool,
    pub outbound_flows: HashMap<OutboundFlow, Instant>,
    pub default_peer: Option<SocketAddr>,
    pub own_external_addr: Option<SocketAddr>,
    pub own_external_addr_seen: Option<Instant>,
    pub reflected_addrs: HashMap<SocketAddr, Instant>,
    pub bootstrap_nodes: Vec<SocketAddr>,
    pub dht_nodes: Vec<DhtNode>,
    pub dht_transactions: HashMap<[u8; 8], DhtTransaction>,
    pub dht_tokens: HashMap<(SocketAddr, [u8; 20]), Zeroizing<Vec<u8>>>,
    pub dht_node_id: [u8; 20],
    pub dht_node_failures: HashMap<SocketAddr, u8>,
    pub dht_next_lookup: Option<Instant>,
    pub dht_fast_ticks: u8,
    pub dht_cache_dirty: bool,
    pub dht_cache_write_at: Instant,
    pub state_dir: PathBuf,
    pub last_rekey: Option<Instant>,
    pub ping_counter: u64,
    pub gui_clients: Arc<AtomicUsize>,
    pub last_gui_activity: Arc<Mutex<Instant>>,
    pub should_shutdown: bool,
    pub drops: Arc<DropCounters>,
    pub aux: RuntimeAux,
}

impl Runtime {
    pub(crate) fn socket_is_v6(&self) -> bool {
        *self
            .socket_is_ipv6
            .get_or_init(|| matches!(self.socket.local_addr(), Ok(SocketAddr::V6(_))))
    }

    pub(crate) fn socket_accepts_addr(&self, address: SocketAddr) -> bool {
        let is_v6 = self.socket_is_v6();
        match address {
            SocketAddr::V4(_) => !is_v6 || *self.aux.socket_dual_stack.get_or_init(|| true),
            SocketAddr::V6(_) => is_v6,
        }
    }

    pub(crate) fn send_udp(&self, packet: &[u8], address: SocketAddr) -> io::Result<usize> {
        send_udp_with_socket(&self.socket, &self.socket_is_ipv6, packet, address)
    }

    pub fn handle_datagram(
        &mut self,
        packet: &[u8],
        address: SocketAddr,
    ) -> Result<(), Box<dyn Error>> {
        let address = normalize_socket_addr(address);
        match packet.first().copied().map(demux) {
            Some(Demux::Dht) => self.handle_dht(packet, address),
            Some(Demux::Vpn(PacketType::Msg1)) => self.handle_msg1(packet, address),
            Some(Demux::Vpn(PacketType::Msg2)) => self.handle_msg2(packet, address),
            Some(Demux::Vpn(PacketType::Msg3)) => self.handle_msg3(packet, address),
            Some(Demux::Vpn(PacketType::Transport)) => self.handle_transport(packet, address),
            Some(Demux::Vpn(PacketType::Cookie)) => self.handle_cookie(packet, address),
            Some(Demux::SilentDrop) | None => {
                self.drops.record(DropReason::Malformed);
                Ok(())
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.leave_room();
    }
}

pub(crate) fn send_udp_with_socket(
    socket: &UdpSocket,
    socket_is_ipv6: &OnceLock<bool>,
    packet: &[u8],
    address: SocketAddr,
) -> io::Result<usize> {
    let is_v6 =
        *socket_is_ipv6.get_or_init(|| matches!(socket.local_addr(), Ok(SocketAddr::V6(_))));
    let target = match (is_v6, address) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => address,
    };
    socket.send_to(packet, target)
}
