#![cfg(target_os = "linux")]

use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::logging::DropCounters;
use kablo_daemon::runtime::{
    dht_node_id, new_cookie_key, Runtime, DHT_DISCOVERY_INTERVAL, EPHEMERAL_TTL,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_dht::{CandidateLimiter, DhtNode};
use kablo_protocol::MSG1_LEN;
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir)?;
    Ok(dir)
}

fn make_runtime(
    directory: &Path,
    password: &str,
    bind_addr: &str,
) -> Result<Runtime, Box<dyn Error>> {
    let state_dir = directory.join("state");
    let identity = Arc::new(IdentityStore::open(&state_dir)?);
    let peers = Arc::new(Mutex::new(KnownPeers::open(&state_dir)?));
    let public = x25519_dalek::PublicKey::from(*identity.public_key());
    let local_ip = Ipv4Addr::from(virtual_ipv4_address(&public));
    let socket = UdpSocket::bind(bind_addr)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let tun = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(directory.join("tun"))?;
    Ok(Runtime {
        socket,
        socket_is_ipv6: OnceLock::new(),
        tun,
        local_ip,
        local_hostname: Some("regression-host".to_string()),
        local_os: kablo_daemon::runtime::OsKind::Linux,
        dht_node_id: dht_node_id(identity.public_key())?,
        identity,
        peers,
        room_keys: Some(derive_room_keys("net-regression-room", password)?),
        room_name: Some("net-regression-room".to_string()),
        cookie_key: new_cookie_key()?,
        pending: HashMap::new(),
        provisional_sessions: HashMap::new(),
        seen_ephemerals: EphemeralLru::new(EPHEMERAL_TTL, 4096),
        sessions: HashMap::new(),
        session_addresses: HashMap::new(),
        candidate_limiter: CandidateLimiter::new(),
        dht_node_limiter: CandidateLimiter::new(),
        broadcast_limiter: BroadcastLimiter::new(),
        port_filter: IncomingPortFilter::new(Vec::new(), Vec::new()),
        allowed_tcp: Vec::new(),
        allowed_udp: Vec::new(),
        allow_sensitive_ports: false,
        outbound_flows: HashMap::new(),
        default_peer: None,
        own_external_addr: None,
        own_external_addr_seen: None,
        reflected_addrs: HashMap::new(),
        bootstrap_nodes: Vec::new(),
        dht_nodes: Vec::new(),
        dht_transactions: HashMap::new(),
        dht_tokens: HashMap::new(),
        dht_node_failures: HashMap::new(),
        dht_next_lookup: None,
        dht_fast_ticks: 0,
        dht_cache_dirty: false,
        dht_cache_write_at: Instant::now() + Duration::from_secs(60),
        state_dir,
        last_rekey: None,
        ping_counter: 0,
        gui_clients: Arc::new(AtomicUsize::new(0)),
        last_gui_activity: Arc::new(Mutex::new(Instant::now())),
        should_shutdown: false,
        drops: Arc::new(DropCounters::new()),
        aux: Default::default(),
    })
}

fn receive(socket: &UdpSocket) -> Result<(Vec<u8>, SocketAddr), Box<dyn Error>> {
    let mut buffer = [0u8; 4096];
    let (length, address) = socket.recv_from(&mut buffer)?;
    Ok((
        buffer
            .get(..length)
            .ok_or("invalid UDP datagram length")?
            .to_vec(),
        address,
    ))
}

fn icmp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    icmp_type: u8,
) -> Result<Vec<u8>, &'static str> {
    let mut packet = vec![0u8; 28];
    packet
        .get_mut(0..4)
        .ok_or("header")?
        .copy_from_slice(&[0x45, 0x00, 0x00, 28]);
    packet
        .get_mut(8..10)
        .ok_or("proto")?
        .copy_from_slice(&[64, 1]);
    packet
        .get_mut(12..16)
        .ok_or("src")?
        .copy_from_slice(&source.octets());
    packet
        .get_mut(16..20)
        .ok_or("dst")?
        .copy_from_slice(&destination.octets());
    packet
        .get_mut(20..28)
        .ok_or("icmp")?
        .copy_from_slice(&[icmp_type, 0, 0, 0, 0, 1, 0, 1]);
    Ok(packet)
}

fn tcp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    dest_port: u16,
) -> Result<Vec<u8>, &'static str> {
    let mut packet = vec![0u8; 40];
    packet
        .get_mut(0..4)
        .ok_or("header")?
        .copy_from_slice(&[0x45, 0x00, 0x00, 40]);
    packet
        .get_mut(8..10)
        .ok_or("proto")?
        .copy_from_slice(&[64, 6]);
    packet
        .get_mut(12..16)
        .ok_or("src")?
        .copy_from_slice(&source.octets());
    packet
        .get_mut(16..20)
        .ok_or("dst")?
        .copy_from_slice(&destination.octets());
    packet
        .get_mut(20..22)
        .ok_or("sport")?
        .copy_from_slice(&40000u16.to_be_bytes());
    packet
        .get_mut(22..24)
        .ok_or("dport")?
        .copy_from_slice(&dest_port.to_be_bytes());
    Ok(packet)
}

#[test]
fn dual_stack_ipv6_socket_sends_to_ipv4_peer_without_einval() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-reg-v6v4")?;
    let left_dir = dir.join("left");
    let right_dir = dir.join("right");
    fs::create_dir(&left_dir)?;
    fs::create_dir(&right_dir)?;

    let password = "dual-stack-test-password-12";
    let mut left = make_runtime(&left_dir, password, "[::]:0")?;
    let mut right = make_runtime(&right_dir, password, "127.0.0.1:0")?;
    let right_v4 = right.socket.local_addr()?;
    assert!(right_v4.is_ipv4());

    left.start_initiator(right_v4)?;
    let (msg1, src) = receive(&right.socket)?;
    assert_eq!(msg1.len(), MSG1_LEN);
    right.handle_datagram(&msg1, src)?;

    let (cookie, _) = receive(&left.socket)?;
    left.handle_datagram(&cookie, right_v4)?;
    let (retry, src) = receive(&right.socket)?;
    right.handle_datagram(&retry, src)?;

    let (msg2, _) = receive(&left.socket)?;
    left.handle_datagram(&msg2, right_v4)?;
    let (msg3, src) = receive(&right.socket)?;
    right.handle_datagram(&msg3, src)?;
    let (resp_meta, _) = receive(&left.socket)?;
    left.handle_datagram(&resp_meta, right_v4)?;
    let (init_meta, src) = receive(&right.socket)?;
    right.handle_datagram(&init_meta, src)?;

    assert_eq!(left.sessions.len(), 1);
    assert_eq!(right.sessions.len(), 1);

    drop(left);
    drop(right);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn dht_discovery_uses_fast_interval_and_prioritizes_closer_xor_nodes() -> Result<(), Box<dyn Error>>
{
    let dir = temp_dir("kablo-reg-dht")?;
    let mut runtime = make_runtime(&dir, "dht-kademlia-password-123", "127.0.0.1:0")?;
    let target = *runtime
        .dht_info_hashes()
        .first()
        .ok_or("missing room info hash")?;

    let close_sock = UdpSocket::bind("127.0.0.1:0")?;
    close_sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut close_id = target;
    if let Some(last) = close_id.last_mut() {
        *last ^= 0x01;
    }

    let mut far_id = target;
    if let Some(first) = far_id.first_mut() {
        *first ^= 0xff;
    }

    // Add 16 farther nodes first, then 1 closer node at the end.
    for index in 0..16u16 {
        let mut id = far_id;
        if let Some(byte) = id.get_mut(19) {
            *byte ^= index as u8;
        }
        runtime.dht_nodes.push(DhtNode {
            id,
            address: format!("127.0.0.1:{}", 45000 + index).parse()?,
            last_seen: Instant::now(),
            verified: true,
        });
    }
    runtime.dht_nodes.push(DhtNode {
        id: close_id,
        address: close_sock.local_addr()?,
        last_seen: Instant::now(),
        verified: true,
    });

    let before = Instant::now();
    runtime.tick_dht();
    let next = runtime.dht_next_lookup.ok_or("missing dht_next_lookup")?;
    assert!(
        next.saturating_duration_since(before) <= DHT_DISCOVERY_INTERVAL + Duration::from_secs(1)
    );

    // The closer node (inserted 17th) MUST be in the top-16 queried nodes.
    let (query, _) = receive(&close_sock)?;
    assert_eq!(query.first().copied(), Some(b'd'));

    drop(runtime);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn trusted_peer_icmp_echo_passes_while_tcp_and_other_icmp_stay_denied() -> Result<(), Box<dyn Error>>
{
    let dir = temp_dir("kablo-reg-icmp")?;
    let left_dir = dir.join("left");
    let right_dir = dir.join("right");
    fs::create_dir(&left_dir)?;
    fs::create_dir(&right_dir)?;

    let password = "icmp-policy-password-1234";
    let mut left = make_runtime(&left_dir, password, "127.0.0.1:0")?;
    let mut right = make_runtime(&right_dir, password, "127.0.0.1:0")?;
    let right_addr = right.socket.local_addr()?;

    left.start_initiator(right_addr)?;
    let (msg1, left_addr) = receive(&right.socket)?;
    right.handle_datagram(&msg1, left_addr)?;
    let (cookie, _) = receive(&left.socket)?;
    left.handle_datagram(&cookie, right_addr)?;
    let (retry, left_addr) = receive(&right.socket)?;
    right.handle_datagram(&retry, left_addr)?;
    let (msg2, _) = receive(&left.socket)?;
    left.handle_datagram(&msg2, right_addr)?;
    let (msg3, left_addr) = receive(&right.socket)?;
    right.handle_datagram(&msg3, left_addr)?;
    let (right_meta, _) = receive(&left.socket)?;
    left.handle_datagram(&right_meta, right_addr)?;
    let (left_meta, left_addr) = receive(&right.socket)?;
    right.handle_datagram(&left_meta, left_addr)?;

    left.peers
        .lock()
        .map_err(|_| "left lock poisoned")?
        .trust(right.identity.fingerprint())?;
    right
        .peers
        .lock()
        .map_err(|_| "right lock poisoned")?
        .trust(left.identity.fingerprint())?;

    // ICMP Echo Request (type 8) must pass through to right's TUN.
    let ping = icmp_packet(left.local_ip, right.local_ip, 8)?;
    left.handle_tun_packet(&ping)?;
    let (enc, src) = receive(&right.socket)?;
    right.handle_datagram(&enc, src)?;
    assert_eq!(fs::read(right_dir.join("tun"))?, ping);

    // Non-echo ICMP (type 13 Timestamp) must be denied.
    let ts = icmp_packet(left.local_ip, right.local_ip, 13)?;
    left.handle_tun_packet(&ts)?;
    let (enc, src) = receive(&right.socket)?;
    right.handle_datagram(&enc, src)?;
    assert_eq!(right.drops.take_summary().policy, 1);

    // TCP port 22 and 25565 remain default-deny.
    for port in [22u16, 25565] {
        let tcp = tcp_packet(left.local_ip, right.local_ip, port)?;
        left.handle_tun_packet(&tcp)?;
        let (enc, src) = receive(&right.socket)?;
        right.handle_datagram(&enc, src)?;
        assert_eq!(right.drops.take_summary().policy, 1);
    }

    drop(left);
    drop(right);
    fs::remove_dir_all(dir)?;
    Ok(())
}
