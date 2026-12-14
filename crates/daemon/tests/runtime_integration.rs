#![cfg(target_os = "linux")]

use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::control::{ControlMessage, ControlRequest, ControlResponse};
use kablo_daemon::logging::DropCounters;
use kablo_daemon::runtime::{
    add_dht_node, dht_node_id, new_cookie_key, normalize_socket_addr, Runtime, DHT_NODE_TTL,
    EPHEMERAL_TTL, IDLE_TIMEOUT, MAX_PACKET_BYTES,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_daemon::tun_setup::route_is_exclusively_on_interface;
use kablo_dht::{Bencode, BencodeParser, CandidateLimiter, DhtNode, MAX_DHT_NODES};
use kablo_protocol::{PacketType, COOKIE_LEN, MSG1_LEN, MSG1_WITH_COOKIE_LEN, MSG2_LEN, MSG3_LEN};
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn test_directory() -> io::Result<PathBuf> {
    let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("kablo-runtime-{}-{sequence}", std::process::id()));
    fs::create_dir(&path)?;
    Ok(path)
}

fn make_runtime(directory: &Path) -> Result<Runtime, Box<dyn Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let identity = Arc::new(IdentityStore::open(directory.join("state"))?);
    let local_public = x25519_dalek::PublicKey::from(*identity.public_key());
    let local_ip = Ipv4Addr::from(virtual_ipv4_address(&local_public));
    let node_id = dht_node_id(identity.public_key())?;
    let state_dir = identity.state_dir().to_path_buf();
    let peers = Arc::new(Mutex::new(KnownPeers::open(directory.join("state"))?));
    let tun = File::create(directory.join("tun"))?;
    Ok(Runtime {
        socket,
        socket_is_ipv6: OnceLock::new(),
        tun,
        local_ip,
        local_hostname: Some("test-host".to_string()),
        local_os: kablo_daemon::runtime::OsKind::Linux,
        identity,
        peers,
        room_keys: Some(derive_room_keys(
            "runtime-test",
            "a-room-password-longer-than-12",
        )?),
        room_name: Some("runtime-test".to_string()),
        cookie_key: new_cookie_key()?,
        pending: HashMap::new(),
        provisional_sessions: HashMap::new(),
        seen_ephemerals: EphemeralLru::new(EPHEMERAL_TTL, 4096),
        sessions: HashMap::new(),
        session_addresses: HashMap::new(),
        candidate_limiter: CandidateLimiter::new(),
        dht_node_limiter: CandidateLimiter::new(),
        broadcast_limiter: BroadcastLimiter::new(),
        port_filter: IncomingPortFilter::new(Vec::new(), vec![27015]),
        allowed_tcp: Vec::new(),
        allowed_udp: vec![27015],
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
        dht_node_id: node_id,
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

fn udp_packet(source: Ipv4Addr, destination: Ipv4Addr) -> io::Result<Vec<u8>> {
    let mut packet = vec![0u8; 28];
    *packet
        .get_mut(0)
        .ok_or_else(|| io::Error::other("missing IPv4 version"))? = 0x45;
    packet
        .get_mut(2..4)
        .ok_or_else(|| io::Error::other("missing IPv4 length"))?
        .copy_from_slice(&28u16.to_be_bytes());
    *packet
        .get_mut(8)
        .ok_or_else(|| io::Error::other("missing IPv4 TTL"))? = 64;
    *packet
        .get_mut(9)
        .ok_or_else(|| io::Error::other("missing IPv4 protocol"))? = 17;
    packet
        .get_mut(12..16)
        .ok_or_else(|| io::Error::other("missing IPv4 source"))?
        .copy_from_slice(&source.octets());
    packet
        .get_mut(16..20)
        .ok_or_else(|| io::Error::other("missing IPv4 destination"))?
        .copy_from_slice(&destination.octets());
    packet
        .get_mut(20..22)
        .ok_or_else(|| io::Error::other("missing UDP source port"))?
        .copy_from_slice(&30000u16.to_be_bytes());
    packet
        .get_mut(22..24)
        .ok_or_else(|| io::Error::other("missing UDP destination port"))?
        .copy_from_slice(&27015u16.to_be_bytes());
    packet
        .get_mut(24..26)
        .ok_or_else(|| io::Error::other("missing UDP length"))?
        .copy_from_slice(&8u16.to_be_bytes());
    Ok(packet)
}

fn receive(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut buffer = [0u8; MAX_PACKET_BYTES];
    let (length, address) = socket.recv_from(&mut buffer)?;
    let packet = buffer
        .get(..length)
        .ok_or_else(|| io::Error::other("datagram length exceeds buffer"))?
        .to_vec();
    Ok((packet, address))
}

fn complete_handshake(
    initiator: &mut Runtime,
    responder: &mut Runtime,
) -> Result<(), Box<dyn Error>> {
    let responder_address = responder.socket.local_addr()?;
    initiator.start_initiator(responder_address)?;
    let (msg1, source) = receive(&responder.socket)?;
    assert_eq!(msg1.len(), MSG1_LEN);
    responder.handle_datagram(&msg1, source)?;
    let (cookie, _) = receive(&initiator.socket)?;
    assert_eq!(cookie.first(), Some(&(PacketType::Cookie as u8)));
    assert_eq!(cookie.len(), COOKIE_LEN);
    initiator.handle_datagram(&cookie, responder_address)?;
    let (msg1_with_cookie, source) = receive(&responder.socket)?;
    assert_eq!(msg1_with_cookie.len(), MSG1_WITH_COOKIE_LEN);
    responder.handle_datagram(&msg1_with_cookie, source)?;
    let (msg2, _) = receive(&initiator.socket)?;
    assert_eq!(msg2.len(), MSG2_LEN);
    initiator.handle_datagram(&msg2, responder_address)?;
    let (msg3, source) = receive(&responder.socket)?;
    assert_eq!(msg3.len(), MSG3_LEN);
    responder.handle_datagram(&msg3, source)?;
    let (resp_meta, _) = receive(&initiator.socket)?;
    initiator.handle_datagram(&resp_meta, responder_address)?;
    let (init_meta, source) = receive(&responder.socket)?;
    responder.handle_datagram(&init_meta, source)?;
    Ok(())
}

#[test]
fn normalizes_ipv4_mapped_ipv6_peer_addresses() {
    let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 51820);
    let expected = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820);

    assert_eq!(normalize_socket_addr(mapped), expected);
}

#[test]
fn idle_shutdown_waits_for_no_room_and_no_gui_clients() -> io::Result<()> {
    let directory = test_directory()?;
    let mut runtime =
        make_runtime(&directory).map_err(|error| io::Error::other(error.to_string()))?;
    runtime.leave_room();
    let now = Instant::now();
    let idle_since = now
        .checked_sub(IDLE_TIMEOUT + Duration::from_secs(1))
        .ok_or_else(|| io::Error::other("could not create stale idle timestamp"))?;
    *runtime
        .last_gui_activity
        .lock()
        .map_err(|_| io::Error::other("GUI activity clock lock poisoned"))? = idle_since;
    assert!(runtime.idle_shutdown_due(now)?);

    runtime.gui_clients.fetch_add(1, Ordering::AcqRel);
    assert!(!runtime.idle_shutdown_due(now)?);
    runtime.should_shutdown = true;
    assert!(!runtime.idle_shutdown_due(now)?);
    runtime.gui_clients.fetch_sub(1, Ordering::AcqRel);
    assert!(runtime.idle_shutdown_due(now)?);
    drop(runtime);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn loopback_noise_handshake_and_trusted_data_plane() -> Result<(), Box<dyn Error>> {
    let directory = test_directory()?;
    let left_dir = directory.join("left");
    let right_dir = directory.join("right");
    fs::create_dir(&left_dir)?;
    fs::create_dir(&right_dir)?;
    let mut left = make_runtime(&left_dir)?;
    let mut right = make_runtime(&right_dir)?;
    complete_handshake(&mut left, &mut right)?;

    let left_peer = right
        .sessions
        .get(&left.local_ip)
        .ok_or("right side did not establish the left peer")?
        .fingerprint
        .clone();
    let right_peer = left
        .sessions
        .get(&right.local_ip)
        .ok_or("left side did not establish the right peer")?
        .fingerprint
        .clone();
    left.peers
        .lock()
        .map_err(|_| io::Error::other("left peer store poisoned"))?
        .trust(&right_peer)?;
    right
        .peers
        .lock()
        .map_err(|_| io::Error::other("right peer store poisoned"))?
        .trust(&left_peer)?;

    let packet = udp_packet(left.local_ip, right.local_ip)?;
    left.handle_tun_packet(&packet)?;
    let (encrypted, source) = receive(&right.socket)?;
    right.handle_datagram(&encrypted, source)?;
    assert_eq!(fs::read(right_dir.join("tun"))?, packet);

    right.handle_datagram(&encrypted, source)?;
    assert_eq!(right.drops.take_summary().replay, 1);

    let previous_left_key = left
        .sessions
        .get(&right.local_ip)
        .ok_or("left session disappeared before rekey")?
        .outbound_key
        .to_vec();
    complete_handshake(&mut right, &mut left)?;
    let rekeyed_left_key = left
        .sessions
        .get(&right.local_ip)
        .ok_or("left session disappeared after peer rekey")?
        .outbound_key
        .to_vec();
    assert_ne!(previous_left_key, rekeyed_left_key);
    assert!(left.last_rekey.is_some());

    let previous_right_key = right
        .sessions
        .get(&left.local_ip)
        .ok_or("right session disappeared before local rekey")?
        .outbound_key
        .to_vec();
    complete_handshake(&mut left, &mut right)?;
    let rekeyed_right_key = right
        .sessions
        .get(&left.local_ip)
        .ok_or("right session disappeared after local rekey")?
        .outbound_key
        .to_vec();
    assert_ne!(previous_right_key, rekeyed_right_key);
    assert!(right.last_rekey.is_some());

    let rekeyed_packet = udp_packet(left.local_ip, right.local_ip)?;
    left.handle_tun_packet(&rekeyed_packet)?;
    let (encrypted, source) = receive(&right.socket)?;
    right.handle_datagram(&encrypted, source)?;
    assert!(fs::read(right_dir.join("tun"))?.ends_with(&rekeyed_packet));

    drop(left);
    drop(right);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn dynamic_room_lifecycle_and_port_confirmation_fail_closed() -> Result<(), Box<dyn Error>> {
    let directory = test_directory()?;
    let mut runtime = make_runtime(&directory)?;
    runtime.leave_room();
    assert!(runtime.room_keys.is_none());
    assert!(runtime.sessions.is_empty());

    let rejected = runtime.join_room(
        "lobby".to_string(),
        Zeroizing::new("short".to_string()),
        None,
    );
    assert!(matches!(rejected, ControlResponse::Error(_)));
    assert!(runtime.room_keys.is_none());

    let joined = runtime.join_room(
        "lobby".to_string(),
        Zeroizing::new("a-room-password-longer-than-12".to_string()),
        None,
    );
    assert_eq!(joined, ControlResponse::Ok);
    assert_eq!(runtime.room_name.as_deref(), Some("lobby"));
    assert!(runtime.room_keys.is_some());

    let (response_tx, response_rx) = mpsc::sync_channel(1);
    runtime.handle_control(ControlMessage::new(
        ControlRequest::SetAllowedPorts {
            tcp: vec![22],
            udp: vec![27015],
            confirm_sensitive: false,
        },
        response_tx,
    ));
    assert!(matches!(response_rx.recv()?, ControlResponse::Error(_)));
    assert!(!runtime.port_filter.allow_tcp(22));

    let (response_tx, response_rx) = mpsc::sync_channel(1);
    runtime.handle_control(ControlMessage::new(
        ControlRequest::SetAllowedPorts {
            tcp: vec![22],
            udp: vec![27015],
            confirm_sensitive: true,
        },
        response_tx,
    ));
    assert_eq!(response_rx.recv()?, ControlResponse::Ok);
    assert!(runtime.port_filter.allow_tcp(22));

    runtime.leave_room();
    assert!(runtime.room_keys.is_none());
    assert!(runtime.room_name.is_none());
    assert!(runtime.dht_transactions.is_empty());
    drop(runtime);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn dht_bootstrap_get_peers_and_announce_use_one_loopback_socket() -> Result<(), Box<dyn Error>> {
    let directory = test_directory()?;
    let mut runtime = make_runtime(&directory)?;
    let fake_dht = UdpSocket::bind("127.0.0.1:0")?;
    fake_dht.set_read_timeout(Some(Duration::from_secs(2)))?;
    let fake_address = fake_dht.local_addr()?;
    runtime.bootstrap_nodes.push(fake_address);
    runtime.dht_nodes.push(DhtNode {
        id: [7u8; 20],
        address: fake_address,
        last_seen: Instant::now(),
        verified: true,
    });
    let info_hashes = runtime.dht_info_hashes();
    runtime.tick_dht();

    let mut get_peers_transaction = None;
    for _ in 0..=info_hashes.len() {
        let (request, source) = receive(&fake_dht)?;
        assert_eq!(source, runtime.socket.local_addr()?);
        let parsed = BencodeParser::parse(&request)
            .map_err(|_| io::Error::other("generated DHT query is malformed"))?;
        let Bencode::Dict(fields) = parsed else {
            return Err("generated DHT query is not a dictionary".into());
        };
        if matches!(fields.get(b"q".as_slice()), Some(Bencode::Bytes(query)) if query == b"get_peers")
        {
            let Some(Bencode::Bytes(transaction)) = fields.get(b"t".as_slice()) else {
                return Err("get_peers query has no transaction ID".into());
            };
            get_peers_transaction = Some(<[u8; 8]>::try_from(transaction.as_slice())?);
        }
    }
    let transaction = get_peers_transaction.ok_or("bootstrap did not issue a get_peers query")?;

    let mut response = b"d1:rd2:id20:".to_vec();
    response.extend_from_slice(&[9u8; 20]);
    response.extend_from_slice(b"5:token8:");
    response.extend_from_slice(&[3u8; 8]);
    response.extend_from_slice(b"e1:t8:");
    response.extend_from_slice(&transaction);
    response.extend_from_slice(b"1:y1:re");
    runtime.handle_dht(&response, fake_address)?;

    let (announce, _) = receive(&fake_dht)?;
    let parsed = BencodeParser::parse(&announce)
        .map_err(|_| io::Error::other("generated announce query is malformed"))?;
    let Bencode::Dict(fields) = parsed else {
        return Err("generated announce query is not a dictionary".into());
    };
    assert_eq!(
        fields.get(b"q".as_slice()),
        Some(&Bencode::Bytes(b"announce_peer".to_vec()))
    );
    drop(runtime);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn dht_node_table_expires_stale_entries_and_cache_saves_only_verified_nodes(
) -> Result<(), Box<dyn Error>> {
    let directory = test_directory()?;
    let mut runtime = make_runtime(&directory)?;
    for value in 1..=MAX_DHT_NODES {
        let address = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(
                8,
                (value >> 16) as u8,
                (value >> 8) as u8,
                value as u8,
            )),
            6881,
        );
        runtime.dht_nodes.push(DhtNode {
            id: [0u8; 20],
            address,
            last_seen: Instant::now(),
            verified: false,
        });
    }
    let unverified_new = DhtNode {
        id: [1u8; 20],
        address: "9.9.9.8:6881".parse()?,
        last_seen: Instant::now(),
        verified: false,
    };
    assert!(!add_dht_node(&mut runtime.dht_nodes, unverified_new));
    let new_node = DhtNode {
        id: [1u8; 20],
        address: "9.9.9.9:6881".parse()?,
        last_seen: Instant::now(),
        verified: true,
    };
    if let Some(oldest) = runtime.dht_nodes.first_mut() {
        oldest.last_seen = Instant::now()
            .checked_sub(DHT_NODE_TTL + Duration::from_secs(1))
            .ok_or("monotonic clock cannot represent stale cache age")?;
    }
    assert!(add_dht_node(&mut runtime.dht_nodes, new_node));
    assert_eq!(runtime.dht_nodes.len(), MAX_DHT_NODES);

    runtime.persist_dht_cache()?;
    let cache_path = runtime.state_dir.join("dht_nodes.cache");
    let metadata = fs::symlink_metadata(&cache_path)?;
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
    let cache = fs::read_to_string(cache_path)?;
    assert!(cache.lines().any(|line| line == "9.9.9.9:6881"));
    assert!(!cache.lines().any(|line| line == "8.0.0.1:6881"));
    drop(runtime);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn malformed_handshake_datagram_is_silently_dropped() -> Result<(), Box<dyn Error>> {
    let directory = test_directory()?;
    let mut runtime = make_runtime(&directory)?;
    let source = "127.0.0.1:40000".parse()?;
    runtime.handle_datagram(&[PacketType::Msg1 as u8, 0], source)?;
    assert_eq!(runtime.drops.take_summary().malformed, 1);
    assert!(matches!(
        receive(&runtime.socket),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )
    ));
    drop(runtime);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn invalid_cookie_does_not_start_responder_handshake() -> Result<(), Box<dyn Error>> {
    let directory = test_directory()?;
    let left_dir = directory.join("left");
    let right_dir = directory.join("right");
    fs::create_dir(&left_dir)?;
    fs::create_dir(&right_dir)?;
    let mut initiator = make_runtime(&left_dir)?;
    let mut responder = make_runtime(&right_dir)?;
    let responder_address = responder.socket.local_addr()?;

    initiator.start_initiator(responder_address)?;
    let (msg1, source) = receive(&responder.socket)?;
    responder.handle_datagram(&msg1, source)?;
    let (mut cookie, _) = receive(&initiator.socket)?;
    let tag_byte = cookie.get_mut(9).ok_or("cookie tag is missing")?;
    *tag_byte ^= 1;
    initiator.handle_datagram(&cookie, responder_address)?;
    let (retry, source) = receive(&responder.socket)?;
    responder.handle_datagram(&retry, source)?;

    assert!(responder.pending.is_empty());
    assert_eq!(responder.drops.take_summary().authentication, 1);
    responder
        .socket
        .set_read_timeout(Some(Duration::from_millis(50)))?;
    assert!(matches!(
        receive(&responder.socket),
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::TimedOut
    ));

    drop(initiator);
    drop(responder);
    fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn route_verification_rejects_other_devices_and_gateways() {
    assert!(route_is_exclusively_on_interface(
        "10.99.0.0/16 dev kablo0 proto kernel scope link src 10.99.1.2",
        "kablo0"
    ));
    assert!(!route_is_exclusively_on_interface(
        "10.99.0.0/16 dev eth0 proto static",
        "kablo0"
    ));
    assert!(!route_is_exclusively_on_interface(
        "10.99.0.0/16 via 192.0.2.1 dev kablo0",
        "kablo0"
    ));
    assert!(!route_is_exclusively_on_interface(
        "10.99.0.0/16 dev kablo0\n10.99.0.0/16 dev eth0",
        "kablo0"
    ));
}
