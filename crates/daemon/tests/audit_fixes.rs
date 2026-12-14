#![cfg(target_os = "linux")]
#![allow(clippy::indexing_slicing)]

use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::control::{ControlMessage, ControlRequest, ControlResponse};
use kablo_daemon::logging::DropCounters;
use kablo_daemon::runtime::{
    add_dht_node, dht_node_id, new_cookie_key, Runtime, EPHEMERAL_TTL, MAX_PENDING_PER_IP,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_daemon::{credentials_for_socket, handle_ipc_stream_with_locked_peers};
use kablo_dht::{Bencode, BencodeParser, CandidateLimiter, DhtNode, MAX_DHT_NODES};
use kablo_protocol::PacketType;
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter, FIXED_MTU};
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> Result<PathBuf, Box<dyn Error>> {
    let seq = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{seq}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_runtime(dir: &Path, room: &str, password: &str) -> Result<Runtime, Box<dyn Error>> {
    let state_dir = dir.join("state");
    let identity = Arc::new(IdentityStore::open(&state_dir)?);
    let peers = Arc::new(Mutex::new(KnownPeers::open(&state_dir)?));
    let local_ip = Ipv4Addr::from(virtual_ipv4_address(&x25519_dalek::PublicKey::from(
        *identity.public_key(),
    )));
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let tun = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(dir.join("tun"))?;
    Ok(Runtime {
        socket,
        socket_is_ipv6: OnceLock::new(),
        tun,
        local_ip,
        local_hostname: Some("audit-host".to_string()),
        local_os: kablo_daemon::runtime::OsKind::Linux,
        dht_node_id: dht_node_id(identity.public_key())?,
        identity,
        peers,
        room_keys: Some(derive_room_keys(room, password)?),
        room_name: Some(room.to_string()),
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
    let mut buffer = [0u8; 4097];
    let (len, addr) = socket.recv_from(&mut buffer)?;
    Ok((
        buffer.get(..len).ok_or("bad datagram length")?.to_vec(),
        addr,
    ))
}

fn handshake_and_trust(a: &mut Runtime, b: &mut Runtime) -> Result<(), Box<dyn Error>> {
    let b_addr = b.socket.local_addr()?;
    a.start_initiator(b_addr)?;
    let (msg1, a_addr) = receive(&b.socket)?;
    b.handle_datagram(&msg1, a_addr)?;
    let (cookie, _) = receive(&a.socket)?;
    a.handle_datagram(&cookie, b_addr)?;
    let (retry, a_addr) = receive(&b.socket)?;
    b.handle_datagram(&retry, a_addr)?;
    let (msg2, _) = receive(&a.socket)?;
    a.handle_datagram(&msg2, b_addr)?;
    let (msg3, a_addr) = receive(&b.socket)?;
    b.handle_datagram(&msg3, a_addr)?;
    let (b_meta, _) = receive(&a.socket)?;
    a.handle_datagram(&b_meta, b_addr)?;
    let (a_meta, a_addr) = receive(&b.socket)?;
    b.handle_datagram(&a_meta, a_addr)?;
    a.peers
        .lock()
        .map_err(|_| "lock poisoned")?
        .trust(b.identity.fingerprint())?;
    b.peers
        .lock()
        .map_err(|_| "lock poisoned")?
        .trust(a.identity.fingerprint())?;
    Ok(())
}

fn tcp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0..4].copy_from_slice(&[0x45, 0x00, 0x00, 40]);
    pkt[8..10].copy_from_slice(&[64, 6]);
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = flags;
    pkt
}

#[test]
fn h1_unauthenticated_responder_msg2_stays_provisional_and_never_pollutes_known_peers(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-fix-h1")?;
    let a_dir = dir.join("a");
    let b_dir = dir.join("b");
    fs::create_dir(&a_dir)?;
    fs::create_dir(&b_dir)?;
    let mut initiator = make_runtime(&a_dir, "room-h1", "correct-password-12345")?;
    let mut attacker = make_runtime(&b_dir, "room-h1", "attacker-wrong-password")?;
    let attacker_addr = attacker.socket.local_addr()?;

    initiator.start_initiator(attacker_addr)?;
    let (msg1, init_addr) = receive(&attacker.socket)?;
    attacker.handle_datagram(&msg1, init_addr)?;
    let (cookie, _) = receive(&initiator.socket)?;
    initiator.handle_datagram(&cookie, attacker_addr)?;
    let (retry, init_addr) = receive(&attacker.socket)?;
    attacker.handle_datagram(&retry, init_addr)?;
    let (msg2, _) = receive(&initiator.socket)?;
    initiator.handle_datagram(&msg2, attacker_addr)?;

    assert!(initiator.sessions.is_empty());
    assert!(initiator.session_addresses.is_empty());
    assert_eq!(initiator.provisional_sessions.len(), 1);
    assert!(initiator
        .peers
        .lock()
        .map_err(|_| "lock poisoned")?
        .list()
        .is_empty());

    drop(initiator);
    drop(attacker);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn h2_h3_unauthenticated_msg1_does_not_fill_ephemerals_and_caps_per_ip_and_cookie_retries(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-fix-h2h3")?;
    let r_dir = dir.join("resp");
    let legit_dir = dir.join("legit");
    fs::create_dir(&r_dir)?;
    fs::create_dir(&legit_dir)?;
    let mut responder = make_runtime(&r_dir, "room-h2", "shared-secret-password")?;
    let mut legit = make_runtime(&legit_dir, "room-h2", "shared-secret-password")?;
    let resp_addr = responder.socket.local_addr()?;

    // Pre-create attacker runtimes so Argon2id KDF time doesn't expire early pending entries during the burst.
    let mut attacker_sockets = Vec::new();
    for idx in 0..(MAX_PENDING_PER_IP + 2) {
        let atk_dir = dir.join(format!("atk-{idx}"));
        fs::create_dir(&atk_dir)?;
        attacker_sockets.push(make_runtime(&atk_dir, "room-h2", "wrong-password-123456")?);
    }
    let mut attacker_ephemerals = Vec::new();
    for fake in &mut attacker_sockets {
        fake.start_initiator(resp_addr)?;
        let (msg1, src) = receive(&responder.socket)?;
        responder.handle_datagram(&msg1, src)?;
        let (cookie, _) = receive(&fake.socket)?;
        fake.handle_datagram(&cookie, resp_addr)?;
        let (retry, src) = receive(&responder.socket)?;
        attacker_ephemerals.push(<[u8; 32]>::try_from(
            retry.get(9..41).ok_or("missing ephemeral")?,
        )?);
        responder.handle_datagram(&retry, src)?;
        // Verify repeated cookie does not trigger a second Msg1 retry (H3/L2).
        fake.handle_datagram(&cookie, resp_addr)?;
        assert_eq!(fake.drops.take_summary().policy, 1);
    }
    assert_eq!(responder.pending.len(), MAX_PENDING_PER_IP);
    // Unauthenticated Msg1 must not have populated seen_ephemerals (H2).
    let now = Instant::now();
    for ephemeral in attacker_ephemerals {
        assert!(!responder.seen_ephemerals.contains(ephemeral, now));
    }

    // Even with attacker pending slots present, outbound direct handshake from responder still works.
    let legit_addr = legit.socket.local_addr()?;
    responder.start_initiator(legit_addr)?;
    assert!(responder.pending.contains_key(&legit_addr));
    let _ = receive(&legit.socket)?;

    // Expire attacker pending slots and verify legit peer completes handshake cleanly.
    responder.pending.clear();
    handshake_and_trust(&mut legit, &mut responder)?;
    assert_eq!(responder.sessions.len(), 1);
    assert_eq!(legit.sessions.len(), 1);

    drop(attacker_sockets);
    drop(responder);
    drop(legit);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn h4_unverified_dht_referrals_cannot_overwrite_or_evict_verified_nodes(
) -> Result<(), Box<dyn Error>> {
    let mut nodes = Vec::new();
    let target = [0u8; 20];
    for idx in 0..MAX_DHT_NODES {
        let mut id = [0xffu8; 20];
        id[18..20].copy_from_slice(&(idx as u16).to_be_bytes());
        nodes.push(DhtNode {
            id,
            address: format!("203.0.113.{}:{}", (idx % 250) + 1, 10000 + idx).parse()?,
            last_seen: Instant::now(),
            verified: true,
        });
    }
    // Unverified referral closer to target cannot evict verified nodes.
    let evil_closer = DhtNode {
        id: target,
        address: "198.51.100.77:6881".parse()?,
        last_seen: Instant::now(),
        verified: false,
    };
    assert!(!add_dht_node(&mut nodes, evil_closer));
    assert!(!nodes.iter().any(|n| n.address == evil_closer.address));

    // Unverified referral with existing verified address cannot overwrite verified ID or timestamp.
    let existing_addr = nodes[0].address;
    let existing_id = nodes[0].id;
    let spoof_update = DhtNode {
        id: [0x11u8; 20],
        address: existing_addr,
        last_seen: Instant::now(),
        verified: false,
    };
    assert!(!add_dht_node(&mut nodes, spoof_update));
    assert_eq!(nodes[0].id, existing_id);
    assert!(nodes[0].verified);
    Ok(())
}

#[test]
fn m2_revoking_peer_evicts_session_and_rejects_rehandshake() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-fix-m2")?;
    let a_dir = dir.join("a");
    let b_dir = dir.join("b");
    fs::create_dir(&a_dir)?;
    fs::create_dir(&b_dir)?;
    let mut left = make_runtime(&a_dir, "room-m2", "revoke-password-12345")?;
    let mut right = make_runtime(&b_dir, "room-m2", "revoke-password-12345")?;
    handshake_and_trust(&mut left, &mut right)?;
    assert_eq!(right.sessions.len(), 1);

    let (tx, rx) = mpsc::sync_channel(1);
    right.handle_control(ControlMessage::new(
        ControlRequest::RevokePeer {
            selector: left.identity.fingerprint().to_string(),
        },
        tx,
    ));
    assert_eq!(rx.recv()?, ControlResponse::Ok);
    assert!(right.sessions.is_empty());
    assert!(right.session_addresses.is_empty());

    // Revoked peer attempting a new handshake must not be admitted to right.sessions.
    let right_addr = right.socket.local_addr()?;
    left.sessions.clear();
    left.session_addresses.clear();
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
    assert!(right.sessions.is_empty());

    drop(left);
    drop(right);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn m3_m4_tcp_syn_return_blocked_broadcast_no_pinhole_oversized_and_tun_error_non_fatal(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-fix-m3m4")?;
    let a_dir = dir.join("a");
    let b_dir = dir.join("b");
    fs::create_dir(&a_dir)?;
    fs::create_dir(&b_dir)?;
    let mut left = make_runtime(&a_dir, "room-m3", "firewall-password-1234")?;
    let mut right = make_runtime(&b_dir, "room-m3", "firewall-password-1234")?;
    handshake_and_trust(&mut left, &mut right)?;

    // Outbound TCP SYN from left:45000 -> right:8080 records outbound flow.
    let out_syn = tcp_packet(left.local_ip, right.local_ip, 45000, 8080, 0x02);
    left.handle_tun_packet(&out_syn)?;
    let (_enc, _) = receive(&right.socket)?;

    // Broadcast UDP does not open outbound_flows.
    let flows_before = left.outbound_flows.len();
    let mut bcast = vec![0u8; 28];
    bcast[0..4].copy_from_slice(&[0x45, 0x00, 0x00, 28]);
    bcast[8..10].copy_from_slice(&[64, 17]);
    bcast[12..16].copy_from_slice(&left.local_ip.octets());
    bcast[16..20].copy_from_slice(&Ipv4Addr::new(10, 99, 255, 255).octets());
    bcast[20..22].copy_from_slice(&50000u16.to_be_bytes());
    bcast[22..24].copy_from_slice(&27015u16.to_be_bytes());
    left.handle_tun_packet(&bcast)?;
    let (_benc, _) = receive(&right.socket)?;
    assert_eq!(left.outbound_flows.len(), flows_before);

    // Inbound bare TCP SYN (0x02) from right:8080 -> left:45000 must be BLOCKED.
    let bare_syn = tcp_packet(right.local_ip, left.local_ip, 8080, 45000, 0x02);
    right.handle_tun_packet(&bare_syn)?;
    let (enc_syn, src) = receive(&left.socket)?;
    left.handle_datagram(&enc_syn, src)?;
    assert_eq!(left.drops.take_summary().policy, 1);

    // Inbound TCP SYN+ACK (0x12) on the matching 4-tuple MUST pass.
    let syn_ack = tcp_packet(right.local_ip, left.local_ip, 8080, 45000, 0x12);
    right.handle_tun_packet(&syn_ack)?;
    let (enc_sa, src) = receive(&left.socket)?;
    left.handle_datagram(&enc_sa, src)?;
    assert_eq!(left.drops.take_summary().policy, 0);

    // Oversized decrypted IPv4 (> FIXED_MTU) must drop as Malformed (M4).
    let oversized_len = (FIXED_MTU + 64) as u16;
    let mut oversized = vec![0u8; oversized_len as usize];
    oversized[0..2].copy_from_slice(&[0x45, 0x00]);
    oversized[2..4].copy_from_slice(&oversized_len.to_be_bytes());
    oversized[8..10].copy_from_slice(&[64, 17]);
    oversized[12..16].copy_from_slice(&right.local_ip.octets());
    oversized[16..20].copy_from_slice(&left.local_ip.octets());
    oversized[20..22].copy_from_slice(&40000u16.to_be_bytes());
    oversized[22..24].copy_from_slice(&27015u16.to_be_bytes());
    right.handle_tun_packet(&oversized)?;
    let (enc_big, src) = receive(&left.socket)?;
    left.handle_datagram(&enc_big, src)?;
    assert_eq!(left.drops.take_summary().malformed, 1);

    // Non-fatal TUN write error: replace left.tun with a read-only handle (M4).
    left.tun = OpenOptions::new().read(true).open(a_dir.join("tun"))?;
    let mut valid_udp = vec![0u8; 28];
    valid_udp[0..4].copy_from_slice(&[0x45, 0x00, 0x00, 28]);
    valid_udp[8..10].copy_from_slice(&[64, 17]);
    valid_udp[12..16].copy_from_slice(&right.local_ip.octets());
    valid_udp[16..20].copy_from_slice(&left.local_ip.octets());
    valid_udp[20..22].copy_from_slice(&40000u16.to_be_bytes());
    valid_udp[22..24].copy_from_slice(&27015u16.to_be_bytes());
    right.handle_tun_packet(&valid_udp)?;
    let (enc_ok, src) = receive(&left.socket)?;
    assert!(left.handle_datagram(&enc_ok, src).is_ok());
    assert_eq!(left.drops.take_summary().policy, 1);

    drop(left);
    drop(right);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn m5_m6_keyed_dht_hash_and_random_8byte_txids() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-fix-m5m6")?;
    let a_dir = dir.join("a");
    let b_dir = dir.join("b");
    fs::create_dir(&a_dir)?;
    fs::create_dir(&b_dir)?;
    let mut a = make_runtime(&a_dir, "shared-room-name", "first-secret-password1")?;
    let b = make_runtime(&b_dir, "shared-room-name", "second-secret-password")?;
    assert_ne!(a.dht_info_hashes(), b.dht_info_hashes());

    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    a.dht_nodes.push(DhtNode {
        id: [2u8; 20],
        address: sink.local_addr()?,
        last_seen: Instant::now(),
        verified: true,
    });
    a.tick_dht();
    let (q1, _) = receive(&sink)?;
    a.dht_next_lookup = None;
    a.tick_dht();
    let (q2, _) = receive(&sink)?;
    let extract_tx = |bytes: &[u8]| -> Result<Vec<u8>, Box<dyn Error>> {
        let Bencode::Dict(dict) = BencodeParser::parse(bytes).map_err(|_| "bencode")? else {
            return Err("not dict".into());
        };
        let Some(Bencode::Bytes(tx)) = dict.get(b"t".as_slice()) else {
            return Err("missing tx".into());
        };
        Ok(tx.clone())
    };
    let tx1 = extract_tx(&q1)?;
    let tx2 = extract_tx(&q2)?;
    assert_eq!(tx1.len(), 8);
    assert_eq!(tx2.len(), 8);
    assert_ne!(tx1, tx2);

    // Ensure leave_room clears own_external_addr (M1).
    a.own_external_addr = Some("203.0.113.5:51820".parse()?);
    a.own_external_addr_seen = Some(Instant::now());
    a.leave_room();
    assert!(a.own_external_addr.is_none());
    assert!(a.own_external_addr_seen.is_none());

    drop(a);
    drop(b);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn m7_ipc_worker_does_not_hold_peers_lock_while_client_stalls() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-fix-m7")?;
    let state_dir = dir.join("state");
    let identity = Arc::new(IdentityStore::open(&state_dir)?);
    let peers = Arc::new(Mutex::new(KnownPeers::open(&state_dir)?));

    let (mut client, server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&server)?;
    let worker_id = Arc::clone(&identity);
    let worker_peers = Arc::clone(&peers);
    let handle = std::thread::spawn(move || {
        handle_ipc_stream_with_locked_peers(
            server,
            creds.uid,
            creds.gid,
            None,
            &worker_id,
            &worker_peers,
        )
    });

    // Send partial request without newline so worker blocks on socket read.
    client.write_all(b"FINGER")?;
    std::thread::sleep(Duration::from_millis(80));

    // KnownPeers mutex MUST remain unlocked while client stalls!
    let guard = peers
        .try_lock()
        .map_err(|_| "KnownPeers mutex was held during slow IPC socket read")?;
    drop(guard);

    // Finish request and verify normal response.
    client.write_all(b"PRINT\n")?;
    client.shutdown(std::net::Shutdown::Write)?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    assert!(response.starts_with("FINGERPRINT\t"));
    let _ = handle.join().map_err(|_| "IPC worker panicked")??;
    assert_eq!(PacketType::Msg1 as u8, 0x01);

    fs::remove_dir_all(dir)?;
    Ok(())
}
