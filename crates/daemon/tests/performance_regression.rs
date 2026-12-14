#![cfg(target_os = "linux")]
#![allow(clippy::indexing_slicing)]

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::control::{ControlMessage, ControlResponse};
use kablo_daemon::logging::DropCounters;
use kablo_daemon::runtime::{
    dht_node_id, new_cookie_key, OsKind, Runtime, RuntimeEvent, DHT_DISCOVERY_INTERVAL,
    DHT_FAST_DISCOVERY_INTERVAL, DHT_FAST_DISCOVERY_TICKS, EPHEMERAL_TTL, MAX_PACKET_BYTES,
    RUNTIME_EVENT_CAPACITY,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_dht::CandidateLimiter;
use kablo_protocol::PacketType;
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

static PERF_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> io::Result<PathBuf> {
    let seq = PERF_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("kablo-{label}-{}-{seq}", std::process::id()));
    fs::create_dir(&path)?;
    Ok(path)
}

fn make_runtime(dir: &Path) -> Result<Runtime, Box<dyn Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let identity = Arc::new(IdentityStore::open(dir.join("state"))?);
    let local_public = x25519_dalek::PublicKey::from(*identity.public_key());
    let local_ip = Ipv4Addr::from(virtual_ipv4_address(&local_public));
    let node_id = dht_node_id(identity.public_key())?;
    let state_dir = identity.state_dir().to_path_buf();
    let peers = Arc::new(Mutex::new(KnownPeers::open(dir.join("state"))?));
    let tun = File::create("/dev/null")?;
    Ok(Runtime {
        socket,
        socket_is_ipv6: OnceLock::new(),
        tun,
        local_ip,
        local_hostname: Some("perf-host".to_string()),
        local_os: OsKind::Linux,
        identity,
        peers,
        room_keys: Some(derive_room_keys(
            "perf-room",
            "a-room-password-longer-than-12",
        )?),
        room_name: Some("perf-room".to_string()),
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

fn deliver_one(target: &mut Runtime) -> Result<SocketAddr, Box<dyn Error>> {
    let mut buffer = [0u8; MAX_PACKET_BYTES];
    let (len, from) = target.socket.recv_from(&mut buffer)?;
    target.handle_datagram(&buffer[..len], from)?;
    Ok(from)
}

fn establish_trusted_pair(alice: &mut Runtime, bob: &mut Runtime) -> Result<(), Box<dyn Error>> {
    let bob_addr = bob.socket.local_addr()?;
    alice.start_initiator(bob_addr)?;
    deliver_one(bob)?; // msg1 -> cookie
    deliver_one(alice)?; // cookie -> msg1 retry
    deliver_one(bob)?; // msg1 retry -> msg2
    deliver_one(alice)?; // msg2 -> msg3 + provisional
    deliver_one(bob)?; // msg3 -> bob session + peer_info
    deliver_one(alice)?; // peer_info -> promotes alice session + alice peer_info
    deliver_one(bob)?; // drain alice peer_info from bob socket
    let alice_fp = alice.identity.fingerprint().to_string();
    let bob_fp = bob.identity.fingerprint().to_string();
    alice.peers.lock().map_err(|_| "lock")?.trust(&bob_fp)?;
    bob.peers.lock().map_err(|_| "lock")?.trust(&alice_fp)?;
    Ok(())
}

fn udp_ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr, payload_len: usize) -> Vec<u8> {
    let total_len = 28 + payload_len;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&27015u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    let mut sum = 0u32;
    for chunk in packet[..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

#[test]
fn external_revoke_and_forget_invalidate_cached_session_trust_immediately(
) -> Result<(), Box<dyn Error>> {
    let dir_a = temp_dir("rev-a")?;
    let dir_b = temp_dir("rev-b")?;
    let mut alice = make_runtime(&dir_a)?;
    let mut bob = make_runtime(&dir_b)?;
    establish_trusted_pair(&mut alice, &mut bob)?;

    let packet = udp_ipv4_packet(alice.local_ip, bob.local_ip, 64);
    alice.handle_tun_packet(&packet)?;
    deliver_one(&mut bob)?;
    let rx_before = bob.sessions.get(&alice.local_ip).map_or(0, |s| s.rx_bytes);
    assert_eq!(rx_before, packet.len() as u64);

    // Simulate external CLI `kablo revoke` mutating KnownPeers directly via control.sock
    let alice_fp = alice.identity.fingerprint().to_string();
    bob.peers.lock().map_err(|_| "lock")?.revoke(&alice_fp)?;

    alice.handle_tun_packet(&packet)?;
    deliver_one(&mut bob)?;
    assert!(!bob.sessions.contains_key(&alice.local_ip));
    assert!(bob.drops.snapshot().policy >= 1);

    // Now test `forget` invalidating TX trust cache immediately on Alice
    let bob_fp = bob.identity.fingerprint().to_string();
    alice.peers.lock().map_err(|_| "lock")?.forget(&bob_fp)?;
    let drops_before = alice.drops.snapshot().policy;
    alice.handle_tun_packet(&packet)?;
    assert_eq!(alice.drops.snapshot().policy, drops_before + 1);

    fs::remove_dir_all(&dir_a)?;
    fs::remove_dir_all(&dir_b)?;
    Ok(())
}

#[test]
fn zero_alloc_transport_matches_standard_aead_wire_format() -> Result<(), Box<dyn Error>> {
    let dir_a = temp_dir("wire-a")?;
    let dir_b = temp_dir("wire-b")?;
    let mut alice = make_runtime(&dir_a)?;
    let mut bob = make_runtime(&dir_b)?;
    establish_trusted_pair(&mut alice, &mut bob)?;

    let packet = udp_ipv4_packet(alice.local_ip, bob.local_ip, 128);
    alice.handle_tun_packet(&packet)?;

    let mut wire = [0u8; MAX_PACKET_BYTES];
    let (len, _) = bob.socket.recv_from(&mut wire)?;
    let frame = &wire[..len];
    assert_eq!(frame[0], PacketType::Transport as u8);
    assert_eq!(frame.len(), 9 + packet.len() + 16);

    let seq = u64::from_be_bytes(frame[1..9].try_into()?);
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    let key = *alice
        .sessions
        .get(&bob.local_ip)
        .ok_or("missing alice session")?
        .outbound_key;
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| "key")?;
    let mut ciphertext = frame[9..].to_vec();
    cipher
        .decrypt_in_place(Nonce::from_slice(&nonce), &frame[..9], &mut ciphertext)
        .map_err(|_| "decrypt")?;
    assert_eq!(ciphertext, packet);

    fs::remove_dir_all(&dir_a)?;
    fs::remove_dir_all(&dir_b)?;
    Ok(())
}

#[test]
fn event_driven_runtime_run_wakes_on_udp_and_exits_cleanly_on_idle_shutdown(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("evloop")?;
    let mut runtime = make_runtime(&dir)?;
    runtime.leave_room();
    let listen_addr = runtime.socket.local_addr()?;
    let drops = Arc::clone(&runtime.drops);

    let (event_tx, event_rx) = mpsc::sync_channel::<RuntimeEvent>(RUNTIME_EVENT_CAPACITY);
    let (_control_tx, control_rx) = mpsc::sync_channel::<ControlMessage>(16);
    let run_tx = event_tx.clone();

    let handle = thread::spawn(move || {
        runtime
            .run(run_tx, event_rx, control_rx)
            .map_err(|e| e.to_string())
    });

    // Send a malformed UDP packet and verify immediate event-driven wakeup
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.send_to(&[0xff, 0x00, 0x01], listen_addr)?;
    let wait_start = Instant::now();
    while drops.snapshot().malformed == 0 && wait_start.elapsed() < Duration::from_millis(500) {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        drops.snapshot().malformed >= 1,
        "runtime did not wake up on incoming UDP datagram"
    );

    // Send IdleShutdown and verify clean prompt exit
    let stop_start = Instant::now();
    event_tx.send(RuntimeEvent::IdleShutdown)?;
    let result = handle.join().map_err(|_| "runtime thread panicked")?;
    assert!(result.is_ok(), "runtime exited with error: {result:?}");
    assert!(
        stop_start.elapsed() < Duration::from_millis(500),
        "runtime took too long to exit on IdleShutdown"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn fast_dht_discovery_uses_2s_interval_for_five_ticks_then_reverts_to_5s(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("fast-dht")?;
    let mut runtime = make_runtime(&dir)?;
    runtime.leave_room();

    let response = runtime.join_room(
        "fast-room".to_string(),
        Zeroizing::new("a-room-password-longer-than-12".to_string()),
        None,
    );
    assert_eq!(response, ControlResponse::Ok);
    // join_room already ran tick 1 of 5
    assert_eq!(runtime.dht_fast_ticks, DHT_FAST_DISCOVERY_TICKS - 1);
    let first_remaining = runtime
        .dht_next_lookup
        .ok_or("missing dht_next_lookup")?
        .saturating_duration_since(Instant::now());
    assert!(
        first_remaining <= DHT_FAST_DISCOVERY_INTERVAL,
        "expected <= 2s fast interval, got {first_remaining:?}"
    );

    // Exhaust the remaining 4 fast ticks
    for expected_left in (0..DHT_FAST_DISCOVERY_TICKS - 1).rev() {
        runtime.dht_next_lookup = Some(Instant::now());
        runtime.tick_dht();
        assert_eq!(runtime.dht_fast_ticks, expected_left);
        let remaining = runtime
            .dht_next_lookup
            .ok_or("missing dht_next_lookup")?
            .saturating_duration_since(Instant::now());
        assert!(remaining <= DHT_FAST_DISCOVERY_INTERVAL);
    }

    // 6th tick must revert to standard 5s discovery interval
    runtime.dht_next_lookup = Some(Instant::now());
    runtime.tick_dht();
    assert_eq!(runtime.dht_fast_ticks, 0);
    let standard_remaining = runtime
        .dht_next_lookup
        .ok_or("missing dht_next_lookup")?
        .saturating_duration_since(Instant::now());
    assert!(
        standard_remaining > DHT_FAST_DISCOVERY_INTERVAL
            && standard_remaining <= DHT_DISCOVERY_INTERVAL,
        "expected ~5s standard discovery interval, got {standard_remaining:?}"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
#[ignore]
fn bench_data_plane_loopback_throughput_and_latency() -> Result<(), Box<dyn Error>> {
    let dir_a = temp_dir("bench-a")?;
    let dir_b = temp_dir("bench-b")?;
    let mut alice = make_runtime(&dir_a)?;
    let mut bob = make_runtime(&dir_b)?;
    establish_trusted_pair(&mut alice, &mut bob)?;

    let packet = udp_ipv4_packet(alice.local_ip, bob.local_ip, 1280);
    let mut wire_buf = [0u8; MAX_PACKET_BYTES];

    for _ in 0..500 {
        alice.handle_tun_packet(&packet)?;
        let (len, from) = bob.socket.recv_from(&mut wire_buf)?;
        bob.handle_datagram(&wire_buf[..len], from)?;
    }

    let count: usize = 20_000;
    let mut latencies_ns = Vec::with_capacity(count);
    let start = Instant::now();
    for _ in 0..count {
        let t0 = Instant::now();
        alice.handle_tun_packet(&packet)?;
        let (len, from) = bob.socket.recv_from(&mut wire_buf)?;
        bob.handle_datagram(&wire_buf[..len], from)?;
        latencies_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let elapsed = start.elapsed();
    latencies_ns.sort_unstable();
    let p50_us = latencies_ns[count / 2] as f64 / 1000.0;
    let p99_us = latencies_ns[(count * 99) / 100] as f64 / 1000.0;
    let pps = count as f64 / elapsed.as_secs_f64();
    let mbps = (count as f64 * packet.len() as f64) / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    println!(
        "BENCH data_plane ({count} x {}B): elapsed={:.3}s throughput={:.0} pkt/s ({:.1} MiB/s) p50={:.2}us p99={:.2}us",
        packet.len(),
        elapsed.as_secs_f64(),
        pps,
        mbps,
        p50_us,
        p99_us
    );
    fs::remove_dir_all(&dir_a)?;
    fs::remove_dir_all(&dir_b)?;
    Ok(())
}
