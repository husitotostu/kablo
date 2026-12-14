#![cfg(target_os = "linux")]

use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::control::{self, ControlMessage, ControlResponse};
use kablo_daemon::logging::DropCounters;
use kablo_daemon::runtime::{
    dht_node_id, load_dht_cache, new_cookie_key, persist_dht_cache, Runtime, EPHEMERAL_TTL,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_daemon::{credentials_for_socket, handle_ipc_stream_with_group};
use kablo_dht::{CandidateLimiter, DhtNode};
use kablo_protocol::{PacketType, COOKIE_LEN, MSG1_LEN, MSG1_WITH_COOKIE_LEN, MSG2_LEN, MSG3_LEN};
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

static AUDIT_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> io::Result<PathBuf> {
    let seq = AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
    fs::create_dir(&path)?;
    Ok(path)
}

fn make_runtime(directory: &Path, password: &str) -> Result<Runtime, Box<dyn Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(80)))?;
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
        local_hostname: Some("audit-host".to_string()),
        local_os: kablo_daemon::runtime::OsKind::Linux,
        identity,
        peers,
        room_keys: Some(derive_room_keys("audit-room", password)?),
        room_name: Some("audit-room".to_string()),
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

fn receive(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut buffer = [0u8; 4097];
    let (length, address) = socket.recv_from(&mut buffer)?;
    let packet = buffer
        .get(..length)
        .ok_or_else(|| io::Error::other("datagram exceeds buffer"))?
        .to_vec();
    Ok((packet, address))
}

fn assert_silent(socket: &UdpSocket) {
    assert!(matches!(
        receive(socket),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )
    ));
}

#[test]
fn r1_dht_cache_rejects_symlink_loose_mode_and_oversized_file() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-audit-dht-cache")?;
    let target = dir.join("real.txt");
    fs::write(&target, "8.8.8.8:6881\n")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;

    let cache_path = dir.join("dht_nodes.cache");
    symlink(&target, &cache_path)?;
    assert!(load_dht_cache(&dir).is_err());
    fs::remove_file(&cache_path)?;

    fs::write(&cache_path, "8.8.8.8:6881\n")?;
    fs::set_permissions(&cache_path, fs::Permissions::from_mode(0o644))?;
    assert!(load_dht_cache(&dir).is_err());

    fs::write(&cache_path, vec![b'a'; 65 * 1024])?;
    fs::set_permissions(&cache_path, fs::Permissions::from_mode(0o600))?;
    assert!(load_dht_cache(&dir).is_err());
    fs::remove_file(&cache_path)?;

    let verified_node = DhtNode {
        id: [1u8; 20],
        address: "8.8.8.8:6881".parse()?,
        last_seen: Instant::now(),
        verified: true,
    };
    persist_dht_cache(&dir, &[verified_node])?;
    assert_eq!(
        fs::symlink_metadata(&cache_path)?.permissions().mode() & 0o7777,
        0o600
    );
    let loaded = load_dht_cache(&dir)?;
    assert_eq!(loaded.len(), 1);

    let leftover_tmp = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .any(|entry| entry.file_name().to_string_lossy().contains(".tmp"));
    assert!(!leftover_tmp);

    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn r1_ipc_rejects_oversized_and_truncated_frames_fail_closed() -> Result<(), Box<dyn Error>> {
    let (mut client, server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&server)?;
    let (tx, _rx) = mpsc::sync_channel::<ControlMessage>(1);
    let worker = std::thread::spawn(move || {
        control::serve_stream(server, creds.uid, creds.gid, creds.gid, &tx)
    });

    let oversized_len = (64 * 1024 + 1u32).to_be_bytes();
    client.write_all(&oversized_len)?;
    let response = control::read_response(&mut client)?;
    let shutdown = worker.join().map_err(|_| "GUI IPC worker panicked")??;
    assert!(!shutdown);
    assert_eq!(
        response,
        ControlResponse::Error("invalid request".to_string())
    );

    let (mut truncated_client, truncated_server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&truncated_server)?;
    let (tx2, _rx2) = mpsc::sync_channel::<ControlMessage>(1);
    let worker2 = std::thread::spawn(move || {
        control::serve_stream(truncated_server, creds.uid, creds.gid, creds.gid, &tx2)
    });
    truncated_client.write_all(&100u32.to_be_bytes())?;
    truncated_client.write_all(b"partial")?;
    truncated_client.shutdown(std::net::Shutdown::Write)?;
    let response2 = control::read_response(&mut truncated_client)?;
    let shutdown2 = worker2.join().map_err(|_| "GUI IPC worker2 panicked")??;
    assert!(!shutdown2);
    assert_eq!(
        response2,
        ControlResponse::Error("invalid request".to_string())
    );

    let dir = temp_dir("kablo-audit-cli-ipc")?;
    let state_dir = dir.join("state");
    let identity = IdentityStore::open(&state_dir)?;
    let mut peers = KnownPeers::open(&state_dir)?;
    let (mut cli_client, cli_server) = UnixStream::pair()?;
    let creds = credentials_for_socket(&cli_server)?;
    let worker3 = std::thread::spawn(move || {
        handle_ipc_stream_with_group(
            cli_server, creds.uid, creds.gid, None, &identity, &mut peers,
        )
    });
    let _ = cli_client.write_all(&vec![b'A'; 4097]);
    let _ = cli_client.shutdown(std::net::Shutdown::Write);
    let mut dummy = [0u8; 32];
    let _ = cli_client.read(&mut dummy);
    let result = worker3.join().map_err(|_| "CLI IPC worker panicked")?;
    assert!(result.is_err());

    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn r2_zero_sequence_transport_packet_silently_drops_without_crashing_runtime(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-audit-seq0")?;
    let left_dir = dir.join("left");
    let right_dir = dir.join("right");
    fs::create_dir(&left_dir)?;
    fs::create_dir(&right_dir)?;

    let password = "shared-audit-password-1234";
    let mut left = make_runtime(&left_dir, password)?;
    let mut right = make_runtime(&right_dir, password)?;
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
    assert_eq!(right.sessions.len(), 1);

    let mut zero_seq = vec![0u8; 29];
    *zero_seq.get_mut(0).ok_or("missing packet type")? = PacketType::Transport as u8;
    right.handle_datagram(&zero_seq, left_addr)?;
    assert_eq!(right.drops.take_summary().malformed, 1);
    assert_silent(&left.socket);

    drop(left);
    drop(right);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn r2_xxpsk3_wrong_psk_and_unsolicited_udp_packets_stay_0_byte_silent() -> Result<(), Box<dyn Error>>
{
    let dir = temp_dir("kablo-audit-xxpsk3")?;
    let left_dir = dir.join("left");
    let right_dir = dir.join("right");
    fs::create_dir(&left_dir)?;
    fs::create_dir(&right_dir)?;

    let mut initiator = make_runtime(&left_dir, "wrong-room-password-1234")?;
    let mut responder = make_runtime(&right_dir, "correct-room-password-56")?;
    let responder_addr = responder.socket.local_addr()?;

    let attacker_addr: SocketAddr = "127.0.0.1:45555".parse()?;
    for garbage in [
        vec![0xff, 1, 2, 3],
        vec![PacketType::Msg2 as u8; MSG2_LEN],
        vec![PacketType::Msg3 as u8; MSG3_LEN],
        vec![PacketType::Cookie as u8; COOKIE_LEN],
        vec![PacketType::Transport as u8; 40],
    ] {
        responder.handle_datagram(&garbage, attacker_addr)?;
    }
    assert!(responder.pending.is_empty());
    assert!(responder.sessions.is_empty());
    assert_silent(&initiator.socket);
    let _ = responder.drops.take_summary();

    initiator.start_initiator(responder_addr)?;
    let (msg1, src) = receive(&responder.socket)?;
    assert_eq!(msg1.len(), MSG1_LEN);
    responder.handle_datagram(&msg1, src)?;
    assert!(responder.pending.is_empty());

    let (cookie, _) = receive(&initiator.socket)?;
    assert_eq!(cookie.len(), COOKIE_LEN);
    initiator.handle_datagram(&cookie, responder_addr)?;
    let (retry, src) = receive(&responder.socket)?;
    assert_eq!(retry.len(), MSG1_WITH_COOKIE_LEN);
    responder.handle_datagram(&retry, src)?;

    let (msg2, _) = receive(&initiator.socket)?;
    assert_eq!(msg2.len(), MSG2_LEN);
    initiator.handle_datagram(&msg2, responder_addr)?;
    let (msg3, src) = receive(&responder.socket)?;
    assert_eq!(msg3.len(), MSG3_LEN);
    responder.handle_datagram(&msg3, src)?;

    assert!(responder.sessions.is_empty());
    assert_eq!(responder.drops.take_summary().authentication, 1);
    assert_silent(&initiator.socket);

    drop(initiator);
    drop(responder);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn r3_dht_tokens_use_zeroizing_and_leave_room_clears_all_secrets() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("kablo-audit-zeroize")?;
    let mut runtime = make_runtime(&dir, "secret-room-password-9999")?;
    runtime.dht_tokens.insert(
        ("8.8.8.8:6881".parse()?, [5u8; 20]),
        Zeroizing::new(vec![0xaa; 16]),
    );
    assert_eq!(runtime.dht_tokens.len(), 1);
    assert!(runtime.room_keys.is_some());

    runtime.leave_room();
    assert!(runtime.room_keys.is_none());
    assert!(runtime.room_name.is_none());
    assert!(runtime.pending.is_empty());
    assert!(runtime.sessions.is_empty());
    assert!(runtime.session_addresses.is_empty());
    assert!(runtime.dht_transactions.is_empty());
    assert!(runtime.dht_tokens.is_empty());

    drop(runtime);
    fs::remove_dir_all(dir)?;
    Ok(())
}
