#![cfg(target_os = "linux")]
#![allow(clippy::indexing_slicing)]

use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::logging::DropCounters;
use kablo_daemon::runtime::{
    add_dht_node, dht_node_id, new_cookie_key, OsKind, PendingSource, Runtime, EPHEMERAL_TTL,
    MAX_DHT_PENDING, MAX_PACKET_BYTES,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_dht::{Candidate, CandidateLimiter, DhtNode, MAX_DHT_NODES};
use kablo_protocol::PacketType;
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static SEC_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> io::Result<PathBuf> {
    let seq = SEC_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("kablo-sec-{label}-{}-{seq}", std::process::id()));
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
        local_hostname: Some("sec-host".to_string()),
        local_os: OsKind::Linux,
        identity,
        peers,
        room_keys: Some(derive_room_keys(
            "sec-room",
            "a-room-password-longer-than-12",
        )?),
        room_name: Some("sec-room".to_string()),
        cookie_key: new_cookie_key()?,
        pending: HashMap::new(),
        provisional_sessions: HashMap::new(),
        seen_ephemerals: EphemeralLru::new(EPHEMERAL_TTL, 4096),
        sessions: HashMap::new(),
        session_addresses: HashMap::new(),
        candidate_limiter: CandidateLimiter::new(),
        dht_node_limiter: CandidateLimiter::new_dht_nodes(),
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

fn recv_packet(rt: &Runtime) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; MAX_PACKET_BYTES];
    let (len, from) = rt.socket.recv_from(&mut buf)?;
    Ok((buf[..len].to_vec(), from))
}

fn deliver_one(target: &mut Runtime) -> Result<(), Box<dyn Error>> {
    let (pkt, from) = recv_packet(target)?;
    target.handle_datagram(&pkt, from)
}

fn establish_trusted_pair(alice: &mut Runtime, bob: &mut Runtime) -> Result<(), Box<dyn Error>> {
    let bob_addr = bob.socket.local_addr()?;
    alice.start_initiator(bob_addr)?;
    deliver_one(bob)?;
    deliver_one(alice)?;
    deliver_one(bob)?;
    deliver_one(alice)?;
    deliver_one(bob)?;
    deliver_one(alice)?;
    deliver_one(bob)?;
    let alice_fp = alice.identity.fingerprint().to_string();
    let bob_fp = bob.identity.fingerprint().to_string();
    alice.peers.lock().map_err(|_| "lock")?.trust(&bob_fp)?;
    bob.peers.lock().map_err(|_| "lock")?.trust(&alice_fp)?;
    Ok(())
}

#[test]
fn cli_forget_evicts_active_session_on_rx_and_expire() -> Result<(), Box<dyn Error>> {
    let dir_a = temp_dir("forget-a")?;
    let dir_b = temp_dir("forget-b")?;
    let mut alice = make_runtime(&dir_a)?;
    let mut bob = make_runtime(&dir_b)?;
    establish_trusted_pair(&mut alice, &mut bob)?;
    assert!(bob.sessions.contains_key(&alice.local_ip));

    // Simulate CLI `kablo forget` directly mutating KnownPeers
    let alice_fp = alice.identity.fingerprint().to_string();
    bob.peers.lock().map_err(|_| "lock")?.forget(&alice_fp)?;

    // Maintenance tick must evict the forgotten session immediately
    bob.expire_state()?;
    assert!(!bob.sessions.contains_key(&alice.local_ip));
    assert!(bob.peers.lock().map_err(|_| "lock")?.list().is_empty());

    fs::remove_dir_all(&dir_a)?;
    fs::remove_dir_all(&dir_b)?;
    Ok(())
}

#[test]
fn dht_table_enforces_subnet_and_verified_pool_caps() {
    let mut nodes = Vec::new();
    let now = Instant::now();

    // Per-IP uniqueness enforced even for verified nodes
    let same_ip_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 1)), 6881);
    let same_ip_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 1)), 6882);
    assert!(add_dht_node(
        &mut nodes,
        DhtNode {
            id: [1u8; 20],
            address: same_ip_1,
            last_seen: now,
            verified: true,
        }
    ));
    assert!(!add_dht_node(
        &mut nodes,
        DhtNode {
            id: [2u8; 20],
            address: same_ip_2,
            last_seen: now,
            verified: true,
        }
    ));

    // Per-/24 subnet cap (max 8) enforced across verified + unverified
    for host in 2..=20u8 {
        add_dht_node(
            &mut nodes,
            DhtNode {
                id: [host; 20],
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, host)), 6881),
                last_seen: now,
                verified: true,
            },
        );
    }
    assert_eq!(nodes.len(), 8);

    // Verified nodes cap at 3/4 of MAX_DHT_NODES so unverified pool is never locked out
    let mut wide_nodes = Vec::new();
    for idx in 0..MAX_DHT_NODES {
        let a = 11 + ((idx >> 8) as u8);
        let b = (idx & 0xff) as u8;
        add_dht_node(
            &mut wide_nodes,
            DhtNode {
                id: [0x55; 20],
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, 1, 1)), 6881),
                last_seen: now,
                verified: true,
            },
        );
    }
    let verified_count = wide_nodes.iter().filter(|n| n.verified).count();
    assert_eq!(verified_count, (MAX_DHT_NODES * 3) / 4);
    assert!(add_dht_node(
        &mut wide_nodes,
        DhtNode {
            id: [0x01; 20],
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(99, 1, 1, 1)), 6881),
            last_seen: now,
            verified: false,
        }
    ));
}

#[test]
fn candidate_limiter_preserves_global_tokens_on_same_subnet_rejects() {
    let mut limiter = CandidateLimiter::new();
    let now = Instant::now();
    let mut accepted_same = 0;
    for host in 1..=32u8 {
        let candidate = Candidate {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, host)), 51820),
        };
        if limiter.allow(candidate, now) {
            accepted_same += 1;
        }
    }
    assert_eq!(accepted_same, 8);

    // Remaining 24 global tokens must still be available for other subnets
    let mut accepted_other = 0;
    for subnet in 1..=24u8 {
        let candidate = Candidate {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, subnet, 1)), 51820),
        };
        if limiter.allow(candidate, now) {
            accepted_other += 1;
        }
    }
    assert_eq!(accepted_other, 24);
}

#[test]
fn duplicate_msg1_cookie_and_single_forged_cookie_do_not_break_handshake(
) -> Result<(), Box<dyn Error>> {
    let dir_a = temp_dir("hs-a")?;
    let dir_b = temp_dir("hs-b")?;
    let mut alice = make_runtime(&dir_a)?;
    let mut bob = make_runtime(&dir_b)?;
    let bob_addr = bob.socket.local_addr()?;

    alice.start_initiator(bob_addr)?;
    let (msg1, alice_addr) = recv_packet(&bob)?;
    bob.handle_datagram(&msg1, alice_addr)?;
    let (real_cookie, _) = recv_packet(&alice)?;

    // Inject a single off-path forged cookie with matching timestamp before real cookie
    let mut forged_cookie = real_cookie.clone();
    forged_cookie[0] = PacketType::Cookie as u8;
    for byte in &mut forged_cookie[9..] {
        *byte ^= 0xaa;
    }
    alice.handle_datagram(&forged_cookie, bob_addr)?;
    let (forged_retry, _) = recv_packet(&bob)?;
    bob.handle_datagram(&forged_retry, alice_addr)?; // rejected silently by HMAC

    // Real cookie must still succeed
    alice.handle_datagram(&real_cookie, bob_addr)?;
    let (real_retry, _) = recv_packet(&bob)?;
    bob.handle_datagram(&real_retry, alice_addr)?;
    let (msg2, _) = recv_packet(&alice)?;

    // Duplicate Msg1+Cookie arriving at Bob before Msg3 must NOT clobber Bob's pending state
    bob.handle_datagram(&real_retry, alice_addr)?;

    // Alice finishes Msg3 -> Bob must still authenticate it cleanly
    alice.handle_datagram(&msg2, bob_addr)?;
    deliver_one(&mut bob)?;
    assert!(bob.sessions.contains_key(&alice.local_ip));

    fs::remove_dir_all(&dir_a)?;
    fs::remove_dir_all(&dir_b)?;
    Ok(())
}

#[test]
fn provisional_sessions_enforces_outbound_dht_quota_preserving_direct() -> Result<(), Box<dyn Error>>
{
    use kablo_daemon::runtime::ProvisionalSession;
    use zeroize::Zeroizing;

    let dir_a = temp_dir("prov-a")?;
    let dir_b = temp_dir("prov-b")?;
    let mut alice = make_runtime(&dir_a)?;
    let mut bob = make_runtime(&dir_b)?;

    // Fill all MAX_DHT_PENDING (16) OutboundDht provisional slots
    for idx in 0..MAX_DHT_PENDING {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, idx as u8 + 1, 1)), 51820);
        alice.provisional_sessions.insert(
            addr,
            ProvisionalSession {
                peer_addr: addr,
                public_key: [idx as u8 + 1; 32],
                peer_ip: Ipv4Addr::new(10, 99, 1, idx as u8 + 1),
                inbound_key: Zeroizing::new([1u8; 32]),
                outbound_key: Zeroizing::new([2u8; 32]),
                source: PendingSource::OutboundDht,
                created: Instant::now(),
            },
        );
    }

    // OutboundDirect handshake to Bob must still succeed and stage its provisional session
    let bob_addr = bob.socket.local_addr()?;
    alice.start_initiator(bob_addr)?;
    deliver_one(&mut bob)?;
    deliver_one(&mut alice)?;
    deliver_one(&mut bob)?;
    deliver_one(&mut alice)?;
    assert!(alice.provisional_sessions.contains_key(&bob_addr));
    assert_eq!(
        alice.provisional_sessions.get(&bob_addr).map(|p| p.source),
        Some(PendingSource::OutboundDirect)
    );

    fs::remove_dir_all(&dir_a)?;
    fs::remove_dir_all(&dir_b)?;
    Ok(())
}
