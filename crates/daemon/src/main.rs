#![forbid(unsafe_code)]

mod cli_args;
#[cfg(target_os = "linux")]
mod platform_linux;
#[cfg(windows)]
mod platform_windows;

use cli_args::{parse_args, read_password};
use kablo_crypto::{derive_room_keys, virtual_ipv4_address};
use kablo_daemon::logging::{self, DropCounters, SummaryReporter};
use kablo_daemon::runtime::{
    add_dht_node, dht_node_id, load_dht_cache, local_hostname, local_os, new_cookie_key,
    normalize_socket_addr, Runtime, RuntimeAux, RuntimeEvent, DHT_FAST_DISCOVERY_TICKS,
    EPHEMERAL_TTL,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_dht::{is_allowed_candidate, Candidate, CandidateLimiter, DhtNode};
use kablo_transport::EphemeralLru;
use kablo_tun::{BroadcastLimiter, IncomingPortFilter};
#[cfg(target_os = "linux")]
use platform_linux::init_platform;
#[cfg(windows)]
use platform_windows::init_platform;
use std::collections::HashMap;
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct TunStopGuard(Arc<AtomicBool>);

impl Drop for TunStopGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

const DEFAULT_BOOTSTRAP_NODES: [SocketAddr; 3] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(52, 72, 53, 129)), 6881),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(212, 129, 33, 59)), 6881),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(185, 157, 221, 247)), 25401),
];

const DEFAULT_BOOTSTRAP_HOSTS: [&str; 4] = [
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
    "router.utorrent.com:6881",
];

fn initial_bootstrap_nodes(extra: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut bootstrap_nodes = DEFAULT_BOOTSTRAP_NODES.to_vec();
    bootstrap_nodes.extend(extra.iter().copied().map(normalize_socket_addr));
    bootstrap_nodes.retain(|address| {
        Candidate::new(*address).is_some_and(|candidate| is_allowed_candidate(candidate, None))
    });
    bootstrap_nodes.sort_unstable();
    bootstrap_nodes.dedup();
    bootstrap_nodes
}

fn spawn_bootstrap_dns_resolver(
    event_tx: std::sync::mpsc::SyncSender<RuntimeEvent>,
    allow_ipv6: bool,
) {
    let _ = std::thread::Builder::new()
        .name("kablo-bootstrap-dns".to_string())
        .spawn(move || {
            for delay_secs in [0u64, 5, 15, 30, 60] {
                if delay_secs > 0 {
                    std::thread::sleep(Duration::from_secs(delay_secs));
                }
                let mut resolved_nodes = Vec::new();
                for host in DEFAULT_BOOTSTRAP_HOSTS {
                    if let Ok(resolved) = host.to_socket_addrs() {
                        resolved_nodes.extend(
                            resolved
                                .map(normalize_socket_addr)
                                .filter(|addr| addr.is_ipv4() || allow_ipv6)
                                .take(4),
                        );
                    }
                }
                resolved_nodes.retain(|address| {
                    Candidate::new(*address)
                        .is_some_and(|candidate| is_allowed_candidate(candidate, None))
                });
                resolved_nodes.sort_unstable();
                resolved_nodes.dedup();
                if !resolved_nodes.is_empty() {
                    let _ = event_tx.send(RuntimeEvent::BootstrapNodes(resolved_nodes));
                    return;
                }
            }
        });
}

fn bind_udp_socket(listen: SocketAddr, explicit: bool) -> io::Result<(UdpSocket, bool)> {
    let socket = match UdpSocket::bind(listen) {
        Ok(socket) => socket,
        Err(error) if !explicit && error.kind() == io::ErrorKind::AddrInUse => {
            let fallback = SocketAddr::new(listen.ip(), 0);
            tracing::warn!(
                requested = %listen,
                fallback = %fallback,
                "default UDP listen port is in use; falling back to an ephemeral port"
            );
            UdpSocket::bind(fallback)?
        }
        Err(error) => return Err(error),
    };
    let dual_stack = if listen.is_ipv6() {
        #[cfg(target_os = "linux")]
        {
            kablo_platform_linux::set_ipv6_v6only(&socket, false)
        }
        #[cfg(windows)]
        {
            kablo_platform_windows::set_ipv6_v6only(&socket, false)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            false
        }
    } else {
        false
    };
    Ok((socket, dual_stack))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kablo-daemon: {error}");
            tracing::error!(error = %error, "daemon stopped");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    logging::init_tracing().map_err(|error| io::Error::other(error.to_string()))?;
    let options = parse_args()?;
    let initial_room_keys = match (&options.room, options.password_fd) {
        (Some(room), Some(password_fd)) => {
            let password = read_password(password_fd)?;
            let password_text = std::str::from_utf8(password.as_slice()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "password is not UTF-8")
            })?;
            let keys = derive_room_keys(room, password_text)?;
            drop(password);
            Some(keys)
        }
        (None, None) => None,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--room and --password-fd must be provided together",
            )
            .into())
        }
    };

    #[cfg(windows)]
    kablo_platform_windows::secure_state_directory(&options.state_dir)?;

    let identity = Arc::new(IdentityStore::open(&options.state_dir)?);
    let peers = Arc::new(Mutex::new(KnownPeers::open(&options.state_dir)?));
    let local_public = x25519_dalek::PublicKey::from(*identity.public_key());
    let local_ip = Ipv4Addr::from(virtual_ipv4_address(&local_public));
    let node_id = dht_node_id(identity.public_key())?;
    let state_dir = identity.state_dir().to_path_buf();
    let bootstrap_nodes = initial_bootstrap_nodes(&options.bootstrap);
    let mut dht_nodes = load_dht_cache(&state_dir)?;
    for address in bootstrap_nodes.iter().copied() {
        add_dht_node(
            &mut dht_nodes,
            DhtNode {
                id: [0u8; 20],
                address,
                last_seen: Instant::now(),
                verified: false,
            },
        );
    }

    let handles = init_platform(&options, local_ip, &identity, &peers)?;
    let _tun_stop_guard = TunStopGuard(handles.tun_stop);

    let (socket, dual_stack) = bind_udp_socket(options.listen, options.listen_explicit)?;
    #[cfg(target_os = "linux")]
    kablo_platform_linux::configure_udp_socket_buffers(&socket);
    #[cfg(windows)]
    kablo_platform_windows::configure_udp_socket_buffers(&socket);
    let bound_addr = socket.local_addr()?;
    spawn_bootstrap_dns_resolver(handles.event_tx.clone(), bound_addr.is_ipv6());
    tracing::info!(
        listen = %bound_addr,
        local_ip = %local_ip,
        bootstrap_nodes = bootstrap_nodes.len(),
        dht_nodes = dht_nodes.len(),
        "kablo daemon listening"
    );

    let drops = Arc::new(DropCounters::new());
    let _reporter = SummaryReporter::start(Arc::clone(&drops))?;

    let mut runtime = Runtime {
        socket,
        socket_is_ipv6: OnceLock::new(),
        tun: handles.tun,
        local_ip,
        local_hostname: local_hostname(),
        local_os: local_os(),
        identity,
        peers,
        room_keys: None,
        room_name: None,
        cookie_key: new_cookie_key()?,
        pending: HashMap::new(),
        provisional_sessions: HashMap::new(),
        seen_ephemerals: EphemeralLru::new(EPHEMERAL_TTL, 4096),
        sessions: HashMap::new(),
        session_addresses: HashMap::new(),
        candidate_limiter: CandidateLimiter::new(),
        dht_node_limiter: CandidateLimiter::new_dht_nodes(),
        broadcast_limiter: BroadcastLimiter::new(),
        port_filter: IncomingPortFilter::new(options.allow_tcp.clone(), options.allow_udp.clone()),
        allowed_tcp: options.allow_tcp,
        allowed_udp: options.allow_udp,
        allow_sensitive_ports: false,
        outbound_flows: HashMap::new(),
        default_peer: options.peer,
        own_external_addr: None,
        own_external_addr_seen: None,
        reflected_addrs: HashMap::new(),
        bootstrap_nodes,
        dht_nodes,
        dht_transactions: HashMap::new(),
        dht_tokens: HashMap::new(),
        dht_node_id: node_id,
        dht_node_failures: HashMap::new(),
        dht_next_lookup: None,
        dht_fast_ticks: 0,
        dht_cache_dirty: false,
        dht_cache_write_at: Instant::now() + Duration::from_secs(60),
        state_dir,
        last_rekey: None,
        ping_counter: 0,
        gui_clients: handles.gui_clients,
        last_gui_activity: handles.last_gui_activity,
        should_shutdown: false,
        drops,
        aux: RuntimeAux {
            tun_in_flight: Some(handles.tun_in_flight),
            ..RuntimeAux::default()
        },
    };
    let _ = runtime.aux.socket_dual_stack.set(dual_stack);
    if let (Some(room), Some(keys)) = (options.room, initial_room_keys) {
        runtime.room_name = Some(room);
        runtime.room_keys = Some(keys);
        runtime.dht_fast_ticks = DHT_FAST_DISCOVERY_TICKS;
        runtime.aux.active_direct_peer = runtime.default_peer;
        if let Some(peer) = runtime.default_peer {
            runtime.aux.direct_peer_last_attempt = Some(Instant::now());
            runtime.start_initiator(peer)?;
        }
        runtime.tick_dht();
    }
    runtime.run(handles.event_tx, handles.event_rx, handles.control_rx)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn bind_udp_socket_falls_back_when_default_port_is_busy() {
        let occupied = UdpSocket::bind("127.0.0.1:0").expect("bind occupied socket");
        let busy_addr = occupied.local_addr().expect("local addr");

        let (fallback, _) = bind_udp_socket(busy_addr, false).expect("fallback should bind");
        assert_ne!(fallback.local_addr().expect("fallback addr"), busy_addr);

        let explicit_err =
            bind_udp_socket(busy_addr, true).expect_err("explicit listen must fail on AddrInUse");
        assert_eq!(explicit_err.kind(), io::ErrorKind::AddrInUse);
    }
}
