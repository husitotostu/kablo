use super::{Runtime, DHT_FAST_DISCOVERY_TICKS, IDLE_TIMEOUT};
use crate::control::{ControlMessage, ControlPeer, ControlRequest, ControlResponse, DaemonStatus};
use crate::storage::{fingerprint_for, TrustState};
use kablo_crypto::{derive_room_keys, virtual_ipv4_address, RoomKeys};
use kablo_tun::IncomingPortFilter;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Instant;
use zeroize::Zeroizing;

impl Runtime {
    pub fn handle_control(&mut self, control: ControlMessage) {
        let response = match control.request {
            ControlRequest::GetStatus => match self.status_snapshot() {
                Ok(status) => ControlResponse::Status(Box::new(status)),
                Err(error) => ControlResponse::Error(error),
            },
            ControlRequest::JoinRoom {
                room_name,
                password,
                direct_peer,
            } => {
                self.join_room_with_keys(room_name, password, control.prederived_keys, direct_peer)
            }
            ControlRequest::LeaveRoom => {
                self.leave_room();
                ControlResponse::Ok
            }
            ControlRequest::ShutdownIfIdle => {
                if self.room_keys.is_none() {
                    self.should_shutdown = true;
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error("room is active".to_string())
                }
            }
            ControlRequest::TrustPeer { selector } => {
                let result = match self.peers.lock() {
                    Ok(mut peers) => peers.trust(&selector).map_err(|error| error.to_string()),
                    Err(_) => Err("peer storage unavailable".to_string()),
                };
                match result {
                    Ok(record) => {
                        let peer_ip = Ipv4Addr::from(virtual_ipv4_address(
                            &x25519_dalek::PublicKey::from(record.public_key),
                        ));
                        if self
                            .sessions
                            .get(&peer_ip)
                            .is_some_and(|session| session.fingerprint == record.fingerprint)
                        {
                            let _ = self.send_peer_info(peer_ip);
                        }
                        tracing::info!(peer = %selector, "trusted peer");
                        ControlResponse::Ok
                    }
                    Err(error) => ControlResponse::Error(error),
                }
            }
            ControlRequest::RevokePeer { selector } => {
                let result = match self.peers.lock() {
                    Ok(mut peers) => peers.revoke(&selector).map_err(|error| error.to_string()),
                    Err(_) => Err("peer storage unavailable".to_string()),
                };
                match result {
                    Ok(record) => {
                        let peer_ip = Ipv4Addr::from(virtual_ipv4_address(
                            &x25519_dalek::PublicKey::from(record.public_key),
                        ));
                        if self
                            .sessions
                            .get(&peer_ip)
                            .is_some_and(|session| session.fingerprint == record.fingerprint)
                        {
                            self.remove_session(peer_ip);
                        }
                        tracing::info!(peer = %selector, "revoked peer");
                        ControlResponse::Ok
                    }
                    Err(error) => ControlResponse::Error(error),
                }
            }
            ControlRequest::ForgetPeer { selector } => {
                let result = match self.peers.lock() {
                    Ok(mut peers) => peers.forget(&selector).map_err(|error| error.to_string()),
                    Err(_) => Err("peer storage unavailable".to_string()),
                };
                match result {
                    Ok(record) => {
                        let peer_ip = Ipv4Addr::from(virtual_ipv4_address(
                            &x25519_dalek::PublicKey::from(record.public_key),
                        ));
                        if self
                            .sessions
                            .get(&peer_ip)
                            .is_some_and(|session| session.fingerprint == record.fingerprint)
                        {
                            self.remove_session(peer_ip);
                        }
                        self.provisional_sessions.retain(|_, provisional| {
                            fingerprint_for(&provisional.public_key) != record.fingerprint
                        });
                        tracing::info!(peer = %selector, "forgot peer");
                        ControlResponse::Ok
                    }
                    Err(error) => ControlResponse::Error(error),
                }
            }
            ControlRequest::SetAllowedPorts {
                mut tcp,
                mut udp,
                confirm_sensitive,
            } => {
                if tcp.len() > 128
                    || udp.len() > 128
                    || tcp.contains(&0)
                    || udp.contains(&0)
                    || (!confirm_sensitive
                        && tcp
                            .iter()
                            .chain(udp.iter())
                            .any(|port| matches!(*port, 22 | 445 | 3389)))
                {
                    ControlResponse::Error("invalid or unconfirmed port list".to_string())
                } else {
                    tcp.sort_unstable();
                    tcp.dedup();
                    udp.sort_unstable();
                    udp.dedup();
                    self.allowed_tcp = tcp;
                    self.allowed_udp = udp;
                    self.allow_sensitive_ports = confirm_sensitive;
                    self.port_filter = IncomingPortFilter::new_with_sensitive(
                        self.allowed_tcp.clone(),
                        self.allowed_udp.clone(),
                        confirm_sensitive,
                    );
                    tracing::info!(
                        tcp = ?self.allowed_tcp,
                        udp = ?self.allowed_udp,
                        "updated allowed inbound ports"
                    );
                    ControlResponse::Ok
                }
            }
        };
        if control.response.send(response).is_err() {
            tracing::debug!("local IPC client disconnected before response");
        }
    }

    pub fn join_room(
        &mut self,
        room_name: String,
        password: Zeroizing<String>,
        direct_peer: Option<SocketAddr>,
    ) -> ControlResponse {
        self.join_room_with_keys(room_name, password, None, direct_peer)
    }

    fn join_room_with_keys(
        &mut self,
        room_name: String,
        password: Zeroizing<String>,
        prederived_keys: Option<RoomKeys>,
        direct_peer: Option<SocketAddr>,
    ) -> ControlResponse {
        if room_name.is_empty() || room_name.len() > 128 || room_name.chars().any(char::is_control)
        {
            return ControlResponse::Error("invalid room name".to_string());
        }
        let room_keys = match prederived_keys {
            Some(keys) => keys,
            None => match derive_room_keys(&room_name, password.as_str()) {
                Ok(keys) => keys,
                Err(error) => {
                    drop(password);
                    return ControlResponse::Error(error.to_string());
                }
            },
        };
        drop(password);
        self.leave_room();
        self.should_shutdown = false;
        self.room_name = Some(room_name);
        self.room_keys = Some(room_keys);
        self.dht_next_lookup = None;
        self.dht_fast_ticks = DHT_FAST_DISCOVERY_TICKS;
        let peer_target = direct_peer.or(self.default_peer);
        self.aux.active_direct_peer = peer_target;
        self.aux.direct_peer_last_attempt = Some(Instant::now());
        tracing::info!(
            direct_peer = peer_target.is_some(),
            dht_nodes = self.dht_nodes.len(),
            "joined room"
        );
        if let Some(peer) = peer_target {
            if let Err(error) = self.start_initiator(peer) {
                self.leave_room();
                return ControlResponse::Error(error.to_string());
            }
        }
        self.tick_dht();
        ControlResponse::Ok
    }

    pub fn leave_room(&mut self) {
        let was_active = self.room_keys.is_some();
        self.room_name = None;
        self.room_keys = None;
        self.pending.clear();
        self.provisional_sessions.clear();
        self.seen_ephemerals.clear();
        self.sessions.clear();
        self.session_addresses.clear();
        self.outbound_flows.clear();
        self.aux.broadcast_flows.clear();
        self.aux.closing_flows.clear();
        self.aux.active_direct_peer = None;
        self.aux.direct_peer_last_attempt = None;
        self.own_external_addr = None;
        self.own_external_addr_seen = None;
        self.reflected_addrs.clear();
        self.dht_transactions.clear();
        self.dht_tokens.clear();
        self.dht_node_failures.clear();
        self.dht_next_lookup = None;
        self.dht_fast_ticks = 0;
        self.last_rekey = None;
        if was_active {
            tracing::info!("left room");
        }
    }

    pub(crate) fn remove_session(&mut self, peer_ip: Ipv4Addr) {
        if let Some(session) = self.sessions.remove(&peer_ip) {
            if self.session_addresses.get(&session.peer_addr) == Some(&peer_ip) {
                self.session_addresses.remove(&session.peer_addr);
            }
            self.pending.remove(&session.peer_addr);
            self.provisional_sessions.remove(&session.peer_addr);
        }
        self.outbound_flows
            .retain(|flow, _| flow.peer_ip != peer_ip);
        self.aux
            .closing_flows
            .retain(|flow| flow.peer_ip != peer_ip);
        self.aux
            .broadcast_flows
            .retain(|flow, _| flow.peer_ip != peer_ip);
        if self.sessions.is_empty() && self.room_keys.is_some() {
            self.dht_next_lookup = None;
            self.dht_fast_ticks = DHT_FAST_DISCOVERY_TICKS;
        }
    }

    pub fn idle_shutdown_due(&self, now: Instant) -> io::Result<bool> {
        if self.room_keys.is_some() || self.gui_clients.load(Ordering::Acquire) != 0 {
            return Ok(false);
        }
        if self.should_shutdown {
            return Ok(true);
        }
        let last_activity = self
            .last_gui_activity
            .lock()
            .map_err(|_| io::Error::other("GUI activity clock lock poisoned"))?;
        Ok(now.saturating_duration_since(*last_activity) >= IDLE_TIMEOUT)
    }

    pub fn status_snapshot(&self) -> Result<DaemonStatus, String> {
        let peer_store = self
            .peers
            .lock()
            .map_err(|_| "peer storage lock poisoned".to_string())?;
        let mut peers: Vec<ControlPeer> = peer_store
            .list()
            .into_iter()
            .map(|peer| {
                let public = x25519_dalek::PublicKey::from(peer.public_key);
                let virtual_ip = Ipv4Addr::from(virtual_ipv4_address(&public));
                let session = self
                    .sessions
                    .get(&virtual_ip)
                    .filter(|session| session.fingerprint == peer.fingerprint);
                let state = match (peer.state, session.is_some()) {
                    (TrustState::Revoked, _) => "blocked",
                    (TrustState::Trusted, true) => "connected",
                    (TrustState::Untrusted, true) => "awaiting",
                    (TrustState::Trusted, false) => "offline",
                    (TrustState::Untrusted, false) => "offline_untrusted",
                };
                ControlPeer {
                    virtual_ip: virtual_ip.to_string(),
                    fingerprint: peer.fingerprint,
                    trust: peer.state.as_str().to_string(),
                    state: state.to_string(),
                    last_handshake_seconds_ago: session
                        .map(|value| value.created.elapsed().as_secs()),
                    hostname: session.and_then(|value| value.peer_hostname.clone()),
                    os: session
                        .and_then(|value| value.peer_os)
                        .map(|value| value.as_str().to_string()),
                    rtt_ms: session.and_then(|value| value.rtt_ms),
                    tx_bytes: session.map_or(0, |value| value.tx_bytes),
                    rx_bytes: session.map_or(0, |value| value.rx_bytes),
                }
            })
            .collect();
        peers.sort_by(|left, right| {
            peer_sort_rank(&left.state)
                .cmp(&peer_sort_rank(&right.state))
                .then_with(|| left.virtual_ip.cmp(&right.virtual_ip))
        });
        Ok(DaemonStatus {
            room_name: self.room_name.clone(),
            local_ip: self.local_ip.to_string(),
            local_hostname: self.local_hostname.clone(),
            local_os: self.local_os.as_str().to_string(),
            fingerprint: self.identity.fingerprint().to_string(),
            dht_state: if self.room_keys.is_some() {
                if self.dht_nodes.is_empty() {
                    "unavailable".to_string()
                } else {
                    "discovering".to_string()
                }
            } else {
                "idle".to_string()
            },
            dht_nodes: self.dht_nodes.len(),
            peers,
            allowed_tcp: self.allowed_tcp.clone(),
            allowed_udp: self.allowed_udp.clone(),
            allow_sensitive_ports: self.allow_sensitive_ports,
            drops: self.drops.snapshot(),
            last_rekey_seconds_ago: self.last_rekey.map(|instant| instant.elapsed().as_secs()),
        })
    }
}

fn peer_sort_rank(state: &str) -> u8 {
    match state {
        "awaiting" => 0,
        "connected" => 1,
        "offline" => 2,
        "offline_untrusted" => 3,
        _ => 4,
    }
}
