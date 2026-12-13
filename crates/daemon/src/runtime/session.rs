use super::provisional::{derive_session_keys, DerivedSessionKeys};
use super::{Runtime, Session, OUTBOUND_FLOW_TTL, OWN_EXTERNAL_ADDR_TTL};
use crate::logging::DropReason;
use crate::storage::{peers_revision, TrustState};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use kablo_protocol::{is_valid_vpn_length, PacketType};
use kablo_transport::{
    rekey_decision, RekeyDecision, ReplayWindow, KEEPALIVE_SECONDS, PEER_TIMEOUT_SECONDS,
    PENDING_TIMEOUT, SESSION_REMOVE_SECONDS,
};
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const REKEY_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const PEER_INFO_RETRY_INTERVAL: Duration = Duration::from_secs(2);
const MAX_PEER_INFO_RETRIES: u8 = 5;

impl Runtime {
    pub(crate) fn handle_msg2(
        &mut self,
        packet: &[u8],
        address: SocketAddr,
    ) -> Result<(), Box<dyn Error>> {
        if !is_valid_vpn_length(0x02, packet.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        let Some(pending) = self.pending.get_mut(&address) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        if !pending.initiator || pending.started.elapsed() >= PENDING_TIMEOUT {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let Some(noise_message) = packet.get(1..) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let mut payload = [0u8; 128];
        if pending
            .state
            .read_message(noise_message, &mut payload)
            .is_err()
        {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        }
        let mut output = [0u8; 128];
        let message_length = match pending.state.write_message(&[], &mut output) {
            Ok(length) => length,
            Err(_) => {
                self.drops.record(DropReason::Authentication);
                return Ok(());
            }
        };
        let mut response = Vec::with_capacity(1 + message_length);
        response.push(PacketType::Msg3 as u8);
        response.extend_from_slice(output.get(..message_length).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Noise response length")
        })?);
        if !is_valid_vpn_length(PacketType::Msg3 as u8, response.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        if self.send_udp(&response, address).is_err() {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        tracing::info!(peer_addr = %address, "received handshake msg2, sent msg3");
        let pending = self
            .pending
            .remove(&address)
            .ok_or_else(|| io::Error::other("pending handshake disappeared"))?;
        self.stage_provisional_session(pending.state, address, pending.source)?;
        Ok(())
    }

    pub(crate) fn handle_msg3(
        &mut self,
        packet: &[u8],
        address: SocketAddr,
    ) -> Result<(), Box<dyn Error>> {
        if !is_valid_vpn_length(0x03, packet.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        let Some(pending) = self.pending.get_mut(&address) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        if pending.initiator || pending.started.elapsed() >= PENDING_TIMEOUT {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let Some(noise_message) = packet.get(1..) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let mut payload = [0u8; 128];
        if pending
            .state
            .read_message(noise_message, &mut payload)
            .is_err()
        {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        }
        let pending = self
            .pending
            .remove(&address)
            .ok_or_else(|| io::Error::other("pending handshake disappeared"))?;
        if self.seen_ephemerals.seen(pending.ephemeral, Instant::now()) {
            self.drops.record(DropReason::Replay);
            return Ok(());
        }
        let Some(keys) = derive_session_keys(&pending.state)? else {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        };
        let _ = self.install_session_keys(keys, address)?;
        Ok(())
    }

    pub(crate) fn install_session_keys(
        &mut self,
        keys: DerivedSessionKeys,
        peer_addr: SocketAddr,
    ) -> Result<bool, Box<dyn Error>> {
        let DerivedSessionKeys {
            public_key,
            peer_ip,
            inbound_key,
            outbound_key,
        } = keys;
        if peer_ip == self.local_ip {
            self.drops.record(DropReason::Policy);
            return Ok(false);
        }
        let (peer, trust_revision, trusted_collision) = match self.peers.lock() {
            Ok(mut peers) => match peers.remember(public_key) {
                Ok(peer) => {
                    let collision = peer.state != TrustState::Trusted
                        && peers.has_trusted_ip_collision(peer_ip, &peer.fingerprint);
                    (peer, peers_revision(), collision)
                }
                Err(_) => {
                    self.drops.record(DropReason::Policy);
                    return Ok(false);
                }
            },
            Err(_) => return Err(io::Error::other("peer storage lock poisoned").into()),
        };
        if peer.state == TrustState::Revoked || trusted_collision {
            self.drops.record(DropReason::Policy);
            return Ok(false);
        }
        if !self.prepare_session_slot(peer_ip, peer_addr, &peer.fingerprint, peer.state) {
            return Ok(false);
        }
        let inbound_cipher = ChaCha20Poly1305::new_from_slice(inbound_key.as_ref())
            .map_err(|_| io::Error::other("invalid inbound key"))?;
        let outbound_cipher = ChaCha20Poly1305::new_from_slice(outbound_key.as_ref())
            .map_err(|_| io::Error::other("invalid outbound key"))?;
        let fingerprint = peer.fingerprint.clone();
        let now = Instant::now();
        let prev = self.sessions.get(&peer_ip);
        let (peer_hostname, peer_os, peer_info_received, rtt_ms, rx_bytes, tx_bytes) =
            prev.map_or((None, None, false, None, 0, 0), |p| {
                (
                    p.peer_hostname.clone(),
                    p.peer_os,
                    p.peer_info_received,
                    p.rtt_ms,
                    p.rx_bytes,
                    p.tx_bytes,
                )
            });
        if let Some(previous) = self.sessions.insert(
            peer_ip,
            Session {
                peer_addr,
                peer_ip,
                fingerprint: peer.fingerprint,
                inbound_key,
                outbound_key,
                inbound_cipher,
                outbound_cipher,
                trust_state: Some(peer.state),
                trust_revision,
                replay: ReplayWindow::new(),
                send_sequence: 1,
                packets: 0,
                created: now,
                last_received: now,
                last_sent: now,
                rekey_started: None,
                rekey_last_attempt: None,
                peer_hostname,
                peer_os,
                peer_info_received,
                peer_info_retries: 0,
                peer_info_last_sent: Some(now),
                rtt_ms,
                pending_ping: None,
                last_ping_sent: Some(now),
                missed_pings: 0,
                last_pong_sent: None,
                rx_bytes,
                tx_bytes,
            },
        ) {
            if self.session_addresses.get(&previous.peer_addr) == Some(&peer_ip) {
                self.session_addresses.remove(&previous.peer_addr);
            }
            self.last_rekey = Some(now);
        }
        self.session_addresses.insert(peer_addr, peer_ip);
        let _ = self.send_peer_info(peer_ip);
        tracing::info!(peer = %fingerprint, peer_ip = %peer_ip, peer_addr = %peer_addr, "authenticated peer handshake completed");
        Ok(true)
    }

    pub fn expire_state(&mut self) -> Result<(), Box<dyn Error>> {
        let now = Instant::now();
        self.pending
            .retain(|_, pending| now.saturating_duration_since(pending.started) < PENDING_TIMEOUT);
        self.provisional_sessions
            .retain(|_, entry| now.saturating_duration_since(entry.created) < PENDING_TIMEOUT);
        if self
            .own_external_addr_seen
            .is_some_and(|seen| now.saturating_duration_since(seen) >= OWN_EXTERNAL_ADDR_TTL)
        {
            self.own_external_addr = None;
            self.own_external_addr_seen = None;
        }
        self.reflected_addrs
            .retain(|_, seen| now.saturating_duration_since(*seen) < OWN_EXTERNAL_ADDR_TTL);
        let expired = self
            .sessions
            .iter()
            .filter_map(|(peer_ip, session)| {
                let overdue_secs = session.rekey_started.map_or(0, |started| {
                    now.saturating_duration_since(started).as_secs()
                });
                let rekey_overdue = overdue_secs >= SESSION_REMOVE_SECONDS;
                let peer_silent = now
                    .saturating_duration_since(session.last_received)
                    .as_secs()
                    >= PEER_TIMEOUT_SECONDS;
                if self.is_peer_revoked(*peer_ip) {
                    Some((*peer_ip, session.peer_addr, "peer_revoked"))
                } else if rekey_overdue {
                    Some((*peer_ip, session.peer_addr, "rekey_overdue"))
                } else if peer_silent {
                    Some((*peer_ip, session.peer_addr, "peer_timeout"))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for (peer_ip, address, reason) in expired {
            tracing::info!(peer_ip = %peer_ip, peer_addr = %address, reason, "removed expired session");
            self.remove_session(peer_ip);
        }
        self.outbound_flows
            .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < OUTBOUND_FLOW_TTL);

        if self.room_keys.is_none() {
            return Ok(());
        }
        let peer_info_targets = self
            .sessions
            .iter_mut()
            .filter_map(|(peer_ip, session)| {
                let due = !session.peer_info_received
                    && session.peer_info_retries < MAX_PEER_INFO_RETRIES
                    && session.peer_info_last_sent.is_none_or(|last| {
                        now.saturating_duration_since(last) >= PEER_INFO_RETRY_INTERVAL
                    });
                if due {
                    session.peer_info_retries = session.peer_info_retries.saturating_add(1);
                    session.peer_info_last_sent = Some(now);
                    Some(*peer_ip)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for peer_ip in peer_info_targets {
            self.send_peer_info(peer_ip)?;
        }

        let keepalive_targets = self
            .sessions
            .iter()
            .filter_map(|(peer_ip, session)| {
                (now.saturating_duration_since(session.last_sent).as_secs() >= KEEPALIVE_SECONDS)
                    .then_some(*peer_ip)
            })
            .collect::<Vec<_>>();
        for peer_ip in keepalive_targets {
            self.send_keepalive(peer_ip)?;
        }

        let ping_targets = self
            .sessions
            .iter()
            .filter_map(|(peer_ip, session)| {
                let legacy_peer = session.rtt_ms.is_none() && session.missed_pings >= 2;
                let due = !legacy_peer
                    && session
                        .last_ping_sent
                        .is_none_or(|last| now.saturating_duration_since(last) >= PING_INTERVAL);
                due.then_some(*peer_ip)
            })
            .collect::<Vec<_>>();
        for peer_ip in ping_targets {
            self.send_ping(peer_ip)?;
        }

        let rekey = self
            .sessions
            .iter_mut()
            .filter_map(|(peer_ip, session)| {
                let overdue_secs = session.rekey_started.map_or(0, |started| {
                    now.saturating_duration_since(started).as_secs()
                });
                match rekey_decision(
                    now.saturating_duration_since(session.created).as_secs(),
                    session.packets,
                    overdue_secs,
                ) {
                    RekeyDecision::RekeyRequired => {
                        let due_for_attempt = session.rekey_last_attempt.is_none_or(|last| {
                            now.saturating_duration_since(last) >= REKEY_RETRY_INTERVAL
                        });
                        if !due_for_attempt {
                            return None;
                        }
                        if session.rekey_started.is_none() {
                            session.rekey_started = Some(now);
                        }
                        session.rekey_last_attempt = Some(now);
                        Some((*peer_ip, session.peer_addr))
                    }
                    RekeyDecision::Active | RekeyDecision::SessionExpired => None,
                }
            })
            .collect::<Vec<_>>();
        for (peer_ip, address) in rekey {
            if !self.is_peer_revoked(peer_ip)
                && !self.pending.contains_key(&address)
                && self.start_initiator(address).is_err()
            {
                tracing::warn!(peer_ip = %peer_ip, peer_addr = %address, "rekey initiation failed");
                self.drops.record(DropReason::Policy);
            }
        }
        Ok(())
    }
}
