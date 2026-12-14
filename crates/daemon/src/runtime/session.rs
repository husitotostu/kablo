use super::provisional::{derive_session_keys, DerivedSessionKeys};
use super::{Runtime, Session, MAX_SESSIONS};
use crate::logging::DropReason;
use crate::storage::{peers_revision, TrustState};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use kablo_protocol::{is_valid_vpn_length, PacketType};
use kablo_transport::{ReplayWindow, PENDING_TIMEOUT};
use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const REKEY_PREVIOUS_KEY_GRACE: Duration = Duration::from_secs(10);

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
        let pending = self
            .pending
            .remove(&address)
            .ok_or_else(|| io::Error::other("pending handshake disappeared"))?;
        if self.send_udp(&response, address).is_err() {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        tracing::info!(peer_addr = %address, "received handshake msg2, sent msg3");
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
        let Some(psk) = self.room_keys.as_ref().map(|keys| &keys.auth_key_psk) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        let Some(keys) = derive_session_keys(&pending.state, psk)? else {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        };
        // Reject revoked/colliding static keys before inserting into seen_ephemerals so a revoked
        // or colliding PSK holder cannot fill the global ephemeral replay LRU and lock out peers.
        let rejected_before_lru = match self.peers.lock() {
            Ok(peers) => {
                let fp = crate::storage::fingerprint_for(&keys.public_key);
                let state = peers.trust_state(&fp);
                state == Some(TrustState::Revoked)
                    || (state != Some(TrustState::Trusted)
                        && peers.has_trusted_ip_collision(keys.peer_ip, &fp))
            }
            Err(_) => return Err(io::Error::other("peer storage lock poisoned").into()),
        };
        if rejected_before_lru {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        if self.seen_ephemerals.seen(pending.ephemeral, Instant::now()) {
            self.drops.record(DropReason::Replay);
            return Ok(());
        }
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
        let (peer, trust_revision) = match self.peers.lock() {
            Ok(mut peers) => {
                let fp = crate::storage::fingerprint_for(&public_key);
                let existing_state = peers.trust_state(&fp);
                if existing_state == Some(TrustState::Revoked)
                    || (existing_state != Some(TrustState::Trusted)
                        && peers.has_trusted_ip_collision(peer_ip, &fp))
                {
                    self.drops.record(DropReason::Policy);
                    return Ok(false);
                }
                match peers.remember(public_key) {
                    Ok(peer) => (peer, peers_revision()),
                    Err(_) => {
                        self.drops.record(DropReason::Policy);
                        return Ok(false);
                    }
                }
            }
            Err(_) => return Err(io::Error::other("peer storage lock poisoned").into()),
        };
        if peer.state == TrustState::Revoked {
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
        let prev = self.sessions.remove(&peer_ip);
        let (
            peer_hostname,
            peer_os,
            peer_info_received,
            rtt_ms,
            rx_bytes,
            tx_bytes,
            previous_inbound,
            is_rekey,
        ) = match prev {
            Some(previous) => {
                if self.session_addresses.get(&previous.peer_addr) == Some(&peer_ip) {
                    self.session_addresses.remove(&previous.peer_addr);
                }
                self.last_rekey = Some(now);
                (
                    previous.peer_hostname,
                    previous.peer_os,
                    previous.peer_info_received,
                    previous.rtt_ms,
                    previous.rx_bytes,
                    previous.tx_bytes,
                    Some((
                        previous.inbound_cipher,
                        previous.replay,
                        now + REKEY_PREVIOUS_KEY_GRACE,
                    )),
                    true,
                )
            }
            None => (None, None, false, None, 0, 0, None, false),
        };
        self.sessions.insert(
            peer_ip,
            Session {
                peer_addr,
                peer_ip,
                fingerprint: peer.fingerprint,
                inbound_key,
                outbound_key,
                inbound_cipher,
                outbound_cipher,
                previous_inbound,
                rekey_confirm_pending: is_rekey,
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
        );
        self.session_addresses.insert(peer_addr, peer_ip);
        let _ = self.send_peer_info(peer_ip);
        tracing::info!(peer = %fingerprint, peer_ip = %peer_ip, peer_addr = %peer_addr, "authenticated peer handshake completed");
        Ok(true)
    }

    pub(crate) fn prepare_session_slot(
        &mut self,
        peer_ip: Ipv4Addr,
        peer_addr: SocketAddr,
        fingerprint: &str,
        trust_state: TrustState,
    ) -> bool {
        let all_ips: Vec<Ipv4Addr> = self.sessions.keys().copied().collect();
        for ip in all_ips {
            let _ = self.sync_session_trust(ip);
        }
        if let Some(existing) = self.sessions.get(&peer_ip) {
            if existing.fingerprint != fingerprint {
                if trust_state == TrustState::Trusted
                    && existing.trust_state != Some(TrustState::Trusted)
                {
                    self.remove_session(peer_ip);
                } else {
                    self.drops.record(DropReason::Policy);
                    return false;
                }
            }
        }
        if let Some(old_ip) = self
            .session_addresses
            .get(&peer_addr)
            .copied()
            .filter(|&ip| ip != peer_ip)
        {
            let old_trusted = self
                .sessions
                .get(&old_ip)
                .is_some_and(|s| s.trust_state == Some(TrustState::Trusted));
            if old_trusted && trust_state != TrustState::Trusted {
                self.drops.record(DropReason::Policy);
                return false;
            }
            self.remove_session(old_ip);
        }
        if !self.sessions.contains_key(&peer_ip) && self.sessions.len() >= MAX_SESSIONS {
            let victim = (trust_state == TrustState::Trusted).then(|| {
                self.sessions
                    .iter()
                    .find(|(_, s)| s.trust_state != Some(TrustState::Trusted))
                    .map(|(ip, _)| *ip)
            });
            match victim.flatten() {
                Some(victim_ip) => self.remove_session(victim_ip),
                None => {
                    self.drops.record(DropReason::Policy);
                    return false;
                }
            }
        }
        true
    }
}
