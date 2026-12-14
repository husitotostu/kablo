use super::cookie::same_subnet;
use super::{
    normalize_socket_addr, PendingHandshake, PendingSource, Runtime, MAX_DHT_PENDING,
    MAX_INBOUND_PENDING, MAX_PENDING, MAX_PENDING_PER_IP, MAX_REFLECTED_ADDRS,
};
use crate::logging::DropReason;
use crate::storage::TrustState;
use kablo_crypto::{build_noise_initiator, build_noise_responder, glare_winner};
use kablo_protocol::{
    is_valid_vpn_length, PacketType, COOKIE_PAYLOAD_LEN, MSG1_LEN, MSG1_WITH_COOKIE_LEN,
};
use kablo_transport::PENDING_TIMEOUT;
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_COOKIE_RETRIES: u8 = 2;
const GLARE_RETRANSMIT_COOLDOWN: Duration = Duration::from_millis(500);
const REPLACE_PENDING_COOLDOWN: Duration = Duration::from_millis(500);

impl Runtime {
    pub(crate) fn handle_msg1(
        &mut self,
        packet: &[u8],
        address: SocketAddr,
    ) -> Result<(), Box<dyn Error>> {
        if self.room_keys.is_none() {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        if !is_valid_vpn_length(0x01, packet.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        let Some(timestamp_bytes) = packet.get(1..9) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let timestamp = match <[u8; 8]>::try_from(timestamp_bytes) {
            Ok(bytes) => u64::from_be_bytes(bytes),
            Err(_) => {
                self.drops.record(DropReason::Malformed);
                return Ok(());
            }
        };
        let current = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs(),
            Err(_) => {
                self.drops.record(DropReason::Policy);
                return Ok(());
            }
        };
        if timestamp.abs_diff(current) > 30 {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        }
        let Some(noise_message) = packet.get(9..MSG1_LEN) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Some(ephemeral_bytes) = noise_message.get(..32) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Ok(ephemeral) = <[u8; 32]>::try_from(ephemeral_bytes) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let now = Instant::now();
        if packet.len() == MSG1_LEN {
            if !self.allow_cookie_challenge(address, now) {
                self.drops.record(DropReason::Policy);
                return Ok(());
            }
            return self.send_cookie_challenge(address, timestamp_bytes, noise_message);
        }
        if !self.verify_cookie_retry(packet, address, timestamp_bytes, noise_message) {
            return Ok(());
        }
        if self
            .pending
            .get(&address)
            .is_some_and(|pending| pending.initiator && pending.ephemeral == ephemeral)
            && !self.session_addresses.contains_key(&address)
        {
            self.pending.remove(&address);
            if self.own_external_addr.is_none() {
                self.own_external_addr = Some(address);
                self.own_external_addr_seen = Some(now);
            }
            if let Some(existing_same_ip) = self
                .reflected_addrs
                .keys()
                .find(|addr| addr.ip() == address.ip() && **addr != address)
                .copied()
            {
                self.reflected_addrs.remove(&existing_same_ip);
            } else if self.reflected_addrs.len() >= MAX_REFLECTED_ADDRS {
                if let Some(oldest) = self
                    .reflected_addrs
                    .iter()
                    .min_by_key(|(_, seen)| *seen)
                    .map(|(addr, _)| *addr)
                {
                    self.reflected_addrs.remove(&oldest);
                }
            }
            self.reflected_addrs.insert(address, now);
            tracing::info!(
                own_addr = %address,
                "detected own external address or UDP reflector; skipping"
            );
            return Ok(());
        }
        if self.seen_ephemerals.contains(ephemeral, now) {
            self.drops.record(DropReason::Replay);
            return Ok(());
        }
        self.pending
            .retain(|_, pending| now.saturating_duration_since(pending.started) < PENDING_TIMEOUT);
        let mut glare_retransmit = None;
        if let Some(pending) = self.pending.get_mut(&address) {
            if pending.initiator && glare_winner(&pending.ephemeral, &ephemeral) {
                if now.saturating_duration_since(pending.last_retransmit)
                    >= GLARE_RETRANSMIT_COOLDOWN
                {
                    pending.last_retransmit = now;
                    glare_retransmit = Some(pending.first_message);
                } else {
                    return Ok(());
                }
            } else if !pending.initiator && pending.ephemeral == ephemeral {
                return Ok(());
            }
        }
        if let Some(first_message) = glare_retransmit {
            // Peer just pierced its NAT to reach us; retransmit our winning Msg1 through the open pinhole.
            if self.send_udp(&first_message, address).is_err() {
                self.drops.record(DropReason::Policy);
            }
            return Ok(());
        }
        let is_trusted_session = self
            .session_addresses
            .get(&address)
            .and_then(|ip| self.sessions.get(ip))
            .is_some_and(|s| s.trust_state == Some(TrustState::Trusted));
        if !is_trusted_session && !self.allow_inbound_dh(address, now) {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let replacing_same_addr = if let Some(existing) = self.pending.get(&address) {
            if !existing.initiator
                && !is_trusted_session
                && now.saturating_duration_since(existing.started) < REPLACE_PENDING_COOLDOWN
            {
                self.drops.record(DropReason::Policy);
                return Ok(());
            }
            true
        } else {
            false
        };
        let inbound_count = self
            .pending
            .values()
            .filter(|pending| pending.source == PendingSource::Inbound)
            .count();
        let per_subnet_count = self
            .pending
            .iter()
            .filter(|(addr, pending)| {
                pending.source == PendingSource::Inbound && same_subnet(addr.ip(), address.ip())
            })
            .count();
        if !replacing_same_addr
            && (self.pending.len() >= MAX_PENDING
                || inbound_count >= MAX_INBOUND_PENDING
                || (!is_trusted_session && per_subnet_count >= MAX_PENDING_PER_IP))
        {
            let evicted = is_trusted_session
                .then(|| {
                    self.pending
                        .iter()
                        .filter(|(addr, p)| {
                            p.source == PendingSource::Inbound
                                && !self.session_addresses.contains_key(*addr)
                        })
                        .min_by_key(|(_, p)| p.started)
                        .map(|(addr, _)| *addr)
                })
                .flatten();
            if let Some(victim) = evicted {
                self.pending.remove(&victim);
            } else {
                self.drops.record(DropReason::Policy);
                return Ok(());
            }
        }
        self.pending.remove(&address);
        let Some(psk) = self.room_keys.as_ref().map(|keys| &keys.auth_key_psk) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        let mut state = match build_noise_responder(psk, self.identity.private_key()) {
            Ok(state) => state,
            Err(_) => {
                self.drops.record(DropReason::Authentication);
                return Ok(());
            }
        };
        let mut payload = [0u8; 128];
        if state.read_message(noise_message, &mut payload).is_err() {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        }
        let mut noise_message = [0u8; 128];
        let message_length = match state.write_message(&[], &mut noise_message) {
            Ok(length) => length,
            Err(_) => {
                self.drops.record(DropReason::Authentication);
                return Ok(());
            }
        };
        let mut response = Vec::with_capacity(1 + message_length);
        response.push(PacketType::Msg2 as u8);
        response.extend_from_slice(noise_message.get(..message_length).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Noise response length")
        })?);
        if !is_valid_vpn_length(PacketType::Msg2 as u8, response.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        if self.send_udp(&response, address).is_err() {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        tracing::info!(peer_addr = %address, "accepted handshake msg1 retry, sent msg2");
        self.pending.insert(
            address,
            PendingHandshake {
                state,
                ephemeral,
                first_message: [0u8; MSG1_LEN],
                started: now,
                last_retransmit: now,
                initiator: false,
                cookie_retries: 0,
                last_cookie: None,
                source: PendingSource::Inbound,
            },
        );
        Ok(())
    }

    pub(crate) fn handle_cookie(
        &mut self,
        packet: &[u8],
        address: SocketAddr,
    ) -> Result<(), Box<dyn Error>> {
        if !is_valid_vpn_length(PacketType::Cookie as u8, packet.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        let Some(pending) = self.pending.get_mut(&address) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        if !pending.initiator
            || pending.cookie_retries >= MAX_COOKIE_RETRIES
            || pending.started.elapsed() >= PENDING_TIMEOUT
        {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let Some(original_timestamp) = pending.first_message.get(1..9) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        if packet.get(1..9) != Some(original_timestamp) {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        }
        let Some(cookie_payload) = packet.get(1..) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Ok(cookie_array) = <[u8; COOKIE_PAYLOAD_LEN]>::try_from(cookie_payload) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        if pending.last_cookie == Some(cookie_array) {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let mut message = [0u8; MSG1_WITH_COOKIE_LEN];
        let Some(initial_message) = message.get_mut(..MSG1_LEN) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        initial_message.copy_from_slice(&pending.first_message);
        let Some(cookie_destination) = message.get_mut(MSG1_LEN..MSG1_LEN + COOKIE_PAYLOAD_LEN)
        else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        cookie_destination.copy_from_slice(cookie_payload);
        pending.cookie_retries = pending.cookie_retries.saturating_add(1);
        pending.last_cookie = Some(cookie_array);
        if self.send_udp(&message, address).is_err() {
            self.drops.record(DropReason::Policy);
        } else {
            tracing::info!(peer_addr = %address, "received cookie, sent handshake msg1 retry");
        }
        Ok(())
    }

    pub fn start_initiator(&mut self, address: SocketAddr) -> Result<(), Box<dyn Error>> {
        self.start_initiator_with_source(address, PendingSource::OutboundDirect)
    }

    pub(crate) fn start_initiator_with_source(
        &mut self,
        address: SocketAddr,
        source: PendingSource,
    ) -> Result<(), Box<dyn Error>> {
        let address = normalize_socket_addr(address);
        let room_keys = self
            .room_keys
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "daemon is idle"))?;
        let now = Instant::now();
        self.pending
            .retain(|_, pending| now.saturating_duration_since(pending.started) < PENDING_TIMEOUT);
        let dht_count = self
            .pending
            .values()
            .filter(|pending| pending.source == PendingSource::OutboundDht)
            .count();
        if !self.pending.contains_key(&address)
            && (self.pending.len() >= MAX_PENDING
                || (source == PendingSource::OutboundDht && dht_count >= MAX_DHT_PENDING))
        {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let mut state =
            build_noise_initiator(&room_keys.auth_key_psk, self.identity.private_key())?;
        let mut noise_message = [0u8; 128];
        let length = state.write_message(&[], &mut noise_message)?;
        let noise_message = noise_message.get(..length).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Noise message length")
        })?;
        let ephemeral = <[u8; 32]>::try_from(noise_message.get(..32).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing Noise ephemeral")
        })?)?;
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut message = Vec::with_capacity(MSG1_LEN);
        message.push(PacketType::Msg1 as u8);
        message.extend_from_slice(&timestamp.to_be_bytes());
        message.extend_from_slice(noise_message);
        if message.len() != MSG1_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid msg1 length: {} (expected {MSG1_LEN})",
                    message.len()
                ),
            )
            .into());
        }
        let first_message = <[u8; MSG1_LEN]>::try_from(message.as_slice())
            .map_err(|_| io::Error::other("invalid stored msg1 length"))?;
        self.send_udp(&message, address)?;
        tracing::info!(peer_addr = %address, "sent handshake msg1");
        self.pending.insert(
            address,
            PendingHandshake {
                state,
                ephemeral,
                first_message,
                started: now,
                last_retransmit: now,
                initiator: true,
                cookie_retries: 0,
                last_cookie: None,
                source,
            },
        );
        Ok(())
    }
}
