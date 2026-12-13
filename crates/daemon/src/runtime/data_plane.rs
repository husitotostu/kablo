use super::peer_meta::{decode_control_frame, CONTROL_PREFIX, KEEPALIVE_PAYLOAD};
use super::{send_udp_with_socket, Runtime, MAX_PACKET_BYTES};
use crate::logging::DropReason;
use crate::storage::{peers_revision, TrustState};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Nonce, Tag};
use kablo_protocol::{is_valid_vpn_length, PacketType};
use kablo_tun::{clamp_tcp_mss, validate_ipv4, virtual_ipv4_source_allowed, IpPacket, FIXED_MTU};
use std::error::Error;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

const TRANSPORT_HEADER_LEN: usize = 9;
const AEAD_TAG_LEN: usize = 16;

fn packet_nonce(sequence: u64) -> io::Result<[u8; 12]> {
    if sequence == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero transport sequence is invalid",
        ));
    }
    let mut nonce = [0u8; 12];
    nonce
        .get_mut(4..12)
        .ok_or_else(|| io::Error::other("invalid nonce layout"))?
        .copy_from_slice(&sequence.to_be_bytes());
    Ok(nonce)
}

fn is_virtual_ip(ip: Ipv4Addr) -> bool {
    ip.octets().starts_with(&[10, 99])
}

fn is_local_broadcast_parsed(
    packet_len: usize,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    ihl: usize,
) -> bool {
    protocol == 17
        && packet_len >= ihl + 8
        && is_virtual_ip(source)
        && (destination == Ipv4Addr::BROADCAST || destination == Ipv4Addr::new(10, 99, 255, 255))
}

fn is_tcp_syn_with_options(packet: &[u8], protocol: u8, ihl: usize) -> bool {
    protocol == 6
        && packet.get(ihl + 12).is_some_and(|offset| (offset >> 4) > 5)
        && packet
            .get(ihl + 13)
            .is_some_and(|flags| (flags & 0x02) != 0)
}

impl Runtime {
    pub(crate) fn sync_session_trust(
        &mut self,
        peer_ip: Ipv4Addr,
    ) -> io::Result<Option<TrustState>> {
        let current_revision = peers_revision();
        if let Some(session) = self.sessions.get(&peer_ip) {
            if session.trust_revision == current_revision {
                return Ok(session.trust_state);
            }
        } else {
            return Ok(None);
        }
        let Some(fingerprint) = self
            .sessions
            .get(&peer_ip)
            .map(|session| session.fingerprint.clone())
        else {
            return Ok(None);
        };
        let (state, revision) = {
            let peers = self
                .peers
                .lock()
                .map_err(|_| io::Error::other("peer storage lock poisoned"))?;
            (peers.trust_state(&fingerprint), peers_revision())
        };
        if let Some(session) = self.sessions.get_mut(&peer_ip) {
            session.trust_state = state;
            session.trust_revision = revision;
        }
        Ok(state)
    }

    pub(crate) fn handle_transport(
        &mut self,
        packet: &[u8],
        address: SocketAddr,
    ) -> Result<(), Box<dyn Error>> {
        if !is_valid_vpn_length(PacketType::Transport as u8, packet.len()) {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        let Some(sequence_bytes) = packet.get(1..TRANSPORT_HEADER_LEN) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Ok(sequence_bytes) = <[u8; 8]>::try_from(sequence_bytes) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let sequence = u64::from_be_bytes(sequence_bytes);
        let Some(ciphertext) = packet.get(TRANSPORT_HEADER_LEN..) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Some(plaintext_len) = ciphertext.len().checked_sub(AEAD_TAG_LEN) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Ok(nonce) = packet_nonce(sequence) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Some(aad) = packet.get(..TRANSPORT_HEADER_LEN) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let mut peer_ip = match self.session_addresses.get(&address).copied() {
            Some(ip) => ip,
            None => match self.try_promote_provisional(address, &nonce, aad, ciphertext)? {
                Some(ip) => ip,
                None => {
                    self.drops.record(DropReason::Authentication);
                    return Ok(());
                }
            },
        };
        let mut trust_state = self.sync_session_trust(peer_ip)?;
        if matches!(trust_state, None | Some(TrustState::Revoked)) {
            self.remove_session(peer_ip);
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let (ct_body, tag_bytes) = ciphertext.split_at(plaintext_len);
        let mut plaintext_buf = [0u8; MAX_PACKET_BYTES];
        let Some(plaintext) = plaintext_buf.get_mut(..plaintext_len) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        plaintext.copy_from_slice(ct_body);
        let tag = Tag::from_slice(tag_bytes);
        let decrypted_ok = self.sessions.get(&peer_ip).is_some_and(|session| {
            session
                .inbound_cipher
                .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, plaintext, tag)
                .is_ok()
        });
        if !decrypted_ok {
            if let Some(promoted_ip) =
                self.try_promote_provisional(address, &nonce, aad, ciphertext)?
            {
                peer_ip = promoted_ip;
                trust_state = self.sync_session_trust(peer_ip)?;
                if matches!(trust_state, None | Some(TrustState::Revoked)) {
                    self.remove_session(peer_ip);
                    self.drops.record(DropReason::Policy);
                    return Ok(());
                }
                plaintext.copy_from_slice(ct_body);
                let ok_after_promote = self.sessions.get(&peer_ip).is_some_and(|session| {
                    session
                        .inbound_cipher
                        .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, plaintext, tag)
                        .is_ok()
                });
                if !ok_after_promote {
                    self.drops.record(DropReason::Authentication);
                    return Ok(());
                }
            } else {
                self.drops.record(DropReason::Authentication);
                return Ok(());
            }
        }
        let now = Instant::now();
        let parsed = {
            let Some(session) = self.sessions.get_mut(&peer_ip) else {
                self.drops.record(DropReason::Authentication);
                return Ok(());
            };
            if !session.replay.accept(sequence) {
                self.drops.record(DropReason::Replay);
                return Ok(());
            }
            session.last_received = now;
            if let Some(frame) = decode_control_frame(plaintext) {
                session.packets = session.packets.saturating_add(1);
                return self.apply_control_frame(peer_ip, frame);
            }
            if plaintext.len() > FIXED_MTU {
                self.drops.record(DropReason::Malformed);
                return Ok(());
            }
            let Some((
                IpPacket::V4 {
                    source,
                    destination,
                    protocol,
                },
                ihl,
            )) = validate_ipv4(plaintext)
            else {
                self.drops.record(DropReason::Policy);
                return Ok(());
            };
            if source != session.peer_ip
                || !(destination == self.local_ip
                    || destination == Ipv4Addr::new(10, 99, 255, 255)
                    || destination == Ipv4Addr::BROADCAST)
                || !virtual_ipv4_source_allowed(source, session.peer_ip)
            {
                self.drops.record(DropReason::Policy);
                return Ok(());
            }
            (destination, protocol, ihl)
        };
        if trust_state != Some(TrustState::Trusted) {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let (destination, protocol, ihl) = parsed;
        if !self.allow_incoming_ports_parsed(plaintext, protocol, ihl)
            && !self.accept_return_flow_parsed(peer_ip, plaintext, destination, protocol, ihl, now)
        {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        if is_tcp_syn_with_options(plaintext, protocol, ihl) {
            let _ = clamp_tcp_mss(plaintext);
        }
        if self.tun.write_all(plaintext).is_err() {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        if let Some(session) = self.sessions.get_mut(&peer_ip) {
            session.packets = session.packets.saturating_add(1);
            session.rx_bytes = session.rx_bytes.saturating_add(plaintext.len() as u64);
        }
        Ok(())
    }

    pub fn handle_tun_packet(&mut self, packet: &[u8]) -> Result<(), Box<dyn Error>> {
        let Some((
            IpPacket::V4 {
                source,
                destination,
                protocol,
            },
            ihl,
        )) = validate_ipv4(packet)
        else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        if source != self.local_ip || !virtual_ipv4_source_allowed(source, self.local_ip) {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let is_broadcast =
            is_local_broadcast_parsed(packet.len(), source, destination, protocol, ihl);
        if !is_virtual_ip(destination) && !is_broadcast {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let now = Instant::now();
        if is_broadcast {
            if !self
                .broadcast_limiter
                .allow(self.local_ip, packet.len(), now)
            {
                self.drops.record(DropReason::Policy);
                return Ok(());
            }
            let candidates: Vec<Ipv4Addr> = self.sessions.keys().copied().collect();
            for target in candidates {
                if self.sync_session_trust(target)? == Some(TrustState::Trusted) {
                    self.send_to_peer_at(target, packet, false, now)?;
                }
            }
            return Ok(());
        }
        if self.sync_session_trust(destination)? != Some(TrustState::Trusted) {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        self.record_outbound_flow_parsed(destination, packet, destination, protocol, ihl, now);
        let clamp_mss = is_tcp_syn_with_options(packet, protocol, ihl);
        self.send_to_peer_at(destination, packet, clamp_mss, now)
    }

    pub(crate) fn send_to_peer(
        &mut self,
        peer_ip: Ipv4Addr,
        packet: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        let clamp_mss = packet.first().copied() != Some(CONTROL_PREFIX)
            && validate_ipv4(packet).is_some_and(|(ip, ihl)| match ip {
                IpPacket::V4 { protocol, .. } => is_tcp_syn_with_options(packet, protocol, ihl),
                IpPacket::V6 { .. } => false,
            });
        self.send_to_peer_at(peer_ip, packet, clamp_mss, Instant::now())
    }

    fn send_to_peer_at(
        &mut self,
        peer_ip: Ipv4Addr,
        packet: &[u8],
        clamp_mss: bool,
        now: Instant,
    ) -> Result<(), Box<dyn Error>> {
        let payload_len = packet.len();
        let total_len = match TRANSPORT_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|len| len.checked_add(AEAD_TAG_LEN))
        {
            Some(total) if total <= MAX_PACKET_BYTES => total,
            _ => {
                self.drops.record(DropReason::Malformed);
                return Ok(());
            }
        };
        let mut frame = [0u8; MAX_PACKET_BYTES];
        let Some(session) = self.sessions.get_mut(&peer_ip) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        if session.send_sequence == u64::MAX {
            if let Some(removed) = self.sessions.remove(&peer_ip) {
                self.session_addresses.remove(&removed.peer_addr);
            }
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let sequence = session.send_sequence;
        session.send_sequence = session.send_sequence.saturating_add(1);
        let nonce = packet_nonce(sequence)?;
        let (header, body) = frame.split_at_mut(TRANSPORT_HEADER_LEN);
        if let Some(first) = header.first_mut() {
            *first = PacketType::Transport as u8;
        }
        if let Some(seq_slot) = header.get_mut(1..TRANSPORT_HEADER_LEN) {
            seq_slot.copy_from_slice(&sequence.to_be_bytes());
        }
        let (payload_buf, tag_rest) = body.split_at_mut(payload_len);
        payload_buf.copy_from_slice(packet);
        if clamp_mss {
            let _ = clamp_tcp_mss(payload_buf);
        }
        let tag = session
            .outbound_cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), header, payload_buf)
            .map_err(|_| io::Error::other("packet encryption failed"))?;
        if let Some(tag_slot) = tag_rest.get_mut(..AEAD_TAG_LEN) {
            tag_slot.copy_from_slice(&tag);
        }
        let Some(wire_frame) = frame.get(..total_len) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        if send_udp_with_socket(
            &self.socket,
            &self.socket_is_ipv6,
            wire_frame,
            session.peer_addr,
        )
        .is_err()
        {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        session.last_sent = now;
        session.packets = session.packets.saturating_add(1);
        if packet.first().copied() != Some(CONTROL_PREFIX) {
            session.tx_bytes = session.tx_bytes.saturating_add(payload_len as u64);
        }
        Ok(())
    }

    pub(crate) fn send_keepalive(&mut self, peer_ip: Ipv4Addr) -> Result<(), Box<dyn Error>> {
        if matches!(
            self.sync_session_trust(peer_ip)?,
            None | Some(TrustState::Revoked)
        ) {
            self.remove_session(peer_ip);
            return Ok(());
        }
        self.send_to_peer_at(peer_ip, &KEEPALIVE_PAYLOAD, false, Instant::now())
    }
}
