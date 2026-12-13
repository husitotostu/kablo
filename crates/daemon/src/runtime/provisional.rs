use super::{
    PendingSource, ProvisionalSession, Runtime, MAX_DHT_PENDING, MAX_PENDING_PER_IP,
    MAX_PROVISIONAL_SESSIONS, MAX_SESSIONS,
};
use crate::logging::DropReason;
use crate::storage::TrustState;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use kablo_crypto::virtual_ipv4_address;
use kablo_transport::PENDING_TIMEOUT;
use sha2::Sha256;
use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;
use zeroize::Zeroizing;

pub(crate) struct DerivedSessionKeys {
    pub(crate) public_key: [u8; 32],
    pub(crate) peer_ip: Ipv4Addr,
    pub(crate) inbound_key: Zeroizing<[u8; 32]>,
    pub(crate) outbound_key: Zeroizing<[u8; 32]>,
}

pub(crate) fn derive_session_keys(
    state: &snow::HandshakeState,
) -> Result<Option<DerivedSessionKeys>, Box<dyn Error>> {
    if !state.is_handshake_finished() {
        return Ok(None);
    }
    let Some(remote_static) = state.get_remote_static() else {
        return Ok(None);
    };
    let Ok(public_key) = <[u8; 32]>::try_from(remote_static) else {
        return Ok(None);
    };
    let peer_public = x25519_dalek::PublicKey::from(public_key);
    let peer_ip = Ipv4Addr::from(virtual_ipv4_address(&peer_public));
    let handshake_hash = state.get_handshake_hash();
    let hkdf = hkdf::Hkdf::<Sha256>::new(None, handshake_hash);
    let mut material = Zeroizing::new([0u8; 64]);
    hkdf.expand(b"kablo data-plane key v1", &mut *material)
        .map_err(|_| io::Error::other("data key derivation failed"))?;
    let first =
        <[u8; 32]>::try_from(material.get(..32).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing first data key")
        })?)?;
    let second =
        <[u8; 32]>::try_from(material.get(32..64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing second data key")
        })?)?;
    let (inbound_key, outbound_key) = if state.is_initiator() {
        (second, first)
    } else {
        (first, second)
    };
    Ok(Some(DerivedSessionKeys {
        public_key,
        peer_ip,
        inbound_key: Zeroizing::new(inbound_key),
        outbound_key: Zeroizing::new(outbound_key),
    }))
}

impl Runtime {
    pub(crate) fn stage_provisional_session(
        &mut self,
        state: snow::HandshakeState,
        peer_addr: SocketAddr,
        source: PendingSource,
    ) -> Result<(), Box<dyn Error>> {
        let Some(keys) = derive_session_keys(&state)? else {
            self.drops.record(DropReason::Authentication);
            return Ok(());
        };
        if keys.peer_ip == self.local_ip {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        let now = Instant::now();
        self.provisional_sessions
            .retain(|_, entry| now.saturating_duration_since(entry.created) < PENDING_TIMEOUT);
        let replacing = self.provisional_sessions.contains_key(&peer_addr);
        let dht_count = self
            .provisional_sessions
            .values()
            .filter(|entry| entry.source == PendingSource::OutboundDht)
            .count();
        let per_ip_count = self
            .provisional_sessions
            .iter()
            .filter(|(addr, entry)| {
                entry.source == PendingSource::OutboundDht && addr.ip() == peer_addr.ip()
            })
            .count();
        if !replacing
            && (self.provisional_sessions.len() >= MAX_PROVISIONAL_SESSIONS
                || (source == PendingSource::OutboundDht
                    && (dht_count >= MAX_DHT_PENDING || per_ip_count >= MAX_PENDING_PER_IP)))
        {
            self.drops.record(DropReason::Policy);
            return Ok(());
        }
        self.provisional_sessions.insert(
            peer_addr,
            ProvisionalSession {
                peer_addr,
                public_key: keys.public_key,
                peer_ip: keys.peer_ip,
                inbound_key: keys.inbound_key,
                outbound_key: keys.outbound_key,
                source,
                created: now,
            },
        );
        Ok(())
    }

    /// Promotes a provisional initiator session once the responder proves PSK possession
    /// by sending a valid AEAD-authenticated transport/control frame.
    pub(crate) fn try_promote_provisional(
        &mut self,
        address: SocketAddr,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Option<Ipv4Addr>, Box<dyn Error>> {
        let now = Instant::now();
        let expired = self
            .provisional_sessions
            .get(&address)
            .is_some_and(|entry| now.saturating_duration_since(entry.created) >= PENDING_TIMEOUT);
        if expired {
            self.provisional_sessions.remove(&address);
            return Ok(None);
        }
        let Some(provisional) = self.provisional_sessions.get(&address) else {
            return Ok(None);
        };
        let cipher = ChaCha20Poly1305::new_from_slice(provisional.inbound_key.as_ref())
            .map_err(|_| io::Error::other("invalid provisional inbound key"))?;
        let mut probe = ciphertext.to_vec();
        if cipher
            .decrypt_in_place(Nonce::from_slice(nonce), aad, &mut probe)
            .is_err()
        {
            return Ok(None);
        }
        let Some(provisional) = self.provisional_sessions.remove(&address) else {
            return Ok(None);
        };
        let peer_ip = provisional.peer_ip;
        let installed = self.install_session_keys(
            DerivedSessionKeys {
                public_key: provisional.public_key,
                peer_ip: provisional.peer_ip,
                inbound_key: provisional.inbound_key,
                outbound_key: provisional.outbound_key,
            },
            provisional.peer_addr,
        )?;
        Ok(installed.then_some(peer_ip))
    }

    pub(crate) fn prepare_session_slot(
        &mut self,
        peer_ip: Ipv4Addr,
        peer_addr: SocketAddr,
        fingerprint: &str,
        trust_state: TrustState,
    ) -> bool {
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
