use super::{
    PendingSource, ProvisionalSession, Runtime, MAX_DHT_PENDING, MAX_PENDING_PER_IP,
    MAX_PROVISIONAL_SESSIONS,
};
use crate::logging::DropReason;
use crate::storage::TrustState;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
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
    psk: &[u8; 32],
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
    // Under Noise_XXpsk3, the final handshake hash incorporates DH (ee/es/se) + trailing PSK;
    // binding `psk` as HKDF salt adds defense-in-depth and `handshake_hash` is never logged or exposed.
    let handshake_hash = state.get_handshake_hash();
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(psk.as_slice()), handshake_hash);
    let mut material = Zeroizing::new([0u8; 64]);
    hkdf.expand(b"kablo data-plane key v1", &mut *material)
        .map_err(|_| io::Error::other("data key derivation failed"))?;
    let mut first = Zeroizing::new([0u8; 32]);
    let mut second = Zeroizing::new([0u8; 32]);
    first.copy_from_slice(
        material
            .get(..32)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing first data key"))?,
    );
    second.copy_from_slice(
        material
            .get(32..64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing second data key"))?,
    );
    let (inbound_key, outbound_key) = if state.is_initiator() {
        (second, first)
    } else {
        (first, second)
    };
    Ok(Some(DerivedSessionKeys {
        public_key,
        peer_ip,
        inbound_key,
        outbound_key,
    }))
}

pub(crate) struct TransportFrame<'a> {
    pub(crate) address: SocketAddr,
    pub(crate) sequence: u64,
    pub(crate) nonce: &'a [u8; 12],
    pub(crate) aad: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
    pub(crate) ct_body: &'a [u8],
    pub(crate) tag: &'a Tag,
    pub(crate) now: Instant,
}

pub(crate) type ResolvedPeer = (Ipv4Addr, Option<TrustState>);

impl Runtime {
    pub(crate) fn stage_provisional_session(
        &mut self,
        state: snow::HandshakeState,
        peer_addr: SocketAddr,
        source: PendingSource,
    ) -> Result<(), Box<dyn Error>> {
        let Some(psk) = self.room_keys.as_ref().map(|keys| &keys.auth_key_psk) else {
            self.drops.record(DropReason::Policy);
            return Ok(());
        };
        let Some(keys) = derive_session_keys(&state, psk)? else {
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
        let mut probe = Zeroizing::new(ciphertext.to_vec());
        if cipher
            .decrypt_in_place(Nonce::from_slice(nonce), aad, &mut *probe)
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

    /// Attempts to authenticate a packet from an unrecognized endpoint against existing sessions
    /// (NAT rebinding / endpoint roaming). Checks replay before updating `session.peer_addr`.
    pub(crate) fn try_roam_session(
        &mut self,
        frame: &TransportFrame<'_>,
        plaintext: &mut [u8],
    ) -> Option<Ipv4Addr> {
        let roam_ok = self
            .aux
            .roam_limiter
            .get_or_insert_with(|| kablo_dht::CandidateLimiter::with_limits(8, 8, 2, 2))
            .allow(
                kablo_dht::Candidate {
                    address: frame.address,
                },
                frame.now,
            );
        if !roam_ok {
            return None;
        }
        let mut matched_ip = None;
        for (&peer_ip, session) in &self.sessions {
            if session.trust_state != Some(TrustState::Trusted) {
                continue;
            }
            plaintext.copy_from_slice(frame.ct_body);
            if session
                .inbound_cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(frame.nonce),
                    frame.aad,
                    plaintext,
                    frame.tag,
                )
                .is_ok()
            {
                matched_ip = Some(peer_ip);
                break;
            }
        }
        let peer_ip = matched_ip?;
        if self.is_peer_revoked(peer_ip) {
            return None;
        }
        let old_addr = {
            let session = self.sessions.get_mut(&peer_ip)?;
            if !session.replay.accept(frame.sequence) {
                return None;
            }
            let old = session.peer_addr;
            session.peer_addr = frame.address;
            session.rekey_confirm_pending = false;
            old
        };
        if self.session_addresses.get(&old_addr) == Some(&peer_ip) {
            self.session_addresses.remove(&old_addr);
        }
        self.session_addresses.insert(frame.address, peer_ip);
        tracing::info!(peer_ip = %peer_ip, old_addr = %old_addr, new_addr = %frame.address, "peer endpoint roamed");
        Some(peer_ip)
    }

    pub(crate) fn decrypt_for_session(
        &mut self,
        peer_ip: Ipv4Addr,
        frame: &TransportFrame<'_>,
        plaintext: &mut [u8],
    ) -> Result<bool, DropReason> {
        let Some(session) = self.sessions.get_mut(&peer_ip) else {
            return Ok(false);
        };
        plaintext.copy_from_slice(frame.ct_body);
        if session
            .inbound_cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(frame.nonce),
                frame.aad,
                plaintext,
                frame.tag,
            )
            .is_ok()
        {
            if !session.replay.accept(frame.sequence) {
                return Err(DropReason::Replay);
            }
            session.rekey_confirm_pending = false;
            return Ok(true);
        }
        let mut clear_previous = false;
        if let Some((prev_cipher, prev_replay, prev_expires)) = session.previous_inbound.as_mut() {
            if frame.now >= *prev_expires {
                clear_previous = true;
            } else {
                plaintext.copy_from_slice(frame.ct_body);
                if prev_cipher
                    .decrypt_in_place_detached(
                        Nonce::from_slice(frame.nonce),
                        frame.aad,
                        plaintext,
                        frame.tag,
                    )
                    .is_ok()
                {
                    return if prev_replay.accept(frame.sequence) {
                        Ok(true)
                    } else {
                        Err(DropReason::Replay)
                    };
                }
            }
        }
        if clear_previous {
            session.previous_inbound = None;
        }
        Ok(false)
    }

    fn check_active_trust(
        &mut self,
        peer_ip: Ipv4Addr,
    ) -> Result<Option<Option<TrustState>>, Box<dyn Error>> {
        let trust = self.sync_session_trust(peer_ip)?;
        if matches!(trust, None | Some(TrustState::Revoked)) {
            self.remove_session(peer_ip);
            self.drops.record(DropReason::Policy);
            return Ok(None);
        }
        Ok(Some(trust))
    }

    pub(crate) fn resolve_and_decrypt_transport(
        &mut self,
        frame: &TransportFrame<'_>,
        plaintext: &mut [u8],
    ) -> Result<Option<ResolvedPeer>, Box<dyn Error>> {
        if let Some(known_ip) = self.session_addresses.get(&frame.address).copied() {
            let Some(trust) = self.check_active_trust(known_ip)? else {
                return Ok(None);
            };
            match self.decrypt_for_session(known_ip, frame, plaintext) {
                Ok(true) => return Ok(Some((known_ip, trust))),
                Err(reason) => {
                    self.drops.record(reason);
                    return Ok(None);
                }
                Ok(false) => {}
            }
        }
        if let Some(promoted_ip) =
            self.try_promote_provisional(frame.address, frame.nonce, frame.aad, frame.ciphertext)?
        {
            let Some(trust) = self.check_active_trust(promoted_ip)? else {
                return Ok(None);
            };
            return match self.decrypt_for_session(promoted_ip, frame, plaintext) {
                Ok(true) => Ok(Some((promoted_ip, trust))),
                Err(reason) => {
                    self.drops.record(reason);
                    Ok(None)
                }
                Ok(false) => {
                    self.drops.record(DropReason::Authentication);
                    Ok(None)
                }
            };
        }
        if !self.session_addresses.contains_key(&frame.address) {
            if let Some(roamed_ip) = self.try_roam_session(frame, plaintext) {
                return Ok(self.check_active_trust(roamed_ip)?.map(|t| (roamed_ip, t)));
            }
        }
        self.drops.record(DropReason::Authentication);
        Ok(None)
    }
}
