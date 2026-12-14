#![forbid(unsafe_code)]

use argon2::{Algorithm, Argon2, Params, Version};
use blake2::Digest as BlakeDigest;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const ROOM_SALT_DOMAIN: &[u8] = b"kablo-v1-salt";
pub const PSK_INFO: &[u8] = b"kablo-v1-noise-psk";
pub const BEP44_INFO: &[u8] = b"kablo-v1-bep44-enc";
pub const DISCOVERY_INFO: &[u8] = b"kablo-v2-dht-discovery";
pub const ROOM_LOOKUP_INFO: &[u8] = b"kablo-v3-hmac-room-lookup";
pub const MAX_PASSWORD_BYTES: usize = 4096;
pub type AdjacentInfoHashes = ([u8; 20], [u8; 20], [u8; 20]);

#[derive(Debug)]
pub enum RoomKeyError {
    ShortPassword,
    LongPassword,
    Argon2(argon2::Error),
    Hkdf,
}

impl std::fmt::Display for RoomKeyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShortPassword => formatter.write_str("password is shorter than 12 characters"),
            Self::LongPassword => formatter.write_str("password exceeds maximum length"),
            Self::Argon2(error) => write!(formatter, "Argon2 derivation failed: {error}"),
            Self::Hkdf => formatter.write_str("HKDF expansion failed"),
        }
    }
}

impl std::error::Error for RoomKeyError {}

pub struct RoomKeys {
    pub auth_key_psk: Zeroizing<[u8; 32]>,
    pub bep44_key: Zeroizing<[u8; 32]>,
    pub discovery_key: Zeroizing<[u8; 32]>,
}

impl Zeroize for RoomKeys {
    fn zeroize(&mut self) {
        self.auth_key_psk.zeroize();
        self.bep44_key.zeroize();
        self.discovery_key.zeroize();
    }
}

impl Drop for RoomKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub fn room_salt(room_name: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ROOM_SALT_DOMAIN);
    hasher.update(room_name.as_bytes());
    hasher.finalize().into()
}

pub fn derive_room_keys(room_name: &str, password: &str) -> Result<RoomKeys, RoomKeyError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(RoomKeyError::LongPassword);
    }
    if password.chars().count() < 12 {
        return Err(RoomKeyError::ShortPassword);
    }

    let salt = room_salt(room_name);
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(RoomKeyError::Argon2)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut room_secret = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), &salt, room_secret.as_mut())
        .map_err(RoomKeyError::Argon2)?;

    let hkdf = hkdf::Hkdf::<Sha256>::new(None, room_secret.as_ref());
    let mut auth_key_psk = Zeroizing::new([0u8; 32]);
    let mut bep44_key = Zeroizing::new([0u8; 32]);
    let mut discovery_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(PSK_INFO, auth_key_psk.as_mut())
        .map_err(|_| RoomKeyError::Hkdf)?;
    hkdf.expand(BEP44_INFO, bep44_key.as_mut())
        .map_err(|_| RoomKeyError::Hkdf)?;
    hkdf.expand(DISCOVERY_INFO, discovery_key.as_mut())
        .map_err(|_| RoomKeyError::Hkdf)?;

    Ok(RoomKeys {
        auth_key_psk,
        bep44_key,
        discovery_key,
    })
}

pub fn hourly_info_hash(discovery_key: &[u8; 32], time_slot: u64) -> [u8; 20] {
    let mut mac = match <Hmac<Sha256> as Mac>::new_from_slice(discovery_key) {
        Ok(mac) => mac,
        Err(_) => return [0u8; 20],
    };
    mac.update(ROOM_LOOKUP_INFO);
    mac.update(&time_slot.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut result = [0u8; 20];
    for (destination, source) in result.iter_mut().zip(digest.iter()) {
        *destination = *source;
    }
    result
}

pub fn adjacent_info_hashes(discovery_key: &[u8; 32], time_slot: u64) -> AdjacentInfoHashes {
    let previous = time_slot.saturating_sub(1);
    (
        hourly_info_hash(discovery_key, previous),
        hourly_info_hash(discovery_key, time_slot),
        hourly_info_hash(discovery_key, time_slot.saturating_add(1)),
    )
}

pub fn virtual_ipv4_address(static_public_key: &PublicKey) -> [u8; 4] {
    use blake2::Blake2s256;
    let digest = Blake2s256::digest(static_public_key.as_bytes());
    let [first, second, ..] = <[u8; 32]>::from(digest);
    let mut value = u16::from_be_bytes([first, second]);
    if value <= 1 || value == u16::MAX {
        value = 2;
    }
    [10, 99, (value >> 8) as u8, value as u8]
}

pub fn constant_time_equals(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

pub fn glare_winner(local_ephemeral: &[u8; 32], remote_ephemeral: &[u8; 32]) -> bool {
    local_ephemeral >= remote_ephemeral
}

pub struct NoiseKeypair {
    pub secret: StaticSecret,
    pub public: PublicKey,
}

impl NoiseKeypair {
    pub fn generate() -> Self {
        use rand_core::{OsRng, RngCore};
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let secret = StaticSecret::from(seed);
        seed.zeroize();
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
}

fn noise_params() -> Result<snow::params::NoiseParams, snow::Error> {
    static PARAMS: std::sync::OnceLock<snow::params::NoiseParams> = std::sync::OnceLock::new();
    if let Some(params) = PARAMS.get() {
        return Ok(params.clone());
    }
    let parsed: snow::params::NoiseParams = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s".parse()?;
    Ok(PARAMS.get_or_init(|| parsed).clone())
}

pub fn build_noise_initiator(
    psk: &[u8; 32],
    static_private: &[u8],
) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(noise_params()?)
        .local_private_key(static_private)?
        .psk(3, psk)?
        .build_initiator()
}

pub fn build_noise_responder(
    psk: &[u8; 32],
    static_private: &[u8],
) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(noise_params()?)
        .local_private_key(static_private)?
        .psk(3, psk)?
        .build_responder()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_keypair(seed: u8) -> ([u8; 32], PublicKey) {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        let secret = StaticSecret::from(bytes);
        (bytes, PublicKey::from(&secret))
    }

    #[test]
    fn derives_repeatable_room_keys() -> Result<(), Box<dyn std::error::Error>> {
        let first = derive_room_keys("test-room", "a-strong-password-123")?;
        let second = derive_room_keys("test-room", "a-strong-password-123")?;
        assert!(bool::from(
            first
                .auth_key_psk
                .as_ref()
                .ct_eq(second.auth_key_psk.as_ref())
        ));
        Ok(())
    }

    #[test]
    fn rejects_short_and_oversized_passwords() {
        assert!(derive_room_keys("room", "too-short").is_err());
        let huge = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(derive_room_keys("room", &huge).is_err());
    }

    #[test]
    fn keyed_room_lookup_hash_changes_between_slots_and_keys() {
        let key_a = [1u8; 32];
        let key_b = [2u8; 32];
        assert_ne!(hourly_info_hash(&key_a, 10), hourly_info_hash(&key_a, 11));
        assert_ne!(hourly_info_hash(&key_a, 10), hourly_info_hash(&key_b, 10));
    }

    #[test]
    fn virtual_address_stays_in_room_subnet() {
        let (_, public) = fixed_keypair(42);
        let address = virtual_ipv4_address(&public);
        assert_eq!(address[0..2], [10, 99]);
    }

    #[test]
    fn constant_time_comparison_handles_matches_and_mismatches() {
        assert!(constant_time_equals(b"abc", b"abc"));
        assert!(!constant_time_equals(b"abc", b"abd"));
        assert!(!constant_time_equals(b"abc", b"ab"));
    }

    #[test]
    fn derived_keys_are_domain_separated() -> Result<(), Box<dyn std::error::Error>> {
        let keys = derive_room_keys("test-room", "a-strong-password-123")?;
        assert_ne!(keys.auth_key_psk.as_ref(), keys.bep44_key.as_ref());
        assert_ne!(keys.auth_key_psk.as_ref(), keys.discovery_key.as_ref());
        assert_ne!(keys.bep44_key.as_ref(), keys.discovery_key.as_ref());
        Ok(())
    }

    #[test]
    fn adjacent_info_hashes_include_neighbor_slots() {
        let key = [7u8; 32];
        let (previous, current, next) = adjacent_info_hashes(&key, 100);
        assert_eq!(previous, hourly_info_hash(&key, 99));
        assert_eq!(current, hourly_info_hash(&key, 100));
        assert_eq!(next, hourly_info_hash(&key, 101));
    }

    #[test]
    fn reserved_virtual_addresses_are_avoided() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        let address = virtual_ipv4_address(&public);
        assert_ne!(address, [10, 99, 0, 0]);
        assert_ne!(address, [10, 99, 0, 1]);
        assert_ne!(address, [10, 99, 255, 255]);
    }

    #[test]
    fn glare_keeps_larger_ephemeral_as_initiator() {
        let mut local = [1u8; 32];
        let mut remote = [1u8; 32];
        remote[31] = 2;
        assert!(!glare_winner(&local, &remote));
        assert!(glare_winner(&remote, &local));
        local.copy_from_slice(&remote);
        assert!(glare_winner(&local, &remote));
    }

    #[test]
    fn completes_xxpsk3_handshake_in_both_directions() -> Result<(), Box<dyn std::error::Error>> {
        let pattern: snow::params::NoiseParams = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s".parse()?;
        let initiator_keypair = snow::Builder::new(pattern.clone()).generate_keypair()?;
        let responder_keypair = snow::Builder::new(pattern).generate_keypair()?;
        let psk = [9u8; 32];

        let mut initiator = build_noise_initiator(&psk, &initiator_keypair.private)?;
        let mut responder = build_noise_responder(&psk, &responder_keypair.private)?;

        let mut msg1 = [0u8; 128];
        let msg1_len = initiator.write_message(&[0u8; 12], &mut msg1)?;
        assert_eq!(msg1_len, 60);
        let msg1_bytes = msg1.get(..msg1_len).ok_or("msg1 length exceeds buffer")?;
        assert_eq!(responder.read_message(msg1_bytes, &mut [0u8; 128])?, 12);

        let mut msg2 = [0u8; 128];
        let msg2_len = responder.write_message(&[], &mut msg2)?;
        let msg2_bytes = msg2.get(..msg2_len).ok_or("msg2 length exceeds buffer")?;
        assert_eq!(initiator.read_message(msg2_bytes, &mut [0u8; 128])?, 0);

        let mut msg3 = [0u8; 128];
        let msg3_len = initiator.write_message(&[], &mut msg3)?;
        let msg3_bytes = msg3.get(..msg3_len).ok_or("msg3 length exceeds buffer")?;
        assert_eq!(responder.read_message(msg3_bytes, &mut [0u8; 128])?, 0);

        initiator.into_transport_mode()?;
        responder.into_transport_mode()?;
        Ok(())
    }

    #[test]
    fn xxpsk3_rejects_wrong_psk_after_dh_messages() -> Result<(), Box<dyn std::error::Error>> {
        let pattern: snow::params::NoiseParams = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s".parse()?;
        let initiator_keypair = snow::Builder::new(pattern.clone()).generate_keypair()?;
        let responder_keypair = snow::Builder::new(pattern).generate_keypair()?;
        let correct_psk = [4u8; 32];
        let wrong_psk = [5u8; 32];

        let mut initiator = build_noise_initiator(&correct_psk, &initiator_keypair.private)?;
        let mut responder = build_noise_responder(&wrong_psk, &responder_keypair.private)?;
        let mut msg1 = [0u8; 128];
        let msg1_len = initiator.write_message(&[0u8; 12], &mut msg1)?;
        let msg1_bytes = msg1.get(..msg1_len).ok_or("msg1 length exceeds buffer")?;
        let mut payload = [0u8; 128];
        assert!(responder.read_message(msg1_bytes, &mut payload).is_ok());
        let mut msg2 = [0u8; 128];
        let msg2_len = responder.write_message(&[], &mut msg2)?;
        assert!(initiator
            .read_message(
                msg2.get(..msg2_len).ok_or("msg2 length exceeds buffer")?,
                &mut payload
            )
            .is_ok());
        let mut msg3 = [0u8; 128];
        let msg3_len = initiator.write_message(&[], &mut msg3)?;
        assert!(responder
            .read_message(
                msg3.get(..msg3_len).ok_or("msg3 length exceeds buffer")?,
                &mut payload
            )
            .is_err());
        Ok(())
    }
}
