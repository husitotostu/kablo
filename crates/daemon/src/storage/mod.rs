mod fs_ops;
mod identity;
mod peers;

use sha2::{Digest, Sha256};
use std::fmt;
use std::io;

pub use identity::IdentityStore;
pub use peers::{peers_revision, KnownPeers, PeerRecord, TrustState};

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    InvalidData(&'static str),
    PeerNotFound,
    PeerKeyConflict,
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "{error}"),
            Self::InvalidData(message) => formatter.write_str(message),
            Self::PeerNotFound => formatter.write_str("peer fingerprint not found"),
            Self::PeerKeyConflict => formatter.write_str("peer fingerprint collision"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidData(_) | Self::PeerNotFound | Self::PeerKeyConflict => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn fingerprint_for(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    format!("sha256:{}", encode_hex(digest.as_ref()))
}

pub(crate) fn canonical_fingerprint(selector: &str) -> Option<String> {
    if let Some(hex) = selector.strip_prefix("sha256:") {
        let digest = decode_hex::<32>(hex)?;
        return Some(format!("sha256:{}", encode_hex(&digest)));
    }
    let public_key = decode_hex::<32>(selector)?;
    Some(fingerprint_for(&public_key))
}

pub(crate) fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N.checked_mul(2)? {
        return None;
    }
    let mut output = [0u8; N];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_value(*pair.first()?)?;
        let low = hex_value(*pair.get(1)?)?;
        let byte = output.get_mut(index)?;
        *byte = (high << 4) | low;
    }
    Some(output)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        if let Some(digit) = DIGITS.get(high) {
            encoded.push(char::from(*digit));
        }
        if let Some(digit) = DIGITS.get(low) {
            encoded.push(char::from(*digit));
        }
    }
    encoded
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
