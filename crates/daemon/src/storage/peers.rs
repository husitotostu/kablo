use super::fs_ops::{
    atomic_create, atomic_replace, ensure_private_directory, open_private_file, PRIVATE_FILE_MODE,
};
use super::{canonical_fingerprint, decode_hex, encode_hex, fingerprint_for, StorageError};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_PEERS: usize = 4096;
const MAX_UNTRUSTED_PEERS: usize = 64;
const MAX_PEER_FILE_BYTES: u64 = 1024 * 1024;

static PEERS_REVISION: AtomicU64 = AtomicU64::new(1);

pub fn peers_revision() -> u64 {
    PEERS_REVISION.load(Ordering::Acquire)
}

fn bump_peers_revision() {
    PEERS_REVISION.fetch_add(1, Ordering::Release);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustState {
    Untrusted,
    Trusted,
    Revoked,
}

impl TrustState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Trusted => "trusted",
            Self::Revoked => "revoked",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "untrusted" => Some(Self::Untrusted),
            "trusted" => Some(Self::Trusted),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    pub fingerprint: String,
    pub public_key: [u8; 32],
    pub state: TrustState,
}

pub struct KnownPeers {
    path: PathBuf,
    records: BTreeMap<String, PeerRecord>,
}

impl KnownPeers {
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let state_dir = state_dir.as_ref();
        ensure_private_directory(state_dir)?;
        let path = state_dir.join("known_peers");
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match atomic_create(&path, b"", PRIVATE_FILE_MODE) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }

        let file = open_private_file(&path, PRIVATE_FILE_MODE)?;
        let length = file.metadata()?.len();
        if length > MAX_PEER_FILE_BYTES {
            return Err(StorageError::InvalidData(
                "known_peers file exceeds size limit",
            ));
        }
        let mut contents = String::new();
        file.take(MAX_PEER_FILE_BYTES + 1)
            .read_to_string(&mut contents)?;
        if contents.len() as u64 > MAX_PEER_FILE_BYTES {
            return Err(StorageError::InvalidData(
                "known_peers file exceeds size limit",
            ));
        }
        let records = parse_peer_records(&contents)?;

        Ok(Self { path, records })
    }

    pub fn list(&self) -> Vec<PeerRecord> {
        self.records.values().cloned().collect()
    }

    pub fn trust_state(&self, selector: &str) -> Option<TrustState> {
        let fingerprint = canonical_fingerprint(selector)?;
        self.records.get(&fingerprint).map(|record| record.state)
    }

    pub fn has_trusted_ip_collision(
        &self,
        virtual_ip: std::net::Ipv4Addr,
        exclude_fingerprint: &str,
    ) -> bool {
        self.records.values().any(|record| {
            record.state == TrustState::Trusted
                && record.fingerprint != exclude_fingerprint
                && std::net::Ipv4Addr::from(kablo_crypto::virtual_ipv4_address(
                    &x25519_dalek::PublicKey::from(record.public_key),
                )) == virtual_ip
        })
    }

    pub fn remember(&mut self, public_key: [u8; 32]) -> Result<PeerRecord, StorageError> {
        let fingerprint = fingerprint_for(&public_key);
        if let Some(record) = self.records.get(&fingerprint) {
            if record.public_key != public_key {
                return Err(StorageError::PeerKeyConflict);
            }
            return Ok(record.clone());
        }
        let untrusted_count = self
            .records
            .values()
            .filter(|r| r.state == TrustState::Untrusted)
            .count();
        let evicted = if untrusted_count >= MAX_UNTRUSTED_PEERS || self.records.len() >= MAX_PEERS {
            let victim_fp = self
                .records
                .iter()
                .find(|(_, r)| r.state == TrustState::Untrusted)
                .map(|(k, _)| k.clone());
            match victim_fp {
                Some(fp) => self.records.remove(&fp),
                None => return Err(StorageError::InvalidData("known_peers capacity reached")),
            }
        } else {
            None
        };

        let record = PeerRecord {
            fingerprint: fingerprint.clone(),
            public_key,
            state: TrustState::Untrusted,
        };
        self.records.insert(fingerprint.clone(), record.clone());
        if let Err(error) = self.persist() {
            self.records.remove(&fingerprint);
            if let Some(prev) = evicted {
                self.records.insert(prev.fingerprint.clone(), prev);
            }
            return Err(error);
        }
        bump_peers_revision();
        Ok(record)
    }

    pub fn trust(&mut self, selector: &str) -> Result<PeerRecord, StorageError> {
        let fingerprint = canonical_fingerprint(selector).ok_or(StorageError::PeerNotFound)?;
        let record = self
            .records
            .get(&fingerprint)
            .ok_or(StorageError::PeerNotFound)?;
        let virtual_ip = std::net::Ipv4Addr::from(kablo_crypto::virtual_ipv4_address(
            &x25519_dalek::PublicKey::from(record.public_key),
        ));
        if self.has_trusted_ip_collision(virtual_ip, &fingerprint) {
            return Err(StorageError::PeerKeyConflict);
        }
        self.set_state(selector, TrustState::Trusted)
    }

    pub fn revoke(&mut self, selector: &str) -> Result<PeerRecord, StorageError> {
        self.set_state(selector, TrustState::Revoked)
    }

    pub fn forget(&mut self, selector: &str) -> Result<PeerRecord, StorageError> {
        let fingerprint = canonical_fingerprint(selector).ok_or(StorageError::PeerNotFound)?;
        let removed = self
            .records
            .remove(&fingerprint)
            .ok_or(StorageError::PeerNotFound)?;
        if let Err(error) = self.persist() {
            self.records.insert(fingerprint, removed);
            return Err(error);
        }
        bump_peers_revision();
        Ok(removed)
    }

    fn set_state(&mut self, selector: &str, state: TrustState) -> Result<PeerRecord, StorageError> {
        let fingerprint = canonical_fingerprint(selector).ok_or(StorageError::PeerNotFound)?;
        let record = self
            .records
            .get_mut(&fingerprint)
            .ok_or(StorageError::PeerNotFound)?;
        let previous = record.state;
        record.state = state;
        let updated = record.clone();
        if let Err(error) = self.persist() {
            if let Some(record) = self.records.get_mut(&fingerprint) {
                record.state = previous;
            }
            return Err(error);
        }
        bump_peers_revision();
        Ok(updated)
    }

    fn persist(&self) -> Result<(), StorageError> {
        let mut contents = String::new();
        for record in self.records.values() {
            contents.push_str(&record.fingerprint);
            contents.push('\t');
            contents.push_str(&encode_hex(&record.public_key));
            contents.push('\t');
            contents.push_str(record.state.as_str());
            contents.push('\n');
        }
        atomic_replace(&self.path, contents.as_bytes(), PRIVATE_FILE_MODE)?;
        Ok(())
    }
}

fn parse_peer_records(contents: &str) -> Result<BTreeMap<String, PeerRecord>, StorageError> {
    let mut records = BTreeMap::new();
    for line in contents.lines() {
        let mut fields = line.split('\t');
        let fingerprint = fields
            .next()
            .ok_or(StorageError::InvalidData("malformed known_peers record"))?;
        let key_text = fields
            .next()
            .ok_or(StorageError::InvalidData("malformed known_peers record"))?;
        let state_text = fields
            .next()
            .ok_or(StorageError::InvalidData("malformed known_peers record"))?;
        if fields.next().is_some() {
            return Err(StorageError::InvalidData("malformed known_peers record"));
        }
        let public_key = decode_hex::<32>(key_text).ok_or(StorageError::InvalidData(
            "malformed known_peers public key",
        ))?;
        let state = TrustState::parse(state_text).ok_or(StorageError::InvalidData(
            "malformed known_peers trust state",
        ))?;
        if fingerprint_for(&public_key) != fingerprint {
            return Err(StorageError::InvalidData(
                "known_peers fingerprint does not match public key",
            ));
        }
        if records.len() >= MAX_PEERS || records.contains_key(fingerprint) {
            return Err(StorageError::InvalidData(
                "known_peers contains duplicate or excess peers",
            ));
        }
        records.insert(
            fingerprint.to_string(),
            PeerRecord {
                fingerprint: fingerprint.to_string(),
                public_key,
                state,
            },
        );
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::IdentityStore;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use x25519_dalek::{PublicKey, StaticSecret};

    static TEST_DIR_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    fn test_parent() -> io::Result<PathBuf> {
        let sequence = TEST_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("kablo-peers-{}-{sequence}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(path)
    }

    #[test]
    fn stores_trust_and_revocation_across_restarts() -> Result<(), Box<dyn std::error::Error>> {
        let parent = test_parent()?;
        let state_dir = parent.join("state");
        let identity = IdentityStore::open(&state_dir)?;
        let peer_key = PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes();
        let mut peers = KnownPeers::open(&state_dir)?;
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(state_dir.join("known_peers"))?
                .permissions()
                .mode()
                & 0o7777,
            PRIVATE_FILE_MODE
        );
        let record = peers.remember(peer_key)?;
        assert_eq!(record.state, TrustState::Untrusted);
        assert_eq!(peers.trust(&record.fingerprint)?.state, TrustState::Trusted);
        drop(peers);
        let mut peers = KnownPeers::open(&state_dir)?;
        assert_eq!(
            peers.list().first().map(|peer| peer.state),
            Some(TrustState::Trusted)
        );
        assert_eq!(
            peers.revoke(&record.fingerprint)?.state,
            TrustState::Revoked
        );
        drop(peers);
        let peers = KnownPeers::open(&state_dir)?;
        assert_eq!(
            peers.list().first().map(|peer| peer.state),
            Some(TrustState::Revoked)
        );
        let mut peers = peers;
        assert_eq!(
            peers.forget(&record.fingerprint)?.fingerprint,
            record.fingerprint
        );
        assert!(peers.list().is_empty());
        assert!(matches!(
            peers.forget(&record.fingerprint),
            Err(StorageError::PeerNotFound)
        ));
        drop(peers);
        let peers = KnownPeers::open(&state_dir)?;
        assert!(peers.list().is_empty());
        assert!(!identity.fingerprint().is_empty());
        fs::remove_dir_all(&parent)?;
        Ok(())
    }

    #[test]
    fn rejects_corrupted_peer_records() -> Result<(), Box<dyn std::error::Error>> {
        let parent = test_parent()?;
        let state_dir = parent.join("state");
        IdentityStore::open(&state_dir)?;
        KnownPeers::open(&state_dir)?;
        fs::write(state_dir.join("known_peers"), "not-a-valid-record\n")?;
        assert!(KnownPeers::open(&state_dir).is_err());
        fs::remove_dir_all(&parent)?;
        Ok(())
    }
}
