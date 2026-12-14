use super::fs_ops::{
    atomic_create, ensure_private_directory, open_private_file, PRIVATE_FILE_MODE,
};
use super::{fingerprint_for, StorageError};
use rand_core::{OsRng, RngCore};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub struct IdentityStore {
    state_dir: PathBuf,
    private_key: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
    fingerprint: String,
}

impl IdentityStore {
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let state_dir = state_dir.as_ref().to_path_buf();
        ensure_private_directory(&state_dir)?;
        let key_path = state_dir.join("identity.key");

        match fs::symlink_metadata(&key_path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut generated = Zeroizing::new([0u8; 32]);
                OsRng
                    .try_fill_bytes(&mut *generated)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                match atomic_create(&key_path, generated.as_ref(), PRIVATE_FILE_MODE) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }

        let private_key = read_private_key(&key_path)?;
        let secret = StaticSecret::from(*private_key);
        let public_key = PublicKey::from(&secret).to_bytes();
        let fingerprint = fingerprint_for(&public_key);

        Ok(Self {
            state_dir,
            private_key,
            public_key,
            fingerprint,
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn private_key(&self) -> &[u8; 32] {
        &self.private_key
    }
}

fn read_private_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    let mut file = open_private_file(path, PRIVATE_FILE_MODE)?;
    if file.metadata()?.len() != 32 {
        return Err(StorageError::InvalidData(
            "identity.key must contain exactly 32 bytes",
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut *key)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(StorageError::InvalidData(
            "identity.key must contain exactly 32 bytes",
        ));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::storage::fs_ops::STATE_DIR_MODE;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_DIR_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    fn test_parent() -> io::Result<PathBuf> {
        let sequence = TEST_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("kablo-identity-{}-{sequence}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(path)
    }

    #[test]
    fn creates_private_identity_and_reloads_same_fingerprint(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parent = test_parent()?;
        let state_dir = parent.join("state");
        let first = IdentityStore::open(&state_dir)?;
        let second = IdentityStore::open(&state_dir)?;
        assert_eq!(first.fingerprint(), second.fingerprint());
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&state_dir)?.permissions().mode() & 0o7777,
                STATE_DIR_MODE
            );
            assert_eq!(
                fs::metadata(state_dir.join("identity.key"))?
                    .permissions()
                    .mode()
                    & 0o7777,
                PRIVATE_FILE_MODE
            );
        }
        drop(first);
        drop(second);
        fs::remove_dir_all(&parent)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_existing_state_directory_with_loose_permissions(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parent = test_parent()?;
        let state_dir = parent.join("state");
        fs::create_dir(&state_dir)?;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o750))?;
        assert!(IdentityStore::open(&state_dir).is_err());
        fs::remove_dir_all(&parent)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_state_directory() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let parent = test_parent()?;
        let target = parent.join("target");
        IdentityStore::open(&target)?;
        let link = parent.join("link");
        symlink(&target, &link)?;
        assert!(IdentityStore::open(&link).is_err());
        fs::remove_dir_all(&parent)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_existing_identity_file_with_loose_permissions(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parent = test_parent()?;
        let state_dir = parent.join("state");
        let identity = IdentityStore::open(&state_dir)?;
        drop(identity);
        let key_path = state_dir.join("identity.key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))?;
        assert!(IdentityStore::open(&state_dir).is_err());
        fs::remove_dir_all(&parent)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_identity_file() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let parent = test_parent()?;
        let state_dir = parent.join("state");
        IdentityStore::open(&state_dir)?;
        let key_path = state_dir.join("identity.key");
        let target = state_dir.join("identity.backup");
        fs::rename(&key_path, &target)?;
        symlink(&target, &key_path)?;
        assert!(IdentityStore::open(&state_dir).is_err());
        fs::remove_dir_all(&parent)?;
        Ok(())
    }

    #[test]
    fn concurrent_identity_creation_is_atomic() -> Result<(), Box<dyn std::error::Error>> {
        let parent = test_parent()?;
        let state_dir = parent.join("state");
        let first_dir = state_dir.clone();
        let second_dir = state_dir.clone();
        let first = std::thread::spawn(move || IdentityStore::open(first_dir));
        let second = std::thread::spawn(move || IdentityStore::open(second_dir));
        let first = first.join().map_err(|_| "first identity worker failed")??;
        let second = second
            .join()
            .map_err(|_| "second identity worker failed")??;
        assert_eq!(first.public_key(), second.public_key());
        drop(first);
        drop(second);
        fs::remove_dir_all(&parent)?;
        Ok(())
    }
}
