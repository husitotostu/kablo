use super::StorageError;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(unix)]
pub(crate) const STATE_DIR_MODE: u32 = 0o700;
pub(crate) const PRIVATE_FILE_MODE: u32 = 0o600;
static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
pub(crate) fn ensure_private_directory(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_directory_mode(&metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let created = match fs::DirBuilder::new().mode(STATE_DIR_MODE).create(path) {
                Ok(()) => true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
                Err(error) => return Err(error.into()),
            };
            if created {
                fs::set_permissions(path, fs::Permissions::from_mode(STATE_DIR_MODE))?;
            }
            let metadata = fs::symlink_metadata(path)?;
            validate_directory_mode(&metadata)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
pub(crate) fn ensure_private_directory(path: &Path) -> Result<(), StorageError> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() {
        return Err(StorageError::InvalidData(
            "state directory is not a real directory",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_directory_mode(metadata: &fs::Metadata) -> Result<(), StorageError> {
    if !metadata.file_type().is_dir() {
        return Err(StorageError::InvalidData(
            "state directory is not a real directory",
        ));
    }
    if metadata.permissions().mode() & 0o7777 != STATE_DIR_MODE {
        return Err(StorageError::InvalidData(
            "state directory mode must be 0700",
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_private_file(path: &Path, expected_mode: u32) -> Result<File, StorageError> {
    let mut options = OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(StorageError::InvalidData(
            "private state file is not a regular file",
        ));
    }
    if metadata.permissions().mode() & 0o7777 != expected_mode {
        return Err(StorageError::InvalidData(
            "private state file mode must be 0600",
        ));
    }
    Ok(file)
}

#[cfg(windows)]
pub(crate) fn open_private_file(path: &Path, _expected_mode: u32) -> Result<File, StorageError> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let link_meta = fs::symlink_metadata(path)?;
    if !link_meta.file_type().is_file() {
        return Err(StorageError::InvalidData(
            "private state file is not a regular file",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(StorageError::InvalidData(
            "private state file is not a regular file",
        ));
    }
    Ok(file)
}

fn create_temp_file(path: &Path, mode: u32) -> io::Result<(PathBuf, File)> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state path has no filename"))?
        .to_string_lossy();
    for _ in 0..16 {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(".{name}.tmp.{}.{}", std::process::id(), sequence));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(mode);
        #[cfg(not(unix))]
        let _ = mode;
        match options.open(&temp_path) {
            Ok(file) => {
                #[cfg(unix)]
                if let Err(error) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                    drop(file);
                    return match fs::remove_file(&temp_path) {
                        Ok(()) => Err(error),
                        Err(cleanup_error) => Err(io::Error::other(format!(
                            "could not set private file mode ({error}); cleanup failed ({cleanup_error})"
                        ))),
                    };
                }
                return Ok((temp_path, file));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique temporary state file",
    ))
}

pub(crate) fn atomic_create(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let (temp_path, mut file) = create_temp_file(path, mode)?;
    let write_result = (|| {
        file.write_all(contents)?;
        file.sync_all()
    })();
    drop(file);
    let result = match write_result {
        Ok(()) => fs::hard_link(&temp_path, path),
        Err(error) => Err(error),
    };
    let cleanup = fs::remove_file(&temp_path);
    let combined = combine_results(result, cleanup);
    if combined.is_ok() {
        sync_parent_dir(path);
    }
    combined
}

pub(crate) fn atomic_replace(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let (temp_path, mut file) = create_temp_file(path, mode)?;
    let write_result = (|| {
        file.write_all(contents)?;
        file.sync_all()
    })();
    drop(file);
    let result = match write_result {
        Ok(()) => rename_with_retry(&temp_path, path),
        Err(error) => Err(error),
    };
    let cleanup = match fs::remove_file(&temp_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    let combined = combine_results(result, cleanup);
    if combined.is_ok() {
        sync_parent_dir(path);
    }
    combined
}

fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    for attempt in 0..5u8 {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(error)
                if cfg!(windows)
                    && matches!(error.raw_os_error(), Some(5 | 32 | 33))
                    && attempt < 4 =>
            {
                std::thread::sleep(Duration::from_millis(20 * u64::from(attempt + 1)));
            }
            Err(error) => return Err(error),
        }
    }
    fs::rename(src, dst)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn combine_results(primary: io::Result<()>, cleanup: io::Result<()>) -> io::Result<()> {
    match (primary, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(primary_error), Err(cleanup_error)) => Err(io::Error::other(format!(
            "state update failed ({primary_error}); temporary-file cleanup failed ({cleanup_error})"
        ))),
    }
}
