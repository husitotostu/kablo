use super::dht_cache::{add_dht_node, normalize_socket_addr};
use kablo_dht::{is_allowed_candidate, Candidate, DhtNode, MAX_DHT_NODES};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_CACHE_BYTES: u64 = 64 * 1024;
static CACHE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn load_dht_cache(state_dir: &Path) -> io::Result<Vec<DhtNode>> {
    let path = state_dir.join("dht_nodes.cache");
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let link_meta = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        if !link_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DHT node cache is not a regular file",
            ));
        }
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    #[cfg(unix)]
    let mode_ok = metadata.permissions().mode() & 0o7777 == 0o600;
    #[cfg(not(unix))]
    let mode_ok = true;
    if !metadata.is_file() || !mode_ok || metadata.len() > MAX_CACHE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DHT node cache is not a private bounded regular file",
        ));
    }
    let mut content = String::new();
    file.take(MAX_CACHE_BYTES + 1)
        .read_to_string(&mut content)?;
    if content.len() as u64 > MAX_CACHE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DHT node cache exceeds maximum size",
        ));
    }
    let mut nodes = Vec::new();
    for line in content.lines().take(MAX_DHT_NODES / 2) {
        let Ok(address) = line.parse::<SocketAddr>() else {
            continue;
        };
        let address = normalize_socket_addr(address);
        let Some(candidate) = Candidate::new(address) else {
            continue;
        };
        if is_allowed_candidate(candidate, None) {
            add_dht_node(
                &mut nodes,
                DhtNode {
                    id: [0u8; 20],
                    address,
                    last_seen: Instant::now(),
                    verified: false,
                },
            );
        }
    }
    Ok(nodes)
}

pub fn persist_dht_cache(state_dir: &Path, dht_nodes: &[DhtNode]) -> io::Result<()> {
    let path = state_dir.join("dht_nodes.cache");
    let (temporary, mut file) = create_unique_cache_temp(state_dir)?;
    let mut verified: Vec<&DhtNode> = dht_nodes.iter().filter(|node| node.verified).collect();
    verified.sort_unstable_by_key(|a| std::cmp::Reverse(a.last_seen));
    let write_result = (|| -> io::Result<()> {
        for node in verified.into_iter().take(MAX_DHT_NODES / 2) {
            writeln!(file, "{}", node.address)?;
        }
        file.sync_all()?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if let Err(error) = rename_with_retry(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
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

fn create_unique_cache_temp(state_dir: &Path) -> io::Result<(std::path::PathBuf, fs::File)> {
    for _ in 0..16 {
        let seq = CACHE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary =
            state_dir.join(format!(".dht_nodes.cache.tmp.{}.{seq}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        match options.open(&temporary) {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique DHT cache temp file",
    ))
}
