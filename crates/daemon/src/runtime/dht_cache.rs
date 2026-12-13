use kablo_dht::{is_allowed_candidate, is_valid_bep42_node_id, Candidate, DhtNode, MAX_DHT_NODES};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const DHT_NODE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_CACHE_BYTES: u64 = 64 * 1024;
const MAX_DHT_NODES_PER_SUBNET: usize = 8;
const MAX_VERIFIED_DHT_NODES: usize = (MAX_DHT_NODES * 3) / 4;
static CACHE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn dht_node_id(public_key: &[u8; 32]) -> io::Result<[u8; 20]> {
    let digest = Sha256::digest(public_key);
    let prefix = digest
        .get(..20)
        .ok_or_else(|| io::Error::other("invalid DHT node ID digest"))?;
    <[u8; 20]>::try_from(prefix).map_err(|_| io::Error::other("invalid DHT node ID length"))
}

pub fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => match address.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), address.port()),
            None => SocketAddr::V6(address),
        },
        SocketAddr::V4(_) => address,
    }
}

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

pub fn xor_distance(left: &[u8; 20], right: &[u8; 20]) -> [u8; 20] {
    let mut distance = [0u8; 20];
    for ((out, a), b) in distance.iter_mut().zip(left.iter()).zip(right.iter()) {
        *out = *a ^ *b;
    }
    distance
}

pub fn add_dht_node(nodes: &mut Vec<DhtNode>, node: DhtNode) -> bool {
    add_dht_node_for_target(nodes, node, None)
}

pub fn add_dht_node_for_target(
    nodes: &mut Vec<DhtNode>,
    mut node: DhtNode,
    target: Option<&[u8; 20]>,
) -> bool {
    node.address = normalize_socket_addr(node.address);
    if let Some(existing_index) = nodes
        .iter()
        .position(|existing| existing.address == node.address)
    {
        if !node.verified {
            if let Some(existing) = nodes.get_mut(existing_index) {
                if !existing.verified && existing.id == [0u8; 20] && node.id != [0u8; 20] {
                    existing.id = node.id;
                }
            }
            return false;
        }
        let was_verified = nodes
            .get(existing_index)
            .is_some_and(|existing| existing.verified);
        if let Some(existing) = nodes.get_mut(existing_index) {
            if node.id != [0u8; 20] {
                existing.id = node.id;
            }
            existing.last_seen = node.last_seen;
            existing.verified = true;
        }
        if !was_verified {
            enforce_verified_cap(nodes, target);
        }
        return false;
    }
    if !node.address.ip().is_loopback()
        && nodes
            .iter()
            .any(|existing| existing.address.ip() == node.address.ip())
    {
        return false;
    }
    if let Some(subnet) = dht_subnet_key(node.address.ip()) {
        let same_subnet = nodes
            .iter()
            .filter(|existing| dht_subnet_key(existing.address.ip()) == Some(subnet))
            .count();
        if same_subnet >= MAX_DHT_NODES_PER_SUBNET {
            return false;
        }
    }
    let verified_count = nodes.iter().filter(|entry| entry.verified).count();
    if node.verified && verified_count >= MAX_VERIFIED_DHT_NODES {
        let stale_verified = nodes
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.verified && entry.last_seen.elapsed() >= DHT_NODE_TTL)
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(index, _)| index);
        if let Some(index) = stale_verified {
            nodes.remove(index);
        } else if let Some(target_id) = target.filter(|_| node.id != [0u8; 20]) {
            let incoming_rank = dht_node_rank(&node, target_id);
            let worst_verified = nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.verified)
                .max_by_key(|(_, entry)| dht_node_rank(entry, target_id))
                .map(|(index, entry)| (index, dht_node_rank(entry, target_id)));
            match worst_verified {
                Some((worst_index, worst_rank)) if incoming_rank < worst_rank => {
                    nodes.remove(worst_index);
                }
                _ => return false,
            }
        } else {
            return false;
        }
    }
    if nodes.len() >= MAX_DHT_NODES {
        let oldest_stale = nodes
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.last_seen.elapsed() >= DHT_NODE_TTL)
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(index, _)| index);
        if let Some(stale_index) = oldest_stale {
            nodes.remove(stale_index);
        } else if !node.verified {
            let Some(target_id) = target.filter(|_| node.id != [0u8; 20]) else {
                return false;
            };
            let incoming_rank = dht_node_rank(&node, target_id);
            let worst_unverified = nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| !entry.verified)
                .max_by_key(|(_, entry)| dht_node_rank(entry, target_id))
                .map(|(index, entry)| (index, dht_node_rank(entry, target_id)));
            match worst_unverified {
                Some((worst_index, worst_rank)) if incoming_rank < worst_rank => {
                    nodes.remove(worst_index);
                }
                _ => return false,
            }
        } else {
            let unverified_victim = nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| !entry.verified)
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(index, _)| index);
            if let Some(victim) = unverified_victim {
                nodes.remove(victim);
            } else {
                return false;
            }
        }
    }
    node.last_seen = Instant::now();
    nodes.push(node);
    true
}

fn enforce_verified_cap(nodes: &mut Vec<DhtNode>, target: Option<&[u8; 20]>) {
    while nodes.iter().filter(|entry| entry.verified).count() > MAX_VERIFIED_DHT_NODES {
        let victim = if let Some(target_id) = target {
            nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.verified)
                .max_by_key(|(_, entry)| dht_node_rank(entry, target_id))
                .map(|(index, _)| index)
        } else {
            nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.verified)
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(index, _)| index)
        };
        let Some(index) = victim else {
            break;
        };
        nodes.remove(index);
    }
}

fn dht_node_rank(node: &DhtNode, target: &[u8; 20]) -> (u8, u8, [u8; 20]) {
    (
        u8::from(node.id == [0u8; 20]),
        u8::from(!is_valid_bep42_node_id(node.address.ip(), &node.id)),
        xor_distance(&node.id, target),
    )
}

fn dht_subnet_key(ip: IpAddr) -> Option<[u8; 6]> {
    if ip.is_loopback() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some([4, o[0], o[1], o[2], 0, 0])
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => {
                let o = v4.octets();
                Some([4, o[0], o[1], o[2], 0, 0])
            }
            None => {
                let o = v6.octets();
                Some([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        },
    }
}

pub(crate) fn closest_dht_addresses(
    nodes: &[DhtNode],
    target: &[u8; 20],
    limit: usize,
    in_flight: &HashSet<SocketAddr>,
) -> Vec<SocketAddr> {
    let mut verified: Vec<_> = nodes.iter().filter(|node| node.verified).collect();
    let mut unverified: Vec<_> = nodes
        .iter()
        .filter(|node| !node.verified && !in_flight.contains(&node.address))
        .collect();
    verified.sort_unstable_by_key(|node| dht_node_rank(node, target));
    unverified.sort_unstable_by_key(|node| dht_node_rank(node, target));

    let mut used_subnets = HashSet::with_capacity(limit);
    let mut selected = Vec::with_capacity(limit);
    let mut take_diverse = |pool: &[&DhtNode], cap: usize, out: &mut Vec<SocketAddr>| {
        let mut taken = 0usize;
        for node in pool {
            if taken >= cap || out.len() >= limit {
                break;
            }
            if out.contains(&node.address) {
                continue;
            }
            if let Some(subnet) = dht_subnet_key(node.address.ip()) {
                if !used_subnets.insert(subnet) {
                    continue;
                }
            }
            out.push(node.address);
            taken += 1;
        }
    };

    let half = limit / 2;
    take_diverse(&verified, half, &mut selected);
    let unverified_cap = limit.saturating_sub(selected.len()).min(limit - half);
    take_diverse(&unverified, unverified_cap, &mut selected);
    if selected.len() < limit {
        take_diverse(&verified, limit - selected.len(), &mut selected);
    }
    if selected.len() < limit {
        take_diverse(&unverified, limit - selected.len(), &mut selected);
    }
    selected
}

pub fn persist_dht_cache(state_dir: &Path, dht_nodes: &[DhtNode]) -> io::Result<()> {
    let path = state_dir.join("dht_nodes.cache");
    let (temporary, mut file) = create_unique_cache_temp(state_dir)?;
    let write_result = (|| -> io::Result<()> {
        for node in dht_nodes.iter().filter(|node| node.verified) {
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
    if let Err(error) = fs::rename(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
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
