use kablo_dht::{is_valid_bep42_node_id, DhtNode, MAX_DHT_NODES};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub use super::dht_store::{load_dht_cache, persist_dht_cache};

pub const DHT_NODE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_DHT_NODES_PER_SUBNET: usize = 8;
const MAX_VERIFIED_DHT_NODES: usize = (MAX_DHT_NODES * 3) / 4;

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

pub fn xor_distance(left: &[u8; 20], right: &[u8; 20]) -> [u8; 20] {
    let mut distance = [0u8; 20];
    for ((out, a), b) in distance.iter_mut().zip(left.iter()).zip(right.iter()) {
        *out = *a ^ *b;
    }
    distance
}

pub fn add_dht_node(nodes: &mut Vec<DhtNode>, node: DhtNode) -> bool {
    add_dht_node_for_targets(nodes, node, &[])
}

pub fn add_dht_node_for_target(
    nodes: &mut Vec<DhtNode>,
    node: DhtNode,
    target: Option<&[u8; 20]>,
) -> bool {
    match target {
        Some(id) => add_dht_node_for_targets(nodes, node, std::slice::from_ref(id)),
        None => add_dht_node_for_targets(nodes, node, &[]),
    }
}

pub fn add_dht_node_for_targets(
    nodes: &mut Vec<DhtNode>,
    mut node: DhtNode,
    targets: &[[u8; 20]],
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
            enforce_verified_cap(nodes, targets);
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
        } else if !targets.is_empty() && node.id != [0u8; 20] {
            let incoming_rank = dht_node_rank_any(&node, targets);
            let worst_verified = nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.verified)
                .max_by_key(|(_, entry)| dht_node_rank_any(entry, targets))
                .map(|(index, entry)| (index, dht_node_rank_any(entry, targets)));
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
            if targets.is_empty() || node.id == [0u8; 20] {
                return false;
            }
            let incoming_rank = dht_node_rank_any(&node, targets);
            let worst_unverified = nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| !entry.verified)
                .max_by_key(|(_, entry)| dht_node_rank_any(entry, targets))
                .map(|(index, entry)| (index, dht_node_rank_any(entry, targets)));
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

fn enforce_verified_cap(nodes: &mut Vec<DhtNode>, targets: &[[u8; 20]]) {
    while nodes.iter().filter(|entry| entry.verified).count() > MAX_VERIFIED_DHT_NODES {
        let victim = if !targets.is_empty() {
            nodes
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.verified)
                .max_by_key(|(_, entry)| dht_node_rank_any(entry, targets))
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

fn dht_node_rank_any(node: &DhtNode, targets: &[[u8; 20]]) -> (u8, u8, [u8; 20]) {
    let min_dist = targets
        .iter()
        .map(|target| xor_distance(&node.id, target))
        .min()
        .unwrap_or([0xff; 20]);
    (
        u8::from(node.id == [0u8; 20]),
        u8::from(!is_valid_bep42_node_id(node.address.ip(), &node.id)),
        min_dist,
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
    let mut verified: Vec<_> = nodes
        .iter()
        .filter(|node| node.verified && !in_flight.contains(&node.address))
        .collect();
    if verified.is_empty() {
        verified = nodes.iter().filter(|node| node.verified).collect();
    }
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
