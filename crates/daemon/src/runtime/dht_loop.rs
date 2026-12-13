use super::dht_cache::{
    add_dht_node_for_target, closest_dht_addresses, normalize_socket_addr, persist_dht_cache,
    DHT_NODE_TTL,
};
use super::{
    DhtQueryKind, DhtTransaction, PendingSource, Runtime, DHT_DISCOVERY_INTERVAL,
    DHT_FAST_DISCOVERY_INTERVAL, DHT_LOOKUP_INTERVAL, DHT_MAX_CONSECUTIVE_FAILURES,
    DHT_TRANSACTION_TIMEOUT, MAX_DHT_TOKENS, MAX_DHT_TRANSACTIONS,
};
use crate::logging::DropReason;
use kablo_dht::{
    announce_peer_request, extract_response_nodes, extract_response_peers, extract_response_token,
    find_node_request, get_peers_request, is_allowed_candidate, is_amplification_port, is_bogon,
    Bencode, BencodeParser, Candidate, DhtNode, MAX_DHT_NODES, MAX_KRPC_BYTES,
};
use std::collections::HashSet;
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

impl Runtime {
    pub fn handle_dht(&mut self, packet: &[u8], address: SocketAddr) -> Result<(), Box<dyn Error>> {
        if self.room_keys.is_none() {
            return Ok(());
        }
        if packet.len() > MAX_KRPC_BYTES {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        }
        let value = match BencodeParser::parse(packet) {
            Ok(value) => value,
            Err(_) => {
                self.drops.record(DropReason::Malformed);
                return Ok(());
            }
        };
        let Bencode::Dict(dict) = value else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        if !matches!(dict.get(b"y".as_slice()), Some(Bencode::Bytes(kind)) if kind == b"r") {
            if matches!(dict.get(b"y".as_slice()), Some(Bencode::Bytes(kind)) if kind == b"e") {
                tracing::debug!(from = %address, "dht node returned KRPC error");
            }
            return Ok(());
        }
        let Some(Bencode::Bytes(transaction_id)) = dict.get(b"t".as_slice()) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Ok(transaction_id) = <[u8; 8]>::try_from(transaction_id.as_slice()) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let Some(transaction) = self.dht_transactions.get(&transaction_id).copied() else {
            return Ok(());
        };
        if transaction.address != address
            || transaction.started.elapsed() >= DHT_TRANSACTION_TIMEOUT
        {
            return Ok(());
        }
        self.dht_transactions.remove(&transaction_id);
        self.dht_node_failures.remove(&address);
        let Some(Bencode::Dict(response)) = dict.get(b"r".as_slice()) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        let remote_id = match response.get(b"id".as_slice()) {
            Some(Bencode::Bytes(id)) => <[u8; 20]>::try_from(id.as_slice()).ok(),
            _ => None,
        };
        if let Some(id) = remote_id {
            self.remember_dht_node(DhtNode {
                id,
                address,
                last_seen: Instant::now(),
                verified: true,
            });
        }
        if let DhtQueryKind::GetPeers(info_hash) = transaction.kind {
            if let Some(token) = extract_response_token(&Bencode::Dict(response.clone())) {
                let token = Zeroizing::new(token);
                self.announce_to(address, info_hash, &token);
                if self.dht_tokens.len() < MAX_DHT_TOKENS {
                    self.dht_tokens.insert((address, info_hash), token);
                }
            }
            let peers = extract_response_peers(&Bencode::Dict(response.clone()));
            if !peers.is_empty() {
                tracing::info!(
                    candidates = peers.len(),
                    from = %address,
                    "dht get_peers returned peer candidates"
                );
            }
            for mut candidate in peers.into_iter().take(8) {
                candidate.address = normalize_socket_addr(candidate.address);
                if is_bogon(candidate.address.ip())
                    || is_amplification_port(candidate.address.port())
                {
                    self.drops.record(DropReason::Bogon);
                    continue;
                }
                let is_self_reflected = self.own_external_addr == Some(candidate.address)
                    || self.reflected_addrs.contains_key(&candidate.address);
                if is_self_reflected
                    || self.pending.contains_key(&candidate.address)
                    || self.session_addresses.contains_key(&candidate.address)
                {
                    if !is_self_reflected {
                        self.drops.record(DropReason::Policy);
                    }
                    continue;
                }
                if !is_allowed_candidate(candidate, Some(address))
                    || !self.candidate_limiter.allow(candidate, Instant::now())
                {
                    self.drops.record(DropReason::Policy);
                    continue;
                }
                tracing::info!(peer_addr = %candidate.address, "connecting to dht candidate");
                if self
                    .start_initiator_with_source(candidate.address, PendingSource::OutboundDht)
                    .is_err()
                {
                    self.drops.record(DropReason::Policy);
                }
            }
        }
        for mut node in extract_response_nodes(&Bencode::Dict(response.clone()))
            .into_iter()
            .take(64)
        {
            node.address = normalize_socket_addr(node.address);
            let Some(candidate) = Candidate::new(node.address) else {
                self.drops.record(DropReason::Policy);
                continue;
            };
            if is_bogon(candidate.address.ip()) || is_amplification_port(candidate.address.port()) {
                self.drops.record(DropReason::Bogon);
                continue;
            }
            if !is_allowed_candidate(candidate, Some(address))
                || !self.dht_node_limiter.allow(candidate, Instant::now())
            {
                self.drops.record(DropReason::Policy);
                continue;
            }
            self.remember_dht_node(node);
        }
        Ok(())
    }

    pub fn remember_dht_node(&mut self, node: DhtNode) {
        let normalized = normalize_socket_addr(node.address);
        let existing_verified = self
            .dht_nodes
            .iter()
            .find(|existing| existing.address == normalized)
            .map(|existing| existing.verified);
        let target = self.dht_info_hashes().first().copied();
        let inserted = add_dht_node_for_target(&mut self.dht_nodes, node, target.as_ref());
        let promoted = existing_verified == Some(false)
            && self
                .dht_nodes
                .iter()
                .any(|existing| existing.address == normalized && existing.verified);
        if inserted || promoted {
            self.dht_cache_dirty = true;
        } else if existing_verified.is_none() && self.dht_nodes.len() >= MAX_DHT_NODES {
            self.drops.record(DropReason::Policy);
        }
    }

    pub(crate) fn announce_to(&mut self, address: SocketAddr, info_hash: [u8; 20], token: &[u8]) {
        let Some(transaction_id) = self.next_dht_transaction_id() else {
            return;
        };
        let Some(packet) =
            announce_peer_request(&transaction_id, &self.dht_node_id, &info_hash, token)
        else {
            self.drops.record(DropReason::Policy);
            return;
        };
        if self.send_udp(&packet, address).is_ok() {
            tracing::debug!(node = %address, "sent dht announce_peer");
            self.dht_transactions.insert(
                transaction_id,
                DhtTransaction {
                    address,
                    kind: DhtQueryKind::Announce,
                    started: Instant::now(),
                },
            );
        } else {
            self.drops.record(DropReason::Policy);
        }
    }

    pub(crate) fn next_dht_transaction_id(&mut self) -> Option<[u8; 8]> {
        use rand_core::{OsRng, RngCore};

        if self.dht_transactions.len() >= MAX_DHT_TRANSACTIONS {
            return None;
        }
        for _ in 0..16 {
            let mut id = [0u8; 8];
            if OsRng.try_fill_bytes(&mut id).is_err() {
                return None;
            }
            if !self.dht_transactions.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    pub(crate) fn send_find_node(&mut self, address: SocketAddr, target: [u8; 20]) {
        let Some(transaction_id) = self.next_dht_transaction_id() else {
            self.drops.record(DropReason::Policy);
            return;
        };
        let Some(packet) = find_node_request(&transaction_id, &self.dht_node_id, &target) else {
            self.drops.record(DropReason::Policy);
            return;
        };
        if self.send_udp(&packet, address).is_ok() {
            tracing::debug!(node = %address, "sent dht find_node");
            self.dht_transactions.insert(
                transaction_id,
                DhtTransaction {
                    address,
                    kind: DhtQueryKind::FindNode,
                    started: Instant::now(),
                },
            );
        } else {
            self.drops.record(DropReason::Policy);
        }
    }

    pub(crate) fn send_get_peers(&mut self, address: SocketAddr, info_hash: [u8; 20]) {
        let Some(transaction_id) = self.next_dht_transaction_id() else {
            self.drops.record(DropReason::Policy);
            return;
        };
        let Some(packet) = get_peers_request(&transaction_id, &self.dht_node_id, &info_hash) else {
            self.drops.record(DropReason::Policy);
            return;
        };
        if self.send_udp(&packet, address).is_ok() {
            tracing::debug!(node = %address, "sent dht get_peers");
            self.dht_transactions.insert(
                transaction_id,
                DhtTransaction {
                    address,
                    kind: DhtQueryKind::GetPeers(info_hash),
                    started: Instant::now(),
                },
            );
        } else {
            self.drops.record(DropReason::Policy);
        }
    }

    pub fn dht_info_hashes(&self) -> Vec<[u8; 20]> {
        let Some(room_keys) = self.room_keys.as_ref() else {
            return Vec::new();
        };
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs(),
            Err(_) => return Vec::new(),
        };
        let slot = now / 3600;
        let within_hour = now % 3600;
        let mut slots = vec![slot];
        if within_hour < 300 && slot > 0 {
            slots.push(slot - 1);
        } else if within_hour >= 3300 {
            slots.push(slot.saturating_add(1));
        }
        slots
            .into_iter()
            .map(|time_slot| kablo_crypto::hourly_info_hash(&room_keys.discovery_key, time_slot))
            .collect()
    }

    pub fn tick_dht(&mut self) {
        let now = Instant::now();
        let previous_node_count = self.dht_nodes.len();
        self.dht_nodes
            .retain(|node| now.saturating_duration_since(node.last_seen) < DHT_NODE_TTL);
        let timed_out_addrs = self
            .dht_transactions
            .values()
            .filter(|tx| now.saturating_duration_since(tx.started) >= DHT_TRANSACTION_TIMEOUT)
            .map(|tx| tx.address)
            .collect::<Vec<_>>();
        self.dht_transactions.retain(|_, transaction| {
            now.saturating_duration_since(transaction.started) < DHT_TRANSACTION_TIMEOUT
        });
        for address in timed_out_addrs {
            let failures = self.dht_node_failures.entry(address).or_insert(0);
            *failures = failures.saturating_add(1);
            if *failures >= DHT_MAX_CONSECUTIVE_FAILURES {
                self.dht_nodes.retain(|node| node.address != address);
                self.dht_transactions.retain(|_, tx| tx.address != address);
                self.dht_node_failures.remove(&address);
            }
        }
        let known_addrs: HashSet<SocketAddr> =
            self.dht_nodes.iter().map(|node| node.address).collect();
        self.dht_node_failures
            .retain(|address, _| known_addrs.contains(address));
        if self.dht_nodes.len() != previous_node_count {
            self.dht_cache_dirty = true;
        }
        if self.dht_cache_dirty && now >= self.dht_cache_write_at {
            match self.persist_dht_cache() {
                Ok(()) => self.dht_cache_dirty = false,
                Err(_) => self.drops.record(DropReason::Policy),
            }
            self.dht_cache_write_at = now + Duration::from_secs(60);
        }
        if self.room_keys.is_none()
            || self
                .dht_next_lookup
                .is_some_and(|next_lookup| now < next_lookup)
        {
            return;
        }
        let next_interval = if self.sessions.is_empty() {
            if self.dht_fast_ticks > 0 {
                self.dht_fast_ticks -= 1;
                DHT_FAST_DISCOVERY_INTERVAL
            } else {
                DHT_DISCOVERY_INTERVAL
            }
        } else {
            self.dht_fast_ticks = 0;
            DHT_LOOKUP_INTERVAL
        };
        let info_hashes = self.dht_info_hashes();
        if info_hashes.is_empty() {
            self.dht_next_lookup = Some(now + next_interval);
            return;
        }
        let target = info_hashes.first().copied();
        let verified_count = self.dht_nodes.iter().filter(|node| node.verified).count();
        if verified_count < 64 {
            if let Some(target) = target {
                let bootstrap = self.bootstrap_nodes.clone();
                for address in bootstrap {
                    self.send_find_node(address, target);
                }
            }
        }
        let in_flight: HashSet<SocketAddr> = self
            .dht_transactions
            .values()
            .map(|tx| tx.address)
            .collect();
        let mut queried_count = 0usize;
        for info_hash in info_hashes {
            let addresses = closest_dht_addresses(&self.dht_nodes, &info_hash, 16, &in_flight);
            queried_count = queried_count.saturating_add(addresses.len());
            for address in addresses {
                self.send_get_peers(address, info_hash);
            }
        }
        tracing::info!(
            dht_nodes = self.dht_nodes.len(),
            queried = queried_count,
            sessions = self.sessions.len(),
            pending = self.pending.len(),
            next_secs = next_interval.as_secs(),
            "dht lookup tick"
        );
        self.dht_tokens.clear();
        self.dht_next_lookup = Some(now + next_interval);
    }

    pub fn persist_dht_cache(&self) -> io::Result<()> {
        persist_dht_cache(&self.state_dir, &self.dht_nodes)
    }
}
