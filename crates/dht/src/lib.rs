#![forbid(unsafe_code)]

mod bencode;
mod bep42;
mod filter;
mod krpc;

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

pub const MAX_KRPC_BYTES: usize = 4096;
pub const MAX_DHT_NODES: usize = 1024;

pub fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(_) => address,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub address: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtNode {
    pub id: [u8; 20],
    pub address: SocketAddr,
    pub last_seen: Instant,
    pub verified: bool,
}

impl Candidate {
    pub fn new(address: SocketAddr) -> Option<Self> {
        let address = normalize_socket_addr(address);
        if address.port() == 0 {
            return None;
        }
        Some(Self { address })
    }
}

pub use bencode::{Bencode, BencodeError, BencodeParser};
pub use bep42::is_valid_bep42_node_id;
pub use filter::{
    is_allowed_candidate, is_amplification_port, is_bogon, is_bogon_ipv4, process_candidates,
    CandidateLimiter, TokenBucket,
};
pub use krpc::{
    announce_peer_request, announce_peer_request_with_port, extract_response_nodes,
    extract_response_peers, extract_response_token, find_node_request, get_peers_request,
    parse_compact_ipv4_peers, parse_compact_ipv6_peers, parse_compact_nodes_ipv4,
    parse_compact_nodes_ipv6,
};
