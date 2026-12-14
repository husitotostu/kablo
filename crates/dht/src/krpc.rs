use crate::{Bencode, Candidate, DhtNode, MAX_KRPC_BYTES};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

pub fn parse_compact_ipv4_peers(compact: &[u8]) -> Vec<Candidate> {
    compact
        .chunks_exact(6)
        .filter_map(|chunk| {
            let Ok([a, b, c, d, port_high, port_low]) = <[u8; 6]>::try_from(chunk) else {
                return None;
            };
            let ip = Ipv4Addr::new(a, b, c, d);
            let port = u16::from_be_bytes([port_high, port_low]);
            Candidate::new(SocketAddr::new(IpAddr::V4(ip), port))
        })
        .collect()
}

pub fn parse_compact_ipv6_peers(compact: &[u8]) -> Vec<Candidate> {
    compact
        .chunks_exact(18)
        .filter_map(|chunk| {
            let Ok(bytes) = <[u8; 18]>::try_from(chunk) else {
                return None;
            };
            let Ok(address_bytes) = <[u8; 16]>::try_from(bytes.get(..16)?) else {
                return None;
            };
            let [port_high, port_low] = <[u8; 2]>::try_from(bytes.get(16..18)?).ok()?;
            let ip = Ipv6Addr::from(address_bytes);
            let port = u16::from_be_bytes([port_high, port_low]);
            Candidate::new(SocketAddr::new(IpAddr::V6(ip), port))
        })
        .collect()
}

pub fn extract_response_peers(value: &Bencode) -> Vec<Candidate> {
    let dict = match value {
        Bencode::Dict(dict) => dict,
        _ => return Vec::new(),
    };
    let mut peers = Vec::new();
    if let Some(Bencode::Bytes(compact)) = dict.get(b"peers".as_slice()) {
        peers.extend(parse_compact_ipv4_peers(compact));
    }
    if let Some(Bencode::Bytes(compact)) = dict.get(b"peers6".as_slice()) {
        peers.extend(parse_compact_ipv6_peers(compact));
    }
    if let Some(Bencode::List(entries)) = dict.get(b"peers".as_slice()) {
        for entry in entries {
            let peer = match entry {
                Bencode::Dict(peer) => peer,
                _ => continue,
            };
            let ip = match peer.get(b"ip".as_slice()) {
                Some(Bencode::Bytes(ip)) => ip,
                _ => continue,
            };
            let port = match peer.get(b"port".as_slice()) {
                Some(Bencode::Int(port)) => *port,
                _ => continue,
            };
            let ip_text = match std::str::from_utf8(ip) {
                Ok(text) => text,
                Err(_) => continue,
            };
            let ip = match ip_text.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) => continue,
            };
            if !(0..=u16::MAX as i64).contains(&port) {
                continue;
            }
            if let Some(candidate) = Candidate::new(SocketAddr::new(ip, port as u16)) {
                peers.push(candidate);
            }
        }
    }
    if let Some(Bencode::List(entries)) = dict.get(b"values".as_slice()) {
        peers.extend(entries.iter().filter_map(|entry| match entry {
            Bencode::Bytes(bytes) if bytes.len() == 6 => {
                parse_compact_ipv4_peers(bytes).into_iter().next()
            }
            Bencode::Bytes(bytes) if bytes.len() == 18 => {
                parse_compact_ipv6_peers(bytes).into_iter().next()
            }
            _ => None,
        }));
    }
    if let Some(Bencode::List(entries)) = dict.get(b"values6".as_slice()) {
        peers.extend(entries.iter().filter_map(|entry| match entry {
            Bencode::Bytes(bytes) if bytes.len() == 18 => {
                parse_compact_ipv6_peers(bytes).into_iter().next()
            }
            _ => None,
        }));
    }
    peers
}

pub fn extract_response_nodes(value: &Bencode) -> Vec<DhtNode> {
    let Bencode::Dict(dict) = value else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    if let Some(Bencode::Bytes(compact)) = dict.get(b"nodes".as_slice()) {
        nodes.extend(parse_compact_nodes_ipv4(compact));
    }
    if let Some(Bencode::Bytes(compact)) = dict.get(b"nodes6".as_slice()) {
        nodes.extend(parse_compact_nodes_ipv6(compact));
    }
    nodes
}

pub fn extract_response_token(value: &Bencode) -> Option<Vec<u8>> {
    let Bencode::Dict(dict) = value else {
        return None;
    };
    match dict.get(b"token".as_slice()) {
        Some(Bencode::Bytes(token)) if !token.is_empty() && token.len() <= 64 => {
            Some(token.clone())
        }
        _ => None,
    }
}

pub fn parse_compact_nodes_ipv4(compact: &[u8]) -> Vec<DhtNode> {
    compact
        .chunks_exact(26)
        .filter_map(|chunk| {
            let id = <[u8; 20]>::try_from(chunk.get(..20)?).ok()?;
            let address = <[u8; 4]>::try_from(chunk.get(20..24)?).ok()?;
            let port = <[u8; 2]>::try_from(chunk.get(24..26)?).ok()?;
            Some(DhtNode {
                id,
                address: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(address)),
                    u16::from_be_bytes(port),
                ),
                last_seen: Instant::now(),
                verified: false,
            })
        })
        .filter(|node| node.address.port() != 0)
        .collect()
}

pub fn parse_compact_nodes_ipv6(compact: &[u8]) -> Vec<DhtNode> {
    compact
        .chunks_exact(38)
        .filter_map(|chunk| {
            let id = <[u8; 20]>::try_from(chunk.get(..20)?).ok()?;
            let address = <[u8; 16]>::try_from(chunk.get(20..36)?).ok()?;
            let port = <[u8; 2]>::try_from(chunk.get(36..38)?).ok()?;
            Some(DhtNode {
                id,
                address: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(address)),
                    u16::from_be_bytes(port),
                ),
                last_seen: Instant::now(),
                verified: false,
            })
        })
        .filter(|node| node.address.port() != 0)
        .collect()
}

pub fn get_peers_request(
    transaction_id: &[u8],
    node_id: &[u8; 20],
    info_hash: &[u8; 20],
) -> Option<Vec<u8>> {
    krpc_query(
        transaction_id,
        b"get_peers",
        b"9:info_hash20:",
        node_id,
        info_hash,
    )
}

pub fn find_node_request(
    transaction_id: &[u8],
    node_id: &[u8; 20],
    target: &[u8; 20],
) -> Option<Vec<u8>> {
    krpc_query(
        transaction_id,
        b"find_node",
        b"6:target20:",
        node_id,
        target,
    )
}

fn krpc_query(
    transaction_id: &[u8],
    query: &[u8],
    target_key: &[u8],
    node_id: &[u8; 20],
    target: &[u8; 20],
) -> Option<Vec<u8>> {
    if transaction_id.is_empty() || transaction_id.len() > 8 || query.len() > 32 {
        return None;
    }
    let mut packet = Vec::with_capacity(128);
    packet.extend_from_slice(b"d1:ad2:id20:");
    packet.extend_from_slice(node_id);
    packet.extend_from_slice(target_key);
    packet.extend_from_slice(target);
    packet.extend_from_slice(b"e1:q");
    packet.extend_from_slice(format!("{}:", query.len()).as_bytes());
    packet.extend_from_slice(query);
    packet.extend_from_slice(b"1:t");
    packet.extend_from_slice(format!("{}:", transaction_id.len()).as_bytes());
    packet.extend_from_slice(transaction_id);
    packet.extend_from_slice(b"1:y1:qe");
    (packet.len() <= MAX_KRPC_BYTES).then_some(packet)
}

pub fn announce_peer_request(
    transaction_id: &[u8],
    peer_id: &[u8; 20],
    info_hash: &[u8; 20],
    token: &[u8],
) -> Option<Vec<u8>> {
    announce_peer_request_with_port(transaction_id, peer_id, info_hash, token, 51820)
}

pub fn announce_peer_request_with_port(
    transaction_id: &[u8],
    peer_id: &[u8; 20],
    info_hash: &[u8; 20],
    token: &[u8],
    port: u16,
) -> Option<Vec<u8>> {
    if transaction_id.is_empty() || transaction_id.len() > 8 || token.is_empty() || token.len() > 64
    {
        return None;
    }
    let announce_port = if port == 0 { 51820 } else { port };
    let mut inner = vec![b'd'];
    inner.extend_from_slice(b"2:id");
    inner.extend_from_slice(format!("{}:", peer_id.len()).as_bytes());
    inner.extend_from_slice(peer_id);
    inner.extend_from_slice(b"12:implied_porti1e");
    inner.extend_from_slice(b"9:info_hash");
    inner.extend_from_slice(format!("{}:", info_hash.len()).as_bytes());
    inner.extend_from_slice(info_hash);
    inner.extend_from_slice(format!("4:porti{announce_port}e").as_bytes());
    inner.extend_from_slice(b"5:token");
    inner.extend_from_slice(format!("{}:", token.len()).as_bytes());
    inner.extend_from_slice(token);
    inner.push(b'e');

    let mut result = vec![b'd'];
    for (key, value) in [
        (b"a".as_slice(), inner.as_slice()),
        (b"q".as_slice(), b"announce_peer".as_slice()),
        (b"t".as_slice(), transaction_id),
        (b"y".as_slice(), b"q".as_slice()),
    ] {
        result.extend_from_slice(format!("{}:", key.len()).as_bytes());
        result.extend_from_slice(key);
        if key == b"a" {
            result.extend_from_slice(value);
        } else {
            result.extend_from_slice(format!("{}:", value.len()).as_bytes());
            result.extend_from_slice(value);
        }
    }
    result.push(b'e');
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BencodeParser;
    use std::collections::BTreeMap;

    #[test]
    fn parses_compact_ipv4_candidates() {
        let compact = [8, 8, 8, 8, 0x69, 0x78];
        let candidates = parse_compact_ipv4_peers(&compact);
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates.first().map(|candidate| candidate.address.port()),
            Some(27000)
        );
    }

    #[test]
    fn parses_compact_node_ids_and_builds_mainline_queries(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut compact = vec![7u8; 20];
        compact.extend_from_slice(&[8, 8, 8, 8, 0x1a, 0xe1]);
        let nodes = parse_compact_nodes_ipv4(&compact);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes.first().map(|node| node.id), Some([7u8; 20]));
        assert_eq!(
            nodes.first().map(|node| node.address),
            Some("8.8.8.8:6881".parse()?)
        );

        let request = get_peers_request(b"tx", &[1u8; 20], &[2u8; 20])
            .ok_or("valid get_peers query was rejected")?;
        let parsed = BencodeParser::parse(&request)
            .map_err(|_| std::io::Error::other("generated query is not valid bencode"))?;
        let Bencode::Dict(fields) = parsed else {
            return Err("query is not a dictionary".into());
        };
        assert_eq!(
            fields.get(b"q".as_slice()),
            Some(&Bencode::Bytes(b"get_peers".to_vec()))
        );
        Ok(())
    }

    #[test]
    fn announce_peer_request_contains_implied_port_one() -> Result<(), Box<dyn std::error::Error>> {
        let request = announce_peer_request(b"tx", &[1u8; 20], &[2u8; 20], &[3u8; 8])
            .ok_or("valid announce parameters were rejected")?;
        BencodeParser::parse(&request)
            .map_err(|_| std::io::Error::other("generated announce is not valid bencode"))?;
        let text = String::from_utf8(request)?;
        assert!(text.contains("implied_port"));
        assert!(text.contains("i1e"));
        assert!(text.contains("announce_peer"));
        assert!(text.contains("4:porti51820e"));
        Ok(())
    }

    #[test]
    fn extracts_compact_and_list_get_peers_responses() {
        let mut dict = BTreeMap::new();
        dict.insert(
            b"peers".to_vec(),
            Bencode::Bytes(vec![8, 8, 8, 8, 0x69, 0x78]),
        );
        let value = Bencode::Dict(dict);
        assert_eq!(extract_response_peers(&value).len(), 1);

        let mut peer = BTreeMap::new();
        peer.insert(b"ip".to_vec(), Bencode::Bytes(b"8.8.4.4".to_vec()));
        peer.insert(b"port".to_vec(), Bencode::Int(27015));
        let mut dict = BTreeMap::new();
        dict.insert(b"peers".to_vec(), Bencode::List(vec![Bencode::Dict(peer)]));
        let value = Bencode::Dict(dict);
        assert_eq!(extract_response_peers(&value).len(), 1);

        let mut dict = BTreeMap::new();
        dict.insert(
            b"values".to_vec(),
            Bencode::List(vec![Bencode::Bytes(vec![8, 8, 8, 8, 0x69, 0x78])]),
        );
        let value = Bencode::Dict(dict);
        assert_eq!(extract_response_peers(&value).len(), 1);
    }
}
