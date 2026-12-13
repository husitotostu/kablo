use crate::{validate_ipv4, IpPacket};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const MAX_BROADCAST_PEERS: usize = 4096;
const BROADCAST_PEER_TTL: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Tun,
}

pub fn is_secure_local_broadcast(packet: &[u8], direction: Direction) -> bool {
    if direction != Direction::Tun {
        return false;
    }
    match validate_ipv4(packet) {
        Some((
            IpPacket::V4 {
                source,
                destination,
                protocol: 17,
            },
            ihl,
        )) => {
            if packet.len() < ihl + 8 {
                return false;
            }
            let octets = source.octets();
            let in_virtual_subnet = octets[0] == 10 && octets[1] == 99;
            let target_broadcast = destination == Ipv4Addr::BROADCAST
                || destination == Ipv4Addr::new(10, 99, 255, 255);
            in_virtual_subnet && target_broadcast
        }
        _ => false,
    }
}

pub struct BroadcastLimiter {
    peer: HashMap<Ipv4Addr, (TokenBucket, TokenBucket)>,
}

struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_second: f64,
    last: Instant,
}

impl BroadcastLimiter {
    pub fn new() -> Self {
        Self {
            peer: HashMap::new(),
        }
    }

    pub fn allow(&mut self, peer: Ipv4Addr, packet_bytes: usize, now: Instant) -> bool {
        self.peer.retain(|_, (packet_bucket, _)| {
            now.saturating_duration_since(packet_bucket.last) < BROADCAST_PEER_TTL
        });
        if !self.peer.contains_key(&peer) && self.peer.len() >= MAX_BROADCAST_PEERS {
            return false;
        }
        let (packet_bucket, byte_bucket) = self.peer.entry(peer).or_insert_with(|| {
            (
                TokenBucket {
                    capacity: 64.0,
                    tokens: 64.0,
                    refill_per_second: 64.0,
                    last: now,
                },
                TokenBucket {
                    capacity: 65536.0,
                    tokens: 65536.0,
                    refill_per_second: 65536.0,
                    last: now,
                },
            )
        });
        packet_bucket.allow(now) && byte_bucket.allow_bytes(packet_bytes as f64, now)
    }
}

impl Default for BroadcastLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenBucket {
    fn allow(&mut self, now: Instant) -> bool {
        self.allow_bytes(1.0, now)
    }

    fn allow_bytes(&mut self, bytes: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_second).min(self.capacity);
        self.last = now;
        if self.tokens >= bytes {
            self.tokens -= bytes;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug)]
pub struct IncomingPortFilter {
    allowed_tcp: Vec<u16>,
    allowed_udp: Vec<u16>,
    allow_sensitive: bool,
}

impl IncomingPortFilter {
    pub fn new(allowed_tcp: Vec<u16>, allowed_udp: Vec<u16>) -> Self {
        Self::new_with_sensitive(allowed_tcp, allowed_udp, false)
    }

    pub fn new_with_sensitive(
        mut allowed_tcp: Vec<u16>,
        allowed_udp: Vec<u16>,
        allow_sensitive: bool,
    ) -> Self {
        if !allow_sensitive {
            allowed_tcp.retain(|port| !matches!(*port, 22 | 445 | 3389));
        }
        Self {
            allowed_tcp,
            allowed_udp,
            allow_sensitive,
        }
    }

    pub fn allow_tcp(&self, port: u16) -> bool {
        (self.allow_sensitive || !matches!(port, 22 | 445 | 3389))
            && self.allowed_tcp.contains(&port)
    }

    pub fn allow_udp(&self, port: u16) -> bool {
        (self.allow_sensitive || !matches!(port, 22 | 445 | 3389))
            && self.allowed_udp.contains(&port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::ipv4_packet;

    #[test]
    fn broadcast_limiter_expires_inactive_peer_state() {
        let mut limiter = BroadcastLimiter::new();
        let initial = Instant::now();
        for index in 0..MAX_BROADCAST_PEERS {
            assert!(limiter.allow(Ipv4Addr::from(index as u32), 1, initial));
        }

        let later = initial + std::time::Duration::from_secs(601);
        assert!(limiter.allow(Ipv4Addr::new(10, 99, 1, 2), 1, later));
        assert_eq!(limiter.peer.len(), 1);
    }

    #[test]
    fn broadcast_requires_local_tun_source_and_targets() -> Result<(), Box<dyn std::error::Error>> {
        let mut packet = ipv4_packet([10, 99, 1, 2], [10, 99, 255, 255], 17).to_vec();
        packet.resize(28, 0);
        packet
            .get_mut(2..4)
            .ok_or("missing total length field")?
            .copy_from_slice(&28u16.to_be_bytes());
        assert!(is_secure_local_broadcast(&packet, Direction::Tun));
        assert!(!is_secure_local_broadcast(&packet, Direction::Inbound));
        packet
            .get_mut(16..20)
            .ok_or("missing destination address")?
            .copy_from_slice(&[8, 8, 8, 8]);
        assert!(!is_secure_local_broadcast(&packet, Direction::Tun));
        Ok(())
    }

    #[test]
    fn inbound_filter_defaults_sensitive_ports_off() {
        let filter = IncomingPortFilter::new(vec![22, 27015, 445, 3389], vec![]);
        assert!(!filter.allow_tcp(22));
        assert!(!filter.allow_tcp(445));
        assert!(!filter.allow_tcp(3389));
        assert!(filter.allow_tcp(27015));
        assert!(!filter.allow_udp(53));
    }
}
