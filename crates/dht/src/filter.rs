use crate::{normalize_socket_addr, Candidate};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

const MAX_SUBNET_BUCKETS: usize = 4096;
const SUBNET_BUCKET_TTL: std::time::Duration = std::time::Duration::from_secs(2);

pub fn is_bogon_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    matches!(
        (octets[0], octets[1], octets[2]),
        (0, _, _)
            | (10, _, _)
            | (127, _, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0)
            | (192, 0, 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    ) || (octets[0] == 100 && matches!(octets[1], 64..=127))
}

fn is_bogon_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_bogon_ipv4(ipv4);
    }
    let seg = ip.segments();
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    let is_nat64 = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && ((seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) || seg[2] == 0x0001);
    // IPv4-translated (::ffff:0:0:0/96)
    let is_v4_translated =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0;
    // Discard-only (100::/64) and deprecated site-local (fec0::/10)
    let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
    ip.is_unspecified()
        || ip.is_loopback()
        || is_nat64
        || is_v4_translated
        || is_discard
        || is_site_local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xff00) == 0xff00
}

pub fn is_bogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_bogon_ipv4(ip),
        IpAddr::V6(ip) => is_bogon_ipv6(ip),
    }
}

pub fn is_amplification_port(port: u16) -> bool {
    matches!(
        port,
        17 | 19 | 53 | 111 | 123 | 137 | 161 | 389 | 500 | 520 | 1434 | 1900 | 5353 | 5683 | 11211
    )
}

pub fn is_allowed_candidate(candidate: Candidate, own_address: Option<SocketAddr>) -> bool {
    let address = normalize_socket_addr(candidate.address);
    if is_bogon(address.ip()) || is_amplification_port(address.port()) {
        return false;
    }
    own_address
        .map(normalize_socket_addr)
        .map(|own| address != own)
        .unwrap_or(true)
}

#[derive(Clone, Debug)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_second: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u32, refill_per_second: u32) -> Self {
        Self {
            capacity: capacity as f64,
            tokens: capacity as f64,
            refill_per_second: refill_per_second as f64,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_second).min(self.capacity);
        self.last_refill = now;
    }

    pub fn has_token(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= 1.0
    }

    pub fn try_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn ipv4_subnet(ip: Ipv4Addr) -> [u8; 3] {
    let octets = ip.octets();
    [octets[0], octets[1], octets[2]]
}

fn ipv6_subnet(ip: Ipv6Addr) -> [u8; 6] {
    let bytes = ip.octets();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}

pub struct CandidateLimiter {
    global: TokenBucket,
    subnet_capacity: u32,
    subnet_refill: u32,
    ipv4: HashMap<[u8; 3], TokenBucket>,
    ipv6: HashMap<[u8; 6], TokenBucket>,
}

impl CandidateLimiter {
    pub fn with_limits(
        global_capacity: u32,
        global_refill: u32,
        subnet_capacity: u32,
        subnet_refill: u32,
    ) -> Self {
        Self {
            global: TokenBucket::new(global_capacity, global_refill),
            subnet_capacity,
            subnet_refill,
            ipv4: HashMap::new(),
            ipv6: HashMap::new(),
        }
    }

    pub fn new() -> Self {
        Self::with_limits(32, 32, 8, 8)
    }

    pub fn new_dht_nodes() -> Self {
        Self::with_limits(128, 64, 8, 8)
    }

    pub fn allow(&mut self, candidate: Candidate, now: Instant) -> bool {
        self.ipv4.retain(|_, bucket| {
            now.saturating_duration_since(bucket.last_refill) < SUBNET_BUCKET_TTL
        });
        self.ipv6.retain(|_, bucket| {
            now.saturating_duration_since(bucket.last_refill) < SUBNET_BUCKET_TTL
        });
        if !self.global.has_token(now) {
            return false;
        }
        let normalized = normalize_socket_addr(candidate.address);
        let subnet_allowed = match normalized.ip() {
            IpAddr::V4(ip) => {
                let subnet = ipv4_subnet(ip);
                if !self.ipv4.contains_key(&subnet)
                    && self.ipv4.len() + self.ipv6.len() >= MAX_SUBNET_BUCKETS
                {
                    false
                } else {
                    self.ipv4
                        .entry(subnet)
                        .or_insert_with(|| {
                            TokenBucket::new(self.subnet_capacity, self.subnet_refill)
                        })
                        .try_take(now)
                }
            }
            IpAddr::V6(ip) => {
                let subnet = ipv6_subnet(ip);
                if !self.ipv6.contains_key(&subnet)
                    && self.ipv4.len() + self.ipv6.len() >= MAX_SUBNET_BUCKETS
                {
                    false
                } else {
                    self.ipv6
                        .entry(subnet)
                        .or_insert_with(|| {
                            TokenBucket::new(self.subnet_capacity, self.subnet_refill)
                        })
                        .try_take(now)
                }
            }
        };
        if subnet_allowed {
            self.global.try_take(now)
        } else {
            false
        }
    }
}

impl Default for CandidateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

pub fn process_candidates(
    candidates: impl Iterator<Item = Candidate>,
    own_address: Option<SocketAddr>,
    limiter: &mut CandidateLimiter,
    now: Instant,
) -> Vec<Candidate> {
    candidates
        .take(32)
        .filter(|candidate| is_allowed_candidate(*candidate, own_address))
        .filter(|candidate| limiter.allow(*candidate, now))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bogon_ipv4_ranges() {
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(is_bogon(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
        assert!(!is_bogon(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn rejects_bogon_ipv6_ranges_and_mapped_bogon() {
        assert!(is_bogon(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_bogon(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(is_bogon(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_bogon(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x7f00, 1
        ))));
        assert!(is_bogon(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn rejects_amplification_ports() {
        assert!(is_amplification_port(53));
        assert!(is_amplification_port(123));
        assert!(is_amplification_port(1900));
        assert!(is_amplification_port(11211));
        assert!(!is_amplification_port(27015));
    }

    #[test]
    fn candidate_loop_is_capped_at_32_and_filters() {
        let mut limiter = CandidateLimiter::new();
        let candidates = (0..64).filter_map(|subnet| {
            Candidate::new(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(8, 8, subnet as u8, 1)),
                27000 + subnet,
            ))
        });
        let accepted = process_candidates(candidates, None, &mut limiter, Instant::now());
        assert_eq!(accepted.len(), 32);
    }

    #[test]
    fn candidate_limiter_enforces_per_subnet_capacity() {
        let mut limiter = CandidateLimiter::new();
        let now = Instant::now();
        let same_subnet = (0..9).map(|host| Candidate {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, host as u8 + 1)), 27000),
        });
        let accepted = same_subnet
            .filter(|candidate| limiter.allow(*candidate, now))
            .count();
        assert_eq!(accepted, 8);
    }

    #[test]
    fn candidate_limiter_caps_subnet_state() {
        let mut limiter = CandidateLimiter::new();
        for index in 0..MAX_SUBNET_BUCKETS {
            limiter.ipv4.insert(
                [(index >> 16) as u8, (index >> 8) as u8, index as u8],
                TokenBucket::new(1, 1),
            );
        }
        let candidate = Candidate {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 27015),
        };
        assert!(!limiter.allow(candidate, Instant::now()));
        assert_eq!(limiter.ipv4.len() + limiter.ipv6.len(), MAX_SUBNET_BUCKETS);
    }

    #[test]
    fn candidate_limiter_expires_inactive_subnet_state() {
        let mut limiter = CandidateLimiter::new();
        let now = Instant::now();
        limiter.ipv4.insert(
            [8, 8, 8],
            TokenBucket {
                capacity: 8.0,
                tokens: 8.0,
                refill_per_second: 8.0,
                last_refill: now - SUBNET_BUCKET_TTL - std::time::Duration::from_secs(1),
            },
        );
        let candidate = Candidate {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 27015),
        };
        assert!(limiter.allow(candidate, now));
        assert_eq!(limiter.ipv4.len(), 1);
        assert!(limiter.ipv4.contains_key(&[9, 9, 9]));
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_before_bogon_own_address_and_rate_limiting() {
        let mapped_public = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(8, 8, 8, 1).to_ipv6_mapped()),
            51820,
        );
        let plain_public = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 1)), 51820);
        let constructed = Candidate::new(mapped_public);
        assert_eq!(
            constructed.map(|candidate| candidate.address),
            Some(plain_public)
        );

        let raw_mapped = Candidate {
            address: mapped_public,
        };
        assert!(!is_allowed_candidate(raw_mapped, Some(plain_public)));

        let mut limiter = CandidateLimiter::new();
        let now = Instant::now();
        for host in 1..=8u8 {
            let candidate = Candidate {
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, host)), 27000),
            };
            assert!(limiter.allow(candidate, now));
        }
        let mapped_same_subnet = Candidate {
            address: SocketAddr::new(
                IpAddr::V6(Ipv4Addr::new(8, 8, 8, 99).to_ipv6_mapped()),
                27000,
            ),
        };
        assert!(!limiter.allow(mapped_same_subnet, now));
        assert!(limiter.ipv6.is_empty());
    }
}
