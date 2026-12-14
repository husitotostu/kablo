#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const REPLAY_WINDOW_BITS: u64 = 2048;
pub const PENDING_LIMIT: usize = 64;
pub const PENDING_TIMEOUT: Duration = Duration::from_secs(5);
pub const REKEY_SECONDS: u64 = 120;
pub const REKEY_PACKET_LIMIT: u64 = 1 << 28;
pub const SESSION_REMOVE_SECONDS: u64 = 180;
pub const KEEPALIVE_SECONDS: u64 = 25;
pub const PEER_TIMEOUT_SECONDS: u64 = 90;

pub struct ReplayWindow {
    highest: u64,
    received: [u64; 32],
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            highest: 0,
            received: [0; 32],
        }
    }

    pub fn accept(&mut self, sequence: u64) -> bool {
        if sequence == 0 {
            return false;
        }
        if sequence > self.highest {
            let shift = sequence - self.highest;
            if shift >= REPLAY_WINDOW_BITS {
                self.received = [0; 32];
            } else {
                self.shift_bits(shift);
            }
            self.highest = sequence;
            if let Some(first) = self.received.first_mut() {
                *first |= 1;
            }
            true
        } else {
            let distance = self.highest - sequence;
            if distance >= REPLAY_WINDOW_BITS {
                return false;
            }
            let bit = distance as usize;
            let word = bit / 64;
            let mask = 1u64 << (bit % 64);
            let Some(received) = self.received.get_mut(word) else {
                return false;
            };
            if *received & mask != 0 {
                return false;
            }
            *received |= mask;
            true
        }
    }

    fn shift_bits(&mut self, shift: u64) {
        let old = self.received;
        self.received = [0; 32];
        for old_bit in 0..REPLAY_WINDOW_BITS as usize {
            let old_word = old_bit / 64;
            let old_mask = 1u64 << (old_bit % 64);
            let Some(old_value) = old.get(old_word) else {
                continue;
            };
            if old_value & old_mask != 0 {
                let new_bit = old_bit as u64 + shift;
                if new_bit < REPLAY_WINDOW_BITS {
                    let new_word = (new_bit / 64) as usize;
                    let new_mask = 1u64 << (new_bit % 64);
                    if let Some(received) = self.received.get_mut(new_word) {
                        *received |= new_mask;
                    }
                }
            }
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyDecision {
    Active,
    RekeyRequired,
    SessionExpired,
}

pub fn rekey_decision(
    session_age_seconds: u64,
    packets: u64,
    rekey_overdue_seconds: u64,
) -> RekeyDecision {
    if rekey_overdue_seconds >= SESSION_REMOVE_SECONDS {
        RekeyDecision::SessionExpired
    } else if session_age_seconds >= REKEY_SECONDS || packets >= REKEY_PACKET_LIMIT {
        RekeyDecision::RekeyRequired
    } else {
        RekeyDecision::Active
    }
}

pub struct EphemeralLru {
    entries: HashMap<[u8; 32], Instant>,
    order: VecDeque<[u8; 32]>,
    ttl: Duration,
    limit: usize,
}

impl EphemeralLru {
    pub fn new(ttl: Duration, limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            ttl,
            limit,
        }
    }

    pub fn contains(&mut self, ephemeral: [u8; 32], now: Instant) -> bool {
        self.purge(now);
        self.entries.contains_key(&ephemeral)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    pub fn seen(&mut self, ephemeral: [u8; 32], now: Instant) -> bool {
        if self.limit == 0 {
            return true;
        }
        self.purge(now);
        if self.entries.contains_key(&ephemeral) {
            return true;
        }
        if self.entries.len() >= self.limit {
            return true;
        }
        self.entries.insert(ephemeral, now);
        self.order.push_back(ephemeral);
        false
    }

    fn purge(&mut self, now: Instant) {
        while let Some(&front) = self.order.front() {
            match self.entries.get(&front) {
                Some(&seen) if now.saturating_duration_since(seen) >= self.ttl => {
                    self.entries.remove(&front);
                    self.order.pop_front();
                }
                Some(_) => break,
                None => {
                    self.order.pop_front();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_accepts_new_and_rejects_duplicate() {
        let mut window = ReplayWindow::new();
        assert!(window.accept(1));
        assert!(!window.accept(1));
        assert!(window.accept(2048));
        assert!(window.accept(2047));
        assert!(!window.accept(2047));
    }

    #[test]
    fn replay_rejects_too_old_packet() {
        let mut window = ReplayWindow::new();
        assert!(window.accept(3000));
        assert!(!window.accept(951));
    }

    #[test]
    fn rekey_thresholds_are_exact() {
        assert_eq!(rekey_decision(119, 1, 0), RekeyDecision::Active);
        assert_eq!(rekey_decision(120, 1, 0), RekeyDecision::RekeyRequired);
        assert_eq!(rekey_decision(1, 1 << 28, 0), RekeyDecision::RekeyRequired);
        assert_eq!(rekey_decision(1, 1, 180), RekeyDecision::SessionExpired);
    }

    #[test]
    fn ephemeral_lru_deduplicates_and_expires() {
        let now = Instant::now();
        let mut lru = EphemeralLru::new(Duration::from_secs(60), 4096);
        let key = [1u8; 32];
        assert!(!lru.seen(key, now));
        assert!(lru.seen(key, now));
        assert!(!lru.seen(key, now + Duration::from_secs(61)));
    }

    #[test]
    fn ephemeral_lru_enforces_capacity() {
        let now = Instant::now();
        let mut lru = EphemeralLru::new(Duration::from_secs(60), 2);
        assert!(!lru.seen([1u8; 32], now));
        assert!(!lru.seen([2u8; 32], now));
        assert!(lru.seen([3u8; 32], now));
        assert!(lru.seen([1u8; 32], now));
        assert_eq!(lru.entries.len(), 2);
    }

    #[test]
    fn full_ephemeral_cache_does_not_evict_unexpired_replay_state() {
        let now = Instant::now();
        let mut lru = EphemeralLru::new(Duration::from_secs(60), 2);
        assert!(!lru.seen([1u8; 32], now));
        assert!(!lru.seen([2u8; 32], now));
        assert!(lru.seen([3u8; 32], now));
        assert!(lru.seen([1u8; 32], now));
        assert_eq!(lru.entries.len(), 2);
    }
}
