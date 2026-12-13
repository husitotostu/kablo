#![forbid(unsafe_code)]

mod packet;
mod policy;

pub const MTU_MIN: usize = 1280;
pub const MTU_MAX: usize = 1360;
pub const FIXED_MTU: usize = 1360;
pub const MSS_TARGET: u16 = 1320;
pub const MSS_TARGET_IPV6: u16 = 1300;

pub use packet::{
    clamp_tcp_mss, clamp_tcp_mss_options, source_spoof_check, validate_ip_packet, validate_ipv4,
    validate_ipv6, virtual_ipv4_source_allowed, IpPacket,
};
pub use policy::{is_secure_local_broadcast, BroadcastLimiter, Direction, IncomingPortFilter};

pub fn validate_mtu(mtu: usize) -> bool {
    (MTU_MIN..=MTU_MAX).contains(&mtu)
}

pub fn relay_allowed(hop: u8) -> bool {
    hop <= 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_is_fixed_to_supported_range() {
        assert!(validate_mtu(1280));
        assert!(validate_mtu(1360));
        assert!(!validate_mtu(1279));
        assert!(!validate_mtu(1361));
    }

    #[test]
    fn relay_allows_only_one_hop() {
        assert!(relay_allowed(0));
        assert!(relay_allowed(1));
        assert!(!relay_allowed(2));
    }
}
