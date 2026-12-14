use crate::{MSS_TARGET, MSS_TARGET_IPV6};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpPacket {
    V4 {
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
    },
    V6 {
        source: Ipv6Addr,
        destination: Ipv6Addr,
        next_header: u8,
    },
}

pub fn validate_ipv4(packet: &[u8]) -> Option<(IpPacket, usize)> {
    let first = *packet.first()?;
    if packet.len() < 20 || first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() {
        return None;
    }
    let total_length = u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?) as usize;
    if total_length != packet.len() || total_length < ihl {
        return None;
    }
    let fragment = u16::from_be_bytes(packet.get(6..8)?.try_into().ok()?);
    if fragment & 0x3fff != 0 {
        return None;
    }
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?);
    let destination = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?);
    Some((
        IpPacket::V4 {
            source,
            destination,
            protocol: *packet.get(9)?,
        },
        ihl,
    ))
}

pub fn validate_ipv6(packet: &[u8]) -> Option<IpPacket> {
    if packet.len() < 40 || packet.first()? >> 4 != 6 {
        return None;
    }
    let payload_length = u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?) as usize;
    if payload_length + 40 != packet.len() {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(24..40)?).ok()?);
    Some(IpPacket::V6 {
        source,
        destination,
        next_header: *packet.get(6)?,
    })
}

pub fn validate_ip_packet(packet: &[u8]) -> Option<(IpPacket, usize)> {
    match packet.first() {
        Some(byte) if byte >> 4 == 4 => validate_ipv4(packet),
        Some(byte) if byte >> 4 == 6 => validate_ipv6(packet).map(|packet| (packet, 40)),
        _ => None,
    }
}

pub fn virtual_ipv4_source_allowed(source: Ipv4Addr, assigned: Ipv4Addr) -> bool {
    let source = u32::from(source);
    let assigned = u32::from(assigned);
    let subnet = u32::from(Ipv4Addr::new(10, 99, 0, 0));
    let mask = u32::from(Ipv4Addr::new(255, 255, 0, 0));
    source & mask == subnet && source == assigned
}

pub fn source_spoof_check(packet: &[u8], assigned: IpAddr) -> bool {
    match validate_ip_packet(packet) {
        Some((IpPacket::V4 { source, .. }, _)) => match assigned {
            IpAddr::V4(assigned) => virtual_ipv4_source_allowed(source, assigned),
            IpAddr::V6(_) => false,
        },
        Some((IpPacket::V6 { source, .. }, _)) => {
            assigned == IpAddr::V6(source) && !source.is_unspecified()
        }
        _ => false,
    }
}

pub fn clamp_tcp_mss_options(options: &mut [u8], mss: u16) -> bool {
    clamp_tcp_mss_options_delta(options, mss).is_some()
}

fn clamp_tcp_mss_options_delta(options: &mut [u8], mss: u16) -> Option<(u16, u16, bool)> {
    let mut position = 0;
    while let Some(&kind) = options.get(position) {
        if kind == 0 {
            break;
        }
        if kind == 1 {
            position += 1;
            continue;
        }
        let length = usize::from(*options.get(position.checked_add(1)?)?);
        let end = position.checked_add(length)?;
        if length < 2 || end > options.len() {
            break;
        }
        if kind == 2 && length == 4 {
            let mss_start = position.checked_add(2)?;
            let target = options.get_mut(mss_start..mss_start.checked_add(2)?)?;
            let current = u16::from_be_bytes(<[u8; 2]>::try_from(&*target).ok()?);
            if current > mss {
                target.copy_from_slice(&mss.to_be_bytes());
                return Some((current, mss, mss_start % 2 != 0));
            }
        }
        position = end;
    }
    None
}

/// RFC 1624 incremental checksum update for replacing one 16-bit word (`old` -> `new`).
fn rfc1624_update_checksum(checksum: u16, old: u16, new: u16) -> u16 {
    let mut sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn clamp_tcp_mss(packet: &mut [u8]) -> bool {
    clamp_tcp_mss_inner(packet).is_some()
}

fn clamp_tcp_mss_inner(packet: &mut [u8]) -> Option<()> {
    let (ihl, mss_target) = match validate_ip_packet(packet) {
        Some((IpPacket::V4 { protocol: 6, .. }, ihl)) => (ihl, MSS_TARGET),
        Some((IpPacket::V6 { next_header: 6, .. }, ihl)) => (ihl, MSS_TARGET_IPV6),
        _ => return None,
    };
    if packet.len() < ihl.checked_add(20)? || (*packet.get(ihl.checked_add(13)?)? & 0x02) == 0 {
        return None;
    }
    let header_length = usize::from(*packet.get(ihl.checked_add(12)?)? >> 4) * 4;
    let tcp_end = ihl.checked_add(header_length)?;
    if header_length < 20 || tcp_end > packet.len() {
        return None;
    }
    let options = packet.get_mut(ihl.checked_add(20)?..tcp_end)?;
    let (old_mss, new_mss, odd_aligned) = clamp_tcp_mss_options_delta(options, mss_target)?;
    let (old_word, new_word) = if odd_aligned {
        (old_mss.swap_bytes(), new_mss.swap_bytes())
    } else {
        (old_mss, new_mss)
    };
    let checksum_start = ihl.checked_add(16)?;
    let checksum_field = packet.get_mut(checksum_start..checksum_start.checked_add(2)?)?;
    let existing = u16::from_be_bytes(<[u8; 2]>::try_from(&*checksum_field).ok()?);
    let updated = rfc1624_update_checksum(existing, old_word, new_word);
    checksum_field.copy_from_slice(&updated.to_be_bytes());
    Some(())
}

#[cfg(test)]
fn tcp_checksum(packet: &[u8], ihl: usize) -> Option<u16> {
    let mut sum = 0u32;
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            sum_words(&mut sum, packet.get(12..20)?);
            sum += 6u32;
            sum += packet.len().checked_sub(ihl)? as u32;
        }
        Some(6) => {
            sum_words(&mut sum, packet.get(8..40)?);
            let tcp_length = packet.len().checked_sub(ihl)?;
            sum += 6u32;
            sum += tcp_length as u32;
        }
        _ => return None,
    }
    sum_words(&mut sum, packet.get(ihl..)?);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    Some(!sum as u16)
}

#[cfg(test)]
fn sum_words(sum: &mut u32, bytes: &[u8]) {
    let mut chunks = bytes.chunks_exact(2);
    for word in &mut chunks {
        if let (Some(high), Some(low)) = (word.first(), word.get(1)) {
            *sum += u16::from_be_bytes([*high, *low]) as u32;
        }
    }
    if let Some(last) = chunks.remainder().first() {
        *sum += u32::from(*last) << 8;
    }
}

#[cfg(test)]
pub(crate) fn ipv4_packet(source: [u8; 4], destination: [u8; 4], protocol: u8) -> [u8; 20] {
    let mut packet = [0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20u16.to_be_bytes());
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_packet(source: Ipv6Addr, destination: Ipv6Addr, next_header: u8) -> [u8; 40] {
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[6] = next_header;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet
    }

    #[test]
    fn validates_ipv4_length_and_ihl() {
        let packet = ipv4_packet([10, 99, 1, 2], [10, 99, 1, 3], 17);
        assert!(validate_ipv4(&packet).is_some());
        assert!(validate_ipv4(&packet[..19]).is_none());
    }

    #[test]
    fn rejects_spoofed_source() {
        let packet = ipv4_packet([10, 99, 1, 9], [10, 99, 1, 3], 17);
        assert!(!source_spoof_check(
            &packet,
            IpAddr::V4(Ipv4Addr::new(10, 99, 1, 2))
        ));
        assert!(!source_spoof_check(
            &packet,
            IpAddr::V4(Ipv4Addr::new(10, 99, 1, 3))
        ));
        let allowed = ipv4_packet([10, 99, 1, 9], [10, 99, 1, 3], 17);
        assert!(source_spoof_check(
            &allowed,
            IpAddr::V4(Ipv4Addr::new(10, 99, 1, 9))
        ));
    }

    #[test]
    fn ipv6_source_must_match_assigned_peer_address() {
        let assigned = Ipv6Addr::new(0xfd99, 0, 0, 0, 0, 0, 0, 2);
        let other = Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1);
        let packet = ipv6_packet(other, Ipv6Addr::LOCALHOST, 17);
        assert!(!source_spoof_check(&packet, IpAddr::V6(assigned)));
        assert!(source_spoof_check(&packet, IpAddr::V6(other)));
        let unspecified = ipv6_packet(Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST, 17);
        assert!(!source_spoof_check(
            &unspecified,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        ));
    }

    #[test]
    fn rejects_fragmented_ipv4_packets() {
        let mut packet = ipv4_packet([10, 99, 1, 2], [10, 99, 1, 3], 6);
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(validate_ipv4(&packet).is_none());
    }

    #[test]
    fn clamping_a_full_tcp_segment_updates_mss_and_checksum(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut packet = ipv4_packet([10, 99, 1, 2], [10, 99, 1, 3], 6).to_vec();
        packet.resize(44, 0);
        packet
            .get_mut(2..4)
            .ok_or("missing total length field")?
            .copy_from_slice(&44u16.to_be_bytes());
        *packet.get_mut(32).ok_or("missing TCP data offset")? = 0x60;
        *packet.get_mut(33).ok_or("missing TCP flags")? = 0x02;
        packet
            .get_mut(40..44)
            .ok_or("missing TCP MSS option")?
            .copy_from_slice(&[2, 4, 0x05, 0xb4]);
        let initial_checksum = tcp_checksum(&packet, 20).ok_or("checksum failed")?;
        packet
            .get_mut(36..38)
            .ok_or("missing TCP checksum")?
            .copy_from_slice(&initial_checksum.to_be_bytes());
        assert!(clamp_tcp_mss(&mut packet));
        assert_eq!(
            packet
                .get(42..44)
                .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                .map(u16::from_be_bytes),
            Some(MSS_TARGET)
        );
        let actual_checksum = packet
            .get(36..38)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
            .map(u16::from_be_bytes);
        packet
            .get_mut(36..38)
            .ok_or("missing TCP checksum")?
            .fill(0);
        assert_eq!(actual_checksum, tcp_checksum(&packet, 20));
        Ok(())
    }

    #[test]
    fn clamps_ipv6_tcp_mss_to_ipv6_target() -> Result<(), Box<dyn std::error::Error>> {
        let mut packet = ipv6_packet(
            Ipv6Addr::new(0xfd99, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd99, 0, 0, 0, 0, 0, 0, 2),
            6,
        )
        .to_vec();
        packet.resize(64, 0);
        packet
            .get_mut(4..6)
            .ok_or("missing IPv6 payload length")?
            .copy_from_slice(&24u16.to_be_bytes());
        *packet.get_mut(52).ok_or("missing TCP data offset")? = 0x60;
        *packet.get_mut(53).ok_or("missing TCP flags")? = 0x02;
        packet
            .get_mut(60..64)
            .ok_or("missing TCP MSS option")?
            .copy_from_slice(&[2, 4, 0x05, 0xa0]);
        assert!(clamp_tcp_mss(&mut packet));
        assert_eq!(
            packet
                .get(62..64)
                .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                .map(u16::from_be_bytes),
            Some(MSS_TARGET_IPV6)
        );
        Ok(())
    }

    #[test]
    fn clamps_odd_aligned_tcp_mss_with_valid_checksum() -> Result<(), Box<dyn std::error::Error>> {
        let mut packet = ipv4_packet([10, 99, 0, 1], [10, 99, 0, 2], 6).to_vec();
        packet.resize(48, 0);
        packet
            .get_mut(2..4)
            .ok_or("missing total length")?
            .copy_from_slice(&48u16.to_be_bytes());
        *packet.get_mut(32).ok_or("missing TCP data offset")? = 0x70;
        *packet.get_mut(33).ok_or("missing TCP flags")? = 0x02;
        // Single NOP places MSS option at odd offset (mss_start = 3 within TCP options).
        packet
            .get_mut(40..48)
            .ok_or("missing TCP options")?
            .copy_from_slice(&[1, 2, 4, 0x05, 0xb4, 1, 1, 0]);
        let initial = tcp_checksum(&packet, 20).ok_or("initial checksum")?;
        packet
            .get_mut(36..38)
            .ok_or("missing checksum")?
            .copy_from_slice(&initial.to_be_bytes());
        assert!(clamp_tcp_mss(&mut packet));
        let updated = packet
            .get(36..38)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_be_bytes);
        packet.get_mut(36..38).ok_or("missing checksum")?.fill(0);
        assert_eq!(updated, tcp_checksum(&packet, 20));
        Ok(())
    }

    #[test]
    fn clamps_mss_option() {
        let mut options = [2, 4, 0x05, 0xb4];
        assert!(clamp_tcp_mss_options(&mut options, MSS_TARGET));
        assert_eq!(
            options
                .get(2..4)
                .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                .map(u16::from_be_bytes),
            Some(MSS_TARGET)
        );
    }
}
