use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY_REFLECTED & mask);
        }
    }
    !crc
}

fn bep42_ipv4_prefix(ip: Ipv4Addr, rand_byte: u8) -> u32 {
    let octets = ip.octets();
    let r = rand_byte & 0x07;
    let masked = [
        (octets[0] & 0x03) | (r << 5),
        octets[1] & 0x0f,
        octets[2] & 0x3f,
        octets[3],
    ];
    crc32c(&masked)
}

fn bep42_ipv6_prefix(ip: Ipv6Addr, rand_byte: u8) -> u32 {
    let octets = ip.octets();
    let r = rand_byte & 0x07;
    let masked = [
        (octets[0] & 0x01) | (r << 5),
        octets[1] & 0x03,
        octets[2] & 0x07,
        octets[3] & 0x0f,
        octets[4] & 0x1f,
        octets[5] & 0x3f,
        octets[6] & 0x7f,
        octets[7],
    ];
    crc32c(&masked)
}

/// Validates a BitTorrent DHT node ID against BEP-42 (DHT Security Extension).
/// Honest Mainline DHT nodes bind the top 21 bits of their node ID to their IP
/// via CRC32C, preventing Sybil attackers from forging IDs close to an info_hash.
pub fn is_valid_bep42_node_id(ip: IpAddr, id: &[u8; 20]) -> bool {
    if *id == [0u8; 20] {
        return false;
    }
    let crc = match ip {
        IpAddr::V4(v4) => bep42_ipv4_prefix(v4, id[19]),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => bep42_ipv4_prefix(v4, id[19]),
            None => bep42_ipv6_prefix(v6, id[19]),
        },
    };
    id[0] == ((crc >> 24) & 0xff) as u8
        && id[1] == ((crc >> 16) & 0xff) as u8
        && (id[2] & 0xf8) == (((crc >> 8) & 0xf8) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_with_prefix_and_r(p0: u8, p1: u8, p2: u8, r: u8) -> [u8; 20] {
        let mut id = [0u8; 20];
        id[0] = p0;
        id[1] = p1;
        id[2] = p2;
        id[19] = r;
        id
    }

    #[test]
    fn matches_official_bep42_ipv4_test_vectors() {
        let vectors = [
            (Ipv4Addr::new(124, 31, 75, 21), 1u8, [0x5f, 0xbf, 0xbf]),
            (Ipv4Addr::new(21, 75, 31, 124), 86u8, [0x5a, 0x3c, 0xe9]),
            (Ipv4Addr::new(65, 23, 51, 170), 22u8, [0xa5, 0xd4, 0x32]),
            (Ipv4Addr::new(84, 124, 73, 14), 65u8, [0x1b, 0x03, 0x21]),
            (Ipv4Addr::new(43, 213, 53, 83), 90u8, [0xe5, 0x6f, 0x6c]),
        ];
        for (ip, r, prefix) in vectors {
            let valid = id_with_prefix_and_r(prefix[0], prefix[1], prefix[2], r);
            assert!(
                is_valid_bep42_node_id(IpAddr::V4(ip), &valid),
                "expected BEP-42 valid for {ip} r={r}"
            );
            let mut forged = valid;
            forged[0] ^= 0x01;
            assert!(!is_valid_bep42_node_id(IpAddr::V4(ip), &forged));
        }
    }

    #[test]
    fn rejects_zero_placeholder_id() {
        assert!(!is_valid_bep42_node_id(
            IpAddr::V4(Ipv4Addr::new(124, 31, 75, 21)),
            &[0u8; 20]
        ));
    }
}
