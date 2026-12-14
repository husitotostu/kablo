#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Msg1 = 0x01,
    Msg2 = 0x02,
    Msg3 = 0x03,
    Transport = 0x04,
    Cookie = 0x05,
}

impl PacketType {
    pub fn from_byte(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Msg1),
            0x02 => Some(Self::Msg2),
            0x03 => Some(Self::Msg3),
            0x04 => Some(Self::Transport),
            0x05 => Some(Self::Cookie),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Demux {
    Dht,
    Vpn(PacketType),
    SilentDrop,
}

pub fn demux(first: u8) -> Demux {
    if first == b'd' {
        Demux::Dht
    } else if let Some(packet) = PacketType::from_byte(first) {
        Demux::Vpn(packet)
    } else {
        Demux::SilentDrop
    }
}

pub const MSG1_LEN: usize = 57;
pub const MSG2_LEN: usize = 97;
pub const MSG3_LEN: usize = 65;
pub const COOKIE_LEN: usize = 30;
pub const MSG1_WITH_COOKIE_LEN: usize = MSG2_LEN;
pub const COOKIE_PAYLOAD_LEN: usize = COOKIE_LEN - 1;
pub const COOKIE_TAG_LEN: usize = COOKIE_PAYLOAD_LEN - 8;
pub const MSG1_COOKIE_PADDING_LEN: usize = MSG1_WITH_COOKIE_LEN - MSG1_LEN - COOKIE_PAYLOAD_LEN;

pub const MAX_TRANSPORT_LEN: usize = 9 + 1360 + 16;

pub fn is_valid_vpn_length(packet_type: u8, len: usize) -> bool {
    match PacketType::from_byte(packet_type) {
        Some(PacketType::Msg1) => len == MSG1_LEN || len == MSG1_WITH_COOKIE_LEN,
        Some(PacketType::Msg2) => len == MSG2_LEN,
        Some(PacketType::Msg3) => len == MSG3_LEN,
        Some(PacketType::Cookie) => len == COOKIE_LEN,
        Some(PacketType::Transport) => (29..=MAX_TRANSPORT_LEN).contains(&len),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demuxes_known_first_bytes_only() {
        assert_eq!(demux(b'd'), Demux::Dht);
        assert_eq!(demux(0x01), Demux::Vpn(PacketType::Msg1));
        assert_eq!(demux(0x04), Demux::Vpn(PacketType::Transport));
        assert_eq!(demux(0), Demux::SilentDrop);
        assert_eq!(demux(0xff), Demux::SilentDrop);
    }

    #[test]
    fn enforces_fixed_handshake_lengths() {
        assert!(is_valid_vpn_length(0x01, MSG1_LEN));
        assert!(is_valid_vpn_length(0x01, MSG1_WITH_COOKIE_LEN));
        assert!(!is_valid_vpn_length(0x01, MSG1_LEN - 1));
        assert!(is_valid_vpn_length(0x02, 97));
        assert!(is_valid_vpn_length(0x04, 29));
        assert!(is_valid_vpn_length(0x04, MAX_TRANSPORT_LEN));
        assert!(!is_valid_vpn_length(0x04, MAX_TRANSPORT_LEN + 1));
        assert!(is_valid_vpn_length(0x03, 65));
        assert!(is_valid_vpn_length(0x05, 30));
        assert!(is_valid_vpn_length(0x04, 29));
        assert!(!is_valid_vpn_length(0x04, 28));
    }
}
