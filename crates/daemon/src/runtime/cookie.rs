use super::Runtime;
use crate::logging::DropReason;
use hmac::{Hmac, Mac};
use kablo_crypto::constant_time_equals;
use kablo_protocol::{PacketType, COOKIE_LEN, COOKIE_PAYLOAD_LEN, COOKIE_TAG_LEN, MSG1_LEN};
use sha2::Sha256;
use std::error::Error;
use std::io;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub fn new_cookie_key() -> io::Result<Zeroizing<[u8; 32]>> {
    use rand_core::{OsRng, RngCore};

    let mut key = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut *key)
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(key)
}

fn cookie_tag(
    key: &[u8; 32],
    address: SocketAddr,
    timestamp: &[u8],
    noise_message: &[u8],
) -> io::Result<[u8; COOKIE_TAG_LEN]> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(io::Error::other)?;
    mac.update(b"kablo-v1-stateless-cookie");
    match address.ip() {
        IpAddr::V4(ip) => {
            mac.update(&[4]);
            mac.update(&ip.octets());
        }
        IpAddr::V6(ip) => {
            mac.update(&[6]);
            mac.update(&ip.octets());
        }
    }
    mac.update(&address.port().to_be_bytes());
    mac.update(timestamp);
    mac.update(noise_message);
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; COOKIE_TAG_LEN];
    let Some(tag_bytes) = digest.get(..COOKIE_TAG_LEN) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cookie HMAC output length",
        ));
    };
    tag.copy_from_slice(tag_bytes);
    Ok(tag)
}

impl Runtime {
    pub(crate) fn send_cookie_challenge(
        &self,
        address: SocketAddr,
        timestamp_bytes: &[u8],
        noise_message: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        let tag = match cookie_tag(&self.cookie_key, address, timestamp_bytes, noise_message) {
            Ok(tag) => tag,
            Err(_) => {
                self.drops.record(DropReason::Authentication);
                return Ok(());
            }
        };
        let mut response = [0u8; COOKIE_LEN];
        let Some(kind) = response.get_mut(0) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        *kind = PacketType::Cookie as u8;
        let Some(response_timestamp) = response.get_mut(1..9) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        response_timestamp.copy_from_slice(timestamp_bytes);
        let Some(response_tag) = response.get_mut(9..) else {
            self.drops.record(DropReason::Malformed);
            return Ok(());
        };
        response_tag.copy_from_slice(&tag);
        if self.send_udp(&response, address).is_err() {
            self.drops.record(DropReason::Policy);
        }
        Ok(())
    }

    pub(crate) fn verify_cookie_retry(
        &self,
        packet: &[u8],
        address: SocketAddr,
        timestamp_bytes: &[u8],
        noise_message: &[u8],
    ) -> bool {
        let Some(cookie_payload) = packet.get(MSG1_LEN..MSG1_LEN + COOKIE_PAYLOAD_LEN) else {
            self.drops.record(DropReason::Malformed);
            return false;
        };
        if cookie_payload.get(..8) != Some(timestamp_bytes) {
            self.drops.record(DropReason::Authentication);
            return false;
        }
        let Some(cookie_tag_bytes) = cookie_payload.get(8..) else {
            self.drops.record(DropReason::Malformed);
            return false;
        };
        let Some(padding) = packet.get(MSG1_LEN + COOKIE_PAYLOAD_LEN..) else {
            self.drops.record(DropReason::Malformed);
            return false;
        };
        if padding.iter().any(|byte| *byte != 0) {
            self.drops.record(DropReason::Malformed);
            return false;
        }
        let expected_cookie =
            match cookie_tag(&self.cookie_key, address, timestamp_bytes, noise_message) {
                Ok(tag) => tag,
                Err(_) => {
                    self.drops.record(DropReason::Authentication);
                    return false;
                }
            };
        if !constant_time_equals(cookie_tag_bytes, &expected_cookie) {
            self.drops.record(DropReason::Authentication);
            return false;
        }
        true
    }
}
