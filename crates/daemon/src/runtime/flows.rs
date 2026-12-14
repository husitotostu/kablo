use super::{OutboundFlow, Runtime, MAX_OUTBOUND_FLOWS, OUTBOUND_FLOW_TTL};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const TCP_FIN_GRACE: Duration = Duration::from_secs(10);
const BROADCAST_REPLY_TTL: Duration = Duration::from_secs(5);
const MAX_BROADCAST_FLOWS: usize = 64;

fn is_sensitive_port(port: u16) -> bool {
    matches!(port, 22 | 445 | 3389)
}

struct TransportHeader {
    destination: Ipv4Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: Option<u8>,
}

fn inspect_transport_header_parsed(
    packet: &[u8],
    destination: Ipv4Addr,
    protocol: u8,
    header_length: usize,
) -> Option<TransportHeader> {
    let min_l4 = match protocol {
        6 => 20,
        17 => 8,
        _ => return None,
    };
    if packet.len() < header_length.saturating_add(min_l4) {
        return None;
    }
    let src_bytes = <[u8; 2]>::try_from(packet.get(header_length..header_length + 2)?).ok()?;
    let dst_bytes = <[u8; 2]>::try_from(packet.get(header_length + 2..header_length + 4)?).ok()?;
    let tcp_flags = (protocol == 6)
        .then(|| packet.get(header_length + 13).copied())
        .flatten();
    Some(TransportHeader {
        destination,
        protocol,
        src_port: u16::from_be_bytes(src_bytes),
        dst_port: u16::from_be_bytes(dst_bytes),
        tcp_flags,
    })
}

impl Runtime {
    pub(crate) fn allow_incoming_ports_parsed(
        &self,
        packet: &[u8],
        protocol: u8,
        header_length: usize,
    ) -> bool {
        if protocol == 1 {
            if packet.len() < header_length + 8 {
                return false;
            }
            return matches!(packet.get(header_length).copied(), Some(0 | 3 | 8));
        }
        let min_l4 = match protocol {
            6 => 20,
            17 => 8,
            _ => return false,
        };
        if packet.len() < header_length.saturating_add(min_l4) {
            return false;
        }
        let Some(port_bytes) = packet.get(header_length + 2..header_length + 4) else {
            return false;
        };
        let Ok(port_bytes) = <[u8; 2]>::try_from(port_bytes) else {
            return false;
        };
        let port = u16::from_be_bytes(port_bytes);
        match protocol {
            6 => self.port_filter.allow_tcp(port),
            17 => self.port_filter.allow_udp(port),
            _ => false,
        }
    }

    pub(crate) fn record_outbound_flow_parsed(
        &mut self,
        peer_ip: Ipv4Addr,
        packet: &[u8],
        destination: Ipv4Addr,
        protocol: u8,
        header_length: usize,
        now: Instant,
    ) {
        let Some(header) =
            inspect_transport_header_parsed(packet, destination, protocol, header_length)
        else {
            return;
        };
        if header.src_port == 0
            || header.dst_port == 0
            || (is_sensitive_port(header.src_port) && !self.allow_sensitive_ports)
        {
            return;
        }
        let flow = OutboundFlow {
            peer_ip,
            protocol: header.protocol,
            local_port: header.src_port,
            remote_port: header.dst_port,
        };
        if let Some(flags) = header.tcp_flags {
            let syn = (flags & 0x02) != 0;
            let rst = (flags & 0x04) != 0;
            let fin = (flags & 0x01) != 0;
            if rst && !syn {
                self.outbound_flows.remove(&flow);
                self.aux.closing_flows.remove(&flow);
                return;
            }
            if fin && !syn {
                if let Some(existing) = self.outbound_flows.get_mut(&flow) {
                    *existing = (*existing).min(now + TCP_FIN_GRACE);
                    self.aux.closing_flows.insert(flow);
                }
                return;
            }
            if syn {
                self.aux.closing_flows.remove(&flow);
            }
        }
        let expires = now + OUTBOUND_FLOW_TTL;
        if let Some(existing) = self.outbound_flows.get_mut(&flow) {
            if !self.aux.closing_flows.contains(&flow) {
                *existing = expires;
            }
            return;
        }
        if self.outbound_flows.len() >= MAX_OUTBOUND_FLOWS {
            self.outbound_flows.retain(|_, exp| now < *exp);
            self.aux
                .closing_flows
                .retain(|f| self.outbound_flows.contains_key(f));
            if self.outbound_flows.len() >= MAX_OUTBOUND_FLOWS {
                return;
            }
        }
        self.outbound_flows.insert(flow, expires);
    }

    pub(crate) fn record_broadcast_reply_flow(
        &mut self,
        peer_ip: Ipv4Addr,
        packet: &[u8],
        destination: Ipv4Addr,
        header_length: usize,
        now: Instant,
    ) {
        let Some(header) = inspect_transport_header_parsed(packet, destination, 17, header_length)
        else {
            return;
        };
        if header.src_port == 0
            || header.dst_port == 0
            || (is_sensitive_port(header.src_port) && !self.allow_sensitive_ports)
        {
            return;
        }
        let flow = OutboundFlow {
            peer_ip,
            protocol: 17,
            local_port: header.src_port,
            remote_port: header.dst_port,
        };
        let expires = now + BROADCAST_REPLY_TTL;
        if let Some(existing) = self.aux.broadcast_flows.get_mut(&flow) {
            *existing = expires;
            return;
        }
        if self.aux.broadcast_flows.len() >= MAX_BROADCAST_FLOWS {
            self.aux.broadcast_flows.retain(|_, exp| now < *exp);
            if self.aux.broadcast_flows.len() >= MAX_BROADCAST_FLOWS {
                return;
            }
        }
        self.aux.broadcast_flows.insert(flow, expires);
    }

    pub(crate) fn accept_return_flow_parsed(
        &mut self,
        peer_ip: Ipv4Addr,
        packet: &[u8],
        destination: Ipv4Addr,
        protocol: u8,
        header_length: usize,
        now: Instant,
    ) -> bool {
        let Some(header) =
            inspect_transport_header_parsed(packet, destination, protocol, header_length)
        else {
            return false;
        };
        if header.destination != self.local_ip
            || (is_sensitive_port(header.dst_port) && !self.allow_sensitive_ports)
        {
            return false;
        }
        let mut reset_flow = false;
        let mut fin_flow = false;
        if let Some(flags) = header.tcp_flags {
            let syn = (flags & 0x02) != 0;
            let ack = (flags & 0x10) != 0;
            if syn && !ack {
                return false;
            }
            reset_flow = (flags & 0x04) != 0;
            fin_flow = (flags & 0x01) != 0;
        }
        let flow = OutboundFlow {
            peer_ip,
            protocol: header.protocol,
            local_port: header.dst_port,
            remote_port: header.src_port,
        };
        if let Some(&expires) = self.outbound_flows.get(&flow) {
            if now >= expires {
                self.outbound_flows.remove(&flow);
                self.aux.closing_flows.remove(&flow);
                return false;
            }
            if reset_flow {
                self.outbound_flows.remove(&flow);
                self.aux.closing_flows.remove(&flow);
            } else if fin_flow {
                if let Some(existing) = self.outbound_flows.get_mut(&flow) {
                    *existing = (*existing).min(now + TCP_FIN_GRACE);
                    self.aux.closing_flows.insert(flow);
                }
            } else if !self.aux.closing_flows.contains(&flow) {
                if let Some(existing) = self.outbound_flows.get_mut(&flow) {
                    *existing = now + OUTBOUND_FLOW_TTL;
                }
            }
            return true;
        }
        if protocol == 17 {
            if let Some(&expires) = self.aux.broadcast_flows.get(&flow) {
                if now < expires {
                    return true;
                }
                self.aux.broadcast_flows.remove(&flow);
            }
        }
        false
    }
}
