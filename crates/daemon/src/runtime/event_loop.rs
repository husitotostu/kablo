use super::{PacketBuf, Runtime, MAX_LOOP_BATCH, MAX_PACKET_BYTES};
use crate::control::ControlMessage;
use crate::logging::{DropCounters, DropReason};
use kablo_dht::DhtNode;
use std::collections::VecDeque;
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const RUNTIME_EVENT_CAPACITY: usize = 512;
pub const PACKET_POOL_CAPACITY: usize = 128;
pub const MAX_QUEUED_TUN: usize = 256;
const MAX_QUEUED_UDP: usize = 256;
const WSAEMSGSIZE: i32 = 10040;
const WSAENETRESET: i32 = 10052;

pub enum RuntimeEvent {
    Tun(PacketBuf),
    TunClosed,
    Udp(PacketBuf, SocketAddr),
    UdpClosed(io::Error),
    ControlReady,
    ControlClosed,
    BootstrapNodes(Vec<SocketAddr>),
    IdleShutdown,
}

struct UdpReaderStopGuard {
    stop: Arc<AtomicBool>,
    wake_socket: Option<UdpSocket>,
    wake_addr: Option<SocketAddr>,
}

impl UdpReaderStopGuard {
    fn new(stop: Arc<AtomicBool>, socket: &UdpSocket) -> Self {
        let wake_addr = socket.local_addr().ok().map(|local_addr| match local_addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
            }
            other => other,
        });
        Self {
            stop,
            wake_socket: socket.try_clone().ok(),
            wake_addr,
        }
    }
}

impl Drop for UdpReaderStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let (Some(socket), Some(addr)) = (self.wake_socket.as_ref(), self.wake_addr) {
            let _ = socket.send_to(&[0u8], addr);
        }
    }
}

pub fn try_reserve_tun_slot(in_flight: &AtomicUsize) -> bool {
    try_reserve_slot(in_flight, MAX_QUEUED_TUN)
}

fn try_reserve_slot(in_flight: &AtomicUsize, limit: usize) -> bool {
    let mut current = in_flight.load(Ordering::Acquire);
    while current < limit {
        match in_flight.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
    false
}

fn is_transient_udp_recv_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || (cfg!(windows) && error.raw_os_error() == Some(WSAENETRESET))
}

fn is_oversized_udp_recv_error(error: &io::Error) -> bool {
    cfg!(windows) && error.raw_os_error() == Some(WSAEMSGSIZE)
}

fn spawn_udp_reader(
    socket: &UdpSocket,
    event_tx: SyncSender<RuntimeEvent>,
    drops: Arc<DropCounters>,
    stop: Arc<AtomicBool>,
    udp_in_flight: Arc<AtomicUsize>,
) -> io::Result<()> {
    let reader = socket.try_clone()?;
    reader.set_nonblocking(false)?;
    reader.set_read_timeout(None)?;
    thread::Builder::new()
        .name("kablo-udp-reader".to_string())
        .spawn(move || {
            let (pool_tx, pool_rx) = mpsc::sync_channel::<Vec<u8>>(PACKET_POOL_CAPACITY);
            let mut buffer = vec![0u8; MAX_PACKET_BYTES];
            loop {
                match reader.recv_from(&mut buffer) {
                    Ok((length, address)) => {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        if length >= MAX_PACKET_BYTES {
                            drops.record(DropReason::Malformed);
                            continue;
                        }
                        if !try_reserve_slot(&udp_in_flight, MAX_QUEUED_UDP) {
                            drops.record(DropReason::Policy);
                            continue;
                        }
                        let next_buf = pool_rx
                            .try_recv()
                            .unwrap_or_else(|_| vec![0u8; MAX_PACKET_BYTES]);
                        let packet = PacketBuf::pooled(
                            std::mem::replace(&mut buffer, next_buf),
                            length,
                            pool_tx.clone(),
                        );
                        match event_tx.try_send(RuntimeEvent::Udp(packet, address)) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                udp_in_flight.fetch_sub(1, Ordering::AcqRel);
                                drops.record(DropReason::Policy);
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                udp_in_flight.fetch_sub(1, Ordering::AcqRel);
                                break;
                            }
                        }
                    }
                    Err(error) if is_oversized_udp_recv_error(&error) => {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        drops.record(DropReason::Malformed);
                    }
                    Err(error) if is_transient_udp_recv_error(&error) => {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    Err(error) => {
                        if !stop.load(Ordering::Acquire) {
                            let _ = event_tx.send(RuntimeEvent::UdpClosed(error));
                        }
                        break;
                    }
                }
            }
        })?;
    Ok(())
}

fn spawn_control_bridge(
    controls: Receiver<ControlMessage>,
    control_queue: Arc<Mutex<VecDeque<ControlMessage>>>,
    event_tx: SyncSender<RuntimeEvent>,
) -> io::Result<()> {
    thread::Builder::new()
        .name("kablo-control-bridge".to_string())
        .spawn(move || loop {
            match controls.recv() {
                Ok(control) => {
                    match control_queue.lock() {
                        Ok(mut queue) => queue.push_back(control),
                        Err(_) => {
                            let _ = event_tx.send(RuntimeEvent::ControlClosed);
                            break;
                        }
                    }
                    match event_tx.try_send(RuntimeEvent::ControlReady) {
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => break,
                    }
                }
                Err(_) => {
                    let _ = event_tx.send(RuntimeEvent::ControlClosed);
                    break;
                }
            }
        })?;
    Ok(())
}

impl Runtime {
    pub fn run(
        &mut self,
        event_tx: SyncSender<RuntimeEvent>,
        events: Receiver<RuntimeEvent>,
        controls: Receiver<ControlMessage>,
    ) -> Result<(), Box<dyn Error>> {
        let stop = Arc::new(AtomicBool::new(false));
        let udp_in_flight = Arc::new(AtomicUsize::new(0));
        let control_queue = Arc::new(Mutex::new(VecDeque::new()));
        spawn_udp_reader(
            &self.socket,
            event_tx.clone(),
            Arc::clone(&self.drops),
            Arc::clone(&stop),
            Arc::clone(&udp_in_flight),
        )?;
        spawn_control_bridge(controls, Arc::clone(&control_queue), event_tx)?;
        let _stop_guard = UdpReaderStopGuard::new(stop, &self.socket);

        let mut next_maintenance = Instant::now();
        loop {
            if self.drain_controls(&control_queue)? {
                return Ok(());
            }
            let now = Instant::now();
            if now >= next_maintenance {
                self.expire_state()?;
                self.tick_dht();
                next_maintenance = now + Duration::from_secs(1);
            }
            if self.idle_shutdown_due(now)? {
                return Ok(());
            }
            let wait = next_maintenance.saturating_duration_since(Instant::now());
            match events.recv_timeout(wait) {
                Ok(first) => {
                    if self.handle_runtime_event(first, &udp_in_flight, &control_queue)? {
                        return Ok(());
                    }
                    for _ in 1..MAX_LOOP_BATCH {
                        if self.drain_controls(&control_queue)? {
                            return Ok(());
                        }
                        match events.try_recv() {
                            Ok(event) => {
                                if self.handle_runtime_event(
                                    event,
                                    &udp_in_flight,
                                    &control_queue,
                                )? {
                                    return Ok(());
                                }
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "event channel stopped",
                                )
                                .into());
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(
                        io::Error::new(io::ErrorKind::BrokenPipe, "event channel stopped").into(),
                    );
                }
            }
        }
    }

    fn drain_controls(
        &mut self,
        control_queue: &Mutex<VecDeque<ControlMessage>>,
    ) -> Result<bool, Box<dyn Error>> {
        loop {
            let next = {
                let mut queue = control_queue
                    .lock()
                    .map_err(|_| io::Error::other("control queue lock poisoned"))?;
                queue.pop_front()
            };
            let Some(control) = next else {
                return Ok(false);
            };
            self.handle_control(control);
            if self.idle_shutdown_due(Instant::now())? {
                return Ok(true);
            }
        }
    }

    fn handle_runtime_event(
        &mut self,
        event: RuntimeEvent,
        udp_in_flight: &AtomicUsize,
        control_queue: &Mutex<VecDeque<ControlMessage>>,
    ) -> Result<bool, Box<dyn Error>> {
        match event {
            RuntimeEvent::Tun(packet) => {
                if let Some(in_flight) = self.aux.tun_in_flight.as_ref() {
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                }
                self.handle_tun_packet(packet.as_slice())?;
                Ok(false)
            }
            RuntimeEvent::TunClosed => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN reader stopped").into())
            }
            RuntimeEvent::Udp(packet, address) => {
                udp_in_flight.fetch_sub(1, Ordering::AcqRel);
                self.handle_datagram(packet.as_slice(), address)?;
                Ok(false)
            }
            RuntimeEvent::UdpClosed(error) => Err(error.into()),
            RuntimeEvent::ControlReady => self.drain_controls(control_queue),
            RuntimeEvent::ControlClosed => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "control channel stopped").into())
            }
            RuntimeEvent::BootstrapNodes(addresses) => {
                let now = Instant::now();
                for address in addresses {
                    if !self.bootstrap_nodes.contains(&address) {
                        self.bootstrap_nodes.push(address);
                    }
                    self.remember_dht_node(DhtNode {
                        id: [0u8; 20],
                        address,
                        last_seen: now,
                        verified: false,
                    });
                }
                Ok(false)
            }
            RuntimeEvent::IdleShutdown => {
                if self.room_keys.is_none() {
                    self.should_shutdown = true;
                }
                Ok(self.idle_shutdown_due(Instant::now())?)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn classifies_oversized_and_transient_udp_recv_errors() {
        let oversized = io::Error::from_raw_os_error(WSAEMSGSIZE);
        assert_eq!(is_oversized_udp_recv_error(&oversized), cfg!(windows));
        assert!(is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(!is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn udp_slot_reservation_enforces_hard_cap() {
        let in_flight = AtomicUsize::new(0);
        for _ in 0..MAX_QUEUED_UDP {
            assert!(try_reserve_slot(&in_flight, MAX_QUEUED_UDP));
        }
        assert!(!try_reserve_slot(&in_flight, MAX_QUEUED_UDP));
        in_flight.fetch_sub(1, Ordering::AcqRel);
        assert!(try_reserve_slot(&in_flight, MAX_QUEUED_UDP));
    }

    #[test]
    fn packet_buf_recycles_buffer_on_drop() {
        let (tx, rx) = mpsc::sync_channel(4);
        let mut raw = vec![0u8; MAX_PACKET_BYTES];
        raw[..4].copy_from_slice(&[1, 2, 3, 4]);
        let pkt = PacketBuf::pooled(raw, 4, tx);
        assert_eq!(pkt.as_slice(), &[1, 2, 3, 4]);
        drop(pkt);
        let recycled = rx.try_recv().expect("buffer should recycle on drop");
        assert_eq!(recycled.len(), MAX_PACKET_BYTES);
    }
}
