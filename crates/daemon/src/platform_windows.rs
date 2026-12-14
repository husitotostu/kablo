use crate::cli_args::Options;
use kablo_daemon::control::ControlMessage;
use kablo_daemon::runtime::{
    try_reserve_tun_slot, PacketBuf, RuntimeEvent, TunWriter, PACKET_POOL_CAPACITY,
    RUNTIME_EVENT_CAPACITY,
};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_platform_windows::{
    configure_adapter, open_or_create_adapter, secure_state_directory, PipeListener,
    WintunPacketWriter,
};
use kablo_tun::FIXED_MTU;
use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONCURRENT_PIPE_WORKERS: usize = 16;
const MAX_CONSECUTIVE_PIPE_ERRORS: u32 = 32;

pub(crate) struct PlatformHandles {
    pub(crate) tun: TunWriter,
    pub(crate) event_tx: SyncSender<RuntimeEvent>,
    pub(crate) event_rx: Receiver<RuntimeEvent>,
    pub(crate) control_rx: Receiver<ControlMessage>,
    pub(crate) gui_clients: Arc<AtomicUsize>,
    pub(crate) last_gui_activity: Arc<Mutex<Instant>>,
    pub(crate) tun_in_flight: Arc<AtomicUsize>,
    pub(crate) tun_stop: Arc<AtomicBool>,
}

struct ActiveWorkerGuard(Arc<AtomicUsize>);

impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_worker(counter: &Arc<AtomicUsize>) -> Option<ActiveWorkerGuard> {
    let mut current = counter.load(Ordering::Acquire);
    while current < MAX_CONCURRENT_PIPE_WORKERS {
        match counter.compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveWorkerGuard(Arc::clone(counter))),
            Err(observed) => current = observed,
        }
    }
    None
}

pub(crate) fn init_platform(
    options: &Options,
    local_ip: Ipv4Addr,
    identity: &Arc<IdentityStore>,
    peers: &Arc<Mutex<KnownPeers>>,
) -> Result<PlatformHandles, Box<dyn Error>> {
    secure_state_directory(&options.state_dir)?;
    let adapter = open_or_create_adapter()?;
    let mtu = u32::try_from(FIXED_MTU)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MTU"))?;
    configure_adapter(adapter.luid(), local_ip, mtu)?;
    let session = adapter.start_session()?;
    let tun_writer = WintunPacketWriter::new(Arc::clone(&session));

    let control_pipe = options
        .socket
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid control pipe name"))?
        .to_string();
    let gui_pipe = options
        .gui_socket
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid GUI pipe name"))?
        .to_string();

    let mut control_listener = PipeListener::bind(&control_pipe)?;
    let mut gui_listener = PipeListener::bind(&gui_pipe)?;

    let ipc_identity = Arc::clone(identity);
    let ipc_peers = Arc::clone(peers);
    let control_workers = Arc::new(AtomicUsize::new(0));
    thread::Builder::new()
        .name("kablo-ipc".to_string())
        .spawn(move || {
            let mut consecutive_errors = 0u32;
            loop {
                let stream = match control_listener.accept() {
                    Ok(stream) => {
                        consecutive_errors = 0;
                        stream
                    }
                    Err(error) => {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        if consecutive_errors >= MAX_CONSECUTIVE_PIPE_ERRORS {
                            tracing::error!(%error, "control Named Pipe accept failed repeatedly; stopping listener");
                            break;
                        }
                        if consecutive_errors == 1 || consecutive_errors % 8 == 0 {
                            tracing::warn!(%error, "control Named Pipe accept failed; retrying");
                        }
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                };
                let Some(guard) = try_acquire_worker(&control_workers) else {
                    tracing::warn!("control Named Pipe concurrency limit reached");
                    drop(stream);
                    continue;
                };
                let worker_identity = Arc::clone(&ipc_identity);
                let worker_peers = Arc::clone(&ipc_peers);
                if thread::Builder::new()
                    .name("kablo-ipc-worker".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        if kablo_daemon::handle_ipc_pipe_stream(
                            stream,
                            &worker_identity,
                            &worker_peers,
                        )
                        .is_err()
                        {
                            tracing::warn!("local control Named Pipe request failed");
                        }
                    })
                    .is_err()
                {
                    tracing::warn!("failed to spawn control Named Pipe worker");
                }
            }
        })?;

    let (event_tx, event_rx) = mpsc::sync_channel::<RuntimeEvent>(RUNTIME_EVENT_CAPACITY);
    let (control_tx, control_rx) = mpsc::sync_channel::<ControlMessage>(64);
    let gui_clients = Arc::new(AtomicUsize::new(0));
    let last_gui_activity = Arc::new(Mutex::new(Instant::now()));
    let worker_gui_clients = Arc::clone(&gui_clients);
    let worker_last_gui_activity = Arc::clone(&last_gui_activity);
    let gui_workers = Arc::new(AtomicUsize::new(0));
    let gui_event_tx = event_tx.clone();
    thread::Builder::new()
        .name("kablo-gui-ipc".to_string())
        .spawn(move || {
            let mut consecutive_errors = 0u32;
            loop {
                let stream = match gui_listener.accept() {
                    Ok(stream) => {
                        consecutive_errors = 0;
                        stream
                    }
                    Err(error) => {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        if consecutive_errors >= MAX_CONSECUTIVE_PIPE_ERRORS {
                            tracing::error!(%error, "GUI Named Pipe accept failed repeatedly; stopping listener");
                            break;
                        }
                        if consecutive_errors == 1 || consecutive_errors % 8 == 0 {
                            tracing::warn!(%error, "GUI Named Pipe accept failed; retrying");
                        }
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                };
                let Some(guard) = try_acquire_worker(&gui_workers) else {
                    tracing::warn!("GUI Named Pipe concurrency limit reached");
                    drop(stream);
                    continue;
                };
                let clients = Arc::clone(&worker_gui_clients);
                let activity = Arc::clone(&worker_last_gui_activity);
                let tx = control_tx.clone();
                let shutdown_tx = gui_event_tx.clone();
                if thread::Builder::new()
                    .name("kablo-gui-ipc-worker".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        let result = kablo_daemon::control::serve_pipe_stream_tracked(
                            stream, &tx, &clients, &activity,
                        );
                        let requested_shutdown = matches!(&result, Ok(true));
                        if result.is_err() {
                            tracing::debug!("local GUI Named Pipe request failed");
                        }
                        if requested_shutdown && shutdown_tx.send(RuntimeEvent::IdleShutdown).is_err()
                        {
                            tracing::error!("idle shutdown channel stopped");
                        }
                    })
                    .is_err()
                {
                    tracing::warn!("failed to spawn GUI Named Pipe worker");
                }
            }
        })?;

    let tun_in_flight = Arc::new(AtomicUsize::new(0));
    let tun_stop = Arc::new(AtomicBool::new(false));
    let tun_event_tx = event_tx.clone();
    let reader_session = Arc::clone(&session);
    let reader_in_flight = Arc::clone(&tun_in_flight);
    let reader_stop = Arc::clone(&tun_stop);
    thread::Builder::new()
        .name("kablo-tun-reader".to_string())
        .spawn(move || {
            let (pool_tx, pool_rx) = mpsc::sync_channel::<Vec<u8>>(PACKET_POOL_CAPACITY);
            let mut buffer = Vec::with_capacity(FIXED_MTU);
            loop {
                match reader_session.receive_packet_into_until(&mut buffer, &reader_stop) {
                    Ok(false) => return,
                    Ok(true) => {
                        let length = buffer.len();
                        if length > FIXED_MTU {
                            buffer.clear();
                            if buffer.capacity() > FIXED_MTU * 2 {
                                buffer.shrink_to(FIXED_MTU);
                            }
                            continue;
                        }
                        if !try_reserve_tun_slot(&reader_in_flight) {
                            continue;
                        }
                        let mut next_buf = pool_rx
                            .try_recv()
                            .unwrap_or_else(|_| Vec::with_capacity(FIXED_MTU));
                        if next_buf.capacity() > FIXED_MTU * 2 {
                            next_buf.clear();
                            next_buf.shrink_to(FIXED_MTU);
                        }
                        let packet = PacketBuf::pooled(
                            std::mem::replace(&mut buffer, next_buf),
                            length,
                            pool_tx.clone(),
                        );
                        match tun_event_tx.try_send(RuntimeEvent::Tun(packet)) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                reader_in_flight.fetch_sub(1, Ordering::AcqRel);
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                reader_in_flight.fetch_sub(1, Ordering::AcqRel);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        if !reader_stop.load(Ordering::Acquire) {
                            let _ = tun_event_tx.send(RuntimeEvent::TunClosed);
                        }
                        return;
                    }
                }
            }
        })?;

    Ok(PlatformHandles {
        tun: tun_writer,
        event_tx,
        event_rx,
        control_rx,
        gui_clients,
        last_gui_activity,
        tun_in_flight,
        tun_stop,
    })
}
