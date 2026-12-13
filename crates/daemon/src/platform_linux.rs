use crate::cli_args::Options;
use kablo_daemon::control::ControlMessage;
use kablo_daemon::runtime::{RuntimeEvent, TunWriter, RUNTIME_EVENT_CAPACITY};
use kablo_daemon::storage::{IdentityStore, KnownPeers};
use kablo_daemon::tun_setup::{
    configure_tun, ensure_route_available, ensure_tun_name_available, lookup_group_gid,
    process_ids, read_tun, verify_tun_route, VIRTUAL_NETWORK,
};
use kablo_platform_linux::{drop_all_capabilities_and_verify, TunDevice};
use std::error::Error;
use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONCURRENT_IPC_WORKERS: usize = 16;

fn should_stop_accepting(label: &str, error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::WouldBlock
    ) {
        return false;
    }
    if matches!(error.raw_os_error(), Some(libc::EBADF | libc::EINVAL)) {
        tracing::error!(%error, "{label} listener stopped");
        return true;
    }
    tracing::warn!(%error, "{label} accept failed; retrying");
    thread::sleep(Duration::from_millis(50));
    false
}

struct WorkerSlot(Arc<AtomicUsize>);

impl WorkerSlot {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_IPC_WORKERS {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(next) => current = next,
            }
        }
    }
}

impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct PlatformHandles {
    pub(crate) tun: TunWriter,
    pub(crate) event_tx: SyncSender<RuntimeEvent>,
    pub(crate) event_rx: Receiver<RuntimeEvent>,
    pub(crate) control_rx: Receiver<ControlMessage>,
    pub(crate) gui_clients: Arc<AtomicUsize>,
    pub(crate) last_gui_activity: Arc<Mutex<Instant>>,
}

pub(crate) fn init_platform(
    options: &Options,
    local_ip: Ipv4Addr,
    identity: &Arc<IdentityStore>,
    peers: &Arc<Mutex<KnownPeers>>,
) -> Result<PlatformHandles, Box<dyn Error>> {
    ensure_route_available()?;
    ensure_tun_name_available(&options.tun)?;
    let tun_name = CString::new(options.tun.as_str())?;
    let mut device = TunDevice::open(&tun_name)?;
    configure_tun(&options.tun, local_ip)?;
    verify_tun_route(&options.tun)?;
    let tun_reader = device.file_mut().try_clone()?;
    let tun_writer = device.file_mut().try_clone()?;

    drop_all_capabilities_and_verify()?;
    tracing::info!(
        interface = %options.tun,
        address = %local_ip,
        network = VIRTUAL_NETWORK,
        "TUN configured and Linux capabilities dropped"
    );

    let listener = kablo_daemon::install_unix_socket_with_mode(&options.socket, 0o660)?;
    let gui_listener = kablo_daemon::install_unix_socket_with_mode(&options.gui_socket, 0o660)?;
    let (uid, gid) = process_ids()?;
    let group_gid = lookup_group_gid("kablo")?;
    let ipc_identity = Arc::clone(identity);
    let ipc_peers = Arc::clone(peers);
    let control_workers = Arc::new(AtomicUsize::new(0));
    thread::Builder::new()
        .name("kablo-ipc".to_string())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let Some(slot) = WorkerSlot::try_acquire(&control_workers) else {
                            tracing::warn!("local IPC concurrency limit reached");
                            drop(stream);
                            continue;
                        };
                        let worker_identity = Arc::clone(&ipc_identity);
                        let worker_peers = Arc::clone(&ipc_peers);
                        if thread::Builder::new()
                            .name("kablo-ipc-worker".to_string())
                            .spawn(move || {
                                let _slot = slot;
                                if kablo_daemon::handle_ipc_stream_with_locked_peers(
                                    stream,
                                    uid,
                                    gid,
                                    Some(group_gid),
                                    &worker_identity,
                                    &worker_peers,
                                )
                                .is_err()
                                {
                                    tracing::warn!("local IPC request failed");
                                }
                            })
                            .is_err()
                        {
                            tracing::error!("could not spawn local IPC worker");
                        }
                    }
                    Err(error) => {
                        if should_stop_accepting("local IPC", &error) {
                            break;
                        }
                    }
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
            for stream in gui_listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let Some(slot) = WorkerSlot::try_acquire(&gui_workers) else {
                            tracing::warn!("local GUI IPC concurrency limit reached");
                            drop(stream);
                            continue;
                        };
                        let worker_clients = Arc::clone(&worker_gui_clients);
                        let worker_activity = Arc::clone(&worker_last_gui_activity);
                        let worker_control_tx = control_tx.clone();
                        let worker_idle_tx = gui_event_tx.clone();
                        if thread::Builder::new()
                            .name("kablo-gui-ipc-worker".to_string())
                            .spawn(move || {
                                let _slot = slot;
                                worker_clients.fetch_add(1, Ordering::AcqRel);
                                match worker_activity.lock() {
                                    Ok(mut activity) => *activity = Instant::now(),
                                    Err(_) => tracing::error!("GUI activity clock lock poisoned"),
                                }
                                let result = kablo_daemon::control::serve_stream(
                                    stream,
                                    uid,
                                    gid,
                                    group_gid,
                                    &worker_control_tx,
                                );
                                let requested_shutdown = matches!(&result, Ok(true));
                                if result.is_err() {
                                    tracing::debug!("local GUI IPC request failed");
                                }
                                if worker_clients.fetch_sub(1, Ordering::AcqRel) == 0 {
                                    tracing::error!("GUI client count underflow");
                                }
                                if requested_shutdown
                                    && worker_idle_tx.send(RuntimeEvent::IdleShutdown).is_err()
                                {
                                    tracing::error!("idle shutdown channel stopped");
                                }
                            })
                            .is_err()
                        {
                            tracing::error!("could not spawn local GUI IPC worker");
                        }
                    }
                    Err(error) => {
                        if should_stop_accepting("GUI IPC", &error) {
                            break;
                        }
                    }
                }
            }
        })?;

    let tun_event_tx = event_tx.clone();
    thread::Builder::new()
        .name("kablo-tun-reader".to_string())
        .spawn(move || read_tun(tun_reader, tun_event_tx))?;

    Ok(PlatformHandles {
        tun: tun_writer,
        event_tx,
        event_rx,
        control_rx,
        gui_clients,
        last_gui_activity,
    })
}
