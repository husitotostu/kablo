use crate::ipc::request_daemon;
use eframe::egui;
use kablo_daemon::control::{ControlRequest, ControlResponse, DaemonStatus};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const VISIBLE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const HIDDEN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const PAUSED_POLL_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) enum PollUpdate {
    Status(Box<DaemonStatus>),
    Error(String),
}

pub(crate) struct StatusPoller {
    wake_tx: Sender<()>,
    updates_rx: Receiver<PollUpdate>,
    visible: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
}

impl StatusPoller {
    pub(crate) fn spawn(socket_path: PathBuf, ctx: egui::Context) -> io::Result<Self> {
        let (wake_tx, wake_rx) = mpsc::channel();
        let (updates_tx, updates_rx) = mpsc::channel();
        let visible = Arc::new(AtomicBool::new(true));
        let enabled = Arc::new(AtomicBool::new(false));
        let worker_visible = Arc::clone(&visible);
        let worker_enabled = Arc::clone(&enabled);

        thread::Builder::new()
            .name("kablo-gui-poller".to_string())
            .spawn(move || loop {
                let wait = if !worker_enabled.load(Ordering::Acquire) {
                    PAUSED_POLL_INTERVAL
                } else if worker_visible.load(Ordering::Acquire) {
                    VISIBLE_POLL_INTERVAL
                } else {
                    HIDDEN_KEEPALIVE_INTERVAL
                };
                match wake_rx.recv_timeout(wait) {
                    Ok(()) => while wake_rx.try_recv().is_ok() {},
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                if !worker_enabled.load(Ordering::Acquire) {
                    continue;
                }
                let update = match request_daemon(&socket_path, &ControlRequest::GetStatus) {
                    Ok(ControlResponse::Status(status)) => PollUpdate::Status(status),
                    Ok(ControlResponse::Error(message)) => PollUpdate::Error(message),
                    Ok(ControlResponse::Ok) => {
                        PollUpdate::Error("unexpected daemon response".to_string())
                    }
                    Err(error) => PollUpdate::Error(error.to_string()),
                };
                if updates_tx.send(update).is_err() {
                    break;
                }
                if worker_visible.load(Ordering::Acquire) {
                    ctx.request_repaint();
                }
            })?;

        Ok(Self {
            wake_tx,
            updates_rx,
            visible,
            enabled,
        })
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        if enabled {
            self.trigger_now();
        }
    }

    pub(crate) fn set_visible(&self, visible: bool) {
        self.visible.store(visible, Ordering::Release);
        if visible && self.enabled.load(Ordering::Acquire) {
            self.trigger_now();
        }
    }

    pub(crate) fn trigger_now(&self) {
        let _ = self.wake_tx.send(());
    }

    pub(crate) fn drain_latest(&self) -> Option<PollUpdate> {
        let mut latest = None;
        loop {
            match self.updates_rx.try_recv() {
                Ok(update) => latest = Some(update),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return latest,
            }
        }
    }
}

pub(crate) fn repaint_interval(
    window_visible: bool,
    exit_requested: bool,
    startup_pending: bool,
) -> Option<Duration> {
    if exit_requested {
        Some(Duration::from_millis(100))
    } else if startup_pending {
        Some(Duration::from_millis(250))
    } else if window_visible {
        Some(Duration::from_secs(1))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_repaint_stops_when_hidden_and_throttles_when_visible() {
        assert_eq!(repaint_interval(false, false, false), None);
        assert_eq!(
            repaint_interval(true, false, false),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            repaint_interval(false, false, true),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            repaint_interval(false, true, false),
            Some(Duration::from_millis(100))
        );
    }
}
