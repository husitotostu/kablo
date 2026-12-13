use crate::i18n::Lang;
use crate::ipc::request_daemon_with_timeout;
use crate::poller::{repaint_interval, PollUpdate, StatusPoller};
use crate::room::{clear_all_room_secrets, clear_secret_buffer};
use crate::service::{
    execute_shutdown_sequence, stop_service, wait_for_socket_closed, DEFAULT_SOCKET,
    EXIT_IPC_TIMEOUT,
};
use crate::single_instance::SingleInstance;
use crate::tray::{TrayAction, TrayMenu};
use eframe::egui;
use kablo_daemon::control::DaemonStatus;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) struct KabloApp {
    pub(crate) tray: TrayMenu,
    pub(crate) single_instance: SingleInstance,
    pub(crate) poller: StatusPoller,
    pub(crate) socket_path: String,
    pub(crate) room_name: String,
    pub(crate) password: Zeroizing<String>,
    pub(crate) active_room_password: Zeroizing<String>,
    pub(crate) direct_peer: String,
    pub(crate) show_password: bool,
    pub(crate) status: Option<DaemonStatus>,
    pub(crate) error: Option<String>,
    pub(crate) room_copy_status: Option<(String, Instant)>,
    pub(crate) startup_receiver: Option<Receiver<io::Result<()>>>,
    pub(crate) shutdown_receiver: Option<Receiver<io::Result<()>>>,
    pub(crate) stop_after_startup: bool,
    pub(crate) tab: usize,
    pub(crate) port_entry: String,
    pub(crate) port_is_tcp: bool,
    pub(crate) pending_sensitive_port: Option<(u16, bool)>,
    pub(crate) window_visible: bool,
    pub(crate) exit_requested: bool,
    pub(crate) service_stopped: bool,
    pub(crate) exit_started_at: Option<Instant>,
    pub(crate) needs_relogin: bool,
    pub(crate) lang: Lang,
}

impl KabloApp {
    pub(crate) fn new(
        tray: TrayMenu,
        single_instance: SingleInstance,
        startup_receiver: Receiver<io::Result<()>>,
        ctx: egui::Context,
        lang: Lang,
    ) -> io::Result<Self> {
        let socket_path = DEFAULT_SOCKET.to_string();
        let poller = StatusPoller::spawn(PathBuf::from(&socket_path), ctx)?;
        Ok(Self {
            tray,
            single_instance,
            poller,
            socket_path,
            room_name: String::new(),
            password: Zeroizing::new(String::new()),
            active_room_password: Zeroizing::new(String::new()),
            direct_peer: String::new(),
            show_password: false,
            status: None,
            error: None,
            room_copy_status: None,
            startup_receiver: Some(startup_receiver),
            shutdown_receiver: None,
            stop_after_startup: false,
            tab: 0,
            port_entry: String::new(),
            port_is_tcp: true,
            pending_sensitive_port: None,
            window_visible: true,
            exit_requested: false,
            service_stopped: false,
            exit_started_at: None,
            needs_relogin: false,
            lang,
        })
    }

    fn wipe_secrets(&mut self) {
        clear_all_room_secrets(
            &mut self.password,
            &mut self.active_room_password,
            &mut self.show_password,
        );
        self.room_copy_status = None;
    }

    pub(crate) fn set_window_visible(&mut self, ctx: &egui::Context, visible: bool) {
        self.window_visible = visible;
        self.poller.set_visible(visible);
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(visible));
    }

    pub(crate) fn request_exit(&mut self, ctx: &egui::Context) {
        if self.exit_requested {
            return;
        }
        self.poller.set_enabled(false);
        begin_exit(
            &mut self.password,
            &mut self.active_room_password,
            &mut self.show_password,
            &mut self.exit_requested,
        );
        self.room_copy_status = None;
        if !self.window_visible {
            self.set_window_visible(ctx, true);
        }
        if self.startup_receiver.is_some() {
            self.stop_after_startup = true;
            ctx.request_repaint();
            return;
        }
        self.start_shutdown_worker(ctx);
        ctx.request_repaint();
    }

    fn finish_exit(&mut self, ctx: &egui::Context) {
        self.shutdown_receiver = None;
        self.service_stopped = true;
        self.exit_started_at = Some(Instant::now());
        self.tray.shutdown();
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        ctx.request_repaint();
    }

    fn start_shutdown_worker(&mut self, ctx: &egui::Context) {
        self.exit_started_at = Some(Instant::now());
        let path = Path::new(&self.socket_path).to_path_buf();
        let worker_ctx = ctx.clone();
        let (sender, receiver) = mpsc::channel();
        self.shutdown_receiver = Some(receiver);
        let spawn_result = thread::Builder::new()
            .name("kablo-service-stop".to_string())
            .spawn(move || {
                let result = execute_shutdown_sequence(
                    |request| request_daemon_with_timeout(&path, &request, EXIT_IPC_TIMEOUT),
                    || wait_for_socket_closed(&path),
                    stop_service,
                );
                if let Err(error) = sender.send(result) {
                    eprintln!("Kablo service stop result could not be delivered: {error}");
                }
                worker_ctx.request_repaint();
            });
        if let Err(error) = spawn_result {
            eprintln!("Kablo servisi kapatma iş parçacığı başlatılamadı: {error}");
            self.finish_exit(ctx);
        }
    }

    fn poll_service_tasks(&mut self, ctx: &egui::Context) {
        let mut startup_finished = false;
        if let Some(receiver) = self.startup_receiver.as_ref() {
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    self.startup_receiver = None;
                    if !self.exit_requested && !self.stop_after_startup {
                        self.poller.set_enabled(true);
                    }
                    startup_finished = true;
                }
                Ok(Err(error)) => {
                    self.startup_receiver = None;
                    if error.kind() == io::ErrorKind::PermissionDenied {
                        self.needs_relogin = true;
                        self.error = None;
                    } else {
                        self.error = Some(self.lang.fmt_service_start_failed(&error));
                    }
                    startup_finished = true;
                }
                Err(TryRecvError::Disconnected) => {
                    self.startup_receiver = None;
                    self.error = Some(
                        self.lang
                            .pick(
                                "Kablo service startup task ended unexpectedly.",
                                "Kablo servisi başlatma işlemi sonlandı.",
                            )
                            .to_string(),
                    );
                    startup_finished = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if startup_finished && self.stop_after_startup {
            self.stop_after_startup = false;
            self.start_shutdown_worker(ctx);
            ctx.request_repaint();
        }

        if let Some(receiver) = self.shutdown_receiver.as_ref() {
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    self.finish_exit(ctx);
                }
                Ok(Err(error)) => {
                    eprintln!("Kablo servisi durdurulurken hata oluştu: {error}");
                    self.finish_exit(ctx);
                }
                Err(TryRecvError::Disconnected) => {
                    eprintln!("Kablo servisi kapatma iş parçacığı beklenmedik şekilde sonlandı.");
                    self.finish_exit(ctx);
                }
                Err(TryRecvError::Empty) => {}
            }
        }
    }
}

impl eframe::App for KabloApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(started) = self.exit_started_at {
            let elapsed = started.elapsed();
            if self.service_stopped && elapsed >= Duration::from_millis(1500) {
                self.wipe_secrets();
                std::process::exit(0);
            }
            if !self.service_stopped
                && !self.stop_after_startup
                && elapsed >= Duration::from_secs(5)
            {
                self.finish_exit(ctx);
            }
        }
        if self.single_instance.poll_focus_request() {
            self.set_window_visible(ctx, true);
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if let Some(action) = self.tray.poll() {
            match action {
                TrayAction::ToggleVisibility => {
                    self.set_window_visible(ctx, !self.window_visible);
                }
                TrayAction::Exit => {
                    ctx.request_repaint();
                    self.request_exit(ctx);
                }
            }
        }
        self.poll_service_tasks(ctx);
        let close_requested = ctx.input(|input| input.viewport().close_requested());
        if should_cancel_close(close_requested, self.exit_requested, self.service_stopped) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        } else if should_hide_on_close(close_requested, self.exit_requested) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.set_window_visible(ctx, false);
        }
        if self.exit_requested {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.heading(if self.stop_after_startup {
                        self.lang.pick(
                            "Service will stop once startup completes",
                            "Servis başlatma tamamlanınca durdurulacak",
                        )
                    } else {
                        self.lang.pick("Stopping service", "Servis durduruluyor")
                    });
                    ui.spinner();
                    ui.label(self.lang.pick(
                        "Safely stopping the network service before exiting.",
                        "Kablo kapanmadan önce ağ servisi güvenli şekilde durduruluyor.",
                    ));
                });
            });
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        if let Some(update) = self.poller.drain_latest() {
            match update {
                PollUpdate::Status(status) => {
                    if status.room_name.is_none() {
                        clear_secret_buffer(&mut self.active_room_password);
                    }
                    self.status = Some(*status);
                    self.error = None;
                }
                PollUpdate::Error(message) => {
                    clear_secret_buffer(&mut self.active_room_password);
                    self.status = None;
                    self.error = Some(message);
                }
            }
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            self.status_bar(ui, ctx);
            if self.needs_relogin {
                self.relogin_banner(ui, ctx);
            }
            ui.separator();
            ui.horizontal(|ui| {
                let peers_label = crate::presets::peers_tab_label(self.status.as_ref(), self.lang);
                let tabs = [
                    self.lang.pick("Room", "Oda"),
                    peers_label.as_str(),
                    self.lang.pick("Game Ports", "Oyun Portları"),
                    self.lang.pick("Security", "Güvenlik"),
                ];
                for (index, label) in tabs.iter().enumerate() {
                    ui.selectable_value(&mut self.tab, index, *label);
                }
            });
            ui.separator();
            match self.tab {
                0 => self.room_panel(ui),
                1 => self.peers_panel(ui),
                2 => self.ports_panel(ui),
                _ => self.security_panel(ui),
            }
            if let Some(error) = &self.error {
                ui.separator();
                ui.colored_label(egui::Color32::LIGHT_RED, error);
            }
        });
        if let Some(delay) = repaint_interval(
            self.window_visible,
            self.exit_requested,
            self.startup_receiver.is_some(),
        ) {
            ctx.request_repaint_after(delay);
        }
    }

    #[cfg(target_os = "linux")]
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.wipe_secrets();
    }

    #[cfg(target_os = "windows")]
    fn on_exit(&mut self) {
        self.wipe_secrets();
    }
}

impl Drop for KabloApp {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

fn begin_exit(
    password: &mut Zeroizing<String>,
    active_room_password: &mut Zeroizing<String>,
    show_password: &mut bool,
    exit_requested: &mut bool,
) {
    clear_all_room_secrets(password, active_room_password, show_password);
    *exit_requested = true;
}

fn should_hide_on_close(close_requested: bool, exit_requested: bool) -> bool {
    close_requested && !exit_requested
}

fn should_cancel_close(close_requested: bool, exit_requested: bool, service_stopped: bool) -> bool {
    close_requested && exit_requested && !service_stopped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_close_hides_but_explicit_exit_is_not_cancelled() {
        assert!(should_hide_on_close(true, false));
        assert!(!should_hide_on_close(true, true));
        assert!(!should_hide_on_close(false, false));
        assert!(should_cancel_close(true, true, false));
        assert!(!should_cancel_close(true, true, true));
    }

    #[test]
    fn begin_exit_wipes_room_secrets_and_sets_exit_flag() {
        let mut password = Zeroizing::new("room password".to_string());
        let mut active_room_password = Zeroizing::new("active room password".to_string());
        let mut show_password = true;
        let mut exit_requested = false;
        begin_exit(
            &mut password,
            &mut active_room_password,
            &mut show_password,
            &mut exit_requested,
        );
        assert!(password.is_empty());
        assert!(active_room_password.is_empty());
        assert!(!show_password);
        assert!(exit_requested);
    }
}
