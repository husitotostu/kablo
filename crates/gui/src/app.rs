use crate::actions::JoinOutcome;
use crate::i18n::Lang;
use crate::poller::{repaint_interval, PollUpdate, StatusPoller};
use crate::room::{
    begin_exit, clear_all_room_secrets, clear_secret_buffer, should_cancel_close,
    should_hide_on_close,
};
use crate::service::{spawn_shutdown_worker, DEFAULT_SOCKET};
use crate::single_instance::SingleInstance;
use crate::theme::ThemeMode;
use crate::tray::{TrayAction, TrayMenu};
use eframe::egui::{self, Margin};
use kablo_daemon::control::DaemonStatus;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) struct KabloApp {
    pub(crate) ctx: egui::Context,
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
    pub(crate) poll_error: Option<String>,
    pub(crate) copy_feedback: Option<(String, Instant)>,
    pub(crate) clipboard_secret_expires_at: Option<Instant>,
    pub(crate) startup_receiver: Option<Receiver<io::Result<()>>>,
    pub(crate) startup_succeeded: bool,
    pub(crate) join_receiver: Option<Receiver<JoinOutcome>>,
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
    pub(crate) theme: ThemeMode,
    pub(crate) logo_texture: Option<egui::TextureHandle>,
}

impl KabloApp {
    pub(crate) fn new(
        tray: TrayMenu,
        single_instance: SingleInstance,
        startup_receiver: Receiver<io::Result<()>>,
        ctx: egui::Context,
        lang: Lang,
        logo_texture: Option<egui::TextureHandle>,
    ) -> io::Result<Self> {
        let socket_path = DEFAULT_SOCKET.to_string();
        let poller = StatusPoller::spawn(PathBuf::from(&socket_path), ctx.clone())?;
        Ok(Self {
            ctx,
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
            poll_error: None,
            copy_feedback: None,
            clipboard_secret_expires_at: None,
            startup_receiver: Some(startup_receiver),
            startup_succeeded: false,
            join_receiver: None,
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
            theme: ThemeMode::Dark,
            logo_texture,
        })
    }

    pub(crate) fn clear_password_widget_state(&self) {
        let id = egui::Id::new("kablo_room_password");
        self.ctx
            .data_mut(|d| d.remove::<egui::text_edit::TextEditState>(id));
    }

    pub(crate) fn clear_clipboard_secret_if_active(&mut self) {
        if self.clipboard_secret_expires_at.take().is_some() {
            self.ctx.copy_text(String::new());
        }
    }

    fn wipe_secrets(&mut self) {
        clear_all_room_secrets(
            &mut self.password,
            &mut self.active_room_password,
            &mut self.show_password,
        );
        self.clear_password_widget_state();
        self.clear_clipboard_secret_if_active();
        self.copy_feedback = None;
    }

    pub(crate) fn set_window_visible(&mut self, ctx: &egui::Context, visible: bool) {
        self.window_visible = visible;
        self.poller.set_visible(visible);
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(visible));
        if visible {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            #[cfg(windows)]
            let _ = kablo_platform_windows::show_own_window_by_title("Kablo");
        }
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
        self.clear_password_widget_state();
        self.clear_clipboard_secret_if_active();
        self.copy_feedback = None;
        self.exit_started_at = Some(Instant::now());
        if !self.window_visible {
            self.set_window_visible(ctx, true);
        }
        if self.startup_receiver.is_some() {
            self.stop_after_startup = true;
            ctx.request_repaint();
            return;
        }
        if !self.startup_succeeded && self.status.is_none() {
            self.finish_exit(ctx);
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
        match spawn_shutdown_worker(PathBuf::from(&self.socket_path), ctx.clone()) {
            Ok(receiver) => self.shutdown_receiver = Some(receiver),
            Err(error) => {
                eprintln!("Kablo service stop worker failed to start: {error}");
                self.finish_exit(ctx);
            }
        }
    }

    fn poll_service_tasks(&mut self, ctx: &egui::Context) {
        let mut startup_finished = false;
        if let Some(receiver) = self.startup_receiver.as_ref() {
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    self.startup_receiver = None;
                    self.startup_succeeded = true;
                    if !self.exit_requested && !self.stop_after_startup {
                        self.poller.set_enabled(true);
                    }
                    startup_finished = true;
                }
                Ok(Err(error)) => {
                    self.startup_receiver = None;
                    if cfg!(target_os = "linux") && error.kind() == io::ErrorKind::PermissionDenied
                    {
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
            if self.startup_succeeded {
                self.start_shutdown_worker(ctx);
            } else {
                self.finish_exit(ctx);
            }
            ctx.request_repaint();
        }
        if let Some(receiver) = self.shutdown_receiver.as_ref() {
            match receiver.try_recv() {
                Ok(Ok(())) => self.finish_exit(ctx),
                Ok(Err(err)) => {
                    eprintln!("Kablo service stop failed: {err}");
                    self.finish_exit(ctx);
                }
                Err(TryRecvError::Disconnected) => {
                    eprintln!("Kablo service stop worker ended unexpectedly.");
                    self.finish_exit(ctx);
                }
                Err(TryRecvError::Empty) => {}
            }
        }
    }
}

impl eframe::App for KabloApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(deadline) = self.clipboard_secret_expires_at {
            let now = Instant::now();
            if now >= deadline {
                self.clear_clipboard_secret_if_active();
            } else {
                ctx.request_repaint_after(deadline.saturating_duration_since(now));
            }
        }
        if let Some(started) = self.exit_started_at {
            let elapsed = started.elapsed();
            if self.service_stopped && elapsed >= Duration::from_millis(1500) {
                self.wipe_secrets();
                self.single_instance.cleanup();
                std::process::exit(0);
            }
            if !self.service_stopped && elapsed >= Duration::from_secs(5) {
                self.stop_after_startup = false;
                self.finish_exit(ctx);
            }
        }
        if self.single_instance.poll_focus_request() {
            self.set_window_visible(ctx, true);
        }
        if let Some(action) = self.tray.poll() {
            match action {
                TrayAction::ToggleVisibility => {
                    #[cfg(windows)]
                    let minimized = kablo_platform_windows::is_own_window_minimized("Kablo");
                    #[cfg(not(windows))]
                    let minimized = false;
                    let show = !self.window_visible || minimized;
                    self.set_window_visible(ctx, show);
                }
                TrayAction::Exit => {
                    ctx.request_repaint();
                    self.request_exit(ctx);
                }
            }
        }
        self.poll_service_tasks(ctx);
        self.poll_join_task();
        let close_requested = ctx.input(|input| input.viewport().close_requested());
        if should_cancel_close(close_requested, self.exit_requested, self.service_stopped) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        } else if should_hide_on_close(close_requested, self.exit_requested) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.set_window_visible(ctx, false);
        }
        if self.exit_requested {
            self.render_exiting_view(ctx);
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        if let Some(update) = self.poller.drain_latest() {
            match update {
                PollUpdate::Status(status) => {
                    if status.room_name.is_none() && self.join_receiver.is_none() {
                        clear_secret_buffer(&mut self.active_room_password);
                    }
                    self.status = Some(*status);
                    self.poll_error = None;
                }
                PollUpdate::Error(message) => {
                    clear_secret_buffer(&mut self.active_room_password);
                    self.status = None;
                    self.poll_error = Some(message);
                }
            }
        }
        let p = self.theme.palette();
        egui::TopBottomPanel::top("kablo_header")
            .frame(egui::Frame::new().fill(p.canvas).inner_margin(Margin {
                left: 16,
                right: 16,
                top: 12,
                bottom: 4,
            }))
            .show_separator_line(false)
            .show(ctx, |ui| {
                self.header_bar(ui, ctx);
            });

        if self.error.is_some() || self.poll_error.is_some() {
            egui::TopBottomPanel::bottom("kablo_error")
                .frame(egui::Frame::new().fill(p.canvas).inner_margin(Margin {
                    left: 16,
                    right: 16,
                    top: 4,
                    bottom: 12,
                }))
                .show_separator_line(false)
                .show(ctx, |ui| {
                    self.error_banner(ui);
                });
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.canvas).inner_margin(Margin {
                left: 16,
                right: 16,
                top: 8,
                bottom: 14,
            }))
            .show(ctx, |ui| match self.tab {
                0 => self.room_panel(ui),
                1 => self.peers_panel(ui),
                2 => self.ports_panel(ui),
                _ => self.security_panel(ui),
            });
        if let Some(delay) = repaint_interval(
            self.window_visible,
            self.exit_requested,
            self.startup_receiver.is_some() || self.join_receiver.is_some(),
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
