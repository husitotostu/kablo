use crate::app::KabloApp;
use crate::presets::{
    format_host_identity, format_short_fingerprint, peers_tab_label, ports_tab_label,
};
use crate::theme::{
    apply_theme, card_frame, compact_button, danger_button, secondary_button, status_pill,
    status_pill_with_dot, subtle_frame, ThemeMode,
};
use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use std::time::{Duration, Instant};

const COPY_FEEDBACK_TTL: Duration = Duration::from_secs(2);

impl KabloApp {
    pub(crate) fn copy_with_feedback(&mut self, ctx: &egui::Context, key: &str, text: String) {
        ctx.copy_text(text);
        self.copy_feedback = Some((key.to_string(), Instant::now() + COPY_FEEDBACK_TTL));
        ctx.request_repaint_after(COPY_FEEDBACK_TTL);
    }

    pub(crate) fn copy_button_label(
        &mut self,
        key: &str,
        default_label: &'static str,
    ) -> &'static str {
        if let Some((active_key, expires_at)) = &self.copy_feedback {
            if Instant::now() < *expires_at {
                if active_key == key {
                    return self.lang.pick("Copied!", "Kopyalandı!");
                }
            } else {
                self.copy_feedback = None;
            }
        }
        default_label
    }

    pub(crate) fn clear_copy_feedback(&mut self, key: &str) {
        if self
            .copy_feedback
            .as_ref()
            .is_some_and(|(active_key, _)| active_key == key)
        {
            self.copy_feedback = None;
        }
    }

    pub(crate) fn render_exiting_view(&self, ctx: &egui::Context) {
        let p = self.theme.palette();
        let heading = if self.stop_after_startup {
            self.lang.pick(
                "Service will stop once startup completes",
                "Servis başlatma tamamlanınca durdurulacak",
            )
        } else {
            self.lang.pick("Stopping service", "Servis durduruluyor")
        };
        let detail = self.lang.pick(
            "Safely stopping the network service before exiting.",
            "Kablo kapanmadan önce ağ servisi güvenli şekilde durduruluyor.",
        );
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.canvas)
                    .inner_margin(Margin::same(24)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(ui.available_height() * 0.25);
                    card_frame(p).show(ui, |ui| {
                        ui.set_max_width(420.0);
                        ui.vertical_centered(|ui| {
                            ui.spinner();
                            ui.add_space(8.0);
                            ui.label(RichText::new(heading).strong().size(16.5).color(p.text));
                            ui.add_space(4.0);
                            ui.label(RichText::new(detail).color(p.text_muted));
                        });
                    });
                });
            });
    }

    pub(crate) fn header_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.theme.palette();
        let lang = self.lang;

        ui.horizontal(|ui| {
            if let Some(tex) = self.logo_texture.as_ref() {
                ui.add(
                    egui::Image::new((tex.id(), egui::vec2(22.0, 22.0)))
                        .corner_radius(CornerRadius::same(5)),
                );
            }
            ui.label(RichText::new("Kablo").strong().size(18.0).color(p.text));
            ui.add_space(4.0);

            let (status_text, status_fg, status_bg) = if self.status.is_some() {
                (lang.pick("Running", "Çalışıyor"), p.accent, p.accent_bg)
            } else if self.startup_receiver.is_some() {
                (
                    lang.pick("Starting...", "Başlatılıyor..."),
                    p.warn,
                    p.warn_bg,
                )
            } else {
                (
                    lang.pick("Disconnected", "Bağlı değil"),
                    p.danger,
                    p.danger_bg,
                )
            };
            status_pill_with_dot(ui, status_text, status_fg, status_bg);

            if let Some(room) = self.status.as_ref().and_then(|s| s.room_name.as_deref()) {
                let room_badge = match lang {
                    crate::i18n::Lang::En => format!("Room: {room}"),
                    crate::i18n::Lang::Tr => format!("Oda: {room}"),
                };
                status_pill(ui, &room_badge, p.accent, p.accent_bg);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(danger_button(p, lang.pick("Exit", "Çıkış")))
                    .clicked()
                {
                    self.request_exit(ctx);
                }
                if ui
                    .add(secondary_button(p, lang.switch_button_label()))
                    .on_hover_text(lang.switch_button_tooltip())
                    .clicked()
                {
                    self.lang = self.lang.toggle();
                    self.tray.set_lang(self.lang);
                }
                let theme_label = match self.theme {
                    ThemeMode::Dark => lang.pick("Light", "Açık"),
                    ThemeMode::Light => lang.pick("Dark", "Koyu"),
                };
                let theme_tip = match self.theme {
                    ThemeMode::Dark => lang.pick("Switch to Light theme", "Açık temaya geç"),
                    ThemeMode::Light => lang.pick("Switch to Dark theme", "Koyu temaya geç"),
                };
                if ui
                    .add(secondary_button(p, theme_label))
                    .on_hover_text(theme_tip)
                    .clicked()
                {
                    self.theme = self.theme.toggle();
                    apply_theme(ctx, self.theme);
                }
            });
        });

        ui.add_space(6.0);
        self.identity_strip(ui, ctx);
        if self.needs_relogin {
            ui.add_space(6.0);
            self.relogin_banner(ui, ctx);
        }
        ui.add_space(8.0);
        self.tab_bar(ui);
    }

    fn identity_strip(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.theme.palette();
        let lang = self.lang;
        let status_snapshot = self.status.as_ref().map(|s| {
            (
                s.local_ip.clone(),
                format_host_identity(
                    &s.local_ip,
                    s.local_hostname.as_deref(),
                    Some(s.local_os.as_str()),
                ),
                s.fingerprint.clone(),
            )
        });

        subtle_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.spacing_mut().button_padding = egui::vec2(8.0, 3.0);
                ui.label(
                    RichText::new(lang.pick("Virtual IP", "Sanal IP"))
                        .color(p.text_muted)
                        .size(12.0),
                );
                if let Some((ip, identity, fp)) = status_snapshot {
                    ui.label(RichText::new(identity).monospace().strong().color(p.text));
                    let ip_btn =
                        self.copy_button_label("local_ip", lang.pick("Copy IP", "IP Kopyala"));
                    if ui.add(compact_button(p, ip_btn)).clicked() {
                        self.copy_with_feedback(ctx, "local_ip", ip);
                    }
                    ui.separator();
                    ui.label(
                        RichText::new(lang.pick("Fingerprint", "Parmak izi"))
                            .color(p.text_muted)
                            .size(12.0),
                    );
                    let short_fp = format_short_fingerprint(&fp);
                    ui.label(RichText::new(short_fp).monospace().color(p.text))
                        .on_hover_text(&fp);
                    let fp_btn = self.copy_button_label("local_fp", lang.pick("Copy", "Kopyala"));
                    if ui.add(compact_button(p, fp_btn)).clicked() {
                        self.copy_with_feedback(ctx, "local_fp", fp);
                    }
                } else {
                    ui.label(RichText::new("—").monospace().color(p.text_muted));
                }
            });
        });
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        let lang = self.lang;
        let peers_label = peers_tab_label(self.status.as_ref(), lang);
        let ports_label = ports_tab_label(self.status.as_ref(), lang);
        let awaiting_peers = self
            .status
            .as_ref()
            .is_some_and(|s| s.peers.iter().any(|peer| peer.state == "awaiting"));

        let tabs = [
            lang.pick("Room", "Oda"),
            peers_label.as_str(),
            ports_label.as_str(),
            lang.pick("Security", "Güvenlik"),
        ];

        egui::Frame::new()
            .fill(p.subtle)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(4))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for (index, label) in tabs.iter().enumerate() {
                        let selected = self.tab == index;
                        let is_awaiting_tab = index == 1 && awaiting_peers && !selected;
                        let (bg, fg, stroke) = if selected {
                            (p.accent_fill, p.on_accent, Stroke::new(1.0_f32, p.accent))
                        } else if is_awaiting_tab {
                            (
                                p.warn_bg,
                                p.warn,
                                Stroke::new(1.0_f32, p.warn.gamma_multiply(0.5)),
                            )
                        } else {
                            (egui::Color32::TRANSPARENT, p.text_muted, Stroke::NONE)
                        };
                        let text = RichText::new(*label).color(fg).strong();
                        let btn = egui::Button::new(text)
                            .fill(bg)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(egui::vec2(0.0, 30.0));
                        if ui.add(btn).clicked() {
                            self.tab = index;
                        }
                    }
                });
            });
    }

    pub(crate) fn relogin_banner(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = self.theme.palette();
        let lang = self.lang;
        egui::Frame::new()
            .fill(p.warn_bg)
            .stroke(Stroke::new(1.5_f32, p.warn))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(lang.relogin_banner_title())
                        .color(p.warn)
                        .strong()
                        .size(14.5),
                );
                ui.add_space(4.0);
                ui.label(RichText::new(lang.relogin_banner_body()).color(p.text));
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(lang.relogin_quick_hint())
                            .color(p.text_muted)
                            .size(12.0),
                    );
                    ui.label(
                        RichText::new("sg kablo -c kablo-gui")
                            .monospace()
                            .color(p.text),
                    );
                    let label = self.copy_button_label("relogin_cmd", lang.pick("Copy", "Kopyala"));
                    if ui.small_button(label).clicked() {
                        self.copy_with_feedback(
                            ctx,
                            "relogin_cmd",
                            "sg kablo -c kablo-gui".to_string(),
                        );
                    }
                });
            });
    }

    pub(crate) fn error_banner(&mut self, ui: &mut egui::Ui) {
        let Some(message) = self.error.clone().or_else(|| self.poll_error.clone()) else {
            return;
        };
        let p = self.theme.palette();
        let dismissible = self.error.is_some();
        egui::Frame::new()
            .fill(p.danger_bg)
            .stroke(Stroke::new(1.0_f32, p.danger.gamma_multiply(0.7)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(message).color(p.danger));
                    if dismissible {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("×").color(p.danger).strong())
                                        .fill(egui::Color32::TRANSPARENT)
                                        .stroke(Stroke::NONE)
                                        .min_size(egui::vec2(24.0, 24.0)),
                                )
                                .clicked()
                            {
                                self.error = None;
                            }
                        });
                    }
                });
            });
    }
}
