use crate::app::KabloApp;
use crate::theme::{
    card_frame, danger_button, primary_button, secondary_button, subtle_frame, Palette,
};
use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};

impl KabloApp {
    pub(crate) fn ports_panel(&mut self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        let lang = self.lang;
        let (allowed_tcp, allowed_udp) = self
            .status
            .as_ref()
            .map(|s| (s.allowed_tcp.clone(), s.allowed_udp.clone()))
            .unwrap_or_default();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                card_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(lang.pick("Game Ports (Firewall)", "Oyun Portları (Güvenlik Duvarı)"))
                            .strong()
                            .size(16.5)
                            .color(p.text),
                    );
                    ui.label(
                        RichText::new(lang.pick(
                            "Default-deny firewall: only inbound ports listed below are accepted over your virtual LAN.",
                            "Varsayılan-red güvenlik duvarı: yalnızca aşağıda listelenen gelen portlar kabul edilir.",
                        ))
                        .color(p.text_muted)
                        .size(12.5),
                    );
                    ui.add_space(10.0);

                    let mut add_requested = false;
                    ui.horizontal(|ui| {
                        proto_toggle(ui, p, &mut self.port_is_tcp);
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.port_entry)
                                .hint_text(
                                    RichText::new(
                                        lang.pick("Port (e.g. 25565)", "Port (örn. 25565)"),
                                    )
                                    .color(p.text_muted),
                                )
                                .desired_width(150.0),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            add_requested = true;
                        }
                        if ui
                            .add(primary_button(p, lang.pick("Add Port", "Port Ekle")))
                            .clicked()
                        {
                            add_requested = true;
                        }
                    });
                    if add_requested {
                        self.add_port();
                    }
                });

                ui.add_space(10.0);
                let mut remove_action: Option<(u16, bool)> = None;
                ui.columns(2, |columns| {
                    if let Some(first_col) = columns.first_mut() {
                        if let Some(port) = port_list_card(
                            first_col,
                            p,
                            "TCP",
                            &allowed_tcp,
                            lang.pick("No TCP ports open.", "Açık TCP portu yok."),
                        ) {
                            remove_action = Some((port, true));
                        }
                    }
                    if let Some(second_col) = columns.get_mut(1) {
                        if let Some(port) = port_list_card(
                            second_col,
                            p,
                            "UDP",
                            &allowed_udp,
                            lang.pick("No UDP ports open.", "Açık UDP portu yok."),
                        ) {
                            remove_action = Some((port, false));
                        }
                    }
                });
                if let Some((port, is_tcp)) = remove_action {
                    self.remove_port(port, is_tcp);
                }

                ui.add_space(10.0);
                subtle_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(lang.pick(
                            "Tip: Some LAN games rely on multicast discovery. Because Kablo routes host-only 10.99.0.0/16 traffic, allow the game server port and use Direct Connect (10.99.x.y:PORT).",
                            "İpucu: Bazı LAN oyunları multicast keşfi kullanır. Kablo yalnızca 10.99.0.0/16 host-only trafiğini yönlendirdiği için sunucu portunu ekleyip Doğrudan Bağlan (10.99.x.y:PORT) kullanın.",
                        ))
                        .color(p.text_muted)
                        .size(12.0),
                    );
                });
            });

        if let Some((port, tcp)) = self.pending_sensitive_port {
            egui::Window::new(lang.pick("Security Confirmation", "Güvenlik Onayı"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(ui.ctx(), |ui| {
                    ui.set_max_width(380.0);
                    ui.label(
                        RichText::new(lang.fmt_sensitive_port_warning(port, tcp))
                            .color(p.warn)
                            .strong(),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(danger_button(p, lang.pick("Confirm", "Onayla")))
                            .clicked()
                        {
                            self.commit_port(port, tcp, true);
                        }
                        if ui
                            .add(secondary_button(p, lang.pick("Cancel", "Vazgeç")))
                            .clicked()
                        {
                            self.pending_sensitive_port = None;
                        }
                    });
                });
        }
    }
}

fn proto_toggle(ui: &mut egui::Ui, p: Palette, port_is_tcp: &mut bool) {
    egui::Frame::new()
        .fill(p.subtle)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (label, value) in [("TCP", true), ("UDP", false)] {
                    let selected = *port_is_tcp == value;
                    let (bg, fg) = if selected {
                        (p.accent_fill, p.on_accent)
                    } else {
                        (egui::Color32::TRANSPARENT, p.text_muted)
                    };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(label).color(fg).strong().size(12.5))
                                .fill(bg)
                                .stroke(Stroke::NONE)
                                .corner_radius(CornerRadius::same(4))
                                .min_size(egui::vec2(44.0, 26.0)),
                        )
                        .clicked()
                    {
                        *port_is_tcp = value;
                    }
                }
            });
        });
}

fn port_list_card(
    ui: &mut egui::Ui,
    p: Palette,
    proto: &str,
    ports: &[u16],
    empty_label: &str,
) -> Option<u16> {
    let mut removed = None;
    card_frame(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(120.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(proto).strong().size(14.5).color(p.text));
            ui.label(
                RichText::new(format!("({})", ports.len()))
                    .monospace()
                    .size(12.5)
                    .color(p.text_muted),
            );
        });
        ui.add_space(8.0);
        if ports.is_empty() {
            ui.label(RichText::new(empty_label).color(p.text_muted).size(12.5));
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for &port in ports {
                egui::Frame::new()
                    .fill(p.subtle)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(
                                RichText::new(port.to_string())
                                    .monospace()
                                    .strong()
                                    .color(p.text),
                            );
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("×").color(p.danger).strong())
                                        .fill(egui::Color32::TRANSPARENT)
                                        .stroke(Stroke::NONE)
                                        .min_size(egui::vec2(18.0, 18.0)),
                                )
                                .clicked()
                            {
                                removed = Some(port);
                            }
                        });
                    });
            }
        });
    });
    removed
}
