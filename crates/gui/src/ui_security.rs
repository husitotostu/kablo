use crate::app::KabloApp;
use crate::theme::{card_frame, status_pill};
use eframe::egui::{self, RichText};

impl KabloApp {
    pub(crate) fn security_panel(&self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        let lang = self.lang;
        let Some(status) = self.status.as_ref() else {
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(
                        lang.pick("Cannot connect to daemon.", "Daemon'a bağlanılamıyor."),
                    )
                    .color(p.text_muted),
                );
            });
            return;
        };

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |columns| {
                    if let Some(first_col) = columns.first_mut() {
                        card_frame(p).show(first_col, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(lang.pick("DHT Discovery", "DHT Keşfi"))
                                    .color(p.text_muted)
                                    .size(12.0),
                            );
                            ui.add_space(6.0);
                            let (dht_fg, dht_bg) = match status.dht_state.as_str() {
                                "ready" | "active" => (p.accent, p.accent_bg),
                                "bootstrapping" => (p.warn, p.warn_bg),
                                _ => (p.neutral_badge, p.neutral_badge_bg),
                            };
                            ui.horizontal(|ui| {
                                status_pill(ui, &status.dht_state, dht_fg, dht_bg);
                                ui.label(
                                    RichText::new(format!(
                                        "{} {}",
                                        status.dht_nodes,
                                        lang.pick("nodes", "düğüm")
                                    ))
                                    .monospace()
                                    .strong()
                                    .size(14.5)
                                    .color(p.text),
                                );
                            });
                        });
                    }

                    if let Some(second_col) = columns.get_mut(1) {
                        card_frame(p).show(second_col, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(
                                    lang.pick("Session Cryptography", "Oturum Şifrelemesi"),
                                )
                                .color(p.text_muted)
                                .size(12.0),
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                status_pill(ui, "Noise XXpsk3", p.accent, p.accent_bg);
                                ui.label(
                                    RichText::new(
                                        lang.fmt_rekey_ago(status.last_rekey_seconds_ago),
                                    )
                                    .size(12.5)
                                    .color(p.text),
                                );
                            });
                        });
                    }
                });

                ui.add_space(10.0);
                card_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(lang.pick("Security Counters", "Güvenlik Sayaçları"))
                            .strong()
                            .size(15.5)
                            .color(p.text),
                    );
                    ui.add_space(8.0);

                    let rows = [
                        (
                            lang.pick(
                                "Silently dropped malformed packets",
                                "Sessizce düşürülen bozuk paket",
                            ),
                            status.drops.malformed,
                        ),
                        (
                            lang.pick("Authentication rejections", "Kimlik doğrulama reddi"),
                            status.drops.authentication,
                        ),
                        (
                            lang.pick("Replay rejections", "Replay reddi"),
                            status.drops.replay,
                        ),
                        (
                            lang.pick("Bogon rejections", "Bogon reddi"),
                            status.drops.bogon,
                        ),
                        (
                            lang.pick(
                                "Firewall policy rejections",
                                "Güvenlik duvarı politika reddi",
                            ),
                            status.drops.policy,
                        ),
                    ];

                    egui::Grid::new("security_counters_grid")
                        .num_columns(2)
                        .striped(true)
                        .spacing([16.0, 8.0])
                        .show(ui, |ui| {
                            for (label, count) in rows {
                                ui.label(RichText::new(label).color(p.text));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let num_color =
                                            if count > 0 { p.warn } else { p.text_muted };
                                        ui.label(
                                            RichText::new(count.to_string())
                                                .monospace()
                                                .strong()
                                                .color(num_color),
                                        );
                                    },
                                );
                                ui.end_row();
                            }
                        });
                });
            });
    }
}
