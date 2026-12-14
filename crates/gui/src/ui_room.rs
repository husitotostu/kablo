use crate::app::KabloApp;
use crate::room::{
    can_join_room, copyable_room_credentials, generate_room_password, replace_secret_buffer,
    room_details_for_clipboard, MIN_PASSWORD_CHARS,
};
use crate::theme::{
    accent_card_frame, card_frame, danger_button, primary_button, secondary_button,
    status_pill_with_dot,
};
use eframe::egui::{self, CornerRadius, RichText, Stroke};

impl KabloApp {
    pub(crate) fn room_panel(&mut self, ui: &mut egui::Ui) {
        let active_room = self.status.as_ref().and_then(|s| s.room_name.clone());

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if let Some(room) = active_room {
                    self.active_room_card(ui, &room);
                } else {
                    self.room_form_card(ui);
                }
            });
    }

    fn active_room_card(&mut self, ui: &mut egui::Ui, room: &str) {
        let p = self.theme.palette();
        let lang = self.lang;
        let (connected, awaiting) = self.status.as_ref().map_or((0, 0), |s| {
            let conn = s
                .peers
                .iter()
                .filter(|peer| peer.state == "connected")
                .count();
            let wait = s
                .peers
                .iter()
                .filter(|peer| peer.state == "awaiting")
                .count();
            (conn, wait)
        });
        let can_copy = copyable_room_credentials(
            Some(room),
            &self.active_room_password,
            &self.room_name,
            &self.password,
        )
        .is_some();

        accent_card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                status_pill_with_dot(
                    ui,
                    lang.pick("Connected to Room", "Odaya Bağlı"),
                    p.accent,
                    p.accent_bg,
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(lang.fmt_peers_summary(connected, awaiting))
                            .color(p.text_muted)
                            .size(12.5),
                    );
                });
            });
            ui.add_space(10.0);
            ui.label(RichText::new(room).strong().size(22.0).color(p.text));
            ui.add_space(4.0);
            ui.label(
                RichText::new(lang.pick(
                    "Share your room name and password with friends so they can join your virtual LAN.",
                    "Arkadaşlarınızın sanal LAN'a katılması için oda adını ve parolasını paylaşın.",
                ))
                .color(p.text_muted),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let copy_label =
                    self.copy_button_label("room_invite", lang.pick("Copy Invite", "Davet Kopyala"));
                if ui
                    .add_enabled(can_copy, primary_button(p, copy_label))
                    .clicked()
                {
                    self.copy_room_invite(ui.ctx(), Some(room));
                }
                if ui
                    .add(danger_button(p, lang.pick("Leave Room", "Odadan Ayrıl")))
                    .clicked()
                {
                    self.leave_room();
                }
            });
        });
    }

    fn room_form_card(&mut self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        let lang = self.lang;
        let daemon_ready = self.status.is_some() && self.join_receiver.is_none();
        let joining = self.join_receiver.is_some();
        let can_join = can_join_room(&self.room_name, &self.password);
        let can_copy = copyable_room_credentials(
            None,
            &self.active_room_password,
            &self.room_name,
            &self.password,
        )
        .is_some();
        let mut submit_requested = false;

        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(lang.pick("Create or Join a Room", "Oda Oluştur veya Katıl"))
                    .strong()
                    .size(17.0)
                    .color(p.text),
            );
            ui.label(
                RichText::new(lang.pick(
                    "Rooms are deterministic and encrypted end-to-end with Noise XXpsk3. Everyone using the same room name and password meets automatically.",
                    "Odalar Noise XXpsk3 ile uçtan uca şifrelenir. Aynı oda adı ve parolayı giren herkes otomatik olarak buluşur.",
                ))
                .color(p.text_muted)
                .size(12.5),
            );
            ui.add_space(12.0);

            egui::Grid::new("room_form_grid")
                .num_columns(2)
                .spacing([12.0, 10.0])
                .min_col_width(110.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(lang.pick("Room name", "Oda adı")).color(p.text));
                    let name_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.room_name)
                            .hint_text(
                                RichText::new(lang.pick("e.g. friday-lan", "örn. cuma-lan"))
                                    .color(p.text_muted),
                            )
                            .desired_width(340.0),
                    );
                    if name_resp.changed() {
                        self.clear_copy_feedback("room_invite");
                    }
                    if name_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_requested = true;
                    }
                    ui.end_row();

                    ui.label(RichText::new(lang.pick("Password", "Parola")).color(p.text));
                    ui.horizontal(|ui| {
                        let pass_resp = ui.add(
                            egui::TextEdit::singleline(&mut *self.password)
                                .id(egui::Id::new("kablo_room_password"))
                                .password(!self.show_password)
                                .hint_text(
                                    RichText::new(
                                        lang.pick("At least 12 characters", "En az 12 karakter"),
                                    )
                                    .color(p.text_muted),
                                )
                                .desired_width(250.0),
                        );
                        if pass_resp.changed() {
                            self.clear_copy_feedback("room_invite");
                        }
                        if pass_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit_requested = true;
                        }
                        let eye_label = if self.show_password {
                            lang.pick("Hide", "Gizle")
                        } else {
                            lang.pick("Show", "Göster")
                        };
                        if ui.add(secondary_button(p, eye_label)).clicked() {
                            self.show_password = !self.show_password;
                        }
                        if ui
                            .add(secondary_button(p, lang.pick("Generate", "Üret")))
                            .on_hover_text(lang.pick(
                                "Generate a strong random room password",
                                "Güçlü rastgele oda parolası üret",
                            ))
                            .clicked()
                        {
                            match generate_room_password() {
                                Ok(generated) => {
                                    replace_secret_buffer(&mut self.password, generated);
                                    self.show_password = true;
                                    self.clear_copy_feedback("room_invite");
                                }
                                Err(err) => {
                                    self.error = Some(err.to_string());
                                }
                            }
                        }
                    });
                    ui.end_row();

                    ui.label("");
                    self.password_meter(ui);
                    ui.end_row();
                });

            ui.add_space(6.0);
            egui::CollapsingHeader::new(
                RichText::new(lang.pick(
                    "Advanced: Direct Peer IP:Port",
                    "Gelişmiş: Doğrudan Eş IP:Port",
                ))
                .color(p.text_muted)
                .size(12.5),
            )
            .default_open(!self.direct_peer.trim().is_empty())
            .show(ui, |ui| {
                ui.add_space(4.0);
                let direct_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.direct_peer)
                        .hint_text(RichText::new("203.0.113.10:51820").color(p.text_muted))
                        .desired_width(340.0),
                );
                if direct_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit_requested = true;
                }
                ui.label(
                    RichText::new(lang.pick(
                        "Optional: skip DHT discovery and connect directly to a peer's UDP endpoint.",
                        "İsteğe bağlı: DHT keşfini atlayıp doğrudan bir eşin UDP adresine bağlanın.",
                    ))
                    .color(p.text_muted)
                    .size(12.0),
                );
            });

            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let primary_label = if joining {
                    lang.pick("Joining…", "Katılınıyor…")
                } else {
                    lang.pick("Create / Join Room", "Oda Oluştur / Katıl")
                };
                if ui
                    .add_enabled(daemon_ready && can_join, primary_button(p, primary_label))
                    .clicked()
                {
                    submit_requested = true;
                }
                let copy_label =
                    self.copy_button_label("room_invite", lang.pick("Copy Invite", "Davet Kopyala"));
                if ui
                    .add_enabled(can_copy, secondary_button(p, copy_label))
                    .clicked()
                {
                    self.copy_room_invite(ui.ctx(), None);
                }
                if joining {
                    ui.spinner();
                    ui.label(
                        RichText::new(lang.pick("Connecting to room…", "Odaya bağlanılıyor…"))
                            .color(p.text_muted),
                    );
                } else if !daemon_ready {
                    ui.spinner();
                    ui.label(
                        RichText::new(if self.startup_receiver.is_some() {
                            lang.pick("Starting service…", "Servis başlatılıyor…")
                        } else {
                            lang.pick("Waiting for daemon…", "Daemon bekleniyor…")
                        })
                        .color(p.text_muted),
                    );
                }
            });
        });

        if submit_requested && daemon_ready && can_join {
            self.join_room();
        }
    }

    fn password_meter(&self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        let char_count = self.password.chars().count();
        let ratio = (char_count.min(MIN_PASSWORD_CHARS) as f32) / (MIN_PASSWORD_CHARS as f32);
        let ready = char_count >= MIN_PASSWORD_CHARS;
        let fill_color = if ready {
            p.accent
        } else if char_count > 0 {
            p.warn
        } else {
            p.border
        };

        ui.horizontal(|ui| {
            let bar_size = egui::vec2(140.0, 6.0);
            let (rect, _) = ui.allocate_exact_size(bar_size, egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(3), p.subtle);
            painter.rect_stroke(
                rect,
                CornerRadius::same(3),
                Stroke::new(1.0_f32, p.border),
                egui::StrokeKind::Inside,
            );
            if ratio > 0.0 {
                let filled = egui::Rect::from_min_size(
                    rect.min,
                    egui::vec2(rect.width() * ratio, rect.height()),
                );
                painter.rect_filled(filled, CornerRadius::same(3), fill_color);
            }
            let text_color = if ready { p.accent } else { p.text_muted };
            ui.label(
                RichText::new(
                    self.lang
                        .fmt_password_progress(char_count, MIN_PASSWORD_CHARS),
                )
                .color(text_color)
                .size(12.0),
            );
        });
    }

    fn copy_room_invite(&mut self, ctx: &egui::Context, active_room: Option<&str>) {
        if let Some((room_name, password)) = copyable_room_credentials(
            active_room,
            &self.active_room_password,
            &self.room_name,
            &self.password,
        ) {
            let payload = room_details_for_clipboard(&room_name, password, self.lang);
            let text = payload.as_str().to_owned();
            drop(payload);
            self.copy_with_feedback(ctx, "room_invite", text);
            self.clipboard_secret_expires_at =
                Some(std::time::Instant::now() + std::time::Duration::from_secs(45));
        }
    }
}
