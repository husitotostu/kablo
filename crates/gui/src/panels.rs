use crate::app::KabloApp;
use crate::presets::{
    format_bytes, format_host_identity, format_short_fingerprint, peer_state_badge, rtt_badge,
};
use crate::room::{can_join_room, copyable_room_credentials, room_details_for_clipboard};
use eframe::egui;
use std::time::{Duration, Instant};

const COPY_FEEDBACK_TTL: Duration = Duration::from_secs(5);

impl KabloApp {
    pub(crate) fn status_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            let status = self.status.as_ref();
            let connected = status.is_some();
            ui.label(if connected {
                lang.pick("Service: Running", "Servis: Çalışıyor")
            } else if self.startup_receiver.is_some() {
                lang.pick("Service: Starting…", "Servis: Başlatılıyor…")
            } else {
                lang.pick("Service: Disconnected", "Servis: Bağlı değil")
            });
            ui.separator();
            let local_identity = status.map_or_else(
                || "—".to_string(),
                |value| {
                    format_host_identity(
                        &value.local_ip,
                        value.local_hostname.as_deref(),
                        Some(value.local_os.as_str()),
                    )
                },
            );
            ui.label(lang.fmt_virtual_ip(&local_identity));
            if let Some(ip) = status.map(|value| value.local_ip.as_str()) {
                if ui.button(lang.pick("Copy IP", "IP Kopyala")).clicked() {
                    ctx.copy_text(ip.to_string());
                }
            }
            ui.separator();
            let fingerprint = status.map_or("—", |value| value.fingerprint.as_str());
            let short_fp = format_short_fingerprint(fingerprint);
            ui.label(lang.fmt_fingerprint(&short_fp))
                .on_hover_text(fingerprint);
            if ui.button(lang.pick("Copy", "Kopyala")).clicked() && connected {
                ctx.copy_text(fingerprint.to_string());
            }
            if ui
                .button(lang.switch_button_label())
                .on_hover_text(lang.switch_button_tooltip())
                .clicked()
            {
                self.lang = self.lang.toggle();
                self.tray.set_lang(self.lang);
            }
            if ui.button(lang.pick("Exit", "Çıkış")).clicked() {
                self.request_exit(ctx);
            }
        });
    }

    pub(crate) fn relogin_banner(&self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lang = self.lang;
        let frame = egui::Frame::group(ui.style())
            .fill(egui::Color32::from_rgb(72, 48, 12))
            .stroke(egui::Stroke::new(
                2.0_f32,
                egui::Color32::from_rgb(245, 178, 38),
            ))
            .inner_margin(egui::Margin::same(12));
        frame.show(ui, |ui| {
            ui.colored_label(
                egui::Color32::from_rgb(255, 214, 102),
                egui::RichText::new(lang.relogin_banner_title())
                    .strong()
                    .size(16.0),
            );
            ui.add_space(4.0);
            ui.label(lang.relogin_banner_body());
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.small(lang.relogin_quick_hint());
                ui.monospace("sg kablo -c kablo-gui");
                if ui.small_button(lang.pick("Copy", "Kopyala")).clicked() {
                    ctx.copy_text("sg kablo -c kablo-gui".to_string());
                }
            });
        });
    }

    pub(crate) fn room_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.heading(lang.pick("Room", "Oda"));
        ui.horizontal(|ui| {
            ui.label(lang.pick("Room name", "Oda adı"));
            if ui.text_edit_singleline(&mut self.room_name).changed() {
                self.room_copy_status = None;
            }
        });
        ui.horizontal(|ui| {
            ui.label(lang.pick("Password", "Parola"));
            let edit = egui::TextEdit::singleline(&mut *self.password)
                .password(!self.show_password)
                .desired_width(240.0);
            if ui.add(edit).changed() {
                self.room_copy_status = None;
            }
            if ui
                .button(if self.show_password { "🙈" } else { "👁" })
                .on_hover_text(if self.show_password {
                    lang.pick("Hide password", "Parolayı gizle")
                } else {
                    lang.pick("Show password", "Parolayı göster")
                })
                .clicked()
            {
                self.show_password = !self.show_password;
            }
        });
        ui.horizontal(|ui| {
            ui.label(lang.pick(
                "Direct Peer IP:Port (Advanced)",
                "Doğrudan Eş IP:Port (Gelişmiş)",
            ));
            ui.text_edit_singleline(&mut self.direct_peer);
        });
        let active_room = self
            .status
            .as_ref()
            .and_then(|status| status.room_name.as_deref());
        let daemon_ready = self.status.is_some() && self.join_receiver.is_none();
        let joined = active_room.is_some();
        let can_join = can_join_room(&self.room_name, &self.password);
        let can_copy = copyable_room_credentials(
            active_room,
            &self.active_room_password,
            &self.room_name,
            &self.password,
        )
        .is_some();
        ui.horizontal(|ui| {
            if joined {
                if ui.button(lang.pick("Leave Room", "Odadan Ayrıl")).clicked() {
                    self.leave_room();
                }
            } else {
                if ui
                    .add_enabled(
                        daemon_ready,
                        egui::Button::new(lang.pick("Create Room", "Oda Oluştur")),
                    )
                    .clicked()
                {
                    self.join_room();
                }
                if ui
                    .add_enabled(
                        daemon_ready,
                        egui::Button::new(lang.pick("Join Room", "Odaya Katıl")),
                    )
                    .clicked()
                {
                    self.join_room();
                }
            }
            if ui
                .add_enabled(can_copy, egui::Button::new(lang.pick("Copy", "Kopyala")))
                .clicked()
            {
                let active_room = self
                    .status
                    .as_ref()
                    .and_then(|status| status.room_name.as_deref());
                if let Some((room_name, password)) = copyable_room_credentials(
                    active_room,
                    &self.active_room_password,
                    &self.room_name,
                    &self.password,
                ) {
                    let payload = room_details_for_clipboard(&room_name, password, lang);
                    ui.ctx().copy_text(payload.as_str().to_owned());
                    drop(payload);
                    self.room_copy_status = Some((
                        lang.pick(
                            "Room credentials copied to clipboard.",
                            "Oda bilgileri panoya kopyalandı.",
                        )
                        .to_string(),
                        Instant::now() + COPY_FEEDBACK_TTL,
                    ));
                }
            }
        });
        if let Some((message, expires_at)) = &self.room_copy_status {
            if Instant::now() < *expires_at {
                ui.label(message);
            } else {
                self.room_copy_status = None;
            }
        }
        if !joined && !daemon_ready {
            ui.label(if self.startup_receiver.is_some() {
                lang.pick(
                    "Starting service, please wait…",
                    "Servis başlatılıyor, lütfen bekleyin…",
                )
            } else {
                lang.pick(
                    "Waiting for daemon connection.",
                    "Daemon bağlantısı bekleniyor.",
                )
            });
        } else if !joined && !can_join {
            ui.label(lang.pick(
                "Enter a room name and a password of at least 12 characters to create or join a room.",
                "Oda oluşturmak veya katılmak için oda adını girin ve en az 12 karakterli parola kullanın.",
            ));
        }
        if let Some(room) = self
            .status
            .as_ref()
            .and_then(|status| status.room_name.as_deref())
        {
            ui.label(lang.fmt_active_room(room));
        }
    }

    pub(crate) fn peers_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.heading(lang.pick("Peers", "Eşler"));
        let peers = match self.status.as_ref() {
            Some(status) => status.peers.clone(),
            None => Vec::new(),
        };
        if peers.is_empty() {
            ui.label(lang.pick("No peers discovered yet.", "Henüz eş bulunamadı."));
        }
        for peer in peers {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    let identity = format_host_identity(
                        &peer.virtual_ip,
                        peer.hostname.as_deref(),
                        peer.os.as_deref(),
                    );
                    ui.strong(identity);
                    if ui
                        .small_button(lang.pick("Copy IP", "IP Kopyala"))
                        .clicked()
                    {
                        ui.ctx().copy_text(peer.virtual_ip.clone());
                    }
                    let (state_text, state_color) = peer_state_badge(&peer.state, lang);
                    ui.colored_label(state_color, state_text);
                    if let Some(rtt_ms) = peer.rtt_ms {
                        let (rtt_text, rtt_color) = rtt_badge(rtt_ms);
                        ui.colored_label(rtt_color, rtt_text);
                    }
                    if peer.trust != "trusted"
                        && ui
                            .button(lang.pick("Trust (Approve)", "Güven (Onayla)"))
                            .clicked()
                    {
                        self.peer_actions(&peer, true);
                    }
                    if peer.trust != "revoked"
                        && ui
                            .button(lang.pick("Revoke (Block)", "İptal Et (Engelle)"))
                            .clicked()
                    {
                        self.peer_actions(&peer, false);
                    }
                    if ui
                        .button(lang.pick("Forget", "Unut"))
                        .on_hover_text(
                            lang.pick("Remove peer from saved list", "Eşi kayıtlı listeden sil"),
                        )
                        .clicked()
                    {
                        self.forget_peer(&peer);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let short_fp = format_short_fingerprint(&peer.fingerprint);
                    ui.label(lang.fmt_fingerprint(&short_fp))
                        .on_hover_text(&peer.fingerprint);
                    if ui.small_button(lang.pick("Copy", "Kopyala")).clicked() {
                        ui.ctx().copy_text(peer.fingerprint.clone());
                    }
                    if let Some(seconds) = peer.last_handshake_seconds_ago {
                        ui.separator();
                        ui.label(lang.fmt_handshake_ago(seconds));
                    }
                    if peer.tx_bytes > 0 || peer.rx_bytes > 0 {
                        ui.separator();
                        ui.label(format!(
                            "↑ {} · ↓ {}",
                            format_bytes(peer.tx_bytes),
                            format_bytes(peer.rx_bytes)
                        ));
                    }
                });
            });
        }
    }

    pub(crate) fn ports_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.heading(lang.pick("Game Ports (Firewall)", "Oyun Portları (Güvenlik Duvarı)"));
        ui.label(lang.pick(
            "Default-deny: only ports explicitly listed below are accepted.",
            "Varsayılan-red: yalnızca aşağıda izin verilen portlar kabul edilir.",
        ));
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.port_is_tcp, true, "TCP");
            ui.radio_value(&mut self.port_is_tcp, false, "UDP");
            ui.text_edit_singleline(&mut self.port_entry);
            if ui.button(lang.pick("Add port", "Port ekle")).clicked() {
                self.add_port();
            }
        });
        let ports = match self.status.as_ref() {
            Some(status) => (status.allowed_tcp.clone(), status.allowed_udp.clone()),
            None => (Vec::new(), Vec::new()),
        };
        ui.separator();
        ui.small(lang.pick(
            "Tip: Some LAN games rely on multicast discovery; since Kablo routes only 10.99.0.0/16 host-only traffic, allow the server port and use Direct Connect (10.99.x.y:PORT).",
            "İpucu: Bazı oyunların yerel ağ (LAN) keşfi multicast kullanır; Kablo yalnızca 10.99.0.0/16 host-only ağını yönlendirdiği için sunucu portunu ekleyip Doğrudan Bağlan (10.99.x.y:PORT) ile bağlanın.",
        ));
        ui.separator();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label("TCP");
                for port in ports.0 {
                    ui.horizontal(|ui| {
                        ui.label(port.to_string());
                        if ui.button(lang.pick("Remove", "Sil")).clicked() {
                            self.remove_port(port, true);
                        }
                    });
                }
            });
            ui.vertical(|ui| {
                ui.label("UDP");
                for port in ports.1 {
                    ui.horizontal(|ui| {
                        ui.label(port.to_string());
                        if ui.button(lang.pick("Remove", "Sil")).clicked() {
                            self.remove_port(port, false);
                        }
                    });
                }
            });
        });
        if let Some((port, tcp)) = self.pending_sensitive_port {
            egui::Window::new(lang.pick("Security confirmation", "Güvenlik onayı"))
                .collapsible(false)
                .show(ui.ctx(), |ui| {
                    ui.label(lang.fmt_sensitive_port_warning(port, tcp));
                    ui.horizontal(|ui| {
                        if ui.button(lang.pick("Confirm", "Onayla")).clicked() {
                            self.commit_port(port, tcp, true);
                        }
                        if ui.button(lang.pick("Cancel", "Vazgeç")).clicked() {
                            self.pending_sensitive_port = None;
                        }
                    });
                });
        }
    }

    pub(crate) fn security_panel(&self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.heading(lang.pick("Security Counters", "Güvenlik Sayaçları"));
        let Some(status) = self.status.as_ref() else {
            ui.label(lang.pick("Cannot connect to daemon.", "Daemon'a bağlanılamıyor."));
            return;
        };
        ui.label(lang.fmt_counter(
            "Silently dropped packets",
            "Sessizce düşürülen paket",
            status.drops.malformed,
        ));
        ui.label(lang.fmt_counter(
            "Authentication rejections",
            "Kimlik doğrulama reddi",
            status.drops.authentication,
        ));
        ui.label(lang.fmt_counter("Replay rejections", "Replay reddi", status.drops.replay));
        ui.label(lang.fmt_counter("Bogon rejections", "Bogon reddi", status.drops.bogon));
        ui.label(lang.fmt_counter("Policy rejections", "Politika reddi", status.drops.policy));
        ui.label(lang.fmt_rekey_ago(status.last_rekey_seconds_ago));
        ui.label(lang.fmt_dht_status(&status.dht_state, status.dht_nodes));
    }
}
