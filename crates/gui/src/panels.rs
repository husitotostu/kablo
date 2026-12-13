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
        ui.horizontal_wrapped(|ui| {
            let status = self.status.as_ref();
            let connected = status.is_some();
            ui.label(if connected {
                "Servis: Çalışıyor"
            } else if self.startup_receiver.is_some() {
                "Servis: Başlatılıyor…"
            } else {
                "Servis: Bağlı değil"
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
            ui.label(format!("Sanal IP: {local_identity}"));
            if let Some(ip) = status.map(|value| value.local_ip.as_str()) {
                if ui.button("IP Kopyala").clicked() {
                    ctx.copy_text(ip.to_string());
                }
            }
            ui.separator();
            let fingerprint = status.map_or("—", |value| value.fingerprint.as_str());
            let short_fp = format_short_fingerprint(fingerprint);
            ui.label(format!("Parmak izi: {short_fp}"))
                .on_hover_text(fingerprint);
            if ui.button("Kopyala").clicked() && connected {
                ctx.copy_text(fingerprint.to_string());
            }
            if ui.button("Çıkış").clicked() {
                self.request_exit(ctx);
            }
        });
    }

    pub(crate) fn room_panel(&mut self, ui: &mut egui::Ui) {
        ui.heading("Oda");
        ui.horizontal(|ui| {
            ui.label("Oda adı");
            if ui.text_edit_singleline(&mut self.room_name).changed() {
                self.room_copy_status = None;
            }
        });
        ui.horizontal(|ui| {
            ui.label("Parola");
            let edit = egui::TextEdit::singleline(&mut *self.password)
                .password(!self.show_password)
                .desired_width(240.0);
            if ui.add(edit).changed() {
                self.room_copy_status = None;
            }
            if ui
                .button(if self.show_password { "🙈" } else { "👁" })
                .on_hover_text(if self.show_password {
                    "Parolayı gizle"
                } else {
                    "Parolayı göster"
                })
                .clicked()
            {
                self.show_password = !self.show_password;
            }
        });
        ui.horizontal(|ui| {
            ui.label("Doğrudan Eş IP:Port (Gelişmiş)");
            ui.text_edit_singleline(&mut self.direct_peer);
        });
        let active_room = self
            .status
            .as_ref()
            .and_then(|status| status.room_name.as_deref());
        let daemon_ready = self.status.is_some();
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
                if ui.button("Odadan Ayrıl").clicked() {
                    self.leave_room();
                }
            } else {
                if ui
                    .add_enabled(daemon_ready, egui::Button::new("Oda Oluştur"))
                    .clicked()
                {
                    self.join_room();
                }
                if ui
                    .add_enabled(daemon_ready, egui::Button::new("Odaya Katıl"))
                    .clicked()
                {
                    self.join_room();
                }
            }
            if ui
                .add_enabled(can_copy, egui::Button::new("Kopyala"))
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
                    let payload = room_details_for_clipboard(&room_name, password);
                    ui.ctx().copy_text(payload.as_str().to_owned());
                    drop(payload);
                    self.room_copy_status = Some((
                        "Oda bilgileri panoya kopyalandı.".to_string(),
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
                "Servis başlatılıyor, lütfen bekleyin…"
            } else {
                "Daemon bağlantısı bekleniyor."
            });
        } else if !joined && !can_join {
            ui.label(
                "Oda oluşturmak veya katılmak için oda adını girin ve en az 12 karakterli parola kullanın.",
            );
        }
        if let Some(room) = self
            .status
            .as_ref()
            .and_then(|status| status.room_name.as_deref())
        {
            ui.label(format!("Aktif oda: {room}"));
        }
    }

    pub(crate) fn peers_panel(&mut self, ui: &mut egui::Ui) {
        ui.heading("Eşler");
        let peers = match self.status.as_ref() {
            Some(status) => status.peers.clone(),
            None => Vec::new(),
        };
        if peers.is_empty() {
            ui.label("Henüz eş bulunamadı.");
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
                    if ui.small_button("IP Kopyala").clicked() {
                        ui.ctx().copy_text(peer.virtual_ip.clone());
                    }
                    let (state_text, state_color) = peer_state_badge(&peer.state);
                    ui.colored_label(state_color, state_text);
                    if let Some(rtt_ms) = peer.rtt_ms {
                        let (rtt_text, rtt_color) = rtt_badge(rtt_ms);
                        ui.colored_label(rtt_color, rtt_text);
                    }
                    if peer.trust != "trusted" && ui.button("Güven (Onayla)").clicked() {
                        self.peer_actions(&peer, true);
                    }
                    if peer.trust != "revoked" && ui.button("İptal Et (Engelle)").clicked() {
                        self.peer_actions(&peer, false);
                    }
                    if ui
                        .button("Unut")
                        .on_hover_text("Eşi kayıtlı listeden sil")
                        .clicked()
                    {
                        self.forget_peer(&peer);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let short_fp = format_short_fingerprint(&peer.fingerprint);
                    ui.label(format!("Parmak izi: {short_fp}"))
                        .on_hover_text(&peer.fingerprint);
                    if ui.small_button("Kopyala").clicked() {
                        ui.ctx().copy_text(peer.fingerprint.clone());
                    }
                    if let Some(seconds) = peer.last_handshake_seconds_ago {
                        ui.separator();
                        ui.label(format!("El sıkışma: {seconds} sn önce"));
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
        ui.heading("Oyun Portları (Güvenlik Duvarı)");
        ui.label("Varsayılan-red: yalnızca aşağıda izin verilen portlar kabul edilir.");
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.port_is_tcp, true, "TCP");
            ui.radio_value(&mut self.port_is_tcp, false, "UDP");
            ui.text_edit_singleline(&mut self.port_entry);
            if ui.button("Port ekle").clicked() {
                self.add_port();
            }
        });
        let ports = match self.status.as_ref() {
            Some(status) => (status.allowed_tcp.clone(), status.allowed_udp.clone()),
            None => (Vec::new(), Vec::new()),
        };
        ui.separator();
        ui.small(
            "İpucu: Bazı oyunların yerel ağ (LAN) keşfi multicast kullanır; Kablo yalnızca 10.99.0.0/16 host-only ağını yönlendirdiği için sunucu portunu ekleyip Doğrudan Bağlan (10.99.x.y:PORT) ile bağlanın.",
        );
        ui.separator();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label("TCP");
                for port in ports.0 {
                    ui.horizontal(|ui| {
                        ui.label(port.to_string());
                        if ui.button("Sil").clicked() {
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
                        if ui.button("Sil").clicked() {
                            self.remove_port(port, false);
                        }
                    });
                }
            });
        });
        if let Some((port, tcp)) = self.pending_sensitive_port {
            egui::Window::new("Güvenlik onayı")
                .collapsible(false)
                .show(ui.ctx(), |ui| {
                    ui.label(format!(
                        "{port} numaralı {} portu (SSH/SMB/RDP) hassas erişim açar. Devam edilsin?",
                        if tcp { "TCP" } else { "UDP" }
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Onayla").clicked() {
                            self.commit_port(port, tcp, true);
                        }
                        if ui.button("Vazgeç").clicked() {
                            self.pending_sensitive_port = None;
                        }
                    });
                });
        }
    }

    pub(crate) fn security_panel(&self, ui: &mut egui::Ui) {
        ui.heading("Güvenlik Sayaçları");
        let Some(status) = self.status.as_ref() else {
            ui.label("Daemon'a bağlanılamıyor.");
            return;
        };
        ui.label(format!(
            "Sessizce düşürülen paket: {}",
            status.drops.malformed
        ));
        ui.label(format!(
            "Kimlik doğrulama reddi: {}",
            status.drops.authentication
        ));
        ui.label(format!("Replay reddi: {}", status.drops.replay));
        ui.label(format!("Bogon reddi: {}", status.drops.bogon));
        ui.label(format!("Politika reddi: {}", status.drops.policy));
        let rekey = match status.last_rekey_seconds_ago {
            Some(seconds) => format!("{seconds} saniye önce"),
            None => "Henüz yok".to_string(),
        };
        ui.label(format!("Son rekey: {rekey}"));
        ui.label(format!(
            "DHT: {} ({} düğüm)",
            status.dht_state, status.dht_nodes
        ));
    }
}
