use crate::app::KabloApp;
use crate::presets::{
    format_bytes, format_host_identity, format_short_fingerprint, peer_state_badge, rtt_badge,
};
use crate::theme::{
    card_frame, compact_button, danger_button, mono_pill, primary_button, secondary_button,
    status_pill,
};
use eframe::egui::{self, RichText};
use kablo_daemon::control::ControlPeer;

impl KabloApp {
    pub(crate) fn peers_panel(&mut self, ui: &mut egui::Ui) {
        let p = self.theme.palette();
        let lang = self.lang;
        let in_room = self
            .status
            .as_ref()
            .and_then(|s| s.room_name.as_deref())
            .is_some();
        let peers = self
            .status
            .as_ref()
            .map(|s| s.peers.clone())
            .unwrap_or_default();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if peers.is_empty() {
                    card_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.add_space(16.0);
                            ui.label(
                                RichText::new(lang.pick("No peers yet", "Henüz eş yok"))
                                    .strong()
                                    .size(16.0)
                                    .color(p.text),
                            );
                            ui.add_space(4.0);
                            let hint = if in_room {
                                lang.pick(
                                    "Waiting for friends to join this room. Share your invite from the Room tab.",
                                    "Arkadaşlarınızın bu odaya katılması bekleniyor. Oda sekmesinden daveti paylaşın.",
                                )
                            } else {
                                lang.pick(
                                    "Create or join a room first to discover and approve peers.",
                                    "Eşleri keşfetmek ve onaylamak için önce bir oda oluşturun veya katılın.",
                                )
                            };
                            ui.label(RichText::new(hint).color(p.text_muted));
                            ui.add_space(16.0);
                        });
                    });
                    return;
                }

                for peer in &peers {
                    self.peer_card(ui, peer);
                    ui.add_space(8.0);
                }
            });
    }

    fn peer_card(&mut self, ui: &mut egui::Ui, peer: &ControlPeer) {
        let p = self.theme.palette();
        let lang = self.lang;
        let identity = format_host_identity(
            &peer.virtual_ip,
            peer.hostname.as_deref(),
            peer.os.as_deref(),
        );
        let ip_key = format!("peer_ip:{}", peer.fingerprint);
        let fp_key = format!("peer_fp:{}", peer.fingerprint);

        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(&identity)
                        .monospace()
                        .strong()
                        .size(14.5)
                        .color(p.text),
                );
                let ip_btn = self.copy_button_label(&ip_key, lang.pick("Copy IP", "IP Kopyala"));
                if ui.add(compact_button(p, ip_btn)).clicked() {
                    self.copy_with_feedback(ui.ctx(), &ip_key, peer.virtual_ip.clone());
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(rtt_ms) = peer.rtt_ms {
                        let (rtt_text, rtt_fg, rtt_bg) = rtt_badge(rtt_ms, p);
                        mono_pill(ui, &rtt_text, rtt_fg, rtt_bg);
                    }
                    let (state_text, state_fg, state_bg) = peer_state_badge(&peer.state, lang, p);
                    status_pill(ui, state_text, state_fg, state_bg);
                });
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let short_fp = format_short_fingerprint(&peer.fingerprint);
                ui.label(
                    RichText::new(lang.fmt_fingerprint(&short_fp))
                        .monospace()
                        .size(12.0)
                        .color(p.text_muted),
                )
                .on_hover_text(&peer.fingerprint);
                let fp_btn = self.copy_button_label(&fp_key, lang.pick("Copy", "Kopyala"));
                if ui.add(compact_button(p, fp_btn)).clicked() {
                    self.copy_with_feedback(ui.ctx(), &fp_key, peer.fingerprint.clone());
                }
                if let Some(seconds) = peer.last_handshake_seconds_ago {
                    ui.separator();
                    ui.label(
                        RichText::new(lang.fmt_handshake_ago(seconds))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                }
                if peer.tx_bytes > 0 || peer.rx_bytes > 0 {
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "↑ {} · ↓ {}",
                            format_bytes(peer.tx_bytes),
                            format_bytes(peer.rx_bytes)
                        ))
                        .monospace()
                        .size(12.0)
                        .color(p.text_muted),
                    );
                }
            });

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if peer.trust != "trusted" {
                    let approve_btn =
                        primary_button(p, lang.pick("Approve (Trust)", "Onayla (Güven)"));
                    if ui.add(approve_btn).clicked() {
                        self.peer_actions(peer, true);
                    }
                }
                if peer.trust != "revoked"
                    && ui
                        .add(danger_button(
                            p,
                            lang.pick("Block (Revoke)", "Engelle (İptal)"),
                        ))
                        .clicked()
                {
                    self.peer_actions(peer, false);
                }
                if ui
                    .add(secondary_button(p, lang.pick("Forget", "Unut")))
                    .on_hover_text(
                        lang.pick("Remove peer from saved list", "Eşi kayıtlı listeden sil"),
                    )
                    .clicked()
                {
                    self.forget_peer(peer);
                }
            });
        });
    }
}
