use crate::i18n::Lang;
use eframe::egui;
use kablo_daemon::control::DaemonStatus;

pub(crate) fn format_host_identity(ip: &str, hostname: Option<&str>, os: Option<&str>) -> String {
    let clean_name = hostname.map(str::trim).filter(|value| !value.is_empty());
    let clean_os = os
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != "Unknown");
    match (clean_name, clean_os) {
        (Some(name), Some(os_name)) => format!("{ip} · {name} ({os_name})"),
        (Some(name), None) => format!("{ip} · {name}"),
        (None, Some(os_name)) => format!("{ip} · ({os_name})"),
        (None, None) => ip.to_string(),
    }
}

pub(crate) fn format_short_fingerprint(fingerprint: &str) -> String {
    let Some(hex) = fingerprint.strip_prefix("sha256:") else {
        return fingerprint.to_string();
    };
    let Some(prefix) = hex.get(..8) else {
        return fingerprint.to_string();
    };
    let Some(suffix) = hex.len().checked_sub(4).and_then(|start| hex.get(start..)) else {
        return fingerprint.to_string();
    };
    format!("sha256:{prefix}…{suffix}")
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if value < MB {
        format!("{:.1} KB", value / KB)
    } else if value < GB {
        format!("{:.1} MB", value / MB)
    } else {
        format!("{:.2} GB", value / GB)
    }
}

pub(crate) fn rtt_badge(rtt_ms: u32) -> (String, egui::Color32) {
    let color = if rtt_ms < 60 {
        egui::Color32::from_rgb(90, 210, 120)
    } else if rtt_ms <= 150 {
        egui::Color32::from_rgb(240, 200, 70)
    } else {
        egui::Color32::from_rgb(240, 110, 110)
    };
    (format!("{rtt_ms} ms"), color)
}

pub(crate) fn peer_state_badge(state: &str, lang: Lang) -> (&'static str, egui::Color32) {
    match state {
        "connected" => (
            lang.pick("Connected", "Bağlı"),
            egui::Color32::from_rgb(90, 210, 120),
        ),
        "awaiting" => (
            lang.pick("Awaiting Approval", "Onay Bekliyor"),
            egui::Color32::from_rgb(240, 200, 70),
        ),
        "blocked" => (
            lang.pick("Blocked", "Engelli"),
            egui::Color32::from_rgb(240, 110, 110),
        ),
        "offline" => (lang.pick("Offline", "Çevrimdışı"), egui::Color32::GRAY),
        _ => (
            lang.pick("Offline (Untrusted)", "Çevrimdışı (Onaysız)"),
            egui::Color32::GRAY,
        ),
    }
}

pub(crate) fn peers_tab_label(status: Option<&DaemonStatus>, lang: Lang) -> String {
    let base = lang.pick("Peers", "Eşler");
    let Some(status) = status else {
        return base.to_string();
    };
    let awaiting = status
        .peers
        .iter()
        .filter(|peer| peer.state == "awaiting")
        .count();
    if awaiting > 0 {
        return match lang {
            Lang::En => format!("Peers ({awaiting} awaiting)"),
            Lang::Tr => format!("Eşler ({awaiting} onay bekliyor)"),
        };
    }
    let connected = status
        .peers
        .iter()
        .filter(|peer| peer.state == "connected")
        .count();
    if connected > 0 {
        format!("{base} ({connected})")
    } else {
        base.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kablo_daemon::control::ControlPeer;

    #[test]
    fn formats_host_identity_bytes_and_fingerprints() {
        assert_eq!(
            format_host_identity("10.99.1.2", Some("alice"), Some("Linux")),
            "10.99.1.2 · alice (Linux)"
        );
        assert_eq!(
            format_host_identity("10.99.1.2", Some("alice"), Some("Unknown")),
            "10.99.1.2 · alice"
        );
        assert_eq!(
            format_host_identity("10.99.1.2", None, Some("Windows")),
            "10.99.1.2 · (Windows)"
        );
        assert_eq!(format_host_identity("10.99.1.2", None, None), "10.99.1.2");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(
            format_short_fingerprint(
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
            ),
            "sha256:01234567…abcd"
        );
    }

    #[test]
    fn builds_peers_tab_badge_from_status() {
        let mut status = DaemonStatus::default();
        assert_eq!(peers_tab_label(Some(&status), Lang::En), "Peers");
        assert_eq!(peers_tab_label(Some(&status), Lang::Tr), "Eşler");
        status.peers.push(ControlPeer {
            virtual_ip: "10.99.1.2".to_string(),
            fingerprint: "sha256:aa".to_string(),
            trust: "trusted".to_string(),
            state: "connected".to_string(),
            last_handshake_seconds_ago: Some(1),
            hostname: Some("pc".to_string()),
            os: Some("Linux".to_string()),
            rtt_ms: Some(20),
            tx_bytes: 0,
            rx_bytes: 0,
        });
        assert_eq!(peers_tab_label(Some(&status), Lang::En), "Peers (1)");
        assert_eq!(peers_tab_label(Some(&status), Lang::Tr), "Eşler (1)");
        status.peers.push(ControlPeer {
            virtual_ip: "10.99.1.3".to_string(),
            fingerprint: "sha256:bb".to_string(),
            trust: "untrusted".to_string(),
            state: "awaiting".to_string(),
            last_handshake_seconds_ago: Some(1),
            hostname: None,
            os: None,
            rtt_ms: None,
            tx_bytes: 0,
            rx_bytes: 0,
        });
        assert_eq!(
            peers_tab_label(Some(&status), Lang::En),
            "Peers (1 awaiting)"
        );
        assert_eq!(
            peers_tab_label(Some(&status), Lang::Tr),
            "Eşler (1 onay bekliyor)"
        );
    }
}
