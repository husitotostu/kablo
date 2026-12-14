use std::env;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    En,
    Tr,
}

impl Lang {
    pub(crate) fn detect() -> Self {
        for key in ["KABLO_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(value) = env::var(key) {
                if let Some(lang) = Self::parse(&value) {
                    return lang;
                }
            }
        }
        #[cfg(windows)]
        if let Some(locale) = kablo_platform_windows::detect_user_locale() {
            if let Some(lang) = Self::parse(&locale) {
                return lang;
            }
        }
        Self::En
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("tr") {
            Some(Self::Tr)
        } else if lower.starts_with("en") || lower == "c" || lower == "posix" {
            Some(Self::En)
        } else {
            None
        }
    }

    pub(crate) fn toggle(self) -> Self {
        match self {
            Self::En => Self::Tr,
            Self::Tr => Self::En,
        }
    }

    pub(crate) fn switch_button_label(self) -> &'static str {
        match self {
            Self::En => "TR",
            Self::Tr => "EN",
        }
    }

    pub(crate) fn switch_button_tooltip(self) -> &'static str {
        match self {
            Self::En => "Türkçeye geç",
            Self::Tr => "Switch to English",
        }
    }

    pub(crate) fn pick(self, en: &'static str, tr: &'static str) -> &'static str {
        match self {
            Self::En => en,
            Self::Tr => tr,
        }
    }

    pub(crate) fn fmt_service_start_failed(self, error: &impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Could not start Kablo service: {error}"),
            Self::Tr => format!("Kablo servisi başlatılamadı: {error}"),
        }
    }

    pub(crate) fn fmt_ipc_timeout(self, secs: u64) -> String {
        match self {
            Self::En => format!(
                "service started, but GUI IPC endpoint was not ready within {secs}s (check `kablo logs`)"
            ),
            Self::Tr => format!(
                "servis başladı ancak GUI IPC uç noktası {secs} saniye içinde hazır olmadı (`kablo logs` çıktısını kontrol edin)"
            ),
        }
    }

    pub(crate) fn ipc_permission_denied(self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            self.pick(
                "Permission denied on /run/kablo/gui.sock — please log out and log back in so 'kablo' group membership takes effect.",
                "/run/kablo/gui.sock erişimi reddedildi — 'kablo' grubunun aktif olması için oturumu kapatıp tekrar açın.",
            )
        }
        #[cfg(windows)]
        {
            self.pick(
                "Access denied to Kablo Named Pipe — re-run kablo-setup.exe (or install.bat) from this Windows user account so permissions match your user.",
                "Kablo Named Pipe erişimi reddedildi — izinlerin bu kullanıcıya tanımlanması için kablo-setup.exe (veya install.bat) kurulumunu bu Windows hesabından tekrar çalıştırın.",
            )
        }
    }

    pub(crate) fn relogin_banner_title(self) -> &'static str {
        self.pick(
            "⚠ ACTION REQUIRED: Log out and log back in",
            "⚠ GEREKLİ ADIM: Oturumu kapatıp tekrar açın",
        )
    }

    pub(crate) fn relogin_banner_body(self) -> &'static str {
        self.pick(
            "Kablo was just installed and your user was added to the 'kablo' group, but your current desktop session does not have this group yet. Log out and log back in (or reboot), then reopen Kablo.",
            "Kablo yeni kuruldu ve kullanıcınız 'kablo' grubuna eklendi, ancak mevcut masaüstü oturumunuzda bu grup henüz aktif değil. Oturumu kapatıp tekrar açın (veya bilgisayarı yeniden başlatın), ardından Kablo'yu yeniden başlatın.",
        )
    }

    pub(crate) fn relogin_quick_hint(self) -> &'static str {
        self.pick(
            "Or test immediately in a terminal:",
            "Ya da oturumu kapatmadan terminalden test edin:",
        )
    }

    pub(crate) fn service_failed_after_start(self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            self.pick(
                "kablo.service failed right after starting; run `kablo logs` to inspect the error",
                "kablo.service başlatıldıktan hemen sonra durdu; hata ayrıntısı için `kablo logs` komutunu çalıştırın",
            )
        }
        #[cfg(windows)]
        {
            self.pick(
                "KabloService stopped right after starting; check %ProgramData%\\Kablo\\logs\\daemon.log or run `kablo logs --once`",
                "KabloService başlatıldıktan hemen sonra durdu; %ProgramData%\\Kablo\\logs\\daemon.log dosyasını veya `kablo logs --once` çıktısını kontrol edin",
            )
        }
    }

    pub(crate) fn fmt_fingerprint(self, short_fp: &str) -> String {
        match self {
            Self::En => format!("Fingerprint: {short_fp}"),
            Self::Tr => format!("Parmak izi: {short_fp}"),
        }
    }

    pub(crate) fn fmt_handshake_ago(self, seconds: u64) -> String {
        match self {
            Self::En => format!("Handshake: {seconds}s ago"),
            Self::Tr => format!("El sıkışma: {seconds} sn önce"),
        }
    }

    pub(crate) fn fmt_sensitive_port_warning(self, port: u16, tcp: bool) -> String {
        let proto = if tcp { "TCP" } else { "UDP" };
        match self {
            Self::En => {
                format!("{proto} port {port} (SSH/SMB/RDP) exposes sensitive access. Continue?")
            }
            Self::Tr => format!(
                "{port} numaralı {proto} portu (SSH/SMB/RDP) hassas erişim açar. Devam edilsin?"
            ),
        }
    }

    pub(crate) fn fmt_rekey_ago(self, seconds: Option<u64>) -> String {
        match (self, seconds) {
            (Self::En, Some(s)) => format!("Last rekey: {s} seconds ago"),
            (Self::En, None) => "Last rekey: None yet".to_string(),
            (Self::Tr, Some(s)) => format!("Son rekey: {s} saniye önce"),
            (Self::Tr, None) => "Son rekey: Henüz yok".to_string(),
        }
    }

    pub(crate) fn fmt_password_progress(self, len: usize, min: usize) -> String {
        if len >= min {
            match self {
                Self::En => format!("Ready ({len} chars)"),
                Self::Tr => format!("Hazır ({len} karakter)"),
            }
        } else {
            match self {
                Self::En => format!("{len} / {min} chars minimum"),
                Self::Tr => format!("En az {len} / {min} karakter"),
            }
        }
    }

    pub(crate) fn fmt_peers_summary(self, connected: usize, awaiting: usize) -> String {
        match (self, awaiting > 0) {
            (Self::En, true) => format!("{connected} connected · {awaiting} awaiting approval"),
            (Self::En, false) => format!("{connected} connected"),
            (Self::Tr, true) => format!("{connected} bağlı · {awaiting} onay bekliyor"),
            (Self::Tr, false) => format!("{connected} bağlı"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_english_and_turkish_locale_values() {
        assert_eq!(Lang::parse("tr_TR.UTF-8"), Some(Lang::Tr));
        assert_eq!(Lang::parse("TR"), Some(Lang::Tr));
        assert_eq!(Lang::parse("en_US.UTF-8"), Some(Lang::En));
        assert_eq!(Lang::parse("C"), Some(Lang::En));
        assert_eq!(Lang::parse("   "), None);
        assert_eq!(Lang::En.toggle(), Lang::Tr);
        assert_eq!(Lang::Tr.toggle(), Lang::En);
    }
}
