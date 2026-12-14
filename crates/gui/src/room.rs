use crate::i18n::Lang;
use rand_core::{OsRng, RngCore};
use std::io;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MIN_PASSWORD_CHARS: usize = 12;
pub(crate) const MAX_ROOM_NAME_BYTES: usize = 128;
const PASSWORD_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

pub(crate) fn generate_room_password() -> io::Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; 16]);
    OsRng
        .try_fill_bytes(&mut *raw)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut out = Zeroizing::new(String::with_capacity(19));
    for (idx, &byte) in raw.iter().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            out.push('-');
        }
        let pos = usize::from(byte) % PASSWORD_ALPHABET.len();
        if let Some(&ch) = PASSWORD_ALPHABET.get(pos) {
            out.push(char::from(ch));
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoomValidationError {
    ControlChars,
    EmptyName,
    NameTooLong,
    ShortPassword,
}

impl RoomValidationError {
    pub(crate) fn message(self, lang: Lang) -> &'static str {
        match self {
            Self::ControlChars => lang.pick(
                "Room name cannot contain control characters.",
                "Oda adı kontrol karakteri içeremez.",
            ),
            Self::EmptyName => lang.pick("Room name cannot be empty.", "Oda adı boş olamaz."),
            Self::NameTooLong => lang.pick(
                "Room name must be at most 128 bytes.",
                "Oda adı en fazla 128 bayt olabilir.",
            ),
            Self::ShortPassword => lang.pick(
                "Password must be at least 12 characters.",
                "Parola en az 12 karakter olmalıdır.",
            ),
        }
    }
}

pub(crate) fn validate_room_credentials(
    room_name: &str,
    password: &str,
) -> Result<String, RoomValidationError> {
    if room_name.chars().any(char::is_control) {
        return Err(RoomValidationError::ControlChars);
    }
    let trimmed = room_name.trim();
    if trimmed.is_empty() {
        return Err(RoomValidationError::EmptyName);
    }
    if trimmed.len() > MAX_ROOM_NAME_BYTES {
        return Err(RoomValidationError::NameTooLong);
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(RoomValidationError::ShortPassword);
    }
    Ok(trimmed.to_string())
}

pub(crate) fn can_join_room(room_name: &str, password: &str) -> bool {
    validate_room_credentials(room_name, password).is_ok()
}

pub(crate) fn copyable_room_credentials<'a>(
    active_room_name: Option<&'a str>,
    active_room_password: &'a str,
    input_room_name: &'a str,
    input_password: &'a str,
) -> Option<(String, &'a str)> {
    if let Some(active_room) = active_room_name {
        if let Ok(valid_room) = validate_room_credentials(active_room, active_room_password) {
            return Some((valid_room, active_room_password));
        }
    }
    validate_room_credentials(input_room_name, input_password)
        .ok()
        .map(|valid_room| (valid_room, input_password))
}

pub(crate) fn clear_secret_buffer(secret: &mut Zeroizing<String>) {
    secret.zeroize();
    secret.clear();
}

pub(crate) fn replace_secret_buffer(
    target: &mut Zeroizing<String>,
    replacement: Zeroizing<String>,
) {
    clear_secret_buffer(target);
    *target = replacement;
}

pub(crate) fn clear_all_room_secrets(
    password: &mut Zeroizing<String>,
    active_room_password: &mut Zeroizing<String>,
    show_password: &mut bool,
) {
    clear_secret_buffer(password);
    clear_secret_buffer(active_room_password);
    *show_password = false;
}

pub(crate) fn room_details_for_clipboard(
    room_name: &str,
    password: &str,
    lang: Lang,
) -> Zeroizing<String> {
    match lang {
        Lang::En => Zeroizing::new(format!("Room: {room_name}\nPassword: {password}")),
        Lang::Tr => Zeroizing::new(format!("Oda: {room_name}\nParola: {password}")),
    }
}

pub(crate) fn begin_exit(
    password: &mut Zeroizing<String>,
    active_room_password: &mut Zeroizing<String>,
    show_password: &mut bool,
    exit_requested: &mut bool,
) {
    clear_all_room_secrets(password, active_room_password, show_password);
    *exit_requested = true;
}

pub(crate) fn should_hide_on_close(close_requested: bool, exit_requested: bool) -> bool {
    close_requested && !exit_requested
}

pub(crate) fn should_cancel_close(
    close_requested: bool,
    exit_requested: bool,
    service_stopped: bool,
) -> bool {
    close_requested && exit_requested && !service_stopped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_user_defined_room_and_password_and_rejects_invalid_inputs() {
        assert_eq!(
            validate_room_credentials("  arkadas-lan  ", "gizli-parola-123"),
            Ok("arkadas-lan".to_string())
        );
        assert!(can_join_room("arkadas-lan", "gizli-parola-123"));

        assert_eq!(
            validate_room_credentials("", "gizli-parola-123"),
            Err(RoomValidationError::EmptyName)
        );
        assert_eq!(
            validate_room_credentials("   ", "gizli-parola-123"),
            Err(RoomValidationError::EmptyName)
        );
        assert_eq!(
            validate_room_credentials("oda\nadi", "gizli-parola-123"),
            Err(RoomValidationError::ControlChars)
        );
        assert_eq!(
            validate_room_credentials("\toda", "gizli-parola-123"),
            Err(RoomValidationError::ControlChars)
        );
        assert_eq!(
            validate_room_credentials(&"a".repeat(MAX_ROOM_NAME_BYTES + 1), "gizli-parola-123"),
            Err(RoomValidationError::NameTooLong)
        );
        assert_eq!(
            validate_room_credentials("arkadas-lan", "kisa"),
            Err(RoomValidationError::ShortPassword)
        );
        assert!(!can_join_room("   ", "gizli-parola-123"));
        assert!(!can_join_room("arkadas-lan", "kisa"));
    }

    #[test]
    fn copyable_credentials_reject_invalid_inputs_and_prefer_valid_active_room() {
        assert_eq!(
            copyable_room_credentials(None, "", "   ", "gizli-parola-123"),
            None
        );
        assert_eq!(
            copyable_room_credentials(None, "", "oyun-odasi", "kisa"),
            None
        );
        assert_eq!(
            copyable_room_credentials(None, "", " oyun-odasi ", "gizli-parola-123"),
            Some(("oyun-odasi".to_string(), "gizli-parola-123"))
        );
        assert_eq!(
            copyable_room_credentials(Some("aktif-oda"), "aktif-parola-123", "", ""),
            Some(("aktif-oda".to_string(), "aktif-parola-123"))
        );
        assert_eq!(
            copyable_room_credentials(Some("aktif-oda"), "", "oyun-odasi", "kisa"),
            None
        );
    }

    #[test]
    fn clipboard_payload_is_zeroizing_and_contains_room_and_password() {
        let payload_en = room_details_for_clipboard("game-room", "secret-pass-123", Lang::En);
        assert_eq!(
            payload_en.as_str(),
            "Room: game-room\nPassword: secret-pass-123"
        );
        drop(payload_en);
        let payload_tr = room_details_for_clipboard("oyun-odasi", "gizli-parola-123", Lang::Tr);
        assert_eq!(
            payload_tr.as_str(),
            "Oda: oyun-odasi\nParola: gizli-parola-123"
        );
        drop(payload_tr);
    }

    #[test]
    fn secret_buffer_clear_replace_and_bulk_wipe_zeroize_passwords() {
        let mut secret = Zeroizing::new("initial-super-secret-password".to_string());
        let mut active = Zeroizing::new("active-room-secret-password".to_string());
        let mut show_password = true;

        replace_secret_buffer(
            &mut secret,
            Zeroizing::new("replacement-secret-123".to_string()),
        );
        assert_eq!(secret.as_str(), "replacement-secret-123");

        clear_all_room_secrets(&mut secret, &mut active, &mut show_password);
        assert!(secret.is_empty());
        assert!(active.is_empty());
        assert!(!show_password);
    }

    #[test]
    fn window_close_hides_but_explicit_exit_is_not_cancelled() {
        assert!(should_hide_on_close(true, false));
        assert!(!should_hide_on_close(true, true));
        assert!(!should_hide_on_close(false, false));
        assert!(should_cancel_close(true, true, false));
        assert!(!should_cancel_close(true, true, true));
    }

    #[test]
    fn begin_exit_wipes_room_secrets_and_sets_exit_flag() {
        let mut password = Zeroizing::new("room password".to_string());
        let mut active_room_password = Zeroizing::new("active room password".to_string());
        let mut show_password = true;
        let mut exit_requested = false;
        begin_exit(
            &mut password,
            &mut active_room_password,
            &mut show_password,
            &mut exit_requested,
        );
        assert!(password.is_empty());
        assert!(active_room_password.is_empty());
        assert!(!show_password);
        assert!(exit_requested);
    }

    #[test]
    fn generates_strong_unambiguous_room_passwords() -> Result<(), Box<dyn std::error::Error>> {
        let first = generate_room_password()?;
        let second = generate_room_password()?;
        assert_eq!(first.len(), 19);
        assert!(can_join_room("test-room", &first));
        assert_ne!(first.as_str(), second.as_str());
        assert_eq!(first.split('-').count(), 4);
        Ok(())
    }
}
