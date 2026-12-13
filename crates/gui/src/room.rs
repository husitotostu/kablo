use zeroize::{Zeroize, Zeroizing};

pub(crate) const MIN_PASSWORD_CHARS: usize = 12;
pub(crate) const MAX_ROOM_NAME_BYTES: usize = 128;

pub(crate) fn validate_room_credentials(
    room_name: &str,
    password: &str,
) -> Result<String, &'static str> {
    if room_name.chars().any(char::is_control) {
        return Err("Oda adı kontrol karakteri içeremez.");
    }
    let trimmed = room_name.trim();
    if trimmed.is_empty() {
        return Err("Oda adı boş olamaz.");
    }
    if trimmed.len() > MAX_ROOM_NAME_BYTES {
        return Err("Oda adı en fazla 128 bayt olabilir.");
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err("Parola en az 12 karakter olmalıdır.");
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

pub(crate) fn room_details_for_clipboard(room_name: &str, password: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("Oda: {room_name}\nParola: {password}"))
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
            Err("Oda adı boş olamaz.")
        );
        assert_eq!(
            validate_room_credentials("   ", "gizli-parola-123"),
            Err("Oda adı boş olamaz.")
        );
        assert_eq!(
            validate_room_credentials("oda\nadi", "gizli-parola-123"),
            Err("Oda adı kontrol karakteri içeremez.")
        );
        assert_eq!(
            validate_room_credentials("\toda", "gizli-parola-123"),
            Err("Oda adı kontrol karakteri içeremez.")
        );
        assert_eq!(
            validate_room_credentials(&"a".repeat(MAX_ROOM_NAME_BYTES + 1), "gizli-parola-123"),
            Err("Oda adı en fazla 128 bayt olabilir.")
        );
        assert_eq!(
            validate_room_credentials("arkadas-lan", "kisa"),
            Err("Parola en az 12 karakter olmalıdır.")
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
        let payload = room_details_for_clipboard("oyun-odasi", "gizli-parola-123");
        assert_eq!(
            payload.as_str(),
            "Oda: oyun-odasi\nParola: gizli-parola-123"
        );
        drop(payload);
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
}
