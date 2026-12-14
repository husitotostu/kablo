#![forbid(unsafe_op_in_unsafe_fn)]

pub mod sfx;

#[cfg(windows)]
mod gui_host;
#[cfg(windows)]
mod net_config;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod security;
#[cfg(windows)]
mod service_ctl;
#[cfg(windows)]
mod sys_paths;
#[cfg(windows)]
mod wintun;

use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

pub const WINTUN_DLL_SHA256: [u8; 32] = [
    0xe5, 0xda, 0x84, 0x47, 0xdc, 0x2c, 0x32, 0x0e, 0xdc, 0x0f, 0xc5, 0x2f, 0xa0, 0x18, 0x85, 0xc1,
    0x03, 0xde, 0x8c, 0x11, 0x84, 0x81, 0xf6, 0x83, 0x64, 0x3c, 0xac, 0xc3, 0x22, 0x0d, 0xaf, 0xce,
];
pub const TUN_NETWORK: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 0);
pub const TUN_PREFIX_LENGTH: u8 = 16;
pub const MIN_TUN_MTU: u32 = 1280;
pub const MAX_TUN_MTU: u32 = 1360;
pub const GUI_PIPE_NAME: &str = r"\\.\pipe\kablo-gui";
pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\kablo-control";
pub const PIPE_ACCESS_DUPLEX_FLAG: u32 = 0x0000_0003;
pub const FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG: u32 = 0x0008_0000;
pub const FILE_FLAG_OVERLAPPED_FLAG: u32 = 0x4000_0000;
pub const PIPE_REJECT_REMOTE_CLIENTS_FLAG: u32 = 0x0000_0008;
pub const LOAD_LIBRARY_SEARCH_APPLICATION_DIR_FLAG: u32 = 0x0000_0200;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32_FLAG: u32 = 0x0000_0800;
/// Client read/write access mask excluding FILE_CREATE_PIPE_INSTANCE (0x0004), WRITE_DAC, WRITE_OWNER, and DELETE.
pub const PIPE_CLIENT_ACCESS_MASK: &str = "0x0012019b";
pub const PIPE_ADMIN_ONLY_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)";
pub const PROGRAM_DATA_SDDL: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

pub fn sha256_matches(bytes: &[u8], expected: &[u8; 32]) -> bool {
    let digest = Sha256::digest(bytes);
    let actual: &[u8] = AsRef::<[u8]>::as_ref(&digest);
    actual == expected
}

pub fn is_valid_tun_address(address: Ipv4Addr) -> bool {
    let [first, second, third, fourth] = address.octets();
    first == 10
        && second == 99
        && u16::from_be_bytes([third, fourth]) != 0
        && u16::from_be_bytes([third, fourth]) != u16::MAX
}

pub fn is_valid_tun_mtu(mtu: u32) -> bool {
    (MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu)
}

pub fn is_approved_pipe_name(name: &str) -> bool {
    name == GUI_PIPE_NAME || name == CONTROL_PIPE_NAME
}

pub fn pipe_open_mode(first_instance: bool) -> u32 {
    if first_instance {
        PIPE_ACCESS_DUPLEX_FLAG | FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG | FILE_FLAG_OVERLAPPED_FLAG
    } else {
        PIPE_ACCESS_DUPLEX_FLAG | FILE_FLAG_OVERLAPPED_FLAG
    }
}

pub fn wintun_load_flags() -> u32 {
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR_FLAG | LOAD_LIBRARY_SEARCH_SYSTEM32_FLAG
}

pub fn is_valid_sid(sid: &str) -> bool {
    let Some(components) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !components.is_empty()
        && !components
            .split('-')
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Validates an individual Windows user account SID (local/AD `S-1-5-21-...` or Entra `S-1-12-1-...`),
/// rejecting broad well-known group SIDs such as `S-1-1-0` (Everyone) or `S-1-5-32-545` (Users).
pub fn is_valid_user_sid(sid: &str) -> bool {
    let rest = sid
        .strip_prefix("S-1-5-21-")
        .or_else(|| sid.strip_prefix("S-1-12-1-"));
    let Some(rest) = rest else {
        return false;
    };
    let mut count = 0usize;
    for part in rest.split('-') {
        if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 4
}

pub fn service_sddl_for_sid(sid: &str) -> Option<String> {
    if !is_valid_user_sid(sid) {
        return None;
    }
    Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RPWPLC;;;{sid})"))
}

pub fn pipe_sddl_for_sid(sid: &str) -> Option<String> {
    if !is_valid_user_sid(sid) {
        return None;
    }
    Some(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{PIPE_CLIENT_ACCESS_MASK};;;{sid})"
    ))
}

#[cfg(windows)]
pub fn configure_udp_socket_buffers(socket: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use std::ptr::null_mut;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAIoctl, SIO_UDP_CONNRESET, SOCKET, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF,
    };

    let size: i32 = 2 * 1024 * 1024;
    let bytes = size.to_ne_bytes();
    let Ok(len) = i32::try_from(bytes.len()) else {
        return;
    };
    let raw = socket.as_raw_socket() as SOCKET;
    for option in [SO_RCVBUF, SO_SNDBUF] {
        // SAFETY: `bytes` holds a valid 32-bit integer buffer length for a live Winsock UDP handle.
        let _ = unsafe { setsockopt(raw, SOL_SOCKET, option, bytes.as_ptr(), len) };
    }
    let mut disable_connreset: u32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: disables ICMP Port Unreachable WSAECONNRESET notifications on this UDP socket.
    let _ = unsafe {
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&mut disable_connreset as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            None,
        )
    };
}

#[cfg(windows)]
pub fn set_ipv6_v6only(socket: &std::net::UdpSocket, v6only: bool) -> bool {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IPV6, IPV6_V6ONLY, SOCKET};

    let value: u32 = u32::from(v6only);
    let bytes = value.to_ne_bytes();
    let Ok(len) = i32::try_from(bytes.len()) else {
        return false;
    };
    let raw = socket.as_raw_socket() as SOCKET;
    // SAFETY: `bytes` holds a valid 32-bit IPV6_V6ONLY flag for a live IPv6 Winsock handle.
    unsafe { setsockopt(raw, IPPROTO_IPV6, IPV6_V6ONLY, bytes.as_ptr(), len) == 0 }
}

#[cfg(windows)]
pub use gui_host::{
    acquire_gui_instance_lock, detect_user_locale, is_own_window_minimized,
    show_own_window_by_title, show_window_by_title, GuiFocusWatcher, GuiInstanceLock,
};
#[cfg(windows)]
pub use net_config::configure_adapter;
#[cfg(windows)]
pub use pipe::{
    accept_local_pipe, close_pipe, connect_local_pipe, create_local_pipe,
    create_local_pipe_instance, is_local_pipe_available, pipe_flags_reject_remote,
    probe_local_pipe, PipeListener, TimeoutPipeStream,
};
#[cfg(windows)]
pub use security::{secure_program_data_directory, secure_state_directory};
#[cfg(windows)]
pub use service_ctl::{install_service, is_service_stopped, start_service, stop_service};
#[cfg(windows)]
pub use sys_paths::{
    create_admin_only_staging_dir, harden_log_directory, system_directory, system_powershell_path,
    windows_explorer_path,
};
#[cfg(windows)]
pub use wintun::{
    load_verified_wintun, open_or_create_adapter, WintunAdapter, WintunPacketWriter, WintunSession,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_sha256_before_dll_load() {
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert!(sha256_matches(b"abc", &expected));
        assert!(!sha256_matches(b"abd", &expected));
        assert_eq!(
            WINTUN_DLL_SHA256,
            [
                0xe5, 0xda, 0x84, 0x47, 0xdc, 0x2c, 0x32, 0x0e, 0xdc, 0x0f, 0xc5, 0x2f, 0xa0, 0x18,
                0x85, 0xc1, 0x03, 0xde, 0x8c, 0x11, 0x84, 0x81, 0xf6, 0x83, 0x64, 0x3c, 0xac, 0xc3,
                0x22, 0x0d, 0xaf, 0xce,
            ]
        );
        assert_eq!(
            wintun_load_flags() & LOAD_LIBRARY_SEARCH_APPLICATION_DIR_FLAG,
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR_FLAG
        );
    }

    #[test]
    fn accepts_only_valid_tun_addresses_and_mtu() {
        assert!(is_valid_tun_address(Ipv4Addr::new(10, 99, 0, 1)));
        assert!(is_valid_tun_address(Ipv4Addr::new(10, 99, 255, 254)));
        assert!(!is_valid_tun_address(Ipv4Addr::new(10, 98, 1, 1)));
        assert!(!is_valid_tun_address(Ipv4Addr::new(10, 99, 0, 0)));
        assert!(!is_valid_tun_address(Ipv4Addr::new(10, 99, 255, 255)));
        assert!(!is_valid_tun_address(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(is_valid_tun_mtu(1280));
        assert!(is_valid_tun_mtu(1360));
        assert!(!is_valid_tun_mtu(1279));
        assert!(!is_valid_tun_mtu(1361));
    }

    #[test]
    fn pins_route_pipe_squatting_and_acl_security() {
        assert_eq!(TUN_NETWORK, Ipv4Addr::new(10, 99, 0, 0));
        assert_eq!(TUN_PREFIX_LENGTH, 16);
        assert!(is_approved_pipe_name(GUI_PIPE_NAME));
        assert!(is_approved_pipe_name(CONTROL_PIPE_NAME));
        assert!(!is_approved_pipe_name(r"\\.\pipe\other"));
        assert_eq!(
            pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG,
            FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG
        );
        assert_eq!(
            pipe_open_mode(false) & FILE_FLAG_FIRST_PIPE_INSTANCE_FLAG,
            0
        );
        assert_eq!(PIPE_REJECT_REMOTE_CLIENTS_FLAG, 0x8);
        assert!(PIPE_SDDL.contains(";;;SY"));
        assert!(PIPE_SDDL.contains(";;;BA"));
        assert!(PIPE_SDDL.contains("0x0012019b;;;IU"));
        assert!(!PIPE_SDDL.contains("GA;;;IU"));
        assert!(PIPE_SDDL.starts_with("D:P"));
        let scoped = pipe_sddl_for_sid("S-1-5-21-1-2-3-1001");
        assert!(scoped
            .as_deref()
            .is_some_and(|s| s.contains("(A;;0x0012019b;;;S-1-5-21-1-2-3-1001)")));
        assert!(pipe_sddl_for_sid("S-1-5-21;bad").is_none());
        assert!(pipe_sddl_for_sid("S-1-1-0").is_none());
        assert!(pipe_sddl_for_sid("S-1-5-11").is_none());
        assert!(pipe_sddl_for_sid("S-1-5-32-545").is_none());
        assert!(is_valid_user_sid("S-1-12-1-100-200-300-400"));
        assert!(!PIPE_ADMIN_ONLY_SDDL.contains(";;;IU"));
    }

    #[test]
    fn restricts_programdata_and_service_acl() -> Result<(), Box<dyn std::error::Error>> {
        assert!(PROGRAM_DATA_SDDL.contains(";;;SY"));
        assert!(PROGRAM_DATA_SDDL.contains(";;;BA"));
        assert!(!PROGRAM_DATA_SDDL.contains(";;;IU"));
        assert!(PROGRAM_DATA_SDDL.starts_with("O:SYD:P"));

        let sddl = service_sddl_for_sid("S-1-5-21-1-2-3-1001")
            .ok_or("valid SID did not produce a service ACL")?;
        assert!(sddl.contains("(A;;RPWPLC;;;S-1-5-21-1-2-3-1001)"));
        assert!(service_sddl_for_sid("S-1-5-21;bad").is_none());
        Ok(())
    }

    #[test]
    fn wintun_hash_matches_windows_installer_script() -> Result<(), Box<dyn std::error::Error>> {
        let installer_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/windows/install.ps1");
        let script = std::fs::read_to_string(installer_path)?;
        let expected_hex = WINTUN_DLL_SHA256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(script.contains(&format!("$wintunDllHash = '{expected_hex}'")));
        assert!(script.contains("*S-1-5-18:(OI)(CI)(F)"));
        assert!(script.contains("*S-1-5-32-544:(OI)(CI)(F)"));
        assert!(script.contains("Join-Path $dataDirectory 'owner.sid'"));
        assert!(!script.contains("/setowner 'NT AUTHORITY\\SYSTEM' /grant:r"));
        Ok(())
    }
}
