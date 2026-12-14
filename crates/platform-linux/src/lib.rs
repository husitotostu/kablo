#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(target_os = "linux")]
pub mod tun;

#[cfg(target_os = "linux")]
pub use tun::TunDevice;

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    const UDP_SOCKET_BUFFER_BYTES: libc::c_int = 2 * 1024 * 1024;
    const CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const INITIAL_SUPPLEMENTARY_GROUPS: usize = 64;
    const MAX_SUPPLEMENTARY_GROUPS: usize = 65_536;

    pub fn set_ipv6_v6only(socket: &UdpSocket, v6only: bool) -> bool {
        let value: libc::c_int = i32::from(v6only);
        let Ok(len) = libc::socklen_t::try_from(std::mem::size_of_val(&value)) else {
            return false;
        };
        // SAFETY: `value` is a valid c_int with matching socklen_t for a live IPv6 socket fd.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                (&value as *const libc::c_int).cast(),
                len,
            ) == 0
        }
    }

    pub fn configure_udp_socket_buffers(socket: &UdpSocket) {
        let size = UDP_SOCKET_BUFFER_BYTES;
        let Ok(len) = libc::socklen_t::try_from(std::mem::size_of_val(&size)) else {
            return;
        };
        for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            // SAFETY: `size` is a valid c_int with matching socklen_t for a live UDP socket fd.
            let _ = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&size as *const libc::c_int).cast(),
                    len,
                )
            };
        }
    }

    pub fn supplementary_groups_for_socket(stream: &UnixStream) -> io::Result<Vec<u32>> {
        let mut capacity = INITIAL_SUPPLEMENTARY_GROUPS;
        loop {
            let mut groups = vec![0u32; capacity];
            let buffer_length = std::mem::size_of_val(groups.as_slice());
            let mut length = libc::socklen_t::try_from(buffer_length)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            // SAFETY: the kernel writes at most `length` bytes into the initialized group buffer.
            let result = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERGROUPS,
                    groups.as_mut_ptr().cast(),
                    &mut length,
                )
            };
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ERANGE) {
                    let needed_bytes = usize::try_from(length).unwrap_or(0);
                    let needed = needed_bytes.div_ceil(std::mem::size_of::<u32>());
                    if needed > capacity && needed <= MAX_SUPPLEMENTARY_GROUPS {
                        capacity = needed;
                        continue;
                    }
                }
                return Err(error);
            }
            let length = usize::try_from(length).map_err(io::Error::other)?;
            if length > buffer_length || length % std::mem::size_of::<u32>() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer supplementary group response is malformed",
                ));
            }
            groups.truncate(length / std::mem::size_of::<u32>());
            return Ok(groups);
        }
    }

    pub fn lookup_group_gid_nss(name: &str) -> io::Result<u32> {
        let cname = std::ffi::CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid group name"))?;
        let mut buf_len = 1024usize;
        loop {
            let mut grp = std::mem::MaybeUninit::<libc::group>::zeroed();
            let mut buf = vec![0u8; buf_len];
            let mut result: *mut libc::group = std::ptr::null_mut();
            // SAFETY: cname is NUL-terminated; grp, buf, and result are valid writable pointers.
            let rc = unsafe {
                libc::getgrnam_r(
                    cname.as_ptr(),
                    grp.as_mut_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf_len < 64 * 1024 {
                buf_len *= 2;
                continue;
            }
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            if result.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "required kablo group does not exist",
                ));
            }
            // SAFETY: getgrnam_r returned 0 with non-null result pointing to initialized `grp`.
            return Ok(unsafe { grp.assume_init().gr_gid });
        }
    }

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    pub fn drop_all_capabilities_and_verify() -> io::Result<()> {
        set_non_dumpable()?;
        clear_ambient_capabilities()?;
        drop_bounding_capabilities();
        clear_process_capability_sets()?;
        set_no_new_privileges()?;
        verify_process_capabilities_are_zero()
    }

    fn set_non_dumpable() -> io::Result<()> {
        // SAFETY: PR_SET_DUMPABLE accepts scalar flag 0 and no pointers.
        let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn drop_bounding_capabilities() {
        // Best-effort drop of bounding set bits (requires CAP_SETPCAP); fails harmlessly if absent.
        for cap in 0..=63_u64 {
            // SAFETY: PR_CAPBSET_DROP takes a scalar capability index and no pointers.
            let _ = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
        }
    }

    fn clear_ambient_capabilities() -> io::Result<()> {
        // SAFETY: PR_CAP_AMBIENT_CLEAR_ALL takes no pointer arguments.
        let result = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn clear_process_capability_sets() -> io::Result<()> {
        let mut header = CapHeader {
            version: CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        // SAFETY: the header and two version-3 data words match the kernel ABI.
        let result = unsafe {
            libc::syscall(
                libc::SYS_capset,
                &mut header as *mut CapHeader,
                data.as_ptr(),
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_no_new_privileges() -> io::Result<()> {
        // SAFETY: PR_SET_NO_NEW_PRIVS accepts a scalar flag and no pointers.
        let result = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn verify_process_capabilities_are_zero() -> io::Result<()> {
        let status = fs::read_to_string("/proc/thread-self/status")?;
        for field in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
            let value = status
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    (name == field).then_some(value.trim())
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("missing {field} in /proc/thread-self/status"),
                    )
                })?;
            let parsed = u64::from_str_radix(value, 16)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if parsed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{field} is not zero after capability drop"),
                ));
            }
        }
        let no_new_privs = status.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name == "NoNewPrivs").then_some(value.trim())
        });
        if no_new_privs != Some("1") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "NoNewPrivs is not enabled after capability drop",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::{
    configure_udp_socket_buffers, drop_all_capabilities_and_verify, lookup_group_gid_nss,
    set_ipv6_v6only, supplementary_groups_for_socket,
};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    const CHILD_MARKER: &str = "KABLO_CAPABILITY_DROP_CHILD";

    #[test]
    fn capability_drop_helper() -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os(CHILD_MARKER).is_some() {
            drop_all_capabilities_and_verify()?;
        }
        Ok(())
    }

    #[test]
    fn drops_capabilities_in_an_isolated_child_process() -> Result<(), Box<dyn std::error::Error>> {
        let output = Command::new(std::env::current_exe()?)
            .args(["--exact", "tests::capability_drop_helper"])
            .env(CHILD_MARKER, "1")
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "capability child failed with {}: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ))
            .into());
        }
        Ok(())
    }

    #[test]
    fn reads_authenticated_peer_supplementary_groups() -> io::Result<()> {
        let (client, server) = UnixStream::pair()?;
        let actual = supplementary_groups_for_socket(&server)?;
        let status = fs::read_to_string("/proc/self/status")?;
        let expected = status
            .lines()
            .find_map(|line| line.strip_prefix("Groups:"))
            .ok_or_else(|| io::Error::other("process supplementary groups are unavailable"))?
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let mut actual = actual;
        let mut expected = expected;
        actual.sort_unstable();
        expected.sort_unstable();
        if actual != expected {
            return Err(io::Error::other(
                "socket peer supplementary groups did not match process groups",
            ));
        }
        drop(client);
        Ok(())
    }
}
