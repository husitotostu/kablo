use crate::is_valid_user_sid;
use crate::security::{
    apply_sddl_to_path, last_error, verify_file_handle_owner_is_privileged, SecurityDescriptor,
};
use rand_core::{OsRng, RngCore};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};

const ADMIN_STAGING_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: handle is exclusively owned by this guard.
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub fn system_directory() -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 260];
    loop {
        // SAFETY: buf has `buf.len()` writable u16 slots.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len < buf.len() {
            if let Some(slice) = buf.get(..len) {
                return Ok(PathBuf::from(OsString::from_wide(slice)));
            }
            return Err(io::Error::other("invalid system directory length"));
        }
        buf.resize(len + 1, 0);
    }
}

pub fn windows_directory() -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 260];
    loop {
        // SAFETY: buf has `buf.len()` writable u16 slots.
        let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len < buf.len() {
            if let Some(slice) = buf.get(..len) {
                return Ok(PathBuf::from(OsString::from_wide(slice)));
            }
            return Err(io::Error::other("invalid windows directory length"));
        }
        buf.resize(len + 1, 0);
    }
}

pub fn system_powershell_path() -> io::Result<PathBuf> {
    Ok(system_directory()?
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe"))
}

pub fn windows_explorer_path() -> io::Result<PathBuf> {
    Ok(windows_directory()?.join("explorer.exe"))
}

pub fn create_admin_only_staging_dir(prefix: &str) -> io::Result<PathBuf> {
    let base = windows_directory()?.join("Temp");
    let descriptor = SecurityDescriptor::from_sddl(ADMIN_STAGING_SDDL)?;
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let mut rand_bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut hex = String::with_capacity(32);
    for byte in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    let dir_path = base.join(format!("{prefix}-{hex}"));
    let wide: Vec<u16> = dir_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide is NUL-terminated and security descriptor remains live across the call.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &security) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Verify the newly created handle is a non-reparse directory owned by SYSTEM/Administrators.
    // SAFETY: wide is NUL-terminated; FILE_FLAG_OPEN_REPARSE_POINT blocks junction traversal.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let err = io::Error::last_os_error();
        let _ = std::fs::remove_dir(&dir_path);
        return Err(err);
    }
    let handle = OwnedHandle(handle);
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: handle is valid and info is writable.
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        let err = io::Error::last_os_error();
        let _ = std::fs::remove_dir(&dir_path);
        return Err(err);
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        let _ = std::fs::remove_dir(&dir_path);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staging directory is not a regular non-reparse directory",
        ));
    }
    if let Err(err) = verify_file_handle_owner_is_privileged(handle.0) {
        let _ = std::fs::remove_dir(&dir_path);
        return Err(err);
    }
    Ok(dir_path)
}

pub fn harden_log_directory(log_dir: &Path) -> io::Result<()> {
    let sddl = match read_allowed_pipe_sid().filter(|sid| is_valid_user_sid(sid)) {
        Some(sid) => format!("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{sid})"),
        None => "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string(),
    };
    let descriptor = SecurityDescriptor::from_sddl(&sddl)?;
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = log_dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide is NUL-terminated and descriptor stays live for the call.
    let _ = unsafe { CreateDirectoryW(wide.as_ptr(), &security) };
    apply_sddl_to_path(log_dir, true, &sddl)?;
    for name in ["daemon.log", "daemon.log.1"] {
        let child = log_dir.join(name);
        if std::fs::symlink_metadata(&child).is_ok() {
            apply_sddl_to_path(&child, false, &sddl)?;
        }
    }
    Ok(())
}

pub(crate) fn read_allowed_pipe_sid() -> Option<String> {
    let program_data = std::env::var_os("ProgramData")?;
    let path = PathBuf::from(program_data).join("Kablo").join("owner.sid");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    verify_file_handle_owner_is_privileged(file.as_raw_handle() as HANDLE).ok()?;
    let mut content = String::new();
    file.take(128).read_to_string(&mut content).ok()?;
    let trimmed = content.trim();
    is_valid_user_sid(trimmed).then(|| trimmed.to_string())
}

pub(crate) fn current_executable_path() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let capacity = u32::try_from(buffer.len()).map_err(io::Error::other)?;
    // SAFETY: buffer is writable and has `capacity` UTF-16 code units.
    let length = unsafe { GetModuleFileNameW(null_mut(), buffer.as_mut_ptr(), capacity) };
    if length == 0 || length as usize >= buffer.len() {
        return Err(last_error());
    }
    buffer.truncate(length as usize);
    Ok(PathBuf::from(OsString::from_wide(&buffer)))
}
