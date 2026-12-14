use crate::{is_valid_sid, PROGRAM_DATA_SDDL};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileAttributesW, GetFileInformationByHandle,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const TOKEN_BUFFER_MIN: usize = 1024;
const SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const PRIVATE_STATE_CHILDREN: [&str; 4] = [
    "identity.key",
    "known_peers",
    "dht_nodes.cache",
    "owner.sid",
];

pub(crate) struct SecurityDescriptor(pub(crate) *mut c_void);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide = wide_string(sddl);
        let mut descriptor = null_mut();
        let mut descriptor_size = 0;
        // SAFETY: `wide` is NUL-terminated and both output pointers are writable.
        let result = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut descriptor,
                &mut descriptor_size,
            )
        };
        if result == 0 || descriptor.is_null() || descriptor_size == 0 {
            return Err(last_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: descriptor came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl OwnedHandle {
    pub(crate) fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: handle is owned by this wrapper.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(crate) fn verify_not_reparse_point(path: &Path) -> io::Result<u32> {
    let wide = wide_os_string(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated and not retained by GetFileAttributesW.
    let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attributes == u32::MAX {
        return Err(last_error());
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "path must not be a symlink or reparse point",
        ));
    }
    Ok(attributes)
}

pub fn secure_program_data_directory() -> io::Result<PathBuf> {
    let program_data = std::env::var_os("ProgramData")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "ProgramData is not set"))?;
    let path = PathBuf::from(program_data).join("Kablo");
    secure_state_directory(&path)?;
    Ok(path)
}

pub fn secure_state_directory(path: &Path) -> io::Result<()> {
    let wide_path = wide_os_string(path.as_os_str());
    let descriptor = SecurityDescriptor::from_sddl(PROGRAM_DATA_SDDL)?;
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: wide_path and its protected owner/DACL descriptor stay alive for the call.
    let create_result = unsafe { CreateDirectoryW(wide_path.as_ptr(), &security) };
    if create_result == 0 {
        let error = last_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
    }
    apply_descriptor_to_handle(path, true, &descriptor)?;
    for child in PRIVATE_STATE_CHILDREN {
        let child_path = path.join(child);
        if std::fs::symlink_metadata(&child_path).is_ok() {
            apply_descriptor_to_handle(&child_path, false, &descriptor)?;
        }
    }
    Ok(())
}

fn apply_descriptor_to_handle(
    path: &Path,
    expect_directory: bool,
    descriptor: &SecurityDescriptor,
) -> io::Result<()> {
    let wide_path = wide_os_string(path.as_os_str());
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if expect_directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    let is_system = current_user_sid().ok().as_deref() == Some(SYSTEM_SID);
    let desired_access = if is_system {
        READ_CONTROL | WRITE_DAC | WRITE_OWNER
    } else {
        READ_CONTROL | WRITE_DAC
    };
    // SAFETY: wide_path is NUL-terminated; FILE_FLAG_OPEN_REPARSE_POINT prevents junction traversal.
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(last_error());
    }
    let handle = OwnedHandle(handle);
    let mut info = unsafe { zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    // SAFETY: handle is valid and info is writable.
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(last_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state path must not be a symlink or reparse point",
        ));
    }
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_dir != expect_directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state path has unexpected file type",
        ));
    }
    let mut owner_sid = null_mut();
    let mut owner_defaulted = 0;
    // SAFETY: descriptor.0 is a valid self-relative security descriptor from SDDL.
    if unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner_sid, &mut owner_defaulted) }
        == 0
    {
        return Err(last_error());
    }
    let mut dacl_present = 0;
    let mut dacl: *mut ACL = null_mut();
    let mut dacl_defaulted = 0;
    // SAFETY: descriptor.0 is a valid security descriptor from SDDL.
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    } == 0
        || dacl_present == 0
    {
        return Err(last_error());
    }
    // SAFETY: handle is pinned to the verified non-reparse object; sets protected DACL (and owner when running as SYSTEM).
    let (sec_info, owner_ptr) = if is_system {
        (
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            owner_sid,
        )
    } else {
        (
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
        )
    };
    let status = unsafe {
        SetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            sec_info,
            owner_ptr,
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

pub(crate) fn verify_handle_owner_is_privileged(handle: HANDLE) -> io::Result<()> {
    let mut owner_sid = null_mut();
    let mut sd = null_mut();
    // SAFETY: handle is an open kernel/pipe handle; output pointers are writable.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _sd_guard = (!sd.is_null()).then_some(SecurityDescriptor(sd));
    if owner_sid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Named Pipe owner SID is unavailable",
        ));
    }
    let mut sid_wide = null_mut();
    // SAFETY: owner_sid points into the valid security descriptor returned by GetSecurityInfo.
    if unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_wide) } == 0 {
        return Err(last_error());
    }
    // SAFETY: sid_wide is a NUL-terminated UTF-16 string from ConvertSidToStringSidW.
    let owner_string = unsafe { wide_ptr_to_string(sid_wide) };
    // SAFETY: sid_wide was allocated with LocalAlloc by ConvertSidToStringSidW.
    unsafe {
        LocalFree(sid_wide.cast());
    }
    let owner = owner_string?;
    if owner == SYSTEM_SID || owner == ADMINISTRATORS_SID {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Named Pipe server is not owned by SYSTEM or Administrators",
        ))
    }
}

pub(crate) fn read_allowed_pipe_sid() -> Option<String> {
    let program_data = std::env::var_os("ProgramData")?;
    let path = PathBuf::from(program_data).join("Kablo").join("owner.sid");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let mut content = String::new();
    file.take(128).read_to_string(&mut content).ok()?;
    let trimmed = content.trim();
    is_valid_sid(trimmed).then(|| trimmed.to_string())
}

pub(crate) fn current_user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle and token is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    let token = OwnedHandle(token);
    let mut needed = 0;
    // SAFETY: null buffer with length zero queries required TokenUser size.
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_error());
    }
    let words = (needed as usize)
        .div_ceil(size_of::<usize>())
        .max(TOKEN_BUFFER_MIN);
    let mut buffer = vec![0usize; words];
    // SAFETY: buffer is suitably aligned and large enough for TOKEN_USER.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * size_of::<usize>()) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error());
    }
    // SAFETY: GetTokenInformation populated a valid TOKEN_USER at the start of buffer.
    let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut sid_wide = null_mut();
    // SAFETY: sid points into live token buffer and output pointer is writable.
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_wide) } == 0 {
        return Err(last_error());
    }
    let sid_result = unsafe { wide_ptr_to_string(sid_wide) };
    // SAFETY: ConvertSidToStringSidW allocated sid_wide with LocalAlloc.
    unsafe {
        LocalFree(sid_wide.cast());
    }
    sid_result
}

unsafe fn wide_ptr_to_string(pointer: *const u16) -> io::Result<String> {
    if pointer.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "null SID string",
        ));
    }
    let mut length = 0usize;
    // SAFETY: Windows returns a NUL-terminated UTF-16 string.
    while unsafe { *pointer.add(length) } != 0 {
        length = length.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "SID string length overflow")
        })?;
    }
    // SAFETY: pointer covers `length` UTF-16 code units before NUL.
    String::from_utf16(unsafe { std::slice::from_raw_parts(pointer, length) })
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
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

pub(crate) fn wide_string(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn wide_os_string(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

pub(crate) fn last_error() -> io::Error {
    // SAFETY: GetLastError has no preconditions.
    io::Error::from_raw_os_error(unsafe { GetLastError() as i32 })
}
