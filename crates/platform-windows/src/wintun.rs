use crate::security::{
    last_error, verify_file_handle_owner_is_privileged, verify_not_reparse_point, wide_os_string,
    wide_string,
};
use crate::sys_paths::current_executable_path;
use crate::{sha256_matches, WINTUN_DLL_SHA256};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{
    FreeLibrary, ERROR_NO_MORE_ITEMS, FARPROC, HANDLE, HMODULE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const WINTUN_ADAPTER_NAME: &str = "Kablo";
const WINTUN_TUNNEL_TYPE: &str = "Kablo";
const WINTUN_RING_CAPACITY: u32 = 0x400000;
const WAIT_TIMEOUT_MS: u32 = 500;

type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> HANDLE;
type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const windows_sys::core::GUID) -> HANDLE;
type GetAdapterLuidFn = unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH);
type CloseAdapterFn = unsafe extern "system" fn(HANDLE);
type StartSessionFn = unsafe extern "system" fn(HANDLE, u32) -> HANDLE;
type EndSessionFn = unsafe extern "system" fn(HANDLE);
type GetReadWaitEventFn = unsafe extern "system" fn(HANDLE) -> HANDLE;
type ReceivePacketFn = unsafe extern "system" fn(HANDLE, *mut u32) -> *mut u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(HANDLE, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(HANDLE, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(HANDLE, *const u8);

pub struct WintunAdapter {
    module: HMODULE,
    handle: HANDLE,
    luid: NET_LUID_LH,
    close_adapter: CloseAdapterFn,
}

// SAFETY: Wintun adapter handles are thread-safe OS kernel handles owned solely by WintunAdapter.
unsafe impl Send for WintunAdapter {}
// SAFETY: Wintun adapter handle is synchronized by the Wintun driver.
unsafe impl Sync for WintunAdapter {}

impl WintunAdapter {
    pub fn luid(&self) -> NET_LUID_LH {
        self.luid
    }

    pub fn start_session(self) -> io::Result<Arc<WintunSession>> {
        // SAFETY: self.module is a verified Wintun DLL with standard exported symbols.
        let start_session: StartSessionFn =
            unsafe { load_function(self.module, b"WintunStartSession\0")? };
        let end_session: EndSessionFn =
            unsafe { load_function(self.module, b"WintunEndSession\0")? };
        let get_read_wait_event: GetReadWaitEventFn =
            unsafe { load_function(self.module, b"WintunGetReadWaitEvent\0")? };
        let receive_packet: ReceivePacketFn =
            unsafe { load_function(self.module, b"WintunReceivePacket\0")? };
        let release_receive_packet: ReleaseReceivePacketFn =
            unsafe { load_function(self.module, b"WintunReleaseReceivePacket\0")? };
        let allocate_send_packet: AllocateSendPacketFn =
            unsafe { load_function(self.module, b"WintunAllocateSendPacket\0")? };
        let send_packet: SendPacketFn =
            unsafe { load_function(self.module, b"WintunSendPacket\0")? };

        // SAFETY: self.handle is a valid Wintun adapter handle.
        let session = unsafe { start_session(self.handle, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            return Err(last_error());
        }
        // SAFETY: session is an active Wintun session handle.
        let read_event = unsafe { get_read_wait_event(session) };
        if read_event.is_null() {
            unsafe {
                end_session(session);
            }
            return Err(last_error());
        }
        Ok(Arc::new(WintunSession {
            _adapter: self,
            session,
            read_event,
            end_session,
            receive_packet,
            release_receive_packet,
            allocate_send_packet,
            send_packet,
        }))
    }
}

impl Drop for WintunAdapter {
    fn drop(&mut self) {
        // SAFETY: handles were returned by Wintun and LoadLibraryExW respectively.
        unsafe {
            (self.close_adapter)(self.handle);
            FreeLibrary(self.module);
        }
    }
}

pub struct WintunSession {
    _adapter: WintunAdapter,
    session: HANDLE,
    read_event: HANDLE,
    end_session: EndSessionFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
}

// SAFETY: Wintun session send and receive rings are independently thread-safe per Wintun docs.
unsafe impl Send for WintunSession {}
// SAFETY: Wintun session supports one concurrent reader and one concurrent writer safely.
unsafe impl Sync for WintunSession {}

impl WintunSession {
    pub fn receive_packet_blocking(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.receive_packet_into(&mut bytes)?;
        Ok(bytes)
    }

    pub fn receive_packet_into(&self, dst: &mut Vec<u8>) -> io::Result<()> {
        let never_stop = AtomicBool::new(false);
        let _ = self.receive_packet_into_until(dst, &never_stop)?;
        Ok(())
    }

    pub fn receive_packet_into_until(
        &self,
        dst: &mut Vec<u8>,
        stop: &AtomicBool,
    ) -> io::Result<bool> {
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let mut size = 0u32;
            // SAFETY: session is live and size is writable.
            let packet = unsafe { (self.receive_packet)(self.session, &mut size) };
            if !packet.is_null() {
                let len = usize::try_from(size)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid length"))?;
                dst.clear();
                // SAFETY: Wintun guarantees `packet` points to `len` readable bytes until released.
                dst.extend_from_slice(unsafe { std::slice::from_raw_parts(packet, len) });
                // SAFETY: packet was returned by WintunReceivePacket on this session.
                unsafe {
                    (self.release_receive_packet)(self.session, packet);
                }
                return Ok(true);
            }
            let error = last_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_ITEMS as i32) {
                return Err(error);
            }
            // SAFETY: read_event is owned by the live Wintun session.
            let wait = unsafe { WaitForSingleObject(self.read_event, WAIT_TIMEOUT_MS) };
            if wait != WAIT_OBJECT_0 && wait != 0x0000_0102 {
                return Err(last_error());
            }
        }
    }

    pub fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        let len = u32::try_from(packet.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
        // SAFETY: session is live and len fits in u32.
        let buffer = unsafe { (self.allocate_send_packet)(self.session, len) };
        if buffer.is_null() {
            return Err(last_error());
        }
        // SAFETY: Wintun allocated `packet.len()` writable bytes at `buffer`.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (self.send_packet)(self.session, buffer);
        }
        Ok(())
    }
}

impl Drop for WintunSession {
    fn drop(&mut self) {
        // SAFETY: session was created by WintunStartSession and is still active.
        unsafe {
            (self.end_session)(self.session);
        }
    }
}

pub struct WintunPacketWriter {
    session: Arc<WintunSession>,
}

impl WintunPacketWriter {
    pub fn new(session: Arc<WintunSession>) -> Self {
        Self { session }
    }
}

impl Write for WintunPacketWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.session.send_packet(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn load_verified_wintun() -> io::Result<HMODULE> {
    let exe_path = current_executable_path()?;
    let app_dir = exe_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "executable has no parent directory",
        )
    })?;
    verify_not_reparse_point(app_dir)?;
    let dll_path = app_dir.join("wintun.dll");
    if !dll_path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wintun path must be absolute",
        ));
    }
    let attributes = verify_not_reparse_point(&dll_path)?;
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Wintun DLL path must be a regular file",
        ));
    }
    // Pin wintun.dll with FILE_SHARE_READ only (blocking concurrent write/delete/rename)
    // across SHA-256 verification and LoadLibraryExW to close the TOCTOU window.
    let mut locked_dll = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&dll_path)?;
    if !locked_dll.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Wintun DLL path must be a regular file",
        ));
    }
    verify_file_handle_owner_is_privileged(locked_dll.as_raw_handle() as HANDLE)?;
    let mut bytes = Vec::new();
    locked_dll.read_to_end(&mut bytes)?;
    if !sha256_matches(&bytes, &WINTUN_DLL_SHA256) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Wintun DLL SHA-256 verification failed",
        ));
    }
    let path = wide_os_string(dll_path.as_os_str());
    // SAFETY: `path` is pinned read-only by `locked_dll`, verified non-reparse and SHA-256 matched,
    // and LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32 blocks PATH/CWD hijack.
    let module = unsafe {
        LoadLibraryExW(
            path.as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    drop(locked_dll);
    if module.is_null() {
        return Err(last_error());
    }
    Ok(module)
}

pub fn open_or_create_adapter() -> io::Result<WintunAdapter> {
    let module = load_verified_wintun()?;
    let result = unsafe { adapter_from_module(module) };
    if result.is_err() {
        // SAFETY: `module` was loaded by load_verified_wintun and not transferred on error.
        unsafe {
            FreeLibrary(module);
        }
    }
    result
}

unsafe fn adapter_from_module(module: HMODULE) -> io::Result<WintunAdapter> {
    let open_adapter: OpenAdapterFn = unsafe { load_function(module, b"WintunOpenAdapter\0")? };
    let create_adapter: CreateAdapterFn =
        unsafe { load_function(module, b"WintunCreateAdapter\0")? };
    let get_luid: GetAdapterLuidFn = unsafe { load_function(module, b"WintunGetAdapterLUID\0")? };
    let close_adapter: CloseAdapterFn = unsafe { load_function(module, b"WintunCloseAdapter\0")? };

    let name = wide_string(WINTUN_ADAPTER_NAME);
    let tunnel = wide_string(WINTUN_TUNNEL_TYPE);
    // SAFETY: name is a valid NUL-terminated adapter name.
    let mut handle = unsafe { open_adapter(name.as_ptr()) };
    if handle.is_null() {
        // SAFETY: arguments are valid and optional GUID pointer is null.
        handle = unsafe { create_adapter(name.as_ptr(), tunnel.as_ptr(), null()) };
    }
    if handle.is_null() {
        return Err(last_error());
    }
    let mut luid = unsafe { zeroed::<NET_LUID_LH>() };
    // SAFETY: adapter handle and writable LUID output are valid.
    unsafe {
        get_luid(handle, &mut luid);
    }
    Ok(WintunAdapter {
        module,
        handle,
        luid,
        close_adapter,
    })
}

unsafe fn load_function<T: Copy>(module: HMODULE, name: &'static [u8]) -> io::Result<T> {
    // SAFETY: symbol names are static NUL-terminated ASCII strings and module is loaded.
    let function: FARPROC = unsafe { GetProcAddress(module, name.as_ptr()) };
    let Some(function) = function else {
        return Err(last_error());
    };
    if size_of::<T>() != size_of::<FARPROC>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Wintun function pointer size",
        ));
    }
    // SAFETY: callers select T matching the documented Wintun function signature.
    Ok(unsafe { std::mem::transmute_copy(&function) })
}
