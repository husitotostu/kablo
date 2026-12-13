use crate::security::{
    last_error, read_allowed_pipe_sid, verify_handle_owner_is_privileged, wide_string, OwnedHandle,
    SecurityDescriptor,
};
use crate::{
    is_approved_pipe_name, pipe_open_mode, pipe_sddl_for_sid, PIPE_REJECT_REMOTE_CLIENTS_FLAG,
    PIPE_SDDL,
};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const PIPE_INSTANCES: u32 = 20;
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const DEFAULT_PIPE_TIMEOUT: Duration = Duration::from_secs(5);
/// Matches `PIPE_CLIENT_ACCESS_MASK` (0x0012019b): read/write without FILE_CREATE_PIPE_INSTANCE (0x0004).
const PIPE_CLIENT_DESIRED_ACCESS: u32 = 0x0012_019b;

pub struct PipeListener {
    name: String,
    next: Option<OwnedHandle>,
}

// SAFETY: PipeListener exclusively owns a Win32 Named Pipe server HANDLE closed on Drop.
unsafe impl Send for PipeListener {}

impl PipeListener {
    pub fn bind(name: &str) -> io::Result<Self> {
        let handle = create_local_pipe_instance(name, true)?;
        Ok(Self {
            name: name.to_string(),
            next: Some(OwnedHandle(handle)),
        })
    }

    pub fn accept(&mut self) -> io::Result<TimeoutPipeStream> {
        let handle = match self.next.take() {
            Some(owned) => owned.into_raw(),
            None => create_local_pipe_instance(&self.name, false)?,
        };
        let connect_result = connect_pipe_handle(handle);
        if let Ok(replacement) = create_local_pipe_instance(&self.name, false) {
            self.next = Some(OwnedHandle(replacement));
        }
        match connect_result {
            Ok(()) => Ok(TimeoutPipeStream::from_raw(handle, DEFAULT_PIPE_TIMEOUT)),
            Err(error) => {
                // SAFETY: handle failed to connect and is exclusively owned here.
                let _ = unsafe { close_pipe(handle) };
                Err(error)
            }
        }
    }
}

pub struct TimeoutPipeStream {
    handle: HANDLE,
    deadline: Instant,
}

// SAFETY: TimeoutPipeStream exclusively owns its Windows pipe HANDLE and closes it on Drop;
// Windows kernel handles can be safely moved across threads.
unsafe impl Send for TimeoutPipeStream {}

impl TimeoutPipeStream {
    fn from_raw(handle: HANDLE, timeout: Duration) -> Self {
        Self {
            handle,
            deadline: Instant::now() + timeout,
        }
    }

    pub fn set_timeout(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    fn remaining_ms(&self) -> io::Result<u32> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Named Pipe timeout"))?;
        Ok(u32::try_from(remaining.as_millis())
            .unwrap_or(u32::MAX - 1)
            .max(1))
    }
}

impl Drop for TimeoutPipeStream {
    fn drop(&mut self) {
        // SAFETY: handle is exclusively owned by TimeoutPipeStream.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

fn new_manual_event() -> io::Result<OwnedHandle> {
    // SAFETY: creates an unnamed manual-reset unsignaled Win32 event.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(last_error());
    }
    Ok(OwnedHandle(event))
}

fn finish_overlapped(
    handle: HANDLE,
    overlapped: &mut OVERLAPPED,
    wait_ms: u32,
    eof_on_broken_pipe: bool,
) -> io::Result<usize> {
    // SAFETY: overlapped.hEvent is a valid event owned by the caller.
    let wait = unsafe { WaitForSingleObject(overlapped.hEvent, wait_ms) };
    if wait != WAIT_OBJECT_0 {
        // SAFETY: cancels only this overlapped operation on our owned handle before waiting for teardown.
        unsafe {
            CancelIoEx(handle, overlapped);
            let mut ignored = 0u32;
            let _ = GetOverlappedResult(handle, overlapped, &mut ignored, 1);
        }
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Named Pipe I/O timed out",
        ));
    }
    let mut transferred = 0u32;
    // SAFETY: wait succeeded, so overlapped completion result is ready.
    if unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) } == 0 {
        let error = last_error();
        if eof_on_broken_pipe && error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
            return Ok(0);
        }
        return Err(error);
    }
    Ok(transferred as usize)
}

impl Read for TimeoutPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let wait_ms = self.remaining_ms()?;
        let event = new_manual_event()?;
        let mut overlapped = unsafe { zeroed::<OVERLAPPED>() };
        overlapped.hEvent = event.0;
        let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut immediate = 0u32;
        // SAFETY: handle is valid overlapped pipe; buf and overlapped live through completion/cancel.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                to_read,
                &mut immediate,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(immediate as usize);
        }
        let error = last_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_IO_PENDING) => {
                finish_overlapped(self.handle, &mut overlapped, wait_ms, true)
            }
            Some(ERROR_BROKEN_PIPE) => Ok(0),
            _ => Err(error),
        }
    }
}

impl Write for TimeoutPipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let wait_ms = self.remaining_ms()?;
        let event = new_manual_event()?;
        let mut overlapped = unsafe { zeroed::<OVERLAPPED>() };
        overlapped.hEvent = event.0;
        let to_write = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut immediate = 0u32;
        // SAFETY: handle is valid overlapped pipe; buf and overlapped live through completion/cancel.
        let ok = unsafe {
            WriteFile(
                self.handle,
                buf.as_ptr(),
                to_write,
                &mut immediate,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(immediate as usize);
        }
        let error = last_error();
        if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            finish_overlapped(self.handle, &mut overlapped, wait_ms, false)
        } else {
            Err(error)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn create_local_pipe(name: &str) -> io::Result<HANDLE> {
    create_local_pipe_instance(name, true)
}

pub fn create_local_pipe_instance(name: &str, first_instance: bool) -> io::Result<HANDLE> {
    if !is_approved_pipe_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unapproved Kablo pipe name",
        ));
    }
    let sddl = read_allowed_pipe_sid()
        .and_then(|sid| pipe_sddl_for_sid(&sid))
        .unwrap_or_else(|| PIPE_SDDL.to_string());
    let descriptor = SecurityDescriptor::from_sddl(&sddl)?;
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide_name = wide_string(name);
    let open_mode = pipe_open_mode(first_instance);
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: name, protected security descriptor, and overlapped pipe settings are valid.
    let handle = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            mode,
            PIPE_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            &security,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(last_error());
    }
    if !first_instance {
        if let Err(error) = verify_handle_owner_is_privileged(handle) {
            // SAFETY: handle was just created by CreateNamedPipeW and is not shared.
            let _ = unsafe { close_pipe(handle) };
            return Err(error);
        }
    }
    Ok(handle)
}

fn connect_pipe_handle(handle: HANDLE) -> io::Result<()> {
    let event = new_manual_event()?;
    let mut overlapped = unsafe { zeroed::<OVERLAPPED>() };
    overlapped.hEvent = event.0;
    // SAFETY: handle is a valid overlapped Named Pipe server handle.
    let connected = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
    if connected != 0 {
        return Ok(());
    }
    let error = last_error();
    match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_PIPE_CONNECTED) => Ok(()),
        Some(ERROR_IO_PENDING) => {
            // SAFETY: wait for a client to connect on the overlapped event.
            if unsafe { WaitForSingleObject(event.0, INFINITE) } != WAIT_OBJECT_0 {
                return Err(last_error());
            }
            let mut ignored = 0u32;
            // SAFETY: event signaled; fetch final ConnectNamedPipe status.
            if unsafe { GetOverlappedResult(handle, &overlapped, &mut ignored, 0) } == 0 {
                return Err(last_error());
            }
            Ok(())
        }
        _ => Err(error),
    }
}

pub fn accept_local_pipe(name: &str, first_instance: bool) -> io::Result<TimeoutPipeStream> {
    let handle = create_local_pipe_instance(name, first_instance)?;
    if let Err(error) = connect_pipe_handle(handle) {
        // SAFETY: handle failed to connect and is exclusively owned here.
        let _ = unsafe { close_pipe(handle) };
        return Err(error);
    }
    Ok(TimeoutPipeStream::from_raw(handle, DEFAULT_PIPE_TIMEOUT))
}

fn open_client_pipe_once(wide_name: &[u16]) -> io::Result<HANDLE> {
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    // SAFETY: wide_name is NUL-terminated; SECURITY_ANONYMOUS prevents server token impersonation.
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            PIPE_CLIENT_DESIRED_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(last_error());
    }
    Ok(handle)
}

pub fn connect_local_pipe(name: &str) -> io::Result<TimeoutPipeStream> {
    if !is_approved_pipe_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unapproved Kablo pipe name",
        ));
    }
    let wide_name = wide_string(name);
    let mut handle = None;
    for _ in 0..8 {
        match open_client_pipe_once(&wide_name) {
            Ok(opened) => {
                handle = Some(opened);
                break;
            }
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                // SAFETY: `wide_name` is a valid NUL-terminated pipe name string.
                let _ = unsafe { WaitNamedPipeW(wide_name.as_ptr(), 250) };
            }
            Err(error) => return Err(error),
        }
    }
    let handle = match handle {
        Some(opened) => opened,
        None => open_client_pipe_once(&wide_name)?,
    };
    if let Err(error) = verify_handle_owner_is_privileged(handle) {
        // SAFETY: handle failed server identity verification and is not transferred.
        let _ = unsafe { close_pipe(handle) };
        return Err(error);
    }
    Ok(TimeoutPipeStream::from_raw(handle, DEFAULT_PIPE_TIMEOUT))
}

pub fn probe_local_pipe(name: &str) -> io::Result<bool> {
    if !is_approved_pipe_name(name) {
        return Ok(false);
    }
    let wide_name = wide_string(name);
    let handle = match open_client_pipe_once(&wide_name) {
        Ok(handle) => handle,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Err(error),
        Err(_) => return Ok(false),
    };
    let owner = verify_handle_owner_is_privileged(handle);
    // SAFETY: handle was just opened by open_client_pipe_once and is not transferred.
    let _ = unsafe { close_pipe(handle) };
    owner.map(|()| true)
}

pub fn is_local_pipe_available(name: &str) -> bool {
    probe_local_pipe(name).unwrap_or(false)
}

/// # Safety
/// `handle` must be a valid Windows pipe handle owned by the caller.
pub unsafe fn close_pipe(handle: HANDLE) -> io::Result<()> {
    // SAFETY: caller transfers a valid pipe handle returned by create_local_pipe*.
    if unsafe { CloseHandle(handle) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

pub fn pipe_flags_reject_remote() -> bool {
    PIPE_REJECT_REMOTE_CLIENTS_FLAG == PIPE_REJECT_REMOTE_CLIENTS
}
