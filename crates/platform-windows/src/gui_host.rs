use crate::security::{last_error, wide_string, OwnedHandle};
use std::io;
use std::ptr::null;
use windows_sys::Win32::Foundation::{
    GetLastError, BOOL, ERROR_ALREADY_EXISTS, HWND, LPARAM, WAIT_OBJECT_0,
};
use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcessId, OpenEventW, OpenProcess,
    QueryFullProcessImageNameW, SetEvent, WaitForSingleObject, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsIconic, SetForegroundWindow,
    ShowWindow, SW_RESTORE, SW_SHOW,
};

const GUI_INSTANCE_MUTEX_NAME: &str = r"Local\KabloGuiSingleInstance";
const GUI_FOCUS_EVENT_NAME: &str = r"Local\KabloGuiFocusEvent";
const EVENT_MODIFY_STATE: u32 = 0x0002;

pub struct GuiFocusWatcher {
    event: OwnedHandle,
}

// SAFETY: GuiFocusWatcher exclusively owns a Win32 event HANDLE closed on Drop.
unsafe impl Send for GuiFocusWatcher {}

impl GuiFocusWatcher {
    pub fn wait_next(&self) -> bool {
        // SAFETY: event is a valid Win32 event handle owned by this watcher.
        unsafe { WaitForSingleObject(self.event.0, INFINITE) == WAIT_OBJECT_0 }
    }
}

pub struct GuiInstanceLock {
    _handle: OwnedHandle,
    focus_event: Option<OwnedHandle>,
}

// SAFETY: GuiInstanceLock owns Win32 handles closed on Drop; transferring ownership across threads is safe.
unsafe impl Send for GuiInstanceLock {}

impl GuiInstanceLock {
    pub fn take_focus_watcher(&mut self) -> Option<GuiFocusWatcher> {
        self.focus_event
            .take()
            .map(|event| GuiFocusWatcher { event })
    }
}

fn signal_existing_instance_focus() {
    let wide_event = wide_string(GUI_FOCUS_EVENT_NAME);
    // SAFETY: wide_event is NUL-terminated; OpenEventW requests only EVENT_MODIFY_STATE.
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide_event.as_ptr()) };
    if !handle.is_null() {
        let owned = OwnedHandle(handle);
        // SAFETY: owned.0 is a valid event handle opened with EVENT_MODIFY_STATE.
        let _ = unsafe { SetEvent(owned.0) };
    }
}

pub fn acquire_gui_instance_lock() -> io::Result<Option<GuiInstanceLock>> {
    let wide_name = wide_string(GUI_INSTANCE_MUTEX_NAME);
    // SAFETY: wide_name is NUL-terminated; null security attributes use default process DACL in Local\ session namespace.
    let handle = unsafe { CreateMutexW(null(), 0, wide_name.as_ptr()) };
    if handle.is_null() {
        return Err(last_error());
    }
    // SAFETY: GetLastError has no preconditions and immediately follows CreateMutexW.
    let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let owned = OwnedHandle(handle);
    if already_exists {
        drop(owned);
        signal_existing_instance_focus();
        let _ = show_window_by_title("Kablo");
        return Ok(None);
    }
    let wide_event = wide_string(GUI_FOCUS_EVENT_NAME);
    // SAFETY: wide_event is NUL-terminated; auto-reset, initially unsignaled event in Local\ session namespace.
    let event = unsafe { CreateEventW(null(), 0, 0, wide_event.as_ptr()) };
    let focus_event = (!event.is_null()).then_some(OwnedHandle(event));
    Ok(Some(GuiInstanceLock {
        _handle: owned,
        focus_event,
    }))
}

struct EnumSearch {
    title: String,
    expected_pid: Option<u32>,
    expected_exe: Option<String>,
    found: HWND,
}

fn normalize_windows_path(path: &str) -> String {
    path.strip_prefix(r"\\?\")
        .unwrap_or(path)
        .to_ascii_lowercase()
}

fn process_image_path(pid: u32) -> Option<String> {
    // SAFETY: OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION only queries metadata for pid.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let handle = OwnedHandle(raw);
    let mut buffer = vec![0u16; 1024];
    let mut len = u32::try_from(buffer.len()).ok()?;
    // SAFETY: buffer is writable for `len` UTF-16 code units on a valid process handle.
    let ok = unsafe { QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    let slice = buffer.get(..usize::try_from(len).ok()?)?;
    Some(normalize_windows_path(&String::from_utf16_lossy(slice)))
}

unsafe extern "system" fn enum_window_callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return 0;
    }
    // SAFETY: lparam points to the caller's live stack `EnumSearch` for the duration of `EnumWindows`.
    let search = unsafe { &mut *(lparam as *mut EnumSearch) };
    let mut title_buf = [0u16; 128];
    // SAFETY: title_buf is valid for 128 UTF-16 units.
    let title_len = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
    if title_len <= 0 {
        return 1;
    }
    let Some(slice) = title_buf.get(..title_len as usize) else {
        return 1;
    };
    let actual_title = String::from_utf16_lossy(slice);
    if actual_title != search.title {
        return 1;
    }
    let mut pid = 0u32;
    // SAFETY: pid is a valid writable u32 pointer for GetWindowThreadProcessId.
    let _ = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return 1;
    }
    if let Some(expected_pid) = search.expected_pid {
        if pid != expected_pid {
            return 1;
        }
    }
    if let Some(expected_exe) = search.expected_exe.as_deref() {
        if process_image_path(pid).as_deref() != Some(expected_exe) {
            return 1;
        }
    }
    search.found = hwnd;
    0
}

fn focus_matching_window(mut search: EnumSearch) -> bool {
    let ptr = (&mut search as *mut EnumSearch) as LPARAM;
    // SAFETY: `search` stays alive on this stack frame until EnumWindows returns.
    let _ = unsafe { EnumWindows(Some(enum_window_callback), ptr) };
    if search.found.is_null() {
        return false;
    }
    // SAFETY: `search.found` is a verified top-level HWND returned by EnumWindows.
    unsafe {
        let _ = ShowWindow(search.found, SW_SHOW);
        let _ = ShowWindow(search.found, SW_RESTORE);
        let _ = SetForegroundWindow(search.found);
    }
    true
}

pub fn is_own_window_minimized(title: &str) -> bool {
    // SAFETY: GetCurrentProcessId has no preconditions.
    let pid = unsafe { GetCurrentProcessId() };
    let mut search = EnumSearch {
        title: title.to_string(),
        expected_pid: Some(pid),
        expected_exe: None,
        found: std::ptr::null_mut(),
    };
    let ptr = (&mut search as *mut EnumSearch) as LPARAM;
    // SAFETY: `search` stays alive on this stack frame until EnumWindows returns.
    let _ = unsafe { EnumWindows(Some(enum_window_callback), ptr) };
    if search.found.is_null() {
        return false;
    }
    // SAFETY: `search.found` is a verified top-level HWND owned by the current process.
    unsafe { IsIconic(search.found) != 0 }
}

pub fn detect_user_locale() -> Option<String> {
    let mut buf = [0u16; 85];
    // SAFETY: buf is writable for 85 UTF-16 code units (LOCALE_NAME_MAX_LENGTH).
    let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 1 {
        return None;
    }
    let slice = buf.get(..(len as usize).saturating_sub(1))?;
    Some(String::from_utf16_lossy(slice))
}

pub fn show_own_window_by_title(title: &str) -> bool {
    // SAFETY: GetCurrentProcessId has no preconditions.
    let pid = unsafe { GetCurrentProcessId() };
    focus_matching_window(EnumSearch {
        title: title.to_string(),
        expected_pid: Some(pid),
        expected_exe: None,
        found: std::ptr::null_mut(),
    })
}

pub fn show_window_by_title(title: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let expected_exe = normalize_windows_path(&exe.to_string_lossy());
    focus_matching_window(EnumSearch {
        title: title.to_string(),
        expected_pid: None,
        expected_exe: Some(expected_exe),
        found: std::ptr::null_mut(),
    })
}
