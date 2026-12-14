#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod windows_service {
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, NO_ERROR};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    struct JobGuard(HANDLE);

    impl Drop for JobGuard {
        fn drop(&mut self) {
            // SAFETY: JobGuard exclusively owns a valid Win32 Job handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn create_kill_on_close_job() -> Option<JobGuard> {
        // SAFETY: creates an unnamed Win32 Job Object with default security attributes.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return None;
        }
        let guard = JobGuard(handle);
        let mut info = unsafe { zeroed::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info is properly initialized with matching size and class.
        let ok = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        (ok != 0).then_some(guard)
    }

    const SERVICE_NAME: &[u16] = &[
        b'K' as u16,
        b'a' as u16,
        b'b' as u16,
        b'l' as u16,
        b'o' as u16,
        b'S' as u16,
        b'e' as u16,
        b'r' as u16,
        b'v' as u16,
        b'i' as u16,
        b'c' as u16,
        b'e' as u16,
        0,
    ];
    const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
    static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static CHILD: OnceLock<Mutex<Option<Child>>> = OnceLock::new();

    pub fn run() -> Result<(), u32> {
        let mut table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: SERVICE_NAME.as_ptr().cast_mut(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: table is terminated by a null entry and stays alive for the dispatcher.
        if unsafe { StartServiceCtrlDispatcherW(table.as_mut_ptr()) } == 0 {
            // SAFETY: GetLastError has no preconditions.
            return Err(unsafe { GetLastError() });
        }
        Ok(())
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        // SAFETY: the name is static, NUL-terminated, and handler has the required ABI.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                SERVICE_NAME.as_ptr(),
                Some(service_control_handler),
                null_mut(),
            )
        };
        if handle.is_null() {
            return;
        }
        STATUS_HANDLE.store(handle, Ordering::Release);
        STOP_REQUESTED.store(false, Ordering::Release);
        if !report_status(handle, SERVICE_START_PENDING, 0) {
            return;
        }

        let daemon_path = match std::env::current_exe().ok().and_then(|path| {
            path.parent()
                .map(|directory| directory.join("kablo-daemon.exe"))
        }) {
            Some(path) => path,
            None => {
                report_status(handle, SERVICE_STOPPED, 1);
                return;
            }
        };
        let mut command = Command::new(daemon_path);
        match open_daemon_log() {
            Some((stdout_log, stderr_log)) => {
                command.stdout(stdout_log).stderr(stderr_log);
            }
            None => {
                command.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        let _job = create_kill_on_close_job();
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => {
                report_status(handle, SERVICE_STOPPED, 1);
                return;
            }
        };
        if let Some(job) = _job.as_ref() {
            // SAFETY: job.0 and child handle are valid Win32 kernel handles; ensures daemon cannot outlive service host.
            let _ = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) };
        }
        let ready_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < ready_deadline {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    report_status(handle, SERVICE_STOPPED, 1);
                    STATUS_HANDLE.store(null_mut(), Ordering::Release);
                    return;
                }
                Ok(None) => {
                    if kablo_platform_windows::is_local_pipe_available(
                        kablo_platform_windows::GUI_PIPE_NAME,
                    ) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        match CHILD.get_or_init(|| Mutex::new(None)).lock() {
            Ok(mut slot) => *slot = Some(child),
            Err(_) => {
                let _ = child.kill();
                report_status(handle, SERVICE_STOPPED, 1);
                return;
            }
        }
        if !report_status(handle, SERVICE_RUNNING, 0) {
            if let Some(slot) = CHILD.get() {
                match slot.lock() {
                    Ok(mut child) => {
                        if let Some(child) = child.as_mut() {
                            if child.kill().is_err() {
                                report_status(handle, SERVICE_STOPPED, 1);
                                STATUS_HANDLE.store(null_mut(), Ordering::Release);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        report_status(handle, SERVICE_STOPPED, 1);
                        STATUS_HANDLE.store(null_mut(), Ordering::Release);
                        return;
                    }
                }
            }
        }
        let exit_code = wait_for_child_exit();
        if let Some(slot) = CHILD.get() {
            if let Ok(mut child) = slot.lock() {
                child.take();
            }
        }
        report_status(handle, SERVICE_STOPPED, exit_code);
        STATUS_HANDLE.store(null_mut(), Ordering::Release);
    }

    unsafe extern "system" fn service_control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        if control != SERVICE_CONTROL_STOP && control != SERVICE_CONTROL_SHUTDOWN {
            return NO_ERROR;
        }
        STOP_REQUESTED.store(true, Ordering::Release);
        let handle = STATUS_HANDLE.load(Ordering::Acquire);
        if !handle.is_null() && !report_status(handle, SERVICE_STOP_PENDING, 0) {
            // SAFETY: GetLastError has no preconditions.
            return unsafe { GetLastError() };
        }
        if let Some(slot) = CHILD.get() {
            match slot.lock() {
                Ok(mut child) => {
                    if let Some(child) = child.as_mut() {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            return NO_ERROR;
                        }
                        if let Err(error) = child.kill() {
                            if matches!(child.try_wait(), Ok(Some(_))) {
                                return NO_ERROR;
                            }
                            return error
                                .raw_os_error()
                                .and_then(|code| u32::try_from(code).ok())
                                .unwrap_or(1);
                        }
                    }
                }
                Err(_) => return 1,
            }
        }
        NO_ERROR
    }

    fn wait_for_child_exit() -> u32 {
        loop {
            let result = if let Some(slot) = CHILD.get() {
                match slot.lock() {
                    Ok(mut child) => match child.as_mut() {
                        Some(child) => child.try_wait(),
                        None => return 1,
                    },
                    Err(_) => return 1,
                }
            } else {
                return 1;
            };
            match result {
                Ok(Some(status)) => {
                    if STOP_REQUESTED.load(Ordering::Acquire) {
                        return NO_ERROR;
                    }
                    return u32::from(!status.success());
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
                Err(_) => return 1,
            }
        }
    }

    fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32) -> bool {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
                10_000
            } else {
                0
            },
        };
        // SAFETY: handle came from RegisterServiceCtrlHandlerExW; status is valid.
        unsafe { SetServiceStatus(handle, &status) != 0 }
    }

    fn open_daemon_log() -> Option<(Stdio, Stdio)> {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let base = std::env::var_os("ProgramData")
            .map(|dir| PathBuf::from(dir).join("Kablo"))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Kablo"));
        kablo_platform_windows::secure_state_directory(&base).ok()?;
        let log_dir = base.join("logs");
        if let Err(error) = fs::create_dir(&log_dir) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return None;
            }
        }
        let dir_meta = fs::symlink_metadata(&log_dir).ok()?;
        if !dir_meta.file_type().is_dir() {
            return None;
        }
        let log_path = log_dir.join("daemon.log");
        if let Ok(meta) = fs::symlink_metadata(&log_path) {
            if !meta.file_type().is_file() {
                return None;
            }
            if meta.len() >= MAX_LOG_BYTES {
                let rotated = log_dir.join("daemon.log.1");
                if let Ok(rot_meta) = fs::symlink_metadata(&rotated) {
                    if rot_meta.file_type().is_file() {
                        let _ = fs::remove_file(&rotated);
                    } else {
                        return None;
                    }
                }
                let _ = fs::rename(&log_path, &rotated);
            }
        }
        let file: File = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&log_path)
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let cloned = file.try_clone().ok()?;
        Some((Stdio::from(file), Stdio::from(cloned)))
    }
}

#[cfg(windows)]
fn main() {
    if let Err(code) = windows_service::run() {
        eprintln!("Kablo service dispatcher failed with Windows error {code}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("kablo-service is only supported on Windows");
    std::process::exit(1);
}
