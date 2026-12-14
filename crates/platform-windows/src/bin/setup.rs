#![forbid(unsafe_op_in_unsafe_fn)]
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("kablo-setup is only supported on Windows.");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    std::process::exit(windows_setup::run());
}

#[cfg(windows)]
mod windows_setup {
    use kablo_platform_windows::sfx::extract_verified_sfx_payload;
    use kablo_platform_windows::{
        create_admin_only_staging_dir, detect_user_locale, is_valid_user_sid, system_directory,
        system_powershell_path, windows_explorer_path,
    };
    use std::ffi::OsStr;
    use std::fs;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_CANCELLED, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_YESNO, SW_SHOWNORMAL,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    struct Options {
        silent: bool,
        no_launch: bool,
        elevated_attempt: bool,
        desktop_sid: Option<String>,
    }

    pub fn run() -> i32 {
        let opts = parse_options();
        let tr = is_turkish();

        if !is_process_elevated() {
            if opts.elevated_attempt {
                let msg = if tr {
                    "Kablo kurulumu yönetici izinleri gerektirir."
                } else {
                    "Kablo setup requires administrator privileges."
                };
                report_error(opts.silent, tr, msg);
                return 1;
            }
            let sid = current_user_sid();
            match relaunch_elevated(sid.as_deref(), opts.silent, opts.no_launch) {
                Ok(code) => return code,
                Err(true) => return 1,
                Err(false) => {
                    let msg = if tr {
                        "Yönetici izni (UAC) başlatılamadı."
                    } else {
                        "Failed to request administrator privileges (UAC)."
                    };
                    report_error(opts.silent, tr, msg);
                    return 1;
                }
            }
        }

        let target_sid = opts
            .desktop_sid
            .filter(|sid| opts.elevated_attempt && is_valid_user_sid(sid))
            .or_else(current_user_sid);

        match install_elevated(target_sid.as_deref()) {
            Ok(()) => {
                if !opts.silent {
                    show_success_dialog(tr, opts.no_launch);
                }
                0
            }
            Err(err) => {
                report_error(opts.silent, tr, &err);
                1
            }
        }
    }

    fn parse_options() -> Options {
        let mut opts = Options {
            silent: std::env::var_os("KABLO_SILENT").is_some(),
            no_launch: std::env::var_os("KABLO_NO_LAUNCH").is_some(),
            elevated_attempt: false,
            desktop_sid: None,
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--silent" | "/S" | "/silent" => opts.silent = true,
                "--no-launch" => opts.no_launch = true,
                "--elevated" => opts.elevated_attempt = true,
                "--desktop-user-sid" => {
                    if let Some(sid) = args.next() {
                        if is_valid_user_sid(&sid) {
                            opts.desktop_sid = Some(sid);
                        }
                    }
                }
                _ => {}
            }
        }
        opts
    }

    fn install_elevated(desktop_sid: Option<&str>) -> Result<(), String> {
        let exe_path =
            std::env::current_exe().map_err(|e| format!("failed to locate setup binary: {e}"))?;
        let temp_dir = create_admin_only_staging_dir("kablo-setup")
            .map_err(|e| format!("failed to create secure staging directory: {e}"))?;
        let result = run_extracted_installer(&exe_path, &temp_dir, desktop_sid);
        let _ = fs::remove_dir_all(&temp_dir);
        result
    }

    fn run_extracted_installer(
        exe_path: &Path,
        temp_dir: &Path,
        desktop_sid: Option<&str>,
    ) -> Result<(), String> {
        extract_verified_sfx_payload(exe_path, temp_dir)
            .map_err(|e| format!("failed to extract Kablo package: {e}"))?;

        let powershell = system_powershell_path()
            .map_err(|e| format!("failed to resolve System32 PowerShell: {e}"))?;
        let script_path = temp_dir.join("install.ps1");
        let log_path = temp_dir.join("install.log");
        let mut cmd = Command::new(&powershell);
        cmd.current_dir(temp_dir)
            .arg("-NoProfile")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(&script_path)
            .arg("-PackageDirectory")
            .arg(temp_dir)
            .arg("-LogPath")
            .arg(&log_path)
            .creation_flags(CREATE_NO_WINDOW);
        if let Some(sid) = desktop_sid {
            cmd.arg("-DesktopUserSid").arg(sid);
        }

        let output = cmd
            .output()
            .map_err(|e| format!("failed to start PowerShell installer: {e}"))?;
        if output.status.success() {
            return Ok(());
        }

        let log_detail = fs::read_to_string(&log_path).unwrap_or_default();
        let detail = if !log_detail.trim().is_empty() {
            log_detail.trim().to_owned()
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let combined = format!("{}\n{}", stderr.trim(), stdout.trim());
            combined.trim().to_owned()
        };
        let code = output.status.code().unwrap_or(1);
        if detail.is_empty() {
            Err(format!("install.ps1 failed with exit code {code}."))
        } else {
            Err(format!("install.ps1 failed (exit {code}):\n\n{detail}"))
        }
    }

    fn show_success_dialog(tr: bool, no_launch: bool) {
        let title = if tr { "Kablo Kurulumu" } else { "Kablo Setup" };
        if no_launch {
            let body = if tr {
                "Kablo başarıyla kuruldu!\n\nBaşlat Menüsü'nden Kablo'yu başlatabilirsiniz."
            } else {
                "Kablo was installed successfully!\n\nYou can launch Kablo from the Start Menu."
            };
            show_message_box(title, body, MB_OK | MB_ICONINFORMATION);
            return;
        }
        let body = if tr {
            "Kablo başarıyla kuruldu!\n\nBaşlat Menüsü'nden veya Ayarlar > Yüklü Uygulamalar'dan yönetebilirsiniz.\n\nKablo şimdi başlatılsın mı?"
        } else {
            "Kablo was installed successfully!\n\nYou can manage it from the Start Menu or Settings > Installed Apps.\n\nLaunch Kablo now?"
        };
        if show_message_box(title, body, MB_YESNO | MB_ICONINFORMATION) == IDYES {
            launch_installed_gui();
        }
    }

    fn launch_installed_gui() {
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let gui_path = program_files.join("Kablo").join("kablo-gui.exe");
        if gui_path.is_file() {
            if let Ok(explorer) = windows_explorer_path() {
                let _ = Command::new(explorer).arg(&gui_path).spawn();
            }
        }
    }

    fn report_error(silent: bool, tr: bool, message: &str) {
        if silent {
            eprintln!("Kablo setup failed: {message}");
            return;
        }
        let title = if tr {
            "Kablo Kurulum Hatası"
        } else {
            "Kablo Setup Error"
        };
        show_message_box(title, message, MB_OK | MB_ICONERROR);
    }

    fn is_turkish() -> bool {
        detect_user_locale()
            .map(|loc| loc.to_ascii_lowercase().starts_with("tr"))
            .unwrap_or(false)
    }

    fn to_wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn show_message_box(title: &str, body: &str, flags: u32) -> i32 {
        let title_w = to_wide(OsStr::new(title));
        let body_w = to_wide(OsStr::new(body));
        // SAFETY: title_w and body_w are NUL-terminated UTF-16 strings valid for the call.
        unsafe { MessageBoxW(null_mut(), body_w.as_ptr(), title_w.as_ptr(), flags) }
    }

    fn is_process_elevated() -> bool {
        let mut token: HANDLE = null_mut();
        // SAFETY: queries the current process token with read-only TOKEN_QUERY access.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        // SAFETY: `elevation` has the exact layout and size required for TokenElevation.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        // SAFETY: closes the valid token handle opened above.
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn current_user_sid() -> Option<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: queries the current process token with read-only TOKEN_QUERY access.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }
        let mut needed: u32 = 0;
        // SAFETY: first call probes required buffer length for TokenUser.
        let _ = unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
        if needed == 0 {
            // SAFETY: closes the token handle opened above.
            unsafe { CloseHandle(token) };
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: buffer has `needed` writable bytes for TOKEN_USER and trailing SID bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        // SAFETY: closes the token handle opened above.
        unsafe { CloseHandle(token) };
        if ok == 0 || buffer.len() < size_of::<TOKEN_USER>() {
            return None;
        }
        // SAFETY: GetTokenInformation succeeded with a buffer large enough for TOKEN_USER.
        let user_sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let mut wide_sid: *mut u16 = null_mut();
        // SAFETY: converts the valid SID pointer to a LocalAlloc-allocated UTF-16 string.
        if unsafe { ConvertSidToStringSidW(user_sid, &mut wide_sid) } == 0 || wide_sid.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
        unsafe {
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
        }
        // SAFETY: `wide_sid` points to `len` initialized UTF-16 code units.
        let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(wide_sid, len) });
        // SAFETY: frees the buffer allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(wide_sid as HLOCAL) };
        is_valid_user_sid(&sid).then_some(sid)
    }

    fn relaunch_elevated(
        desktop_sid: Option<&str>,
        silent: bool,
        no_launch: bool,
    ) -> Result<i32, bool> {
        let exe = std::env::current_exe().map_err(|_| false)?;
        let sys_dir = system_directory().map_err(|_| false)?;
        let mut params = String::from("--elevated");
        if silent {
            params.push_str(" --silent");
        }
        if no_launch {
            params.push_str(" --no-launch");
        }
        if let Some(sid) = desktop_sid.filter(|s| is_valid_user_sid(s)) {
            params.push_str(" --desktop-user-sid ");
            params.push_str(sid);
        }

        let verb_w = to_wide(OsStr::new("runas"));
        let file_w = to_wide(exe.as_os_str());
        let params_w = to_wide(OsStr::new(&params));
        let dir_w = to_wide(sys_dir.as_os_str());

        // SAFETY: zero-initializing SHELLEXECUTEINFOW is valid before setting cbSize and fields.
        let mut info: SHELLEXECUTEINFOW = unsafe { zeroed() };
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb_w.as_ptr();
        info.lpFile = file_w.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.lpDirectory = dir_w.as_ptr();
        info.nShow = SW_SHOWNORMAL;

        // SAFETY: all wide-string pointers remain alive until ShellExecuteExW returns.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            // SAFETY: reads the thread-local Win32 error code immediately after failure.
            let cancelled = unsafe { GetLastError() } == ERROR_CANCELLED;
            return Err(cancelled);
        }

        let mut exit_code: u32 = 0;
        if !info.hProcess.is_null() {
            // SAFETY: waits on the process handle returned by ShellExecuteExW, then closes it.
            unsafe {
                WaitForSingleObject(info.hProcess, INFINITE);
                GetExitCodeProcess(info.hProcess, &mut exit_code);
                CloseHandle(info.hProcess);
            }
        }
        Ok(exit_code as i32)
    }
}
