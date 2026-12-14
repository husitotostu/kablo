use eframe::egui;

#[cfg(target_os = "linux")]
mod platform {
    use super::egui;
    use kablo_daemon::{credentials_for_socket, install_unix_socket};
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    pub(crate) struct SingleInstance {
        socket_path: PathBuf,
        self_uid: u32,
        listener: Option<UnixListener>,
        focus_requested: Arc<AtomicBool>,
    }

    fn verify_private_dir(dir: &Path, expected_uid: u32) -> io::Result<()> {
        let meta = fs::symlink_metadata(dir)?;
        if !meta.file_type().is_dir()
            || meta.uid() != expected_uid
            || meta.permissions().mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "single-instance runtime directory is not private to current user",
            ));
        }
        Ok(())
    }

    fn private_runtime_dir(uid: u32) -> io::Result<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            let path = PathBuf::from(xdg);
            if !path.as_os_str().is_empty() && verify_private_dir(&path, uid).is_ok() {
                return Ok(path);
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let cache_root = PathBuf::from(home).join(".cache");
            let _ = fs::DirBuilder::new().mode(0o700).create(&cache_root);
            let home_runtime = cache_root.join("kablo");
            match fs::DirBuilder::new().mode(0o700).create(&home_runtime) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::symlink_metadata(&home_runtime) {
                        if meta.file_type().is_dir() && meta.uid() == uid {
                            let _ = fs::set_permissions(
                                &home_runtime,
                                fs::Permissions::from_mode(0o700),
                            );
                        }
                    }
                }
                Err(_) => {}
            }
            if verify_private_dir(&home_runtime, uid).is_ok() {
                return Ok(home_runtime);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "neither XDG_RUNTIME_DIR nor $HOME/.cache/kablo provides a private 0700 directory",
        ))
    }

    impl SingleInstance {
        pub(crate) fn acquire() -> io::Result<Option<Self>> {
            let uid = fs::metadata("/proc/self")?.uid();
            let dir = private_runtime_dir(uid)?;
            Self::acquire_at(dir.join("kablo-gui.sock"), uid)
        }

        pub(crate) fn acquire_at(socket_path: PathBuf, self_uid: u32) -> io::Result<Option<Self>> {
            match install_unix_socket(&socket_path) {
                Ok(listener) => Ok(Some(Self {
                    socket_path,
                    self_uid,
                    listener: Some(listener),
                    focus_requested: Arc::new(AtomicBool::new(false)),
                })),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::AlreadyExists
                    ) =>
                {
                    let meta = fs::symlink_metadata(&socket_path)?;
                    if !meta.file_type().is_socket()
                        || meta.uid() != self_uid
                        || meta.permissions().mode() & 0o077 != 0
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "existing GUI socket is not private to current user",
                        ));
                    }
                    let stream = UnixStream::connect(&socket_path)?;
                    let creds = credentials_for_socket(&stream)?;
                    if creds.uid != self_uid {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "existing GUI listener UID does not match current user",
                        ));
                    }
                    Ok(None)
                }
                Err(error) => Err(error),
            }
        }

        pub(crate) fn attach_context(&mut self, ctx: egui::Context) {
            let Some(listener) = self.listener.take() else {
                return;
            };
            let self_uid = self.self_uid;
            let focus = Arc::clone(&self.focus_requested);
            let _ = thread::Builder::new()
                .name("kablo-gui-instance".to_string())
                .spawn(move || {
                    for incoming in listener.incoming() {
                        let stream = match incoming {
                            Ok(stream) => stream,
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::Interrupted
                                        | io::ErrorKind::WouldBlock
                                        | io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::ConnectionReset
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => {
                                thread::sleep(std::time::Duration::from_millis(50));
                                continue;
                            }
                        };
                        let authorized = credentials_for_socket(&stream)
                            .is_ok_and(|creds| creds.uid == self_uid);
                        drop(stream);
                        if !authorized {
                            continue;
                        }
                        focus.store(true, Ordering::Release);
                        ctx.request_repaint();
                    }
                });
        }

        pub(crate) fn poll_focus_request(&self) -> bool {
            self.focus_requested.swap(false, Ordering::AcqRel)
        }

        pub(crate) fn cleanup(&self) {
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    impl Drop for SingleInstance {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);

        #[test]
        fn linux_single_instance_blocks_second_launch_until_dropped() -> io::Result<()> {
            let uid = fs::metadata("/proc/self")?.uid();
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("kablo-gui-si-{}-{id}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let sock = dir.join("kablo-gui.sock");

            let first = SingleInstance::acquire_at(sock.clone(), uid)?;
            assert!(first.is_some());
            assert_eq!(
                fs::symlink_metadata(&sock)?.permissions().mode() & 0o777,
                0o600
            );
            assert!(SingleInstance::acquire_at(sock.clone(), uid)?.is_none());
            drop(first);
            assert!(SingleInstance::acquire_at(sock.clone(), uid)?.is_some());
            let _ = fs::remove_dir_all(&dir);
            Ok(())
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::egui;
    use kablo_platform_windows::{acquire_gui_instance_lock, GuiInstanceLock};
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    pub(crate) struct SingleInstance {
        lock: GuiInstanceLock,
        focus_requested: Arc<AtomicBool>,
    }

    impl SingleInstance {
        pub(crate) fn acquire() -> io::Result<Option<Self>> {
            Ok(acquire_gui_instance_lock()?.map(|lock| Self {
                lock,
                focus_requested: Arc::new(AtomicBool::new(false)),
            }))
        }

        pub(crate) fn attach_context(&mut self, ctx: egui::Context) {
            let Some(watcher) = self.lock.take_focus_watcher() else {
                return;
            };
            let focus = Arc::clone(&self.focus_requested);
            let _ = thread::Builder::new()
                .name("kablo-gui-instance".to_string())
                .spawn(move || {
                    while watcher.wait_next() {
                        focus.store(true, Ordering::Release);
                        ctx.request_repaint();
                    }
                });
        }

        pub(crate) fn poll_focus_request(&self) -> bool {
            self.focus_requested.swap(false, Ordering::AcqRel)
        }

        pub(crate) fn cleanup(&self) {}
    }
}

pub(crate) use platform::SingleInstance;
