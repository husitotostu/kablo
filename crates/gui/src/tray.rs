#[derive(Clone, Copy)]
pub enum TrayAction {
    ToggleVisibility,
    Exit,
}

#[cfg(target_os = "linux")]
mod platform {
    use super::TrayAction;
    use crate::i18n::Lang;
    use eframe::egui;
    use ksni::blocking::TrayMethods;
    use ksni::menu::{MenuItem, StandardItem};
    use std::error::Error;
    use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};

    struct KabloTray {
        sender: Sender<TrayAction>,
        ctx: egui::Context,
        lang: Lang,
    }

    impl ksni::Tray for KabloTray {
        fn id(&self) -> String {
            "kablo".to_string()
        }

        fn icon_name(&self) -> String {
            "kablo".to_string()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let (data, width, height) = crate::icon::tray_icon_argb();
            vec![ksni::Icon {
                width: i32::try_from(width).unwrap_or(i32::MAX),
                height: i32::try_from(height).unwrap_or(i32::MAX),
                data,
            }]
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let show_sender = self.sender.clone();
            let show_ctx = self.ctx.clone();
            let exit_sender = self.sender.clone();
            let exit_ctx = self.ctx.clone();
            vec![
                StandardItem {
                    label: self.lang.pick("Show / Hide", "Göster / Gizle").to_string(),
                    activate: Box::new(move |_| {
                        if let Err(error) = show_sender.send(TrayAction::ToggleVisibility) {
                            eprintln!("Kablo tray event could not be delivered: {error}");
                        }
                        show_ctx.request_repaint();
                    }),
                    ..StandardItem::default()
                }
                .into(),
                StandardItem {
                    label: self.lang.pick("Exit", "Çıkış").to_string(),
                    activate: Box::new(move |_| {
                        if let Err(error) = exit_sender.send(TrayAction::Exit) {
                            eprintln!("Kablo tray event could not be delivered: {error}");
                        }
                        exit_ctx.request_repaint();
                    }),
                    ..StandardItem::default()
                }
                .into(),
            ]
        }
    }

    pub struct TrayMenu {
        handle: Option<ksni::blocking::Handle<KabloTray>>,
        receiver: Receiver<TrayAction>,
    }

    impl TrayMenu {
        pub fn new(ctx: egui::Context, lang: Lang) -> Result<Self, Box<dyn Error + Send + Sync>> {
            let (sender, receiver) = mpsc::channel();
            let handle = match (KabloTray { sender, ctx, lang }).spawn() {
                Ok(handle) => Some(handle),
                Err(error) => {
                    eprintln!("Kablo tray icon could not be created: {error}");
                    None
                }
            };
            Ok(Self { handle, receiver })
        }

        pub fn set_lang(&self, lang: Lang) {
            if let Some(handle) = self.handle.as_ref() {
                let _ = handle.update(|tray| {
                    tray.lang = lang;
                });
            }
        }

        pub fn poll(&self) -> Option<TrayAction> {
            let mut action = None;
            loop {
                match self.receiver.try_recv() {
                    Ok(received) => action = Some(received),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => return action,
                }
            }
        }

        pub fn shutdown(&mut self) {
            if let Some(handle) = self.handle.take() {
                let _ = std::thread::Builder::new()
                    .name("kablo-tray-shutdown".to_string())
                    .spawn(move || {
                        handle.shutdown().wait();
                    });
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::TrayAction;
    use crate::i18n::Lang;
    use eframe::egui;
    use std::error::Error;
    use std::sync::mpsc::{self, Receiver};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

    pub struct TrayMenu {
        icon: Option<TrayIcon>,
        show_hide_item: MenuItem,
        exit_item: MenuItem,
        receiver: Receiver<TrayAction>,
    }

    impl TrayMenu {
        pub fn new(ctx: egui::Context, lang: Lang) -> Result<Self, Box<dyn Error + Send + Sync>> {
            let show_hide = MenuItem::with_id(
                "kablo-show-hide",
                lang.pick("Show / Hide", "Göster / Gizle"),
                true,
                None,
            );
            let exit = MenuItem::with_id("kablo-exit", lang.pick("Exit", "Çıkış"), true, None);
            let show_hide_id = show_hide.id().clone();
            let exit_id = exit.id().clone();
            let menu = Menu::with_items(&[&show_hide, &exit])?;
            let (rgba, width, height) = crate::icon::tray_icon_rgba();
            let icon = Icon::from_rgba(rgba, width, height)?;
            let tray_icon = match TrayIconBuilder::new()
                .with_tooltip("Kablo")
                .with_menu(Box::new(menu))
                .with_icon(icon)
                .build()
            {
                Ok(built) => Some(built),
                Err(error) => {
                    eprintln!("Kablo tray icon could not be created: {error}");
                    None
                }
            };
            let (sender, receiver) = mpsc::channel();
            MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
                if event.id == show_hide_id {
                    let _ = sender.send(TrayAction::ToggleVisibility);
                    ctx.request_repaint();
                } else if event.id == exit_id {
                    let _ = kablo_platform_windows::show_own_window_by_title("Kablo");
                    let _ = sender.send(TrayAction::Exit);
                    ctx.request_repaint();
                }
            }));
            Ok(Self {
                icon: tray_icon,
                show_hide_item: show_hide,
                exit_item: exit,
                receiver,
            })
        }

        pub fn set_lang(&self, lang: Lang) {
            self.show_hide_item
                .set_text(lang.pick("Show / Hide", "Göster / Gizle"));
            self.exit_item.set_text(lang.pick("Exit", "Çıkış"));
        }

        pub fn poll(&self) -> Option<TrayAction> {
            let mut action = None;
            while let Ok(received) = self.receiver.try_recv() {
                action = Some(received);
            }
            action
        }

        pub fn shutdown(&mut self) {
            MenuEvent::set_event_handler(None::<fn(MenuEvent)>);
            self.icon.take();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub use platform::TrayMenu;
