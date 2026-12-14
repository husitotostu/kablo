#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod actions;
mod app;
mod i18n;
mod icon;
mod ipc;
mod poller;
mod presets;
mod room;
mod service;
mod single_instance;
mod theme;
mod tray;
mod ui_header;
mod ui_peers;
mod ui_ports;
mod ui_room;
mod ui_security;

use app::KabloApp;
use eframe::egui;
use service::start_service_in_background;
use std::error::Error;
use std::sync::Arc;
use tray::TrayMenu;

#[cfg(windows)]
fn windows_wgpu_options() -> eframe::egui_wgpu::WgpuConfiguration {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    use eframe::wgpu::{self, DeviceType};

    let mut create_new = WgpuSetupCreateNew::default();
    create_new.instance_descriptor.backends = wgpu::Backends::DX12 | wgpu::Backends::VULKAN;
    create_new.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        let rank = |adapter: &wgpu::Adapter| match adapter.get_info().device_type {
            DeviceType::DiscreteGpu => 0u8,
            DeviceType::IntegratedGpu => 1,
            DeviceType::VirtualGpu => 2,
            DeviceType::Cpu => 3,
            DeviceType::Other => 4,
        };
        adapters
            .iter()
            .filter(|adapter| surface.is_none_or(|s| adapter.is_surface_supported(s)))
            .min_by_key(|adapter| rank(adapter))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no compatible GPU or software adapter found (enumerated {} adapters)",
                    adapters.len()
                )
            })
    }));
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(create_new),
        ..Default::default()
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let Some(mut single_instance) = single_instance::SingleInstance::acquire()? else {
        return Ok(());
    };
    let lang = i18n::Lang::detect();
    let startup_receiver = start_service_in_background(lang)?;
    #[allow(unused_mut)]
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([860.0, 640.0])
        .with_min_inner_size([700.0, 520.0])
        .with_icon(Arc::new(icon::window_icon()));
    #[cfg(target_os = "linux")]
    {
        // Match `kablo.desktop` so Wayland compositors can resolve the window icon.
        viewport = viewport.with_app_id("kablo");
    }
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    #[cfg(windows)]
    {
        options.wgpu_options = windows_wgpu_options();
    }
    eframe::run_native(
        "Kablo",
        options,
        Box::new(move |cc| {
            theme::apply_theme(&cc.egui_ctx, theme::ThemeMode::Dark);
            let logo = cc.egui_ctx.load_texture(
                "kablo_logo",
                icon::logo_color_image(),
                egui::TextureOptions::LINEAR,
            );
            let tray = TrayMenu::new(cc.egui_ctx.clone(), lang)?;
            single_instance.attach_context(cc.egui_ctx.clone());
            Ok(Box::new(KabloApp::new(
                tray,
                single_instance,
                startup_receiver,
                cc.egui_ctx.clone(),
                lang,
                Some(logo),
            )?))
        }),
    )?;
    Ok(())
}

fn log_startup_error(error: &dyn Error) {
    #[cfg(windows)]
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        let dir = std::path::PathBuf::from(base).join("Kablo");
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = std::fs::write(dir.join("gui-error.log"), format!("{error}\n"));
        }
    }
    #[cfg(not(windows))]
    let _ = error;
}

fn main() -> Result<(), Box<dyn Error>> {
    run().inspect_err(|error| log_startup_error(error.as_ref()))
}
