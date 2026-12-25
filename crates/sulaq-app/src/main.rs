#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
mod browser;
mod crash_guard;
#[cfg(feature = "debug-tools")]
mod debug_panel;
mod ext_icons;
mod header_model;
mod headers_sync;
mod hosts_helper;
mod i18n;
mod logfile;
mod packet_model;
mod packet_values;
mod platform;
mod proxy_control;
mod runtime;
mod settings;
mod updates;
mod views;

use std::process::ExitCode;
#[cfg(feature = "debug-tools")]
use std::sync::Arc;

use slint::ComponentHandle;

use crate::runtime::AppRuntime;

pub(crate) use sulaq_ui::*;

fn main() -> ExitCode {
    if let Some(code) = headers_sync::worker_main() {
        return code;
    }
    if let Some(code) = hosts_helper::worker_main() {
        return code;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(code) = sulaq_transport::rc4::linux_scan_worker() {
        return code;
    }
    crash_guard::install();
    match launch() {
        Ok(()) => {
            logfile::write("boot", "exit ok");
            ExitCode::SUCCESS
        }
        Err(message) => {
            logfile::write("fatal", &message);
            platform::report_fatal(&message);
            ExitCode::FAILURE
        }
    }
}

fn launch() -> Result<(), String> {
    #[cfg(feature = "debug-tools")]
    debug_panel::require_isolation()?;
    let data_dir = runtime::resolve_data_dir();
    logfile::init(&data_dir);
    let runtime = AppRuntime::init()?;
    platform::start(runtime.tokio_handle(), crash_guard::emergency_cleanup);
    views::window::select_backend()?;
    let window = MainWindow::new().map_err(|error| format!("Failed to create window: {error}"))?;
    i18n::apply(&runtime.current_language());
    let initial_dark = runtime
        .saved_dark_theme()
        .unwrap_or_else(platform::prefers_dark);
    window.global::<Palette>().set_dark(initial_dark);
    let traits = window.global::<Platform>();
    traits.set_system(platform::SYSTEM);
    traits.set_hosts_file(platform::HOSTS_FILE);
    traits.set_pinnable(platform::keeps_on_top());
    let typefaces = platform::typefaces();
    let fonts = window.global::<Type>();
    fonts.set_ui(typefaces.text.into());
    fonts.set_display(typefaces.display.into());
    fonts.set_mono(typefaces.mono.into());

    let _sync_timer = views::bind_all(&window, &runtime);
    runtime.auto_start_extensions();

    #[cfg(feature = "debug-tools")]
    debug_panel::wire(&window, Arc::clone(&runtime));

    window
        .run()
        .map_err(|error| format!("UI event loop failed: {error}"))
}
