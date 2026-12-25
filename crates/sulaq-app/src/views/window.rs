use std::sync::Arc;

use slint::winit_030::WinitWindowAccessor;
use slint::winit_030::winit::window::{ResizeDirection, WindowLevel};
use slint::{CloseRequestResponse, ComponentHandle};

use crate::MainWindow;
use crate::runtime::AppRuntime;
use crate::settings::SavedLayout;

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    {
        let weak = window.as_weak();
        window.on_window_drag(move || {
            if let Some(current_window) = weak.upgrade() {
                current_window.window().with_winit_window(|winit_window| {
                    let _ = winit_window.drag_window();
                });
                #[cfg(all(unix, not(target_os = "macos")))]
                release_pointer_grab(&current_window);
            }
        });
    }

    {
        let weak = window.as_weak();
        window.on_window_resize(move |edge| {
            let Some(direction) = resize_direction(edge) else {
                return;
            };
            if let Some(current_window) = weak.upgrade() {
                current_window.window().with_winit_window(|winit_window| {
                    let _ = winit_window.drag_resize_window(direction);
                });
                #[cfg(all(unix, not(target_os = "macos")))]
                release_pointer_grab(&current_window);
            }
        });
    }

    {
        let weak = window.as_weak();
        window.on_window_minimize(move || {
            if let Some(current_window) = weak.upgrade() {
                current_window.window().set_minimized(true);
            }
        });
    }

    {
        let weak = window.as_weak();
        window.on_window_toggle_maximized(move || {
            if let Some(current_window) = weak.upgrade() {
                let next = !current_window.window().is_maximized();
                current_window.window().set_maximized(next);
                current_window.set_window_maximized(next);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_window_close(move || {
            if let Some(current_window) = weak.upgrade() {
                remember_layout(&current_window, &runtime_ref);
            }
            runtime_ref.flush_pending_settings();
            runtime_ref.launcher.stop_all();
            runtime_ref.stop_proxies();
            if let Some(current_window) = weak.upgrade() {
                let _ = current_window.hide();
            }
            let _ = slint::quit_event_loop();
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.window().on_close_requested(move || {
            crate::logfile::write("boot", "window close requested");
            if let Some(current_window) = weak.upgrade() {
                remember_layout(&current_window, &runtime_ref);
            }
            runtime_ref.flush_pending_settings();
            runtime_ref.launcher.stop_all();
            runtime_ref.stop_proxies();
            let _ = slint::quit_event_loop();
            #[cfg(target_os = "macos")]
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(1));
                crate::logfile::write("boot", "exit fallback");
                std::process::exit(0);
            });
            CloseRequestResponse::HideWindow
        });
    }
}

pub fn restore_layout(window: &MainWindow, runtime: &AppRuntime) {
    let layout = runtime.layout();
    window.set_sidebar_open(layout.sidebar_open);
    window.set_inspector_open(layout.inspector_open);
    window.set_inspector_width(layout.inspector_width.clamp(280.0, 560.0));
}

fn remember_layout(window: &MainWindow, runtime: &AppRuntime) {
    runtime.set_layout(SavedLayout {
        sidebar_open: window.get_sidebar_open(),
        inspector_open: window.get_inspector_open(),
        inspector_width: window.get_inspector_width(),
    });
}

pub fn select_backend() -> Result<(), String> {
    let selector = slint::BackendSelector::new();
    #[cfg(windows)]
    let selector = selector.with_winit_window_attributes_hook(|attributes| {
        use slint::winit_030::winit::platform::windows::{CornerPreference, WindowAttributesExtWindows};
        attributes
            .with_undecorated_shadow(true)
            .with_corner_preference(CornerPreference::Round)
    });
    #[cfg(target_os = "macos")]
    let selector = selector.with_winit_window_attributes_hook(|attributes| {
        use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
        attributes
            .with_decorations(true)
            .with_titlebar_transparent(true)
            .with_title_hidden(true)
            .with_fullsize_content_view(true)
    });
    selector
        .select()
        .and_then(|()| slint::set_xdg_app_id("sulaq"))
        .map_err(|error| format!("Failed to initialise the window system: {error}"))
}

pub fn sync_maximized(window: &MainWindow) {
    let maximized = window.window().is_maximized();
    if window.get_window_maximized() != maximized {
        window.set_window_maximized(maximized);
    }
}

pub fn apply_always_on_top(window: &MainWindow, enabled: bool) {
    window.window().with_winit_window(|winit_window| {
        winit_window.set_window_level(if enabled {
            WindowLevel::AlwaysOnTop
        } else {
            WindowLevel::Normal
        });
    });
}

#[cfg(all(unix, not(target_os = "macos")))]
fn release_pointer_grab(window: &MainWindow) {
    let weak = window.as_weak();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(target) = weak.upgrade() {
            target.window().dispatch_event(slint::platform::WindowEvent::PointerExited);
        }
    });
}

fn resize_direction(edge: i32) -> Option<ResizeDirection> {
    match edge {
        0 => Some(ResizeDirection::North),
        1 => Some(ResizeDirection::South),
        2 => Some(ResizeDirection::East),
        3 => Some(ResizeDirection::West),
        4 => Some(ResizeDirection::NorthWest),
        5 => Some(ResizeDirection::NorthEast),
        6 => Some(ResizeDirection::SouthWest),
        7 => Some(ResizeDirection::SouthEast),
        _ => None,
    }
}
