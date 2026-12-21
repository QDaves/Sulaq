mod capture_scenes;
mod session_scenes;
mod ui_scenes;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Model, SharedString, Timer, TimerMode};

use crate::i18n;
use crate::runtime::AppRuntime;
use crate::{MainWindow, Overlay, Palette, Platform, System};

pub fn wire(window: &MainWindow, runtime: Arc<AppRuntime>) {
    let refresh_window = window.as_weak();
    let runtime_refresh = Arc::clone(&runtime);
    window.on_debug_refresh(move || {
        if let Some(current_window) = refresh_window.upgrade() {
            apply_stats(&current_window, &runtime_refresh);
        }
    });

    let seed_window = window.as_weak();
    let runtime_seed = Arc::clone(&runtime);
    window.on_debug_seed(move || {
        if let Some(current_window) = seed_window.upgrade() {
            let count = current_window
                .get_debug_seed_count()
                .trim()
                .parse::<usize>()
                .unwrap_or(10_000)
                .min(100_000);
            let started = Instant::now();
            sulaq_core::debug::seed_synthetic_packets(runtime_seed.core.log(), count);
            let elapsed = started.elapsed().as_millis();
            let lang = runtime_seed.current_language();
            current_window.set_debug_last_seed(SharedString::from(i18n::debug_seeded(
                &lang, count, elapsed,
            )));
            apply_stats(&current_window, &runtime_seed);
        }
    });

    apply_stats(window, &runtime);

    if let Ok(raw) = std::env::var("SULAQ_BENCH_SEED")
        && let Ok(count) = raw.parse::<usize>()
    {
        sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), count);
        window.invoke_filter_changed();
        apply_stats(window, &runtime);
    }

    if let Ok(dir) = std::env::var("SULAQ_CAPTURE_SHOTS") {
        schedule_capture(window, runtime, PathBuf::from(dir));
    }
}

pub fn require_isolation() -> Result<(), String> {
    if std::env::var_os("SULAQ_CAPTURE_SHOTS").is_some() && crate::runtime::isolated_data_dir().is_none() {
        return Err("SULAQ_CAPTURE_SHOTS needs SULAQ_DATA_DIR. The capture scenes change settings, rules and extensions and must never run on the real data folder.".to_owned());
    }
    Ok(())
}

fn apply_stats(window: &MainWindow, runtime: &AppRuntime) {
    let diagnostics = sulaq_core::debug::ring_diagnostics(runtime.core.log());
    window.set_debug_stored_packets(diagnostics.stored as i32);
    window.set_debug_ring_capacity(diagnostics.capacity as i32);
    let kilobytes = diagnostics.approx_bytes / 1024;
    window.set_debug_ring_memory(SharedString::from(format!("{kilobytes} KB")));
}

type Setup = Box<dyn Fn(&MainWindow, &AppRuntime)>;
type Check = Box<dyn Fn(&MainWindow) -> String>;
type Ready = Box<dyn Fn(&MainWindow, &AppRuntime) -> bool>;

const MAX_WAIT_TICKS: u32 = 60;

struct Scene {
    name: &'static str,
    online: bool,
    setup: Setup,
    check: Option<Check>,
    ready: Option<Ready>,
}

fn scene(name: &'static str, online: bool, setup: impl Fn(&MainWindow, &AppRuntime) + 'static) -> Scene {
    Scene { name, online, setup: Box::new(setup), check: None, ready: None }
}

fn probe(
    name: &'static str,
    setup: impl Fn(&MainWindow, &AppRuntime) + 'static,
    check: impl Fn(&MainWindow) -> String + 'static,
) -> Scene {
    Scene { name, online: true, setup: Box::new(setup), check: Some(Box::new(check)), ready: None }
}

fn settled(name: &'static str, ready: impl Fn(&MainWindow) -> bool + 'static) -> Scene {
    Scene { name, online: true, setup: Box::new(|_, _| {}), check: None, ready: Some(Box::new(move |window, _| ready(window))) }
}

fn offline_probe(
    name: &'static str,
    setup: impl Fn(&MainWindow, &AppRuntime) + 'static,
    check: impl Fn(&MainWindow) -> String + 'static,
) -> Scene {
    Scene { name, online: false, setup: Box::new(setup), check: Some(Box::new(check)), ready: None }
}

impl Scene {
    fn until(mut self, ready: impl Fn(&MainWindow) -> bool + 'static) -> Self {
        self.ready = Some(Box::new(move |window, _| ready(window)));
        self
    }

    fn when(mut self, ready: impl Fn(&MainWindow, &AppRuntime) -> bool + 'static) -> Self {
        self.ready = Some(Box::new(ready));
        self
    }
}

#[derive(Clone, Copy)]
enum Caption {
    Language,
    Theme,
    Pin,
}

fn from_right(window: &MainWindow, buttons: f32) -> f32 {
    let size = window.window().size().to_logical(window.window().scale_factor());
    size.width - 46.0 * buttons + 23.0
}

fn caption_button(window: &MainWindow, button: Caption) -> Option<(f32, f32)> {
    let traits = window.global::<Platform>();
    let frame = if traits.get_system() == System::Macos { 0.0 } else { 3.0 };
    let pinnable = traits.get_pinnable();
    let position = match button {
        Caption::Pin if !pinnable => return None,
        Caption::Pin => 1.0,
        Caption::Theme => f32::from(pinnable) + 1.0,
        Caption::Language => f32::from(pinnable) + 2.0,
    };
    Some((from_right(window, frame + position), 16.0))
}

fn pick_slot(window: &MainWindow, slot: i32) {
    window.set_active_slot(slot);
    window.invoke_active_slot_changed();
}

fn plain(target: &str) -> String {
    if target.trim().is_empty() { target.to_owned() } else { format!("tcp://{target}") }
}

fn custom_target(window: &MainWindow, target: &str) {
    let last = window.get_hotel_options().row_count().saturating_sub(1) as i32;
    window.set_hotel_index(last);
    window.invoke_hotel_changed(last);
    window.set_custom_hotel(SharedString::from(plain(target)));
}

fn hover(window: &MainWindow, x: f32, y: f32) {
    window.window().dispatch_event(slint::platform::WindowEvent::PointerMoved { position: slint::LogicalPosition::new(x, y) });
}

fn press(window: &MainWindow, text: &str) {
    use slint::platform::WindowEvent;
    let text = SharedString::from(text);
    window.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    window.window().dispatch_event(WindowEvent::KeyReleased { text });
}

fn chord(window: &MainWindow, text: &str) {
    use slint::platform::{Key, WindowEvent};
    let control = SharedString::from(Key::Control);
    window.window().dispatch_event(WindowEvent::KeyPressed { text: control.clone() });
    press(window, text);
    window.window().dispatch_event(WindowEvent::KeyReleased { text: control });
}

fn shifted_enter(window: &MainWindow) {
    use slint::platform::{Key, WindowEvent};
    let shift = SharedString::from(Key::Shift);
    window.window().dispatch_event(WindowEvent::KeyPressed { text: shift.clone() });
    press(window, "\n");
    window.window().dispatch_event(WindowEvent::KeyReleased { text: shift });
}

fn click(window: &MainWindow, x: f32, y: f32) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = slint::LogicalPosition::new(x, y);
    window.window().dispatch_event(WindowEvent::PointerMoved { position });
    window.window().dispatch_event(WindowEvent::PointerPressed { position, button: PointerEventButton::Left });
    window.window().dispatch_event(WindowEvent::PointerReleased { position, button: PointerEventButton::Left });
}

fn right_click(window: &MainWindow, x: f32, y: f32) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = slint::LogicalPosition::new(x, y);
    window.window().dispatch_event(WindowEvent::PointerMoved { position });
    window.window().dispatch_event(WindowEvent::PointerPressed { position, button: PointerEventButton::Right });
    window.window().dispatch_event(WindowEvent::PointerReleased { position, button: PointerEventButton::Right });
}

fn wheel(window: &MainWindow, x: f32, y: f32, delta: f32) {
    use slint::platform::WindowEvent;
    let position = slint::LogicalPosition::new(x, y);
    window.window().dispatch_event(WindowEvent::PointerMoved { position });
    window.window().dispatch_event(WindowEvent::PointerScrolled { position, delta_x: 0.0, delta_y: delta });
}

fn load_catalog(runtime: &AppRuntime) {
    if let Some(path) = std::env::var_os("SULAQ_CAPTURE_CATALOG")
        && let Ok(raw) = std::fs::read(path)
        && let Ok(document) = sulaq_headers::Document::parse(&raw)
    {
        runtime
            .catalog
            .swap(Arc::new(document.catalog(sulaq_headers::Trust::Provisional)));
        runtime.changes.bump_status();
    }
}

fn load_real_data(window: &MainWindow, runtime: &AppRuntime) {
    load_catalog(runtime);
    if let Some(path) = std::env::var_os("SULAQ_CAPTURE_REPLAY") {
        let _ = sulaq_core::import_capture(runtime.core.log(), std::path::Path::new(&path), true);
    }
    window.invoke_filter_changed();
}

fn go_online(window: &MainWindow) {
    window.set_proxy_running(true);
    window.set_session_connected(true);
    window.set_status_primary(SharedString::from("game-de.habbo.com"));
    window.set_status_version(SharedString::from("WIN63-202612020921-308362792"));
    window.set_incoming_count(1204);
    window.set_outgoing_count(412);
}

fn go_offline(window: &MainWindow) {
    window.set_proxy_running(false);
    window.set_session_connected(false);
    window.set_connect_error(SharedString::default());
}

fn schedule_capture(window: &MainWindow, runtime: Arc<AppRuntime>, out_dir: PathBuf) {
    let _ = std::fs::create_dir_all(&out_dir);
    if let Ok(raw) = std::env::var("SULAQ_CAPTURE_SIZE")
        && let Some((width, height)) = raw.split_once('x')
        && let (Ok(width), Ok(height)) = (width.trim().parse::<f32>(), height.trim().parse::<f32>())
    {
        window.window().set_size(slint::LogicalSize::new(width, height));
    }
    let only = std::env::var("SULAQ_CAPTURE_ONLY").unwrap_or_default();
    let forced_dark = match std::env::var("SULAQ_CAPTURE_THEME").as_deref() {
        Ok("dark") => Some(true),
        Ok("light") => Some(false),
        _ => None,
    };
    let scenes = if let Ok(mode) = std::env::var("SULAQ_CAPTURE_IDLE") {
        session_scenes::idle_scenes(mode)
    } else if let Ok(targets) = std::env::var("SULAQ_CAPTURE_TWO_ROUTES") {
        session_scenes::two_route_scenes(targets)
    } else if std::env::var_os("SULAQ_CAPTURE_TABS_RESTORE").is_some() {
        session_scenes::restored_tab_scenes()
    } else if let Ok(target) = std::env::var("SULAQ_CAPTURE_TABS_LIVE") {
        session_scenes::tab_live_scenes(target)
    } else if std::env::var_os("SULAQ_CAPTURE_TABS").is_some() {
        session_scenes::tab_scenes()
    } else if std::env::var_os("SULAQ_CAPTURE_DESK").is_some() {
        ui_scenes::desk_scenes()
    } else if std::env::var_os("SULAQ_CAPTURE_SIDE").is_some() {
        ui_scenes::side_scenes()
    } else if std::env::var_os("SULAQ_CAPTURE_LOOK").is_some() {
        ui_scenes::look_scenes()
    } else if std::env::var_os("SULAQ_CAPTURE_SYSTEM").is_some() {
        ui_scenes::system_scenes()
    } else if let Ok(target) = std::env::var("SULAQ_CAPTURE_BUILDS") {
        session_scenes::build_scenes(target)
    } else if let Ok(target) = std::env::var("SULAQ_CAPTURE_LIVE2") {
        session_scenes::two_session_scenes(target)
    } else if let Ok(target) = std::env::var("SULAQ_CAPTURE_LIVE") {
        session_scenes::live_scenes(target)
    } else if std::env::var_os("SULAQ_CAPTURE_CONNECT").is_some() {
        ui_scenes::connect_scenes()
    } else if std::env::var_os("SULAQ_UI_SELFTEST").is_some() {
        capture_scenes::self_test_scenes()
    } else if std::env::var_os("SULAQ_CAPTURE_REPLAY").is_some() {
        capture_scenes::real_scenes()
    } else {
        capture_scenes::capture_scenes()
    };
    let report_path = out_dir.join("selftest.txt");
    let report: std::rc::Rc<std::cell::RefCell<Vec<String>>> = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let weak = window.as_weak();
    let step = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let waited = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let timer_slot: std::rc::Rc<std::cell::RefCell<Option<Timer>>> =
        std::rc::Rc::new(std::cell::RefCell::new(Some(Timer::default())));
    let timer_ref = std::rc::Rc::clone(&timer_slot);
    if let Some(timer) = timer_slot.borrow().as_ref() {
        timer.start(TimerMode::Repeated, Duration::from_millis(450), move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let phase = step.get();
            step.set(phase + 1);
            let index = phase / 2;
            let Some(current) = scenes.get(index) else {
                if !report.borrow().is_empty() {
                    let _ = std::fs::write(&report_path, report.borrow().join("\n"));
                }
                if let Some(active) = timer_ref.borrow().as_ref() {
                    active.stop();
                }
                let _ = timer_ref.borrow_mut().take();
                let _ = current_window.hide();
                let _ = slint::quit_event_loop();
                return;
            };
            if phase.is_multiple_of(2) {
                current_window
                    .window()
                    .dispatch_event(slint::platform::WindowEvent::WindowActiveChanged(true));
                let shown_tab = current_window.get_active_tab();
                (current.setup)(&current_window, &runtime);
                if current_window.get_active_tab() != shown_tab {
                    current_window.global::<Overlay>().set_toast(SharedString::default());
                }
                if current.online {
                    go_online(&current_window);
                }
                if let Some(dark) = forced_dark {
                    current_window.global::<Palette>().set_dark(dark);
                }
            } else {
                if let Some(ready) = &current.ready
                    && !ready(&current_window, &runtime)
                    && waited.get() < MAX_WAIT_TICKS
                {
                    waited.set(waited.get() + 1);
                    step.set(phase);
                    return;
                }
                waited.set(0);
                if current.online {
                    go_online(&current_window);
                }
                if let Some(dark) = forced_dark {
                    current_window.global::<Palette>().set_dark(dark);
                }
                if let Some(check) = &current.check {
                    report.borrow_mut().push(format!("{}: {}", current.name, check(&current_window)));
                }
                if only.is_empty() || current.name.contains(only.as_str()) {
                    let name = match forced_dark {
                        Some(true) => current.name.replace("-hell", "-dunkel"),
                        Some(false) => current.name.replace("-dunkel", "-hell"),
                        None => current.name.to_owned(),
                    };
                    save_shot(&current_window, &out_dir.join(format!("{name}.ppm")));
                }
            }
        });
    }
}

fn save_shot(window: &MainWindow, path: &std::path::Path) {
    let Ok(image) = window.window().take_snapshot() else {
        return;
    };
    let width = image.width();
    let height = image.height();
    let mut bytes = Vec::with_capacity((width * height * 3) as usize + 32);
    bytes.extend_from_slice(format!("P6\n{width} {height}\n255\n").as_bytes());
    for pixel in image.as_slice() {
        bytes.push(pixel.r);
        bytes.push(pixel.g);
        bytes.push(pixel.b);
    }
    let _ = std::fs::write(path, bytes);
}
