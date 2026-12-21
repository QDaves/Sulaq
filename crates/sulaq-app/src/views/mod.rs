pub mod connection;
pub mod extensions;
pub mod injector;
pub mod rules;
pub mod scheduler;
pub mod status;
pub mod tools;
pub mod traffic;
pub mod window;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use slint::{ComponentHandle, Model, SharedString, Timer, TimerMode};
use sulaq_packet::ClientKind;
use sulaq_transport::ProxyMode;

use crate::i18n;
use crate::packet_model::PacketTableModel;
use crate::runtime::{AppRuntime, is_custom_target_label, parse_cli_connect_args};
use crate::{MainWindow, Overlay, Palette};

pub const CLIENTS: &[ClientKind] = &[ClientKind::Html5];

pub fn client_from_index(index: i32) -> ClientKind {
    usize::try_from(index).ok().and_then(|index| CLIENTS.get(index).copied()).unwrap_or(ClientKind::Html5)
}

pub fn client_index(kind: ClientKind) -> i32 {
    CLIENTS.iter().position(|client| *client == kind).and_then(|index| i32::try_from(index).ok()).unwrap_or(0)
}

pub fn show_error(window: &MainWindow, tab: i32, text: &str) {
    window.set_notice_kind(2);
    window.set_notice_tab(tab);
    window.set_notice_text(SharedString::from(text));
}

pub fn clear_notice(window: &MainWindow, tab: i32) {
    if window.get_notice_tab() == tab {
        window.set_notice_text(SharedString::default());
    }
}

fn load_tab(window: &MainWindow, runtime: &AppRuntime, slot: usize) {
    let Some(tab) = runtime.tab(slot) else {
        return;
    };
    window.set_client_index(tab.client);
    status::update_hotel_options(window, runtime, client_from_index(tab.client));
    let options = window.get_hotel_options();
    let last = i32::try_from(options.row_count()).unwrap_or(1).saturating_sub(1).max(0);
    let hotel = tab.hotel.clamp(0, last);
    window.set_hotel_index(hotel);
    let label = options.row_data(usize::try_from(hotel).unwrap_or(0)).unwrap_or_default();
    window.set_custom_hotel_visible(is_custom_target_label(label.as_str()));
    window.set_custom_hotel(SharedString::from(tab.custom));
}

fn close_session(window: &MainWindow, runtime: &AppRuntime, slot: usize) {
    let tabs = runtime.tabs_snapshot();
    let position = tabs.iter().position(|tab| tab.slot == slot);
    if !runtime.close_tab(slot) {
        return;
    }
    if active_slot(window) == slot {
        let remaining = runtime.tabs_snapshot();
        let next = position
            .and_then(|index| remaining.get(index).or_else(|| remaining.get(index.saturating_sub(1))))
            .or_else(|| remaining.first())
            .map_or(0, |tab| tab.slot);
        window.set_active_slot(i32::try_from(next).unwrap_or(0));
        window.invoke_active_slot_changed();
    }
    status::sync_sessions(window, runtime);
    status::sync(window, runtime);
}

pub fn active_slot(window: &MainWindow) -> usize {
    usize::try_from(window.get_active_slot()).unwrap_or(0)
}

pub fn multi_session(window: &MainWindow) -> bool {
    window.get_session_count() > 1
}

pub fn show_toast(window: &MainWindow, text: &str) {
    let overlay = window.global::<Overlay>();
    overlay.set_toast(SharedString::from(text));
    overlay.set_toast_serial(overlay.get_toast_serial().wrapping_add(1));
}

pub fn copy_clipboard(text: &str) {
    if text.is_empty() {
        return;
    }
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        let _ = clipboard.set_text(text.to_owned());
    }
}

pub fn bind_all(main_window: &MainWindow, runtime: &Arc<AppRuntime>) -> Timer {
    main_window.set_app_version(SharedString::from(env!("CARGO_PKG_VERSION")));
    main_window.set_client_options(slint::ModelRc::new(slint::VecModel::from(
        CLIENTS.iter().map(|client| SharedString::from(status::client_name(*client))).collect::<Vec<_>>(),
    )));
    status::sync_sessions(main_window, runtime);
    {
        let weak = main_window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let shown_slot = Rc::new(Cell::new(active_slot(main_window)));
        main_window.on_active_slot_changed(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let slot = active_slot(&current_window);
            let previous = shown_slot.replace(slot);
            let switched = previous != slot;
            if switched {
                let custom = current_window.get_custom_hotel().trim().to_owned();
                let desk = traffic::desk(&current_window);
                runtime_ref.update_tab(previous, |tab| {
                    tab.custom = custom;
                    tab.desk = desk;
                });
                load_tab(&current_window, &runtime_ref, slot);
            }
            status::sync(&current_window, &runtime_ref);
            current_window.invoke_filter_changed();
            if switched {
                let desk = runtime_ref.tab(active_slot(&current_window)).map(|tab| tab.desk).unwrap_or_default();
                traffic::show_desk(&current_window, &desk);
            }
            injector::refresh_validation(&current_window, &runtime_ref);
            extensions::sync_installed(&current_window, &runtime_ref);
            extensions::sync_logs(&current_window, &runtime_ref);
        });
    }
    {
        let weak = main_window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        main_window.on_new_session(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let client = runtime_ref.tab(active_slot(&current_window)).map_or_else(|| runtime_ref.last_client(), |tab| tab.client);
            if let Some(slot) = runtime_ref.add_tab(client) {
                status::sync_sessions(&current_window, &runtime_ref);
                current_window.set_active_slot(i32::try_from(slot).unwrap_or(0));
                current_window.invoke_active_slot_changed();
            }
        });
    }
    {
        let weak = main_window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        main_window.on_close_session(move |slot| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let Ok(slot) = usize::try_from(slot) else {
                return;
            };
            let live = runtime_ref.core.session_slots().into_iter().find(|entry| entry.slot == slot);
            if live.is_some() || runtime_ref.tab_holds_work(slot) {
                let lang = runtime_ref.current_language();
                let name = live
                    .as_ref()
                    .and_then(|entry| entry.account.clone())
                    .unwrap_or_else(|| i18n::session_label(&lang, slot + 1));
                current_window.set_close_pending_name(SharedString::from(name));
                current_window.set_close_pending_live(live.is_some());
                current_window.set_close_pending(i32::try_from(slot).unwrap_or(-1));
                return;
            }
            close_session(&current_window, &runtime_ref, slot);
        });
    }
    {
        let weak = main_window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        main_window.on_close_session_confirmed(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let pending = current_window.get_close_pending();
            current_window.set_close_pending(-1);
            if let Ok(slot) = usize::try_from(pending) {
                close_session(&current_window, &runtime_ref, slot);
            }
        });
    }
    {
        let weak = main_window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        main_window.on_cycle_session(move |delta| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let tabs = runtime_ref.tabs_snapshot();
            if tabs.len() < 2 {
                return;
            }
            let current = tabs.iter().position(|tab| tab.slot == active_slot(&current_window)).unwrap_or(0);
            let count = i32::try_from(tabs.len()).unwrap_or(1);
            let next = usize::try_from((i32::try_from(current).unwrap_or(0) + delta).rem_euclid(count)).unwrap_or(0);
            current_window.set_active_slot(i32::try_from(tabs[next].slot).unwrap_or(0));
            current_window.invoke_active_slot_changed();
        });
    }
    {
        let weak = main_window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        main_window.on_connect_error_dismissed(move || {
            if let Some(current_window) = weak.upgrade() {
                runtime_ref.update_tab(active_slot(&current_window), |tab| tab.error.clear());
            }
        });
    }
    if let Ok(url) = runtime.api_url.read() {
        main_window.set_api_url(SharedString::from(url.as_str()));
    }
    main_window.set_use_custom_server(runtime.use_custom_server());
    main_window.set_use_sulek(runtime.use_sulek());
    if let Ok(mode) = runtime.proxy_mode.read() {
        main_window.set_proxy_mode(if *mode == ProxyMode::HttpMitm { 1 } else { 0 });
    }
    main_window.set_language_index(i18n::index_for(&runtime.current_language()));
    main_window.set_update_offered(runtime.updates.offered());
    main_window.set_update_check(runtime.updates.wanted());
    main_window.set_keep_on_top(runtime.always_on_top());
    main_window.set_always_admin(runtime.always_admin());
    main_window.set_packet_view(runtime.packet_view());
    main_window.set_packet_wrap(runtime.packet_wrap());
    main_window.set_theme_mode(runtime.theme_mode());
    let socks = runtime.saved_socks();
    main_window.set_socks_enabled(socks.enabled);
    main_window.set_socks_host(SharedString::from(socks.host));
    main_window.set_socks_port(SharedString::from(socks.port));
    main_window.set_socks_user(SharedString::from(socks.user));
    main_window.set_socks_pass(SharedString::from(socks.pass));
    main_window.set_custom_hotel(SharedString::from(runtime.custom_hotel()));
    let ca_installed = runtime.is_root_ca_installed();
    main_window.set_ca_installed(ca_installed);
    if ca_installed {
        let lang = runtime.current_language();
        main_window.set_ca_message(SharedString::from(i18n::ca_installed(&lang)));
    }
    runtime.init_theme_from_ui(main_window.global::<Palette>().get_dark());

    let packet_model = Rc::new(PacketTableModel::new(
        Arc::clone(runtime.core.log()),
        Some(Arc::clone(&runtime.catalog)),
    ));

    window::bind(main_window, runtime);
    window::restore_layout(main_window, runtime);
    window::apply_always_on_top(main_window, runtime.always_on_top());
    status::bind(main_window, runtime);
    traffic::bind(main_window, runtime, Rc::clone(&packet_model));
    injector::bind(main_window, runtime);
    rules::bind(main_window, runtime);
    scheduler::bind(main_window, runtime);
    extensions::bind(main_window, runtime);
    connection::bind(main_window, runtime);
    tools::bind(main_window, runtime);

    let cli_connect = parse_cli_connect_args(&runtime.cli_args);
    let initial_client_index = cli_connect
        .as_ref()
        .map(|args| args.client_index)
        .unwrap_or_else(|| runtime.last_client());
    main_window.set_client_index(initial_client_index);
    status::update_hotel_options(
        main_window,
        runtime,
        client_from_index(initial_client_index),
    );
    if cli_connect.is_none() {
        load_tab(main_window, runtime, active_slot(main_window));
    }
    if let Some(args) = cli_connect {
        if let Some(custom_target) = args.custom_target {
            let options = main_window.get_hotel_options();
            let count = options.row_count();
            for slot in 0..count {
                if let Some(label) = options.row_data(slot)
                    && is_custom_target_label(label.as_str())
                {
                    main_window.set_hotel_index(slot as i32);
                    main_window.set_custom_hotel_visible(true);
                    break;
                }
            }
            main_window.set_custom_hotel(SharedString::from(custom_target));
        }
        main_window.invoke_toggle_proxy();
    }

    status::sync(main_window, runtime);
    rules::sync(main_window, runtime);
    scheduler::sync(main_window, runtime);
    extensions::sync_installed(main_window, runtime);

    start_sync_timer(main_window, runtime, packet_model)
}

fn start_sync_timer(
    main_window: &MainWindow,
    runtime: &Arc<AppRuntime>,
    packet_model: Rc<PacketTableModel>,
) -> Timer {
    let seen_status = Cell::new(runtime.changes.status());
    let seen_notice = Cell::new(runtime.traffic_notice_state().0);
    let seen_extensions = Cell::new(runtime.changes.extensions());
    let seen_ext_badge = Cell::new(runtime.changes.extensions());
    let seen_icons = Cell::new(runtime.changes.icons());
    let seen_logs = Cell::new(runtime.changes.logs());
    let seen_rules = Cell::new(runtime.changes.rules());
    let seen_blocked = Cell::new(runtime.core.stats().blocked_packets);
    let seen_schedules = Cell::new(runtime.changes.schedules());
    let ticks = Cell::new(0u32);

    let timer = Timer::default();
    let weak = main_window.as_weak();
    let runtime_ref = Arc::clone(runtime);
    timer.start(TimerMode::Repeated, Duration::from_millis(250), move || {
        let Some(current_window) = weak.upgrade() else {
            return;
        };

        window::sync_maximized(&current_window);
        ticks.set(ticks.get().wrapping_add(1));
        if ticks.get().is_multiple_of(8) && current_window.get_theme_mode() == 0 {
            let dark = crate::platform::prefers_dark();
            if current_window.global::<Palette>().get_dark() != dark {
                current_window.global::<Palette>().set_dark(dark);
                runtime_ref.apply_effective_theme(dark);
            }
        }

        let log_changed = packet_model.sync_from_log();
        let stored = i32::try_from(packet_model.in_scope()).unwrap_or(i32::MAX);
        if current_window.get_stored_count() != stored {
            current_window.set_stored_count(stored);
        }
        let status_gen = runtime_ref.changes.status();
        if status_gen != seen_status.get() {
            seen_status.set(status_gen);
            status::sync(&current_window, &runtime_ref);
            if let Some(prompt) = runtime_ref.take_runtime_prompt() {
                current_window.set_runtime_prompt_title(SharedString::from(prompt.title));
                current_window.set_runtime_prompt_detail(SharedString::from(prompt.detail));
                current_window.set_runtime_prompt_action(SharedString::from(prompt.action));
                current_window.set_runtime_prompt_url(SharedString::from(prompt.url));
                current_window.set_runtime_prompt_open(true);
            }
            let (notice_gen, notice_text) = runtime_ref.traffic_notice_state();
            if notice_gen != seen_notice.get() {
                seen_notice.set(notice_gen);
                if notice_text.is_empty() {
                    clear_notice(&current_window, 0);
                } else {
                    show_error(&current_window, 0, &notice_text);
                }
            }
        } else if log_changed {
            status::sync_counts(&current_window, &runtime_ref);
        }

        let ext_gen = runtime_ref.changes.extensions();
        if ext_gen != seen_ext_badge.get() {
            seen_ext_badge.set(ext_gen);
            status::sync_sessions(&current_window, &runtime_ref);
            current_window.set_ext_badge(extensions::badge(&current_window, &runtime_ref));
        }

        let active_tab = current_window.get_active_tab();
        let sched_gen = runtime_ref.changes.schedules();
        if sched_gen != seen_schedules.get() || (active_tab == 1 && log_changed) {
            seen_schedules.set(sched_gen);
            scheduler::sync(&current_window, &runtime_ref);
        }
        if runtime_ref.changes.take_rules_dirty() {
            runtime_ref.persist();
        }
        let rules_gen = runtime_ref.changes.rules();
        let blocked = if log_changed { runtime_ref.core.stats().blocked_packets } else { seen_blocked.get() };
        if rules_gen != seen_rules.get() || blocked != seen_blocked.get() || (active_tab == 2 && log_changed) {
            seen_rules.set(rules_gen);
            seen_blocked.set(blocked);
            rules::sync(&current_window, &runtime_ref);
        }
        if active_tab == 4 {
            let icon_gen = runtime_ref.changes.icons();
            if ext_gen != seen_extensions.get() || icon_gen != seen_icons.get() {
                seen_extensions.set(ext_gen);
                let icons_updated = icon_gen != seen_icons.get();
                seen_icons.set(icon_gen);
                extensions::sync_installed(&current_window, &runtime_ref);
                if icons_updated {
                    extensions::sync_store(&current_window, &runtime_ref);
                }
            }
            if current_window.get_logs_open() {
                let logs_gen = runtime_ref.changes.logs();
                if logs_gen != seen_logs.get() {
                    seen_logs.set(logs_gen);
                    extensions::sync_logs(&current_window, &runtime_ref);
                }
            }
        }
    });
    timer
}
