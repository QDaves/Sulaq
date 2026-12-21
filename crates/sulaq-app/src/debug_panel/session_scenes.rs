use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, SharedString};

use super::{
    Scene, chord, click, custom_target, hover, load_catalog, offline_probe, pick_slot, plain,
    ui_scenes::{connection_state, switch_state},
};
use crate::{MainWindow, Palette, SessionItemData};

const PROBE: &str = "probe_ext.py";

fn live_state(window: &MainWindow) -> String {
    format!(
        "connected={} host={:?} version={:?} stored={} out={} in={} selected_seq={} validation={:?}",
        window.get_session_connected(),
        window.get_status_primary().as_str(),
        window.get_status_version().as_str(),
        window.get_stored_count(),
        window.get_outgoing_count(),
        window.get_incoming_count(),
        window.get_selected_seq(),
        window.get_inject_validation().as_str()
    )
}

fn session_state(window: &MainWindow) -> String {
    let items = window.get_session_items();
    let listed: Vec<String> = (0..items.row_count())
        .filter_map(|index| items.row_data(index))
        .map(|item| format!("{}:{}:{}:{}", item.slot + 1, item.port, if item.live { "live" } else { "offline" }, item.account))
        .collect();
    let installed = window.get_installed_exts();
    let rows: Vec<String> = (0..installed.row_count())
        .filter_map(|index| installed.row_data(index))
        .filter(|row| row.filename.as_str() == PROBE)
        .map(|row| format!("{}={}", row.filename, row.status_label))
        .collect();
    format!(
        "sessions=[{}] active={} host={:?} port={} ports={:?} badge={} rows_shown={} validation={:?} probe=[{}]",
        listed.join(","),
        window.get_active_slot(),
        window.get_status_primary().as_str(),
        window.get_extension_port(),
        window.get_extension_ports().as_str(),
        window.get_ext_badge(),
        window.get_packet_rows().row_count(),
        window.get_inject_validation().as_str(),
        rows.join(",")
    )
}

fn live_count(window: &MainWindow) -> usize {
    let items = window.get_session_items();
    (0..items.row_count()).filter_map(|index| items.row_data(index)).filter(|item| item.live).count()
}

pub(super) fn two_session_scenes(target: String) -> Vec<Scene> {
    let mut scenes = live_scenes(target);
    scenes.truncate(2);
    scenes.extend([
        offline_probe("zwei-verbunden-dunkel", |_, _| {}, session_state).until(|window| live_count(window) == 2),
        offline_probe("zwei-erweiterungen-dunkel", |window, _| {
            window.set_active_tab(4);
            pick_slot(window, 0);
            window.invoke_start_ext(SharedString::from(PROBE));
            pick_slot(window, 1);
            window.invoke_start_ext(SharedString::from(PROBE));
        }, session_state)
        .when(|_, runtime| runtime.extensions.extensions().len() == 2),
        offline_probe("zwei-erweiterung-1-dunkel", |window, _| pick_slot(window, 0), session_state),
        offline_probe("zwei-eine-weg-dunkel", |_, _| {}, session_state).until(|window| live_count(window) == 1),
        offline_probe("zwei-wieder-dunkel", |window, _| window.set_active_tab(0), session_state)
            .until(|window| live_count(window) == 2),
        offline_probe("zwei-paketliste-dunkel", |window, _| {
            pick_slot(window, 0);
            window.set_inject_expr(SharedString::from("{out:Chat}{s:\"zwei-ziel\"}{i:0}{i:-1}"));
            window.invoke_validate_inject();
        }, session_state),
        offline_probe("zwei-paketliste-2-dunkel", |window, _| pick_slot(window, 1), session_state),
        offline_probe("zwei-eingeklappt-dunkel", |window, _| window.set_sidebar_open(false), session_state),
        offline_probe("zwei-doppelt-dunkel", |window, _| window.set_sidebar_open(true), session_state)
            .until(|window| live_count(window) == 3),
        offline_probe("zwei-uebernommen-dunkel", |_, _| {}, session_state).until(|window| {
            let items = window.get_session_items();
            let listed: Vec<_> = (0..items.row_count()).filter_map(|index| items.row_data(index)).collect();
            live_count(window) == 2
                && listed.iter().all(|item| item.slot < 2)
                && listed.iter().any(|item| item.slot == 0 && item.live && item.account.as_str() == "Probe-3")
        }),
        offline_probe("zwei-beendet-dunkel", |_, _| {}, session_state).until(|window| live_count(window) == 0),
        offline_probe("zwei-abbrechen-dunkel", |window, runtime| {
            runtime.launcher.stop_all();
            pick_slot(window, 0);
            window.invoke_toggle_proxy();
        }, connection_state),
        offline_probe("zwei-aufgeraeumt-dunkel", |_, _| {}, tab_state)
            .when(|_, runtime| runtime.tabs_snapshot().len() == 1 && runtime.route_count() == 0),
    ]);
    scenes
}

fn build_state(window: &MainWindow) -> String {
    let rows = window.get_packet_rows();
    let named = (0..rows.row_count())
        .filter_map(|index| rows.row_data(index))
        .find(|row| row.header_id == 2370 && !row.incoming)
        .map(|row| row.name.to_string());
    format!(
        "active={} rows={} out2370={:?} catalog={:?}",
        window.get_active_slot(),
        rows.row_count(),
        named,
        window.get_catalog_version().as_str()
    )
}

pub(super) fn build_scenes(target: String) -> Vec<Scene> {
    let mut scenes = live_scenes(target);
    scenes.truncate(2);
    scenes.extend([
        offline_probe("builds-verbunden-dunkel", |_, _| {}, session_state).until(|window| live_count(window) == 2),
        offline_probe("builds-1-dunkel", |window, _| {
            pick_slot(window, 0);
            window.set_filter_query(SharedString::from("#2370"));
            window.invoke_filter_changed();
        }, build_state)
        .when(|_, runtime| {
            runtime.catalog.has_build("128_classic-js-20a475fd1557") && runtime.catalog.has_build("133_classic-js-952ce67aa31a")
        }),
        offline_probe("builds-2-dunkel", |window, _| pick_slot(window, 1), build_state),
        offline_probe("builds-ohne-meta-dunkel", |window, runtime| {
            pick_slot(window, 0);
            if let Some(entry) = runtime.core.session_slots().into_iter().find(|entry| entry.slot == 0) {
                let seq = runtime.core.log().record(sulaq_core::RecordEntry {
                    session_id: entry.info.id,
                    direction: sulaq_packet::Direction::ToServer,
                    packet: sulaq_packet::Packet::new(2370),
                    meta: None,
                    blocked: false,
                    edited: false,
                });
                window.invoke_filter_changed();
                window.invoke_select_packet(i32::try_from(seq).unwrap_or(-1));
            }
        }, switch_state),
        offline_probe("builds-ohne-meta-weg-dunkel", |window, _| pick_slot(window, 1), switch_state),
        offline_probe("builds-ohne-meta-zurueck-dunkel", |window, _| pick_slot(window, 0), switch_state),
        offline_probe("builds-ende-dunkel", |window, _| {
            window.set_filter_query(SharedString::default());
            window.invoke_filter_changed();
        }, connection_state)
        .until(|window| live_count(window) == 0),
        offline_probe("builds-abbrechen-dunkel", |window, _| {
            pick_slot(window, 0);
            window.invoke_toggle_proxy();
        }, connection_state),
        offline_probe("builds-aufgeraeumt-dunkel", |_, _| {}, tab_state)
            .when(|_, runtime| runtime.tabs_snapshot().len() == 1 && runtime.route_count() == 0),
    ]);
    scenes
}

fn describe_tabs(model: ModelRc<SessionItemData>) -> String {
    (0..model.row_count())
        .filter_map(|index| model.row_data(index))
        .map(|item| {
            let name = if item.account.is_empty() { item.host.to_string() } else { item.account.to_string() };
            format!("{}:{}:{}:{}", item.slot + 1, item.state, item.client, name)
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn tab_state(window: &MainWindow) -> String {
    format!(
        "tabs=[{}] overflow=[{}] count={} active={} client={} hotel={} custom={:?} running={} connected={} out={} in={} ports={:?} error={:?} close={}",
        describe_tabs(window.get_session_items()),
        describe_tabs(window.get_session_overflow()),
        window.get_session_count(),
        window.get_active_slot(),
        window.get_client_index(),
        window.get_hotel_index(),
        window.get_custom_hotel().as_str(),
        window.get_proxy_running(),
        window.get_session_connected(),
        window.get_outgoing_count(),
        window.get_incoming_count(),
        window.get_extension_ports().as_str(),
        window.get_connect_error().as_str(),
        window.get_close_pending()
    )
}

fn repeat_state(window: &MainWindow) -> String {
    let rows = window.get_schedules();
    let listed: Vec<String> = (0..rows.row_count())
        .filter_map(|index| rows.row_data(index))
        .map(|row| format!("{}:{}:{}:{}", row.label, row.enabled, row.sent_count, row.target))
        .collect();
    format!("repeats=[{}] {}", listed.join(","), tab_state(window))
}

pub(super) fn two_route_scenes(targets: String) -> Vec<Scene> {
    let mut parts = targets.split(',').map(|part| part.trim().to_owned());
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    vec![
        offline_probe("routen-start-dunkel", move |window, runtime| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            load_catalog(runtime);
            window.set_client_index(0);
            window.invoke_client_changed(0);
            custom_target(window, &first);
            window.invoke_toggle_proxy();
        }, tab_state)
        .until(|window| window.get_session_connected()),
        offline_probe("routen-zweiter-tab-dunkel", move |window, _| {
            window.invoke_new_session();
            custom_target(window, &second);
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|window, runtime| runtime.route_count() == 2 && live_count(window) == 2),
        offline_probe("routen-beide-dunkel", |window, _| pick_slot(window, 0), tab_state),
        offline_probe("routen-wiederholung-dunkel", |window, runtime| {
            let _guard = runtime.tokio_handle().enter();
            let _ = runtime.scheduler.add(
                sulaq_core::ScheduleItem {
                    id: 0,
                    label: "zwei-routen".to_owned(),
                    direction: sulaq_packet::Direction::ToServer,
                    expression: "{out:Chat}{s:\"hallo-live\"}{i:0}{i:-1}".to_owned(),
                    interval_ms: 300,
                    offset_ms: 0,
                    enabled: true,
                    max_runs: None,
                    sent_count: 0,
                    slot: 0,
                },
                Arc::clone(&runtime.core),
            );
            runtime.changes.bump_schedules();
            window.set_active_tab(1);
        }, repeat_state)
        .when(|_, runtime| runtime.scheduler.list().iter().any(|item| item.sent_count >= 2)),
        offline_probe("routen-trennen-2-dunkel", |window, _| {
            window.set_active_tab(0);
            pick_slot(window, 1);
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|_, runtime| runtime.route_count() == 1),
        offline_probe("routen-tab-1-laeuft-dunkel", |window, _| pick_slot(window, 0), tab_state),
        offline_probe("routen-tab-1-weiter-dunkel", |_, _| {}, tab_state),
        offline_probe("routen-wiederholung-weiter-dunkel", |window, runtime| {
            runtime.changes.bump_schedules();
            window.set_active_tab(1);
        }, repeat_state),
        offline_probe("routen-ende-dunkel", |window, runtime| {
            runtime.scheduler.stop_all();
            runtime.changes.bump_schedules();
            window.set_active_tab(0);
        }, tab_state)
        .until(|window| !window.get_session_connected()),
        offline_probe("routen-abbrechen-dunkel", |window, _| window.invoke_toggle_proxy(), tab_state)
            .when(|_, runtime| runtime.route_count() == 0),
    ]
}

pub(super) fn tab_live_scenes(target: String) -> Vec<Scene> {
    vec![
        offline_probe("tablive-start-dunkel", |window, runtime| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            load_catalog(runtime);
            window.set_client_index(0);
            window.invoke_client_changed(0);
        }, tab_state),
        offline_probe("tablive-neu-dunkel", |window, _| window.invoke_new_session(), tab_state)
            .when(|_, runtime| runtime.extensions.port(1).is_some()),
        offline_probe("tablive-erweiterung-dunkel", |window, _| {
            window.set_active_tab(4);
            window.invoke_start_ext(SharedString::from(PROBE));
        }, session_state)
        .when(|_, runtime| runtime.extensions.extensions().iter().any(|(slot, _, _)| *slot == 1)),
        offline_probe("tablive-verbinden-dunkel", move |window, _| {
            window.set_active_tab(0);
            custom_target(window, &target);
            window.invoke_toggle_proxy();
        }, tab_state)
        .until(|window| window.get_session_connected()),
        offline_probe("tablive-verbunden-dunkel", |_, _| {}, tab_state),
        offline_probe("tablive-erster-tab-dunkel", |window, _| pick_slot(window, 0), tab_state),
        offline_probe("tablive-zurueck-dunkel", |window, _| pick_slot(window, 1), tab_state),
        offline_probe("tablive-x-live-dunkel", |window, _| click(window, 142.0, 112.0), tab_state),
        offline_probe("tablive-x-offen-lassen-dunkel", |window, _| window.set_close_pending(-1), tab_state),
        offline_probe("tablive-ende-dunkel", |_, _| {}, tab_state).until(|window| !window.get_session_connected()),
        offline_probe("tablive-abbrechen-dunkel", |window, runtime| {
            runtime.launcher.stop_all();
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|_, runtime| runtime.route_count() == 0),
    ]
}

pub(super) fn tab_scenes() -> Vec<Scene> {
    vec![
        offline_probe("tabs-start-dunkel", |window, _| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            window.set_client_index(0);
            window.invoke_client_changed(0);
        }, tab_state),
        offline_probe("tabs-neu-dunkel", |window, _| window.invoke_new_session(), tab_state),
        offline_probe("tabs-zurueck-dunkel", |window, _| pick_slot(window, 0), tab_state),
        offline_probe("tabs-wartet-dunkel", |window, _| {
            custom_target(window, "192.0.2.1:30000");
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|window, runtime| window.get_proxy_running() && runtime.route_count() == 1),
        offline_probe("tabs-geteilt-dunkel", |window, _| {
            pick_slot(window, 1);
            window.set_client_index(0);
            window.invoke_client_changed(0);
            custom_target(window, "192.0.2.1:30000");
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|window, runtime| window.get_proxy_running() && runtime.route_count() == 1),
        offline_probe("tabs-socks-konflikt-dunkel", |window, _| {
            window.invoke_new_session();
            custom_target(window, "192.0.2.1:30000");
            window.set_socks_enabled(true);
            window.set_socks_host(SharedString::from("127.0.0.1"));
            window.set_socks_port(SharedString::from("1080"));
            window.invoke_toggle_proxy();
        }, tab_state),
        offline_probe("tabs-socks-aus-dunkel", |window, _| {
            window.set_socks_enabled(false);
            window.invoke_close_session(2);
        }, tab_state),
        offline_probe("tabs-fuenf-dunkel", |window, _| {
            chord(window, "t");
            window.invoke_new_session();
            window.invoke_new_session();
        }, tab_state),
        offline_probe("tabs-strg-tab-dunkel", |window, _| chord(window, &SharedString::from(slint::platform::Key::Tab)), tab_state),
        offline_probe("tabs-menue-dunkel", |window, _| click(window, 106.0, 48.0), tab_state),
        offline_probe("tabs-menue-wahl-dunkel", |window, _| click(window, 120.0, 82.0), tab_state),
        offline_probe("tabs-fehler-dunkel", |window, _| {
            pick_slot(window, 2);
            custom_target(window, "");
            window.invoke_toggle_proxy();
        }, tab_state),
        offline_probe("tabs-anderer-tab-dunkel", |window, _| pick_slot(window, 3), tab_state),
        offline_probe("tabs-fehler-wieder-dunkel", |window, _| pick_slot(window, 2), tab_state),
        offline_probe("tabs-schliessen-dunkel", |window, _| window.invoke_close_session(4), tab_state),
        offline_probe("tabs-dialog-dunkel", |window, _| {
            window.set_close_pending_name(SharedString::from("Sitzung 2"));
            window.set_close_pending_live(true);
            window.set_close_pending(1);
        }, tab_state),
        offline_probe("tabs-dialog-ruhig-dunkel", |window, _| chord(window, "t"), tab_state),
        offline_probe("tabs-dialog-offen-lassen-dunkel", |window, _| window.set_close_pending(-1), tab_state),
        offline_probe("tabs-eingeklappt-dunkel", |window, _| window.set_sidebar_open(false), tab_state),
        offline_probe("tabs-ausgeklappt-dunkel", |window, _| window.set_sidebar_open(true), tab_state),
        offline_probe("tabs-geteilt-trennen-dunkel", |window, _| {
            pick_slot(window, 0);
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|_, runtime| runtime.route_count() == 1),
        offline_probe("tabs-alle-getrennt-dunkel", |window, _| {
            pick_slot(window, 1);
            window.invoke_toggle_proxy();
        }, tab_state)
        .when(|_, runtime| runtime.route_count() == 0),
        offline_probe("tabs-x-zeigen-dunkel", |window, _| hover(window, 142.0, 146.0), tab_state),
        offline_probe("tabs-x-klick-dunkel", |window, _| click(window, 142.0, 146.0), tab_state),
        offline_probe("tabs-x-weg-dunkel", |window, _| hover(window, 600.0, 300.0), tab_state),
    ]
}

pub(super) fn idle_scenes(mode: String) -> Vec<Scene> {
    let waiting = mode != "ruhig";
    let background = mode == "hintergrund";
    vec![
        offline_probe("ruhe-start-dunkel", move |window, _| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            if waiting {
                window.invoke_new_session();
                custom_target(window, "192.0.2.1:30020");
                window.invoke_toggle_proxy();
            }
        }, tab_state),
        offline_probe("ruhe-auswahl-dunkel", move |window, _| {
            if background {
                pick_slot(window, 0);
            }
        }, tab_state),
        offline_probe("ruhe-halten-dunkel", |_, _| {}, tab_state).until(|_| false),
    ]
}

pub(super) fn restored_tab_scenes() -> Vec<Scene> {
    vec![
        offline_probe("wieder-start-dunkel", |window, _| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
        }, tab_state),
        offline_probe("wieder-tab-2-dunkel", |window, _| pick_slot(window, 1), tab_state),
        offline_probe("wieder-tab-3-dunkel", |window, _| pick_slot(window, 2), tab_state),
    ]
}

pub(super) fn live_scenes(target: String) -> Vec<Scene> {
    vec![
        offline_probe("live-vorbereiten-dunkel", move |window, runtime| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            load_catalog(runtime);
            window.set_client_index(0);
            window.invoke_client_changed(0);
            let last = window.get_hotel_options().row_count().saturating_sub(1) as i32;
            window.set_hotel_index(last);
            window.invoke_hotel_changed(last);
            window.set_custom_hotel(SharedString::from(plain(&target)));
        }, connection_state),
        offline_probe("live-verbinden-dunkel", |window, _| {
            click(window, 82.0, 194.0);
        }, connection_state),
        offline_probe("live-verbunden-dunkel", |_, _| {}, live_state).until(|window| window.get_session_connected()),
        offline_probe("live-verkehr-1-dunkel", |_, _| {}, live_state),
        offline_probe("live-verkehr-2-dunkel", |_, _| {}, live_state),
        offline_probe("live-verkehr-3-dunkel", |_, _| {}, live_state),
        offline_probe("live-auswahl-dunkel", |window, _| {
            click(window, 600.0, 300.0);
        }, live_state),
        offline_probe("live-senden-dunkel", |window, _| {
            window.set_inject_expr(SharedString::from("{out:Chat}{s:\"hallo-live\"}{i:0}{i:-1}"));
            window.invoke_validate_inject();
            window.invoke_send_inject();
        }, live_state),
        offline_probe("live-beendet-dunkel", |_, _| {}, live_state).until(|window| !window.get_session_connected()),
        offline_probe("live-mehrzeilige-strings-dunkel", |window, _| {
            window.set_filter_query(SharedString::from("Whisper"));
            window.invoke_filter_changed();
        }, live_state),
        offline_probe("live-abbrechen-dunkel", |window, _| {
            window.set_filter_query(SharedString::default());
            window.invoke_filter_changed();
            window.invoke_toggle_proxy();
        }, connection_state),
    ]
}
