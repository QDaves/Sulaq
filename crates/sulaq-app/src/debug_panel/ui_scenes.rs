use slint::{ComponentHandle, Model, ModelRc, SharedString};

use super::{
    Caption, Scene, caption_button, chord, click, custom_target, from_right, hover, load_catalog,
    offline_probe, pick_slot, plain, press,
};
use crate::i18n;
use crate::{MainWindow, Palette};

fn desk_state(window: &MainWindow) -> String {
    format!(
        "active={} draft={:?} dir={} selected={} detail={} feedback={:?} top={} language={} maximized={}",
        window.get_active_slot(),
        window.get_inject_expr().as_str(),
        window.get_inject_dir(),
        window.get_selected_seq(),
        window.get_packet_detail().visible,
        window.get_inject_feedback().as_str(),
        window.get_keep_on_top(),
        window.get_language_index(),
        window.get_window_maximized()
    )
}

pub(super) fn switch_state(window: &MainWindow) -> String {
    let detail = window.get_packet_detail();
    format!(
        "active={} draft={:?} dir={} selected={} index={} detail={:?} rows={}",
        window.get_active_slot(),
        window.get_inject_expr().as_str(),
        window.get_inject_dir(),
        window.get_selected_seq(),
        window.get_selected_index(),
        if detail.visible { detail.name.as_str() } else { "" },
        window.get_packet_rows().row_count()
    )
}

pub(super) fn desk_scenes() -> Vec<Scene> {
    vec![
        offline_probe("pult-start-dunkel", |window, runtime| {
            window.set_active_tab(0);
            sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), 64);
            window.invoke_filter_changed();
            window.invoke_new_session();
            pick_slot(window, 0);
        }, desk_state),
        offline_probe("pult-a-dunkel", |window, _| {
            if let Some(row) = window.get_packet_rows().row_data(3) {
                window.invoke_select_packet(row.seq);
            }
            window.set_inject_expr(SharedString::from("{out:Chat}{s:\"erste\"}{i:0}{i:-1}"));
            window.set_inject_feedback(SharedString::from("gesendet"));
            window.invoke_validate_inject();
        }, desk_state),
        offline_probe("pult-b-leer-dunkel", |window, _| pick_slot(window, 1), desk_state),
        offline_probe("pult-b-dunkel", |window, _| {
            window.set_inject_expr(SharedString::from("{in:Whisper}{i:0}{s:\"zweite\"}"));
            window.set_inject_dir(1);
            window.invoke_validate_inject();
        }, desk_state),
        offline_probe("pult-a-wieder-dunkel", |window, _| pick_slot(window, 0), desk_state),
        offline_probe("pult-b-wieder-dunkel", |window, _| pick_slot(window, 1), desk_state),
        offline_probe("pult-neu-dunkel", |window, _| window.invoke_new_session(), desk_state),
        offline_probe("pult-zu-dunkel", |window, _| window.invoke_close_session(1), desk_state),
        offline_probe("pult-slot-neu-dunkel", |window, _| window.invoke_new_session(), desk_state),
        offline_probe("pult-a-zuletzt-dunkel", |window, _| pick_slot(window, 0), desk_state),
        offline_probe("titel-sprache-dunkel", |window, _| {
            if let Some((x, y)) = caption_button(window, Caption::Language) {
                click(window, x, y);
            }
        }, desk_state),
        offline_probe("titel-sprache-wahl-dunkel", |window, _| {
            if let Some((x, _)) = caption_button(window, Caption::Language) {
                click(window, x + 40.0, 83.0);
            }
        }, desk_state),
        offline_probe("titel-sprache-zurueck-dunkel", |window, _| {
            if let Some((x, y)) = caption_button(window, Caption::Language) {
                click(window, x, y);
                click(window, x + 40.0, 139.0);
            }
        }, desk_state),
        offline_probe("titel-oben-dunkel", |window, _| {
            if let Some((x, y)) = caption_button(window, Caption::Pin) {
                click(window, x, y);
            }
        }, desk_state),
        offline_probe("titel-doppelklick-dunkel", |window, _| {
            if let Some((x, y)) = caption_button(window, Caption::Pin) {
                click(window, x, y);
                click(window, x, y);
            }
        }, desk_state),
        offline_probe("titel-hinweis-dunkel", |window, _| {
            if let Some((x, y)) = caption_button(window, Caption::Pin) {
                hover(window, x, y);
            }
        }, desk_state),
        offline_probe("titel-einstellungen-dunkel", |window, _| {
            hover(window, 600.0, 400.0);
            window.set_active_tab(5);
        }, desk_state),
        offline_probe("wechsel-verlauf-a-dunkel", |window, runtime| {
            window.set_active_tab(0);
            runtime.record_inject_history(sulaq_packet::Direction::ToServer, "{out:Alt}{i:1}".to_owned());
            let items = runtime.record_inject_history(sulaq_packet::Direction::ToClient, "{in:Neu}{i:2}".to_owned());
            let rows: Vec<crate::HistoryItem> = items
                .iter()
                .map(|item| crate::HistoryItem {
                    incoming: item.direction == sulaq_packet::Direction::ToClient,
                    expression: SharedString::from(item.expression.as_str()),
                })
                .collect();
            window.set_inject_history(ModelRc::new(slint::VecModel::from(rows)));
            pick_slot(window, 0);
            chord(window, "e");
            press(window, &SharedString::from(slint::platform::Key::UpArrow));
        }, switch_state),
        offline_probe("wechsel-verlauf-b-dunkel", |window, _| {
            pick_slot(window, 1);
            window.set_inject_expr(SharedString::from("{out:Zwei}{i:9}"));
            window.invoke_validate_inject();
        }, switch_state),
        offline_probe("wechsel-verlauf-b-runter-dunkel", |window, _| {
            chord(window, "e");
            press(window, &SharedString::from(slint::platform::Key::DownArrow));
        }, switch_state),
        offline_probe("wechsel-verlauf-b-hoch-dunkel", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::UpArrow));
        }, switch_state),
        offline_probe("wechsel-verlauf-b-eigener-dunkel", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::DownArrow));
        }, switch_state),
        offline_probe("wechsel-auswahl-a-dunkel", |window, _| {
            pick_slot(window, 0);
            click(window, 420.0, 226.0);
        }, switch_state),
        offline_probe("wechsel-auswahl-b-dunkel", |window, _| pick_slot(window, 1), switch_state),
        offline_probe("wechsel-auswahl-zurueck-dunkel", |window, _| pick_slot(window, 0), switch_state),
        offline_probe("wechsel-auswahl-runter-dunkel", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::DownArrow));
        }, switch_state),
        offline_probe("wechsel-filter-dunkel", |window, _| {
            window.set_filter_dir(if window.get_packet_detail().incoming { 2 } else { 1 });
            window.invoke_filter_changed();
            pick_slot(window, 1);
        }, switch_state),
        offline_probe("wechsel-filter-zurueck-dunkel", |window, _| pick_slot(window, 0), switch_state),
        offline_probe("wechsel-umzug-b-dunkel", |window, runtime| {
            window.set_filter_dir(0);
            window.invoke_filter_changed();
            pick_slot(window, 1);
            runtime.core.log().assign_slot(1, 1);
            window.invoke_filter_changed();
        }, switch_state),
        offline_probe("wechsel-umzug-a-dunkel", |window, _| pick_slot(window, 0), switch_state),
    ]
}

fn system_state(window: &MainWindow) -> String {
    format!(
        "running={} connected={} prompt={} busy={} trusted={} pac={:?} system_pac={:?} status={:?} error={:?} note={:?}",
        window.get_proxy_running(),
        window.get_session_connected(),
        window.get_ca_required_prompt(),
        window.get_ca_busy(),
        window.get_ca_installed(),
        window.get_pac_url().as_str(),
        sulaq_transport::proxy::SystemProxyRegistration::active_address().unwrap_or_default(),
        window.get_status_primary().as_str(),
        window.get_connect_error().as_str(),
        window.get_ca_message().as_str()
    )
}

pub(super) fn system_scenes() -> Vec<Scene> {
    vec![
        offline_probe("system-start-dunkel", |window, _| {
            window.set_active_tab(0);
            window.set_client_index(0);
            window.invoke_client_changed(0);
        }, system_state),
        offline_probe("system-verbinden-dunkel", |window, _| window.invoke_toggle_proxy(), system_state),
        offline_probe("system-zertifikat-dunkel", |window, _| {
            if window.get_ca_required_prompt() {
                window.invoke_ca_accept();
            }
        }, system_state),
        offline_probe("system-laeuft-dunkel", |_, _| {}, system_state).until(|window| !window.get_ca_busy() && (window.get_proxy_running() || !window.get_connect_error().is_empty())),
        offline_probe("system-einstellungen-dunkel", |window, _| window.set_active_tab(5), system_state),
        offline_probe("system-trennen-dunkel", |window, _| {
            window.set_active_tab(0);
            window.invoke_toggle_proxy();
        }, system_state)
        .until(|window| !window.get_proxy_running()),
        offline_probe("system-entfernen-dunkel", |window, _| window.invoke_remove_ca(), system_state),
        offline_probe("system-entfernt-dunkel", |_, _| {}, system_state).until(|window| !window.get_ca_busy()),
    ]
}

fn look_state(window: &MainWindow) -> String {
    let headers = window.get_catalog_rows();
    let first = headers
        .row_data(0)
        .map(|row| format!("{}{}:{}", if row.incoming { "in" } else { "out" }, row.header_id, row.name))
        .unwrap_or_default();
    format!(
        "dark={} mode={} top={} ext={} filter={:?} logs={} headers={} first={:?} dir={} tab={} draft={:?}",
        window.global::<Palette>().get_dark(),
        window.get_theme_mode(),
        window.get_keep_on_top(),
        window.get_ext_selected(),
        window.get_log_filter().as_str(),
        window.get_ext_logs().row_count(),
        headers.row_count(),
        first,
        window.get_header_dir(),
        window.get_active_tab(),
        window.get_inject_expr().as_str()
    )
}

fn side_state(window: &MainWindow) -> String {
    format!(
        "dark={} open={} tab={} client={} hotel={} hotels={} custom={} update={:?} offered={} check={}",
        window.global::<Palette>().get_dark(),
        window.get_sidebar_open(),
        window.get_active_tab(),
        window.get_client_index(),
        window.get_hotel_index(),
        window.get_hotel_options().row_count(),
        window.get_custom_hotel_visible(),
        window.get_update_version().as_str(),
        window.get_update_offered(),
        window.get_update_check()
    )
}

pub(super) fn side_scenes() -> Vec<Scene> {
    let escape = |window: &MainWindow| press(window, &SharedString::from(slint::platform::Key::Escape));
    vec![
        offline_probe("seite-start", |window, runtime| {
            window.set_active_tab(0);
            load_catalog(runtime);
            window.invoke_new_session();
            pick_slot(window, 1);
        }, side_state),
        offline_probe("seite-update", |window, runtime| {
            runtime.updates.pretend("0.12.3");
            window.set_update_version(SharedString::from("0.12.3"));
        }, side_state),
        offline_probe("seite-hotel-menue", |window, _| click(window, 82.0, 156.0), side_state),
        offline_probe("seite-eigener-server", move |window, _| {
            escape(window);
            custom_target(window, "");
        }, side_state),
        offline_probe("seite-eingeklappt", |window, _| window.set_sidebar_open(false), side_state),
        offline_probe("seite-einstellungen", |window, _| {
            window.set_sidebar_open(true);
            window.set_update_offered(true);
            window.set_active_tab(5);
        }, side_state),
        offline_probe("seite-suche-aus", |window, _| {
            window.set_update_check(false);
            window.invoke_update_check_changed(false);
        }, side_state),
        offline_probe("seite-suche-an", |window, _| {
            window.set_update_check(true);
            window.invoke_update_check_changed(true);
            window.set_active_tab(0);
        }, side_state),
        offline_probe("seite-wartet", |window, _| {
            window.set_proxy_running(true);
            window.set_session_connected(false);
            window.set_wait_elapsed(754);
        }, side_state),
        offline_probe("seite-verbunden", |window, _| {
            window.set_session_connected(true);
            window.set_status_primary(SharedString::from("game-us.habbo.com"));
            window.set_status_version(SharedString::from("134_classic-js-ed9b3b419657"));
            window.set_outgoing_count(12_480);
            window.set_incoming_count(1_204_733);
        }, side_state),
        offline_probe("seite-fehler", |window, runtime| {
            window.set_proxy_running(false);
            window.set_session_connected(false);
            window.set_connect_error(SharedString::from(i18n::browser_taken(&runtime.current_language())));
        }, side_state),
    ]
}

pub(super) fn look_scenes() -> Vec<Scene> {
    vec![
        offline_probe("look-sitzungen-dunkel", |window, runtime| {
            window.set_active_tab(0);
            load_catalog(runtime);
            window.invoke_new_session();
            window.invoke_new_session();
            pick_slot(window, 1);
        }, look_state),
        offline_probe("look-eingeklappt-dunkel", |window, _| window.set_sidebar_open(false), look_state),
        offline_probe("look-pin-an-dunkel", |window, _| {
            window.set_sidebar_open(true);
            if let Some((x, y)) = caption_button(window, Caption::Pin) {
                click(window, x, y);
            }
        }, look_state),
        offline_probe("look-pin-ruhig-dunkel", |window, _| hover(window, 600.0, 300.0), look_state),
        offline_probe("look-design-hell", |window, _| {
            if let Some((x, y)) = caption_button(window, Caption::Theme) {
                click(window, x, y);
            }
        }, look_state),
        offline_probe("look-design-ruhig-hell", |window, _| hover(window, 600.0, 300.0), look_state),
        offline_probe("look-eingeklappt-hell", |window, _| window.set_sidebar_open(false), look_state),
        offline_probe("look-design-dunkel", |window, _| {
            window.set_sidebar_open(true);
            if let Some((x, y)) = caption_button(window, Caption::Theme) {
                click(window, x, y);
            }
        }, look_state),
        offline_probe("look-hotel-menue-dunkel", |window, _| click(window, 82.0, 190.0), look_state),
        offline_probe("look-installiert-dunkel", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
            hover(window, 600.0, 400.0);
            window.set_active_tab(4);
            window.set_ext_subtab(0);
            window.set_logs_open(true);
        }, look_state),
        offline_probe("look-installiert-auswahl-dunkel", |window, _| click(window, 420.0, 106.0), look_state),
        offline_probe("look-installiert-abwahl-dunkel", |window, _| click(window, 420.0, 106.0), look_state),
        offline_probe("look-header-alle-dunkel", |window, _| {
            hover(window, 600.0, 400.0);
            window.set_active_tab(7);
            window.set_tools_tab(0);
        }, look_state),
        offline_probe("look-header-eingehend-dunkel", |window, _| {
            window.set_header_dir(1);
            window.invoke_header_search_changed();
        }, look_state),
        offline_probe("look-header-ausgehend-suche-dunkel", |window, _| {
            window.set_header_dir(2);
            window.set_header_query(SharedString::from("Chat"));
            window.invoke_header_search_changed();
        }, look_state),
        offline_probe("look-header-leer-dunkel", |window, _| {
            window.set_header_query(SharedString::from("zzzz"));
            window.invoke_header_search_changed();
        }, look_state),
        offline_probe("look-header-klick-dunkel", |window, _| {
            window.set_header_dir(0);
            window.set_header_query(SharedString::default());
            window.invoke_header_search_changed();
            click(window, from_right(window, 9.0), 136.0);
        }, look_state),
        offline_probe("look-header-doppelklick-dunkel", |window, _| {
            click(window, 500.0, 164.0);
            click(window, 500.0, 164.0);
        }, look_state),
    ]
}

pub(super) fn connection_state(window: &MainWindow) -> String {
    format!(
        "running={} connected={} ca_prompt={} status={:?} error={:?}",
        window.get_proxy_running(),
        window.get_session_connected(),
        window.get_ca_required_prompt(),
        window.get_status_primary().as_str(),
        window.get_connect_error().as_str()
    )
}

pub(super) fn connect_scenes() -> Vec<Scene> {
    vec![
        offline_probe("verbinden-html5-dunkel", |window, _| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            window.set_client_index(0);
            window.invoke_client_changed(0);
        }, connection_state),
        offline_probe("verbinden-klick-zertifikat-dunkel", |window, _| {
            click(window, 82.0, 158.0);
        }, connection_state),
        offline_probe("zertifikat-esc-abgelehnt-dunkel", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
        }, connection_state),
        offline_probe("eigenes-ziel-dunkel", |window, _| {
            window.set_client_index(0);
            window.invoke_client_changed(0);
            let last = window.get_hotel_options().row_count().saturating_sub(1) as i32;
            window.set_hotel_index(last);
            window.invoke_hotel_changed(last);
            window.set_custom_hotel(SharedString::from(plain("192.0.2.1:30000")));
        }, connection_state),
        offline_probe("eigenes-ziel-verbinden-dunkel", |window, _| {
            click(window, 82.0, 194.0);
        }, connection_state),
        offline_probe("eigenes-ziel-wartet-1", |_, _| {}, connection_state),
        offline_probe("eigenes-ziel-wartet-spaeter-dunkel", |_, _| {}, connection_state),
        offline_probe("eigenes-ziel-abbrechen-dunkel", |window, _| {
            window.invoke_toggle_proxy();
        }, connection_state),
        offline_probe("leeres-ziel-klick-dunkel", |window, _| {
            window.set_custom_hotel(SharedString::default());
            click(window, 82.0, 194.0);
        }, connection_state),
        offline_probe("leerzeichen-ziel-fehler-dunkel", |window, _| {
            window.set_custom_hotel(SharedString::from("   "));
            window.invoke_toggle_proxy();
        }, connection_state),
    ]
}
