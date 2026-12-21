use slint::{ComponentHandle, SharedString};

use super::{
    Scene, chord, click, go_offline, load_real_data, press, probe, right_click, scene, settled,
    shifted_enter, wheel,
};
use crate::{MainWindow, Palette};

pub(super) fn real_scenes() -> Vec<Scene> {
    let mut scenes = vec![
        scene("echt-pakete-dunkel", true, |window, runtime| {
            window.global::<Palette>().set_dark(true);
            load_real_data(window, runtime);
            window.set_active_tab(0);
        }),
        scene("echt-auswahl-struktur-dunkel", true, |window, _| {
            click(window, 600.0, 300.0);
            window.set_inspector_tab(3);
        }),
        scene("echt-auswahl-expression-dunkel", true, |window, _| {
            window.set_inspector_tab(0);
        }),
        scene("echt-auswahl-hex-dunkel", true, |window, _| {
            window.set_inspector_tab(2);
        }),
        scene("echt-ansicht-werte-dunkel", true, |window, _| {
            window.set_inspector_tab(0);
            window.set_packet_view(2);
        }),
        scene("echt-ansicht-expression-dunkel", true, |window, _| {
            window.set_packet_view(0);
        }),
        scene("echt-ansicht-rohdaten-dunkel", true, |window, _| {
            window.set_packet_view(1);
        }),
        scene("echt-ansicht-einzeilig-dunkel", true, |window, _| {
            window.set_packet_view(2);
            window.set_packet_wrap(false);
        }),
        scene("echt-ansicht-standard-dunkel", true, |window, _| {
            window.set_packet_view(0);
            window.set_packet_wrap(true);
        }),
        scene("echt-filter-chat-dunkel", true, |window, _| {
            window.set_filter_query(SharedString::from("Chat"));
            window.invoke_filter_changed();
        }),
        scene("echt-header-katalog-dunkel", true, |window, _| {
            window.set_filter_query(SharedString::default());
            window.invoke_filter_changed();
            window.set_active_tab(7);
            window.set_tools_tab(0);
            window.set_header_query(SharedString::from("Chat"));
            window.invoke_header_search_changed();
        }),
        scene("echt-regel-dialog-dunkel", true, |window, _| {
            window.set_active_tab(2);
            window.set_rule_header(SharedString::from("Chat"));
            window.set_rule_dir(2);
            window.set_rule_kind(3);
            window.set_rule_find(SharedString::from("hallo"));
            window.set_rule_replace(SharedString::from("hey"));
        }),
        scene("echt-extension-start-dunkel", true, |window, _| {
            window.set_active_tab(4);
            window.set_ext_subtab(0);
            window.set_logs_open(true);
            window.invoke_start_ext(SharedString::from("Ping Test_1.0.0"));
        }),
        scene("echt-extension-protokoll-dunkel", true, |_, _| {}),
        scene("echt-extension-auswahl-dunkel", true, |window, _| {
            click(window, 420.0, 166.0);
        }),
        scene("echt-extension-gestoppt-dunkel", true, |window, _| {
            window.invoke_stop_ext(SharedString::from("Ping Test_1.0.0"));
        }),
        scene("echt-extension-gestoppt-spaeter-dunkel", true, |_, _| {}),
        scene("echt-store-dunkel", true, |window, _| {
            window.set_ext_subtab(1);
            window.set_logs_open(false);
            window.invoke_open_store();
        }),
    ];
    if let Some(title) = std::env::var("SULAQ_CAPTURE_STORE_INSTALL").ok().filter(|title| !title.is_empty()) {
        let title = SharedString::from(title);
        scenes.push(scene("echt-store-installiert-wird-dunkel", true, move |window, _| {
            window.invoke_install_store_ext(title.clone());
        }));
        scenes.push(settled("echt-store-nach-installation-dunkel", |window| window.get_ext_busy_key().is_empty()));
        scenes.push(scene("echt-installiert-liste-dunkel", true, |window, _| {
            window.set_ext_subtab(0);
            window.set_logs_open(true);
        }));
    }
    scenes
}

pub(super) fn self_test_scenes() -> Vec<Scene> {
    vec![
        probe("klick-auf-zeile", |window, runtime| {
            window.global::<Palette>().set_dark(true);
            window.set_active_tab(0);
            window.set_filter_query(SharedString::default());
            window.invoke_filter_changed();
            if runtime.core.log().is_empty() {
                sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), 64);
                window.invoke_filter_changed();
            }
            click(window, 600.0, 300.0);
        }, |window| format!("selected_seq={} detail_visible={}", window.get_selected_seq(), window.get_packet_detail().visible)),
        probe("pfeil-runter", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::DownArrow));
        }, |window| format!("selected_seq={}", window.get_selected_seq())),
        probe("leertaste-live", |window, _| {
            window.set_auto_scroll(true);
            press(window, " ");
        }, |window| format!("auto_scroll={}", window.get_auto_scroll())),
        probe("mausrad-hoch", |window, _| {
            window.set_auto_scroll(true);
            wheel(window, 600.0, 300.0, 240.0);
        }, |window| format!("auto_scroll={}", window.get_auto_scroll())),
        probe("strg-f-tippen", |window, _| {
            chord(window, "f");
            for character in ["E", "v", "e", "n", "t", "1", "0", "1"] {
                press(window, character);
            }
        }, |window| format!("filter_query={:?} rows={}", window.get_filter_query().as_str(), slint::Model::row_count(&window.get_packet_rows()))),
        probe("escape-leert-suche", |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
        }, |window| format!("filter_query={:?}", window.get_filter_query().as_str())),
        probe("strg-2-regeln", |window, _| {
            click(window, 600.0, 300.0);
            chord(window, "2");
        }, |window| format!("active_tab={}", window.get_active_tab())),
        probe("strg-1-zurueck", |window, _| {
            chord(window, "1");
        }, |window| format!("active_tab={}", window.get_active_tab())),
        probe("folgen-bleibt-bei-neuen", |window, runtime| {
            chord(window, "1");
            window.set_auto_scroll(true);
            sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), 40);
        }, |window| format!("auto_scroll={}", window.get_auto_scroll())),
        probe("rad-hoch-dann-neue", |window, runtime| {
            wheel(window, 600.0, 300.0, 600.0);
            sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), 40);
        }, |window| format!("auto_scroll={}", window.get_auto_scroll())),
        probe("rad-runter-folgt-wieder", |window, _| {
            wheel(window, 600.0, 300.0, -100000.0);
        }, |window| format!("auto_scroll={}", window.get_auto_scroll())),
        probe("ueber-ringkapazitaet-folgen", |window, runtime| {
            let capacity = sulaq_core::debug::ring_diagnostics(runtime.core.log()).capacity;
            window.set_auto_scroll(true);
            sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), capacity + 200);
        }, |window| format!("auto_scroll={} stored={}", window.get_auto_scroll(), window.get_stored_count())),
        probe("ueber-ringkapazitaet-pausiert", |window, runtime| {
            wheel(window, 600.0, 300.0, 600.0);
            sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), 300);
        }, |window| format!("auto_scroll={}", window.get_auto_scroll())),
        probe("regel-inline-vorbereiten", |window, _| {
            window.set_auto_scroll(true);
            window.set_active_tab(2);
            window.set_rule_header(SharedString::from("2417"));
        }, |window| format!("rule_header={:?}", window.get_rule_header().as_str())),
        probe("eingabe-umschalt-enter", |window, _| {
            window.set_inject_expr(SharedString::default());
            chord(window, "e");
            for character in ["{", "h", ":", "1", "}"] {
                press(window, character);
            }
            shifted_enter(window);
            for character in ["{", "h", ":", "2", "}"] {
                press(window, character);
            }
        }, |window| format!("validation={:?}", window.get_inject_validation().as_str())),
        probe("eingabe-pfeil-hoch-verlauf", |window, _| {
            window.set_inject_expr(SharedString::default());
            window.invoke_validate_inject();
            chord(window, "e");
            press(window, &SharedString::from(slint::platform::Key::UpArrow));
        }, |window| format!("inject_expr={:?}", window.get_inject_expr().as_str())),
        probe("strg-l-beim-tippen-gesperrt", |window, _| {
            chord(window, "e");
            chord(window, "l");
        }, |window| format!("stored={}", window.get_stored_count())),
        probe("strg-e-eingabe-enter", |window, _| {
            window.set_inject_expr(SharedString::default());
            chord(window, "e");
            for character in ["{", "h", ":", "1", "}"] {
                press(window, character);
            }
        }, |window| format!("inject_expr={:?} valid={} validation={:?}", window.get_inject_expr().as_str(), window.get_inject_valid(), window.get_inject_validation().as_str())),
        probe("regel-inline-anlegen", |window, _| {
            window.set_inject_expr(SharedString::default());
            chord(window, "2");
            window.set_rule_header(SharedString::from("3133"));
            window.set_rule_kind(0);
            window.invoke_add_rule();
        }, |window| format!("rules_active={}", window.get_rules_active())),
        probe("wiederholung-dialog-oeffnen", |window, _| {
            chord(window, "3");
            window.set_sched_expr(SharedString::from("{out:Chat}{s:\"afk\"}{i:0}{i:-1}"));
            window.set_sched_interval(SharedString::from("3000"));
            window.set_sched_label(SharedString::default());
            window.set_schedule_dialog_open(true);
        }, |window| format!("open={} schedules_active={}", window.get_schedule_dialog_open(), window.get_schedules_active())),
        probe("wiederholung-intervall-tippen", |window, _| {
            click(window, 578.0, 475.0);
            press(window, "5");
        }, |window| format!("interval={:?}", window.get_sched_interval().as_str())),
        probe("wiederholung-intervall-enter-startet", |window, _| {
            press(window, "\n");
        }, |window| format!("open={} schedules_active={}", window.get_schedule_dialog_open(), window.get_schedules_active())),
        probe("extension-auswahl", |window, _| {
            chord(window, "4");
            window.set_ext_subtab(0);
            window.set_logs_open(true);
            click(window, 420.0, 166.0);
        }, extension_selection),
        probe("extension-auswahl-nach-ansichtswechsel", |window, _| {
            chord(window, "1");
            chord(window, "4");
        }, extension_selection),
        probe("extension-auswahl-nach-neuer-extension", |_, runtime| {
            let root = runtime.launcher.root();
            let added = root.join("Aaa Test_1.0.0");
            if std::fs::create_dir_all(&added).is_ok() {
                let _ = std::fs::copy(root.join("Ping Test_1.0.0").join("command.txt"), added.join("command.txt"));
            }
            runtime.changes.bump_extensions();
        }, extension_selection),
    ]
}

fn extension_selection(window: &MainWindow) -> String {
    format!("selected={} filter={:?}", window.get_ext_selected(), window.get_log_filter().as_str())
}

pub(super) fn capture_scenes() -> Vec<Scene> {
    vec![
        scene("start", false, |window, _| {
            window.invoke_client_changed(window.get_client_index());
        }),
        scene("pakete-leer-dunkel", false, |window, _| {
            window.global::<Palette>().set_dark(true);
            go_offline(window);
            window.set_active_tab(0);
        }),
        scene("pakete-wartet-dunkel", false, |window, _| {
            window.set_proxy_running(true);
        }),
        scene("pakete-fehler-dunkel", false, |window, _| {
            window.set_proxy_running(false);
            window.set_connect_error(SharedString::from("Verbindung zu game-de.habbo.com:30000 fehlgeschlagen: Zeitüberschreitung nach 10 s"));
        }),
        scene("pakete-dunkel", true, |window, runtime| {
            window.set_connect_error(SharedString::default());
            sulaq_core::debug::seed_synthetic_packets(runtime.core.log(), 64);
            window.invoke_filter_changed();
        }),
        scene("pakete-auswahl-dunkel", true, |window, _| {
            window.invoke_select_packet(7);
            window.set_inspector_tab(0);
        }),
        scene("pakete-struktur-dunkel", true, |window, _| {
            window.set_inspector_tab(3);
        }),
        scene("pakete-hex-eingabe-dunkel", true, |window, _| {
            window.set_inspector_tab(2);
            window.set_inject_expr(SharedString::from("{out:Chat}{s:\"hallo\"}{i:0}"));
            window.invoke_validate_inject();
        }),
        scene("pakete-rohdaten-dunkel", true, |window, _| {
            window.set_inspector_tab(1);
        }),
        scene("pakete-pausiert-gefiltert-dunkel", true, |window, _| {
            window.set_auto_scroll(false);
            window.set_filter_query(SharedString::from("Event10"));
            window.invoke_filter_changed();
        }),
        scene("pakete-auswahl-hell", true, |window, _| {
            window.set_filter_query(SharedString::default());
            window.invoke_filter_changed();
            window.set_auto_scroll(true);
            window.global::<Palette>().set_dark(false);
            window.set_inspector_tab(0);
        }),
        scene("pakete-ohne-inspektor-hell", true, |window, _| {
            window.set_inspector_open(false);
            window.set_packet_view(2);
        }),
        scene("regeln-dunkel", true, |window, _| {
            window.set_inspector_open(true);
            window.set_packet_view(0);
            window.global::<Palette>().set_dark(true);
            window.set_rule_header(SharedString::from("2417"));
            window.set_rule_dir(2);
            window.set_rule_kind(0);
            window.invoke_add_rule();
            window.set_rule_header(SharedString::from("Chat"));
            window.set_rule_dir(1);
            window.set_rule_kind(3);
            window.set_rule_find(SharedString::from("hallo"));
            window.set_rule_replace(SharedString::from("hey"));
            window.invoke_add_rule();
            window.set_active_tab(2);
        }),
        scene("regel-dialog-dunkel", true, |window, _| {
            window.set_rule_header(SharedString::from("1004"));
            window.set_rule_dir(1);
            window.set_rule_kind(4);
            window.set_rule_find(SharedString::from("4"));
            window.set_rule_replace(SharedString::from("8"));
        }),
        scene("wiederholungen-leer-dunkel", true, |window, _| {
            window.set_active_tab(1);
        }),
        scene("wiederholung-dialog-dunkel", true, |window, _| {
            window.set_sched_expr(SharedString::from("{out:Chat}{s:\"afk\"}{i:0}{i:-1}"));
            window.set_sched_interval(SharedString::from("30000"));
            window.set_schedule_dialog_open(true);
        }),
        scene("wiederholungen-dunkel", true, |window, _| {
            window.set_schedule_dialog_open(false);
            window.invoke_add_schedule();
            window.set_sched_expr(SharedString::from("{out:MoveAvatar}{i:12}{i:7}"));
            window.set_sched_interval(SharedString::from("500"));
            window.set_sched_label(SharedString::from("Laufen"));
            window.invoke_add_schedule();
        }),
        scene("extensions-dunkel", true, |window, _| {
            window.set_active_tab(4);
        }),
        scene("extension-protokoll-dunkel", true, |window, _| {
            window.set_ext_subtab(0);
            click(window, 420.0, 106.0);
        }),
        scene("store-dunkel", true, |window, _| {
            window.set_ext_subtab(1);
            window.set_logs_open(false);
            window.invoke_open_store();
        }),
        scene("store-detail-dunkel", true, |window, _| {
            click(window, 420.0, 150.0);
        }),
        scene("werkzeuge-header-dunkel", true, |window, _| {
            window.set_ext_subtab(0);
            window.set_active_tab(7);
            window.set_tools_tab(0);
            window.set_header_query(SharedString::from("Chat"));
            window.invoke_header_search_changed();
        }),
        scene("werkzeuge-umrechnen-dunkel", true, |window, _| {
            window.set_tools_tab(1);
            window.set_tool_int(SharedString::from("4000"));
            window.invoke_tool_edited(0, SharedString::from("4000"));
            window.set_tool_short(SharedString::from("202"));
            window.invoke_tool_edited(2, SharedString::from("202"));
        }),
        scene("einstellungen-dunkel", true, |window, _| {
            window.set_active_tab(5);
        }),
        scene("einstellungen-hell", true, |window, _| {
            window.global::<Palette>().set_dark(false);
        }),
        scene("sidebar-eingeklappt-dunkel", true, |window, _| {
            window.global::<Palette>().set_dark(true);
            window.set_sidebar_open(false);
            window.set_active_tab(0);
        }),
        scene("menue-zeile-dunkel", true, |window, _| {
            window.set_sidebar_open(true);
            window.set_active_tab(0);
            right_click(window, 600.0, 300.0);
        }),
        scene("menue-filter-dunkel", true, |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
            click(window, 903.0, 54.0);
        }),
        scene("menue-mehr-dunkel", true, |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
            click(window, 1218.0, 54.0);
        }),
        scene("popup-verlauf-dunkel", true, |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
            click(window, 1145.0, 778.0);
        }),
        scene("popup-wiederholen-hell", true, |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
            window.global::<Palette>().set_dark(false);
            click(window, 1177.0, 778.0);
        }),
        scene("zertifikat-dialog-dunkel", false, |window, _| {
            press(window, &SharedString::from(slint::platform::Key::Escape));
            window.global::<Palette>().set_dark(true);
            window.set_sidebar_open(true);
            go_offline(window);
            window.set_ca_required_prompt(true);
        }),
        scene("debug-dunkel", false, |window, _| {
            window.set_ca_required_prompt(false);
            window.set_active_tab(6);
        }),
    ]
}
