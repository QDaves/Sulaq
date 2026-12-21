use std::sync::Arc;
use std::sync::atomic::Ordering;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use sulaq_headers::Trust;
use sulaq_packet::{ClientKind, Direction};
use sulaq_transport::{ProxyMode, SocksConfig};

use crate::header_model::HeaderTableModel;
use crate::i18n;
use crate::runtime::{AppRuntime, PendingConnect, hotel_list_for, is_custom_target_label};
use crate::settings::SavedSocks;
use crate::views::{client_from_index, extensions};
use crate::{MainWindow, RevokedRowData, SessionItemData, SessionRowData};

pub fn launch_connect(
    weak: &slint::Weak<MainWindow>,
    runtime: &Arc<AppRuntime>,
    slot: usize,
    pending: PendingConnect,
) {
    if runtime.tab_connecting(slot) {
        return;
    }
    let token = runtime.begin_connect(slot);
    runtime.changes.bump_status();
    if let Some(current_window) = weak.upgrade() {
        sync(&current_window, runtime);
    }
    let runtime_bg = Arc::clone(runtime);
    let weak_cb = weak.clone();
    runtime.tokio_handle().spawn(async move {
        let _ = runtime_bg.connect_tab(slot, token, pending).await;
        runtime_bg.end_connect(slot, token);
        runtime_bg.changes.bump_status();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(target_window) = weak_cb.upgrade() {
                sync(&target_window, &runtime_bg);
            }
        });
    });
}

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    window.set_catalog_rows(ModelRc::new(HeaderTableModel::new(Arc::clone(&runtime.catalog))));
    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_client_changed(move |index| {
            runtime_ref.set_last_client(index);
            if let Some(current_window) = weak.upgrade() {
                runtime_ref.update_tab(super::active_slot(&current_window), |tab| {
                    tab.client = index;
                    tab.hotel = 0;
                    tab.auto = false;
                });
            }
            runtime_ref.set_prefetch_target(client_from_index(index), "");
            if let Some(current_window) = weak.upgrade() {
                update_hotel_options(&current_window, &runtime_ref, client_from_index(index));
                extensions::sync_store(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_hotel_changed(move |index| {
            if let Some(current_window) = weak.upgrade() {
                let options = current_window.get_hotel_options();
                let picked = options.row_data(index as usize).unwrap_or_default();
                runtime_ref.update_tab(super::active_slot(&current_window), |tab| {
                    tab.hotel = index;
                    tab.auto = false;
                });
                runtime_ref.set_prefetch_target(client_from_index(current_window.get_client_index()), picked.as_str());
                current_window.set_custom_hotel_visible(is_custom_target_label(picked.as_str()));
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_toggle_proxy(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            current_window.set_connect_error(SharedString::default());
            let slot = super::active_slot(&current_window);
            let attached = runtime_ref.tab(slot).is_some_and(|tab| tab.route.is_some());
            if attached || runtime_ref.tab_connecting(slot) {
                if let Ok(mut pending) = runtime_ref.pending_connect.lock()
                    && pending.as_ref().is_some_and(|(owner, _)| *owner == slot)
                {
                    *pending = None;
                }
                current_window.set_ca_required_prompt(false);
                runtime_ref.disconnect_tab(slot);
                sync(&current_window, &runtime_ref);
                return;
            }
            let kind = client_from_index(current_window.get_client_index());
            let options = current_window.get_hotel_options();
            let picked = options
                .row_data(current_window.get_hotel_index() as usize)
                .unwrap_or_default();
            let target = if is_custom_target_label(picked.as_str()) {
                let custom = current_window.get_custom_hotel().trim().to_owned();
                if custom.is_empty() {
                    let lang = runtime_ref.current_language();
                    runtime_ref.update_tab(slot, |tab| tab.error = i18n::custom_target_missing(&lang).to_owned());
                    sync(&current_window, &runtime_ref);
                    return;
                }
                runtime_ref.set_custom_hotel(custom.clone());
                custom
            } else {
                picked.to_string()
            };
            let mode = if current_window.get_proxy_mode() == 1 {
                ProxyMode::HttpMitm
            } else {
                ProxyMode::Hosts
            };
            let socks = match read_socks_config(&current_window, &runtime_ref.current_language()) {
                Ok(cfg) => cfg,
                Err(error) => {
                    runtime_ref.update_tab(slot, |tab| tab.error = error);
                    sync(&current_window, &runtime_ref);
                    return;
                }
            };
            runtime_ref.set_saved_socks(SavedSocks {
                enabled: current_window.get_socks_enabled(),
                host: current_window.get_socks_host().trim().to_owned(),
                port: current_window.get_socks_port().trim().to_owned(),
                user: current_window.get_socks_user().to_string(),
                pass: current_window.get_socks_pass().to_string(),
            });

            runtime_ref.set_prefetch_target(kind, &target);
            let custom_text = current_window.get_custom_hotel().trim().to_owned();
            let hotel_index = current_window.get_hotel_index();
            let client = current_window.get_client_index();
            runtime_ref.update_tab(slot, |tab| {
                tab.client = client;
                tab.hotel = hotel_index;
                tab.custom = custom_text;
                tab.error.clear();
            });
            let pending = PendingConnect {
                kind,
                target,
                mode,
                socks,
            };
            if !crate::proxy_control::is_plain_target(&pending.target) {
                if let Err(error) = runtime_ref.ensure_ca_for_target(&pending.target) {
                    runtime_ref.update_tab(slot, |tab| tab.error = error);
                    sync(&current_window, &runtime_ref);
                    return;
                }
                if !runtime_ref.is_root_ca_installed() {
                    if runtime_ref.ca_busy.load(Ordering::Acquire) {
                        return;
                    }
                    if let Ok(mut waiting) = runtime_ref.pending_connect.lock() {
                        *waiting = Some((slot, pending));
                    }
                    current_window.set_ca_installed(false);
                    current_window.set_ca_required_prompt(true);
                    return;
                }
            }

            launch_connect(&weak, &runtime_ref, slot, pending);
        });
    }
    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_header_search_changed(move || {
            if let Some(current_window) = weak.upgrade() {
                sync_catalog_search(&current_window, &runtime_ref);
            }
        });
    }
}

pub fn update_hotel_options(window: &MainWindow, runtime: &AppRuntime, kind: ClientKind) {
    let lang = runtime.current_language();
    let list: Vec<SharedString> = hotel_list_for(&lang)
        .into_iter()
        .map(SharedString::from)
        .collect();
    let is_custom = list
        .first()
        .is_some_and(|item| is_custom_target_label(item.as_str()));
    window.set_hotel_options(ModelRc::new(VecModel::from(list)));
    window.set_hotel_index(0);
    window.set_custom_hotel_visible(is_custom);
    match kind {
        ClientKind::Html5 => {
            if let Ok(saved_mode) = runtime.proxy_mode.read() {
                window.set_proxy_mode(if *saved_mode == ProxyMode::HttpMitm {
                    1
                } else {
                    0
                });
            }
        }
    }
}

pub fn sync_counts(window: &MainWindow, runtime: &AppRuntime) {
    let active = super::active_slot(window);
    let shown = runtime.core.session_slots().into_iter().find(|entry| entry.slot == active);
    let incoming = i32::try_from(shown.as_ref().map_or(0, |entry| entry.incoming)).unwrap_or(i32::MAX);
    let outgoing = i32::try_from(shown.as_ref().map_or(0, |entry| entry.outgoing)).unwrap_or(i32::MAX);
    let blocked = runtime.core.stats().blocked_packets as i32;
    if window.get_incoming_count() != incoming {
        window.set_incoming_count(incoming);
    }
    if window.get_outgoing_count() != outgoing {
        window.set_outgoing_count(outgoing);
    }
    if window.get_blocked_count() != blocked {
        window.set_blocked_count(blocked);
    }
}

pub fn sync(window: &MainWindow, runtime: &AppRuntime) {
    let sessions = runtime.core.active_sessions();
    let stats = runtime.core.stats();
    let lang = runtime.current_language();
    let active = super::active_slot(window);
    let tab = runtime.tab(active);
    let attached = tab.as_ref().is_some_and(|tab| tab.route.is_some()) || runtime.tab_connecting(active);
    let shown = runtime.core.session_slots().into_iter().find(|entry| entry.slot == active);
    if let Some(entry) = shown.as_ref()
        && runtime.catalog.has_build(&entry.info.hotel_version)
        && runtime.catalog.focus() != entry.info.hotel_version
    {
        runtime.catalog.set_focus(&entry.info.hotel_version);
    }
    let catalog = runtime.catalog.current();

    window.set_proxy_running(attached);
    window.set_wait_elapsed(i32::try_from(runtime.waited_seconds(active)).unwrap_or(i32::MAX));
    window.set_connect_error(SharedString::from(
        tab.as_ref().filter(|_| !attached).map(|tab| tab.error.clone()).unwrap_or_default(),
    ));
    window.set_pac_url(SharedString::from(runtime.browser_pac_url().unwrap_or_default()));
    window.set_update_version(SharedString::from(runtime.updates.newer().unwrap_or_default()));
    window.set_incoming_count(i32::try_from(shown.as_ref().map_or(0, |entry| entry.incoming)).unwrap_or(i32::MAX));
    window.set_outgoing_count(i32::try_from(shown.as_ref().map_or(0, |entry| entry.outgoing)).unwrap_or(i32::MAX));
    window.set_blocked_count(stats.blocked_packets as i32);

    if let Some(primary) = shown.as_ref().map(|entry| &entry.info) {
        #[cfg(target_os = "macos")]
        if primary.client_kind == ClientKind::Html5 {
            runtime.remember_hotel(&primary.host);
        }
        window.set_session_connected(true);
        window.set_status_primary(SharedString::from(primary.host.clone()));
        window.set_status_version(SharedString::from(primary.hotel_version.clone()));
    } else if attached {
        window.set_session_connected(false);
        window.set_status_primary(SharedString::from(i18n::waiting(&lang)));
        window.set_status_version(SharedString::default());
    } else {
        window.set_session_connected(false);
        window.set_status_primary(SharedString::from(i18n::ready(&lang)));
        window.set_status_version(SharedString::default());
    }

    window.set_catalog_verified(catalog.trust() == Trust::Verified);
    window.set_catalog_version(SharedString::from(catalog.hotel_version()));
    window.set_catalog_entries(catalog.entries().len() as i32);
    window.set_catalog_loading(runtime.catalog_loading());

    if let Ok(verify_state) = runtime.verify.lock() {
        window.set_confirmed_headers(verify_state.confirmed as i32);
        window.set_revoked_count(verify_state.revoked.len() as i32);
        let revoked_rows: Vec<RevokedRowData> = verify_state
            .revoked
            .iter()
            .map(|entry| RevokedRowData {
                dir: SharedString::from(if entry.direction == Direction::ToClient {
                    "IN"
                } else {
                    "OUT"
                }),
                header_id: i32::from(entry.header_id),
                name: SharedString::from(entry.name.clone()),
                structure: SharedString::from(entry.structure.clone()),
            })
            .collect();
        if let Some(model) = replace_model(window.get_revoked_headers(), revoked_rows) {
            window.set_revoked_headers(model);
        }
    }

    sync_catalog_search(window, runtime);

    let session_rows: Vec<SessionRowData> = sessions
        .into_iter()
        .map(|session| SessionRowData {
            client: SharedString::from(format!("{:?}", session.client_kind)),
            endpoint: SharedString::from(format!("{}:{}", session.host, session.port)),
            version: SharedString::from(format!(
                "{} ({})",
                session.hotel_version, session.client_identifier
            )),
        })
        .collect();
    if let Some(model) = replace_model(window.get_sessions(), session_rows) {
        window.set_sessions(model);
    }
    sync_sessions(window, runtime);
}

pub fn client_name(kind: ClientKind) -> &'static str {
    match kind {
        ClientKind::Html5 => "HTML5",
    }
}

const VISIBLE_SESSIONS: usize = 3;

fn split_visible(items: Vec<SessionItemData>, active: i32) -> (Vec<SessionItemData>, Vec<SessionItemData>) {
    if items.len() <= VISIBLE_SESSIONS {
        return (items, Vec::new());
    }
    let active_index = items.iter().position(|item| item.slot == active).unwrap_or(0);
    let mut shown: Vec<usize> = (0..VISIBLE_SESSIONS).collect();
    if active_index >= VISIBLE_SESSIONS {
        shown[VISIBLE_SESSIONS - 1] = active_index;
    }
    let mut visible = Vec::with_capacity(VISIBLE_SESSIONS);
    let mut hidden = Vec::with_capacity(items.len() - VISIBLE_SESSIONS);
    for (index, item) in items.into_iter().enumerate() {
        if shown.contains(&index) {
            visible.push(item);
        } else {
            hidden.push(item);
        }
    }
    (visible, hidden)
}

fn replace_model<T: PartialEq + Clone + 'static>(current: ModelRc<T>, items: Vec<T>) -> Option<ModelRc<T>> {
    let unchanged = current.row_count() == items.len()
        && items.iter().enumerate().all(|(index, item)| current.row_data(index).as_ref() == Some(item));
    (!unchanged).then(|| ModelRc::new(VecModel::from(items)))
}

pub fn sync_sessions(window: &MainWindow, runtime: &AppRuntime) {
    let active = super::active_slot(window);
    runtime.adopt_orphans();
    runtime.prune_auto_tabs(active);
    let tabs = runtime.tabs_snapshot();
    if !tabs.iter().any(|tab| tab.slot == active)
        && let Some(first) = tabs.first()
    {
        window.set_active_slot(i32::try_from(first.slot).unwrap_or(0));
        window.invoke_active_slot_changed();
        return;
    }
    let live = runtime.core.session_slots();
    let ports = runtime.extensions.ports();
    if let Some(entry) = live.iter().find(|entry| entry.slot == active)
        && runtime.catalog.has_build(&entry.info.hotel_version)
        && runtime.catalog.focus() != entry.info.hotel_version
    {
        runtime.catalog.set_focus(&entry.info.hotel_version);
        runtime.changes.bump_status();
    }
    let items: Vec<SessionItemData> = tabs
        .iter()
        .map(|tab| {
            let session = live.iter().find(|entry| entry.slot == tab.slot);
            let state = if session.is_some() {
                2
            } else if tab.route.is_some() || runtime.tab_connecting(tab.slot) {
                1
            } else if tab.error.is_empty() {
                0
            } else {
                3
            };
            runtime.mark_waiting(tab.slot, state == 1);
            SessionItemData {
                slot: i32::try_from(tab.slot).unwrap_or(i32::MAX),
                port: ports.iter().find(|(owner, _)| *owner == tab.slot).map_or(0, |(_, port)| i32::from(*port)),
                live: session.is_some(),
                state,
                client: SharedString::from(client_name(client_from_index(tab.client))),
                account: SharedString::from(session.and_then(|entry| entry.account.clone()).unwrap_or_default()),
                host: SharedString::from(session.map(|entry| entry.info.host.clone()).unwrap_or_default()),
            }
        })
        .collect();
    let count = i32::try_from(items.len()).unwrap_or(i32::MAX);
    let toggled = (window.get_session_count() > 1) != (count > 1);
    let (visible, hidden) = split_visible(items, i32::try_from(active).unwrap_or(0));
    let mut changed = false;
    if let Some(model) = replace_model(window.get_session_items(), visible) {
        window.set_session_items(model);
        changed = true;
    }
    if let Some(model) = replace_model(window.get_session_overflow(), hidden) {
        window.set_session_overflow(model);
        changed = true;
    }
    window.set_session_count(count);
    if toggled {
        window.invoke_filter_changed();
    }
    if changed {
        crate::views::injector::refresh_validation(window, runtime);
    }
    let listed: Vec<String> = ports
        .iter()
        .filter(|(slot, _)| tabs.iter().any(|tab| tab.slot == *slot))
        .map(|(_, port)| port.to_string())
        .collect();
    window.set_extension_ports(SharedString::from(listed.join(" · ")));
    let (_, port) = super::extensions::target_slot(window, runtime);
    window.set_extension_port(port.map_or(0, i32::from));
}

pub fn sync_catalog_search(window: &MainWindow, runtime: &AppRuntime) {
    let rows = window.get_catalog_rows();
    let Some(model) = rows.as_any().downcast_ref::<HeaderTableModel>() else {
        return;
    };
    let direction = match window.get_header_dir() {
        1 => Some(Direction::ToClient),
        2 => Some(Direction::ToServer),
        _ => None,
    };
    model.show(window.get_header_query().as_str(), direction, i18n::unknown_name(&runtime.current_language()));
}

fn read_socks_config(window: &MainWindow, lang: &str) -> Result<Option<SocksConfig>, String> {
    parse_socks_fields(
        lang,
        window.get_socks_enabled(),
        window.get_socks_host().as_str(),
        window.get_socks_port().as_str(),
        window.get_socks_user().as_str(),
        window.get_socks_pass().as_str(),
    )
}

fn parse_socks_fields(
    lang: &str,
    enabled: bool,
    raw_host: &str,
    raw_port: &str,
    user: &str,
    pass: &str,
) -> Result<Option<SocksConfig>, String> {
    if !enabled {
        return Ok(None);
    }
    let host = raw_host.trim().to_owned();
    if host.is_empty() {
        return Err(i18n::socks_host_missing(lang).to_owned());
    }
    let port_text = raw_port.trim();
    let port = if port_text.is_empty() {
        1080
    } else {
        port_text
            .parse::<u16>()
            .ok()
            .filter(|&value| value > 0)
            .ok_or_else(|| i18n::socks_port_invalid(lang, port_text))?
    };
    Ok(Some(SocksConfig {
        host,
        port,
        username: (!user.is_empty()).then(|| user.to_owned()),
        password: (!pass.is_empty()).then(|| pass.to_owned()),
    }))
}
