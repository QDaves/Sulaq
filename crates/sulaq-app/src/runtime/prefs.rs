use std::sync::Arc;
use std::sync::atomic::Ordering;

use sulaq_extensions::HostInfo;
use sulaq_packet::Direction;
use sulaq_transport::ProxyMode;

use crate::headers_sync;
use crate::i18n;
use crate::settings::{SavedHistoryItem, SavedLayout, SavedSettings, SavedSocks, save_settings};
use crate::views::{client_from_index, client_index};

use super::types::HISTORY_CAP;
use super::AppRuntime;

impl AppRuntime {
    pub fn current_language(&self) -> String {
        self.language
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| "en".to_owned())
    }

    pub fn set_language(&self, code: &str) {
        let normalized = i18n::normalize(code).to_owned();
        if let Ok(mut guard) = self.language.write() {
            *guard = normalized;
        }
        self.push_host_info();
        self.persist();
    }

    pub fn saved_dark_theme(&self) -> Option<bool> {
        self.dark_theme_saved.read().ok().and_then(|guard| *guard)
    }

    pub fn theme_mode(&self) -> i32 {
        match self.saved_dark_theme() {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        }
    }

    pub fn set_theme_mode(&self, mode: i32) {
        let wanted = match mode {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        };
        let changed = self
            .dark_theme_saved
            .write()
            .map(|mut guard| {
                let changed = *guard != wanted;
                *guard = wanted;
                changed
            })
            .unwrap_or(false);
        if changed {
            self.persist();
        }
    }

    pub fn apply_effective_theme(&self, dark: bool) {
        if self.dark_theme.swap(dark, Ordering::Relaxed) != dark {
            self.push_host_info();
        }
    }

    pub fn init_theme_from_ui(&self, dark: bool) {
        self.dark_theme.store(dark, Ordering::Relaxed);
        self.push_host_info();
    }

    fn push_host_info(&self) {
        let theme = if self.dark_theme.load(Ordering::Relaxed) {
            "G-Earth Dark"
        } else {
            "G-Earth Light"
        };
        self.extensions.set_host_info(HostInfo {
            language: self.current_language(),
            theme: theme.to_owned(),
            ..HostInfo::default()
        });
    }

    pub fn last_client(&self) -> i32 {
        self.last_client.load(Ordering::Relaxed)
    }

    pub fn set_last_client(&self, index: i32) {
        let known = client_index(client_from_index(index));
        if self.last_client.swap(known, Ordering::Relaxed) != known {
            self.persist();
        }
    }

    pub fn custom_hotel(&self) -> String {
        self.custom_hotel
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn set_custom_hotel(&self, value: String) {
        if let Ok(mut guard) = self.custom_hotel.write() {
            *guard = value;
        }
        self.persist();
    }

    pub fn use_custom_server(&self) -> bool {
        self.use_custom_server.load(Ordering::Relaxed)
    }

    pub fn set_use_custom_server(&self, enabled: bool) {
        let mut changed = self.use_custom_server.swap(enabled, Ordering::Relaxed) != enabled;
        if enabled && self.use_sulek.swap(false, Ordering::Relaxed) {
            changed = true;
        }
        if changed {
            self.persist();
        }
    }

    pub fn use_sulek(&self) -> bool {
        self.use_sulek.load(Ordering::Relaxed)
    }

    pub fn set_use_sulek(&self, enabled: bool) {
        let mut changed = self.use_sulek.swap(enabled, Ordering::Relaxed) != enabled;
        if enabled && self.use_custom_server.swap(false, Ordering::Relaxed) {
            changed = true;
        }
        if changed {
            self.persist();
        }
    }

    pub fn active_api_url(&self) -> String {
        if !self.use_custom_server() {
            return String::new();
        }
        self.api_url.read().map(|guard| guard.clone()).unwrap_or_default()
    }

    pub fn reload_active_catalogs(self: &Arc<Self>) {
        let sessions = self.core.active_sessions();
        if sessions.is_empty() {
            return;
        }
        let runtime = Arc::clone(self);
        self.tokio_handle.spawn(async move {
            let api = runtime.active_api_url();
            let sulek = runtime.use_sulek();
            for info in sessions {
                if info.hotel_version.is_empty() {
                    continue;
                }
                if let Ok(resolved) = headers_sync::resolve_for_session(
                    &runtime.data_dir,
                    &api,
                    sulek,
                    info.client_kind,
                    &info.hotel_version,
                    &info.host,
                )
                .await
                {
                    runtime
                        .catalog
                        .install_for(&info.hotel_version, Arc::clone(&resolved.catalog));
                    if super::listeners::reconcile_rules_with_catalog(
                        &runtime.core,
                        &resolved.catalog,
                        &info.hotel_version,
                    ) {
                        runtime.changes.mark_rules_dirty();
                    }
                    runtime.core.log().backfill_session_meta(info.id, |dir, id| {
                        resolved.catalog.describe(dir, id)
                    });
                    runtime.changes.bump_status();
                }
            }
        });
    }

    pub fn always_on_top(&self) -> bool {
        self.always_on_top.load(Ordering::Relaxed)
    }

    pub fn set_always_on_top(&self, enabled: bool) {
        self.always_on_top.store(enabled, Ordering::Relaxed);
        self.persist();
    }

    pub fn last_hotel(&self) -> String {
        self.last_hotel.read().map(|guard| guard.clone()).unwrap_or_default()
    }

    #[cfg(target_os = "macos")]
    pub fn remember_hotel(&self, host: &str) {
        if !crate::browser::is_hotel(host) || self.last_hotel.read().is_ok_and(|guard| guard.eq_ignore_ascii_case(host)) {
            return;
        }
        if let Ok(mut guard) = self.last_hotel.write() {
            *guard = host.to_ascii_lowercase();
        }
        self.persist();
    }

    pub fn set_update_check(&self, wanted: bool) {
        self.updates.set_wanted(wanted);
        self.persist();
    }

    pub fn always_admin(&self) -> bool {
        self.always_admin.load(Ordering::Relaxed)
    }

    pub fn set_always_admin(&self, enabled: bool) {
        self.always_admin.store(enabled, Ordering::Relaxed);
        self.core.set_always_admin(enabled);
        self.persist();
    }

    pub fn layout(&self) -> SavedLayout {
        self.layout.lock().map(|guard| *guard).unwrap_or_default()
    }

    pub fn set_layout(&self, layout: SavedLayout) {
        let changed = self
            .layout
            .lock()
            .map(|mut guard| {
                let changed = *guard != layout;
                *guard = layout;
                changed
            })
            .unwrap_or(false);
        if changed {
            self.persist();
        }
    }

    pub fn packet_view(&self) -> i32 {
        self.packet_view.load(Ordering::Relaxed).clamp(0, 2)
    }

    pub fn set_packet_view(&self, view: i32) {
        let clamped = view.clamp(0, 2);
        if self.packet_view.swap(clamped, Ordering::Relaxed) != clamped {
            self.persist();
        }
    }

    pub fn packet_wrap(&self) -> bool {
        self.packet_wrap.load(Ordering::Relaxed)
    }

    pub fn set_packet_wrap(&self, wrap: bool) {
        if self.packet_wrap.swap(wrap, Ordering::Relaxed) != wrap {
            self.persist();
        }
    }

    pub fn flush_pending_settings(&self) {}

    pub fn saved_socks(&self) -> SavedSocks {
        self.socks
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn set_saved_socks(&self, socks: SavedSocks) {
        if let Ok(mut guard) = self.socks.write() {
            *guard = socks;
        }
        self.persist();
    }

    pub fn inject_history(&self) -> Vec<SavedHistoryItem> {
        self.inject_history
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn record_inject_history(&self, direction: Direction, expression: String) -> Vec<SavedHistoryItem> {
        let updated = if let Ok(mut guard) = self.inject_history.lock() {
            let duplicate_top = guard
                .first()
                .is_some_and(|top| top.direction == direction && top.expression == expression);
            if !duplicate_top {
                guard.insert(0, SavedHistoryItem { direction, expression });
                guard.truncate(HISTORY_CAP);
            }
            guard.clone()
        } else {
            Vec::new()
        };
        self.persist();
        updated
    }

    pub fn persist(&self) {
        let api_url = self
            .api_url
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let proxy_mode = self
            .proxy_mode
            .read()
            .map(|guard| *guard)
            .unwrap_or(ProxyMode::Hosts);
        save_settings(
            &self.data_dir,
            &SavedSettings {
                api_url,
                use_custom_server: self.use_custom_server(),
                use_sulek: self.use_sulek(),
                proxy_mode,
                language: Some(self.current_language()),
                ui_language: Some(self.current_language()),
                dark_theme: self.saved_dark_theme(),
                last_client: client_from_index(self.last_client()),
                custom_hotel: self.custom_hotel(),
                developer_mode: true,
                always_on_top: self.always_on_top(),
                always_admin: self.always_admin(),
                packet_view: self.packet_view(),
                layout: self.layout(),
                packet_wrap: self.packet_wrap(),
                socks: self.saved_socks(),
                inject_history: self.inject_history(),
                rules: self.core.rules().list(),
                update_check: self.updates.wanted(),
                last_hotel: self.last_hotel(),
            },
        );
    }
}
