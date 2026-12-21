use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use sulaq_core::write_atomic;
use sulaq_extensions::Listing;
use sulaq_packet::ClientKind;
use sulaq_transport::LocalCa;
use sulaq_transport::hosts::HostsFile;

use crate::i18n;
use crate::proxy_control::{launch_proxy, plan_route, restore_hosts};
use crate::views::{client_from_index, client_index};

use super::listeners::push_console;
use super::types::{Desk, PendingConnect, Route, SessionTab, insert_tab, shut_down};
use super::AppRuntime;

#[cfg(target_os = "macos")]
enum BrowserTarget {
    Embedded(std::path::PathBuf, Option<String>),
    Chromium(std::path::PathBuf, Option<String>),
}

impl AppRuntime {
    pub fn tabs_snapshot(&self) -> Vec<SessionTab> {
        self.tabs.lock().map(|guard| guard.clone()).unwrap_or_default()
    }

    pub fn tab(&self, slot: usize) -> Option<SessionTab> {
        self.tabs.lock().ok()?.iter().find(|tab| tab.slot == slot).cloned()
    }

    pub fn update_tab<R>(&self, slot: usize, change: impl FnOnce(&mut SessionTab) -> R) -> Option<R> {
        let outcome = {
            let mut tabs = self.tabs.lock().ok()?;
            let tab = tabs.iter_mut().find(|tab| tab.slot == slot)?;
            change(tab)
        };
        self.changes.bump_status();
        Some(outcome)
    }

    pub fn add_tab(&self, client: i32) -> Option<usize> {
        let live: HashSet<usize> = self.core.session_slots().into_iter().map(|entry| entry.slot).collect();
        let custom = self.custom_hotel();
        let slot = {
            let mut tabs = self.tabs.lock().ok()?;
            let slot = (0..).find(|slot| !live.contains(slot) && tabs.iter().all(|tab| tab.slot != *slot))?;
            insert_tab(
                &mut tabs,
                SessionTab {
                    slot,
                    client: client_index(client_from_index(client)),
                    hotel: 0,
                    custom,
                    route: None,
                    error: String::new(),
                    auto: false,
                    waiting_since: None,
                    desk: Desk::default(),
                },
            );
            slot
        };
        let extensions = Arc::clone(&self.extensions);
        let changes = Arc::clone(&self.changes);
        self.tokio_handle.spawn(async move {
            let _ = extensions.ensure(slot).await;
            changes.bump_extensions();
        });
        self.changes.bump_status();
        Some(slot)
    }

    pub fn close_tab(&self, slot: usize) -> bool {
        let route = {
            let Ok(mut tabs) = self.tabs.lock() else {
                return false;
            };
            if tabs.len() < 2 {
                return false;
            }
            let Some(index) = tabs.iter().position(|tab| tab.slot == slot) else {
                return false;
            };
            tabs.remove(index).route
        };
        self.core.retire_slot(slot);
        self.after_close(slot, route);
        true
    }

    fn close_idle_tab(&self, slot: usize) -> bool {
        let mut route = None;
        let closed = self.core.retire_idle_slot(slot, || {
            let Ok(mut tabs) = self.tabs.lock() else {
                return false;
            };
            let Some(index) = tabs.iter().position(|tab| tab.slot == slot && tab.auto).filter(|_| tabs.len() > 1) else {
                return false;
            };
            route = tabs.remove(index).route;
            true
        });
        if closed {
            self.after_close(slot, route);
        }
        closed
    }

    fn after_close(&self, slot: usize, route: Option<u64>) {
        if let Ok(mut pending) = self.pending_connect.lock()
            && pending.as_ref().is_some_and(|(owner, _)| *owner == slot)
        {
            *pending = None;
        }
        if let Some(id) = route {
            if !self.tabs_snapshot().iter().any(|tab| tab.route == Some(id)) {
                self.stop_route(id);
            } else {
                #[cfg(target_os = "macos")]
                self.close_browser_tab(id, slot + 1);
            }
        }
        if let Some(port) = self.extensions.port(slot) {
            self.launcher.stop_port(port);
        }
        self.extensions.release(slot);
        let repeats: Vec<u64> = self.scheduler.list().into_iter().filter(|item| item.slot == slot).map(|item| item.id).collect();
        for id in &repeats {
            let _ = self.scheduler.remove(*id);
        }
        self.changes.bump_status();
        self.changes.bump_extensions();
        if !repeats.is_empty() {
            self.changes.bump_schedules();
        }
    }

    pub fn tab_holds_work(&self, slot: usize) -> bool {
        self.extensions.busy_slots().contains(&slot) || self.scheduler.list().iter().any(|item| item.slot == slot)
    }

    pub fn adopt_orphans(&self) -> bool {
        let mut wanted: Vec<(usize, Option<i32>)> = self
            .core
            .session_slots()
            .into_iter()
            .map(|entry| (entry.slot, Some(client_index(entry.info.client_kind))))
            .collect();
        wanted.extend(self.extensions.busy_slots().into_iter().map(|slot| (slot, None)));
        let adopted = {
            let Ok(mut tabs) = self.tabs.lock() else {
                return false;
            };
            let mut adopted = false;
            for (slot, client) in wanted {
                if tabs.iter().any(|tab| tab.slot == slot) {
                    continue;
                }
                let client = client.unwrap_or_else(|| tabs.first().map_or(0, |tab| tab.client));
                insert_tab(
                    &mut tabs,
                    SessionTab {
                        slot,
                        client,
                        hotel: 0,
                        custom: String::new(),
                        route: None,
                        error: String::new(),
                        auto: true,
                        waiting_since: None,
                        desk: Desk::default(),
                    },
                );
                adopted = true;
            }
            adopted
        };
        if adopted {
            self.changes.bump_status();
        }
        adopted
    }

    pub fn prune_auto_tabs(&self, keep: usize) -> bool {
        let tabs = self.tabs_snapshot();
        if !tabs.iter().any(|tab| tab.auto && tab.slot != keep) {
            return false;
        }
        let live: HashSet<usize> = self.core.session_slots().into_iter().map(|entry| entry.slot).collect();
        let mut held: HashSet<usize> = self.extensions.busy_slots().into_iter().collect();
        held.extend(self.scheduler.list().into_iter().map(|item| item.slot));
        let stale: Vec<usize> = tabs
            .into_iter()
            .filter(|tab| tab.auto && tab.slot != keep && !live.contains(&tab.slot) && !held.contains(&tab.slot))
            .filter(|tab| !self.tab_connecting(tab.slot))
            .map(|tab| tab.slot)
            .collect();
        let mut changed = false;
        for slot in stale {
            changed |= self.close_idle_tab(slot);
        }
        changed
    }

    pub fn mark_waiting(&self, slot: usize, waiting: bool) {
        if let Ok(mut tabs) = self.tabs.lock()
            && let Some(tab) = tabs.iter_mut().find(|tab| tab.slot == slot)
            && waiting != tab.waiting_since.is_some()
        {
            tab.waiting_since = waiting.then(Instant::now);
        }
    }

    pub fn waited_seconds(&self, slot: usize) -> u64 {
        self.tab(slot).and_then(|tab| tab.waiting_since).map_or(0, |since| since.elapsed().as_secs())
    }

    pub fn tab_connecting(&self, slot: usize) -> bool {
        self.connecting.lock().is_ok_and(|guard| guard.contains_key(&slot))
    }

    pub fn begin_connect(&self, slot: usize) -> u64 {
        let token = self.connect_tokens.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.connecting.lock() {
            guard.insert(slot, token);
        }
        token
    }

    pub fn end_connect(&self, slot: usize, token: u64) {
        if let Ok(mut guard) = self.connecting.lock()
            && guard.get(&slot) == Some(&token)
        {
            guard.remove(&slot);
        }
    }

    fn connect_current(&self, slot: usize, token: u64) -> bool {
        self.connecting.lock().is_ok_and(|guard| guard.get(&slot) == Some(&token))
    }

    #[cfg(feature = "debug-tools")]
    pub fn route_count(&self) -> usize {
        self.routes.lock().map(|routes| routes.len()).unwrap_or(0)
    }

    pub fn browser_pac_url(&self) -> Option<String> {
        self.routes
            .lock()
            .ok()?
            .iter()
            .find_map(|route| route.active.pac_url.clone().filter(|url| url.starts_with("http")))
    }

    pub async fn connect_tab(self: &Arc<Self>, slot: usize, token: u64, request: PendingConnect) -> Result<(), String> {
        let _gate = self.connect_gate.lock().await;
        if self.tab(slot).is_none() || !self.connect_current(slot, token) {
            return Err(String::new());
        }
        let lang = self.current_language();
        if request.kind == ClientKind::Html5 {
            if let Ok(mut guard) = self.proxy_mode.write() {
                *guard = request.mode;
            }
            self.persist();
        }
        let existing = self
            .routes
            .lock()
            .ok()
            .and_then(|routes| routes.iter().find(|route| route.request.same_route(&request)).map(|route| route.id));
        if let Some(id) = existing {
            self.update_tab(slot, |tab| {
                tab.route = Some(id);
                tab.error.clear();
                tab.auto = false;
            });
            #[cfg(target_os = "macos")]
            if request.kind == ClientKind::Html5 {
                self.open_browser_tab(id, slot + 1, &request.target).await;
            }
            return Ok(());
        }
        let socks_owner = self.routes.lock().ok().and_then(|routes| {
            routes.iter().find(|route| route.request.same_endpoint(&request)).map(|route| route.id)
        });
        if let Some(route_id) = socks_owner
            && let Some(owner) = self.tabs_snapshot().into_iter().find(|tab| tab.route == Some(route_id))
        {
            let message = i18n::socks_in_session(&lang, owner.slot + 1);
            self.update_tab(slot, |tab| tab.error.clone_from(&message));
            return Err(message);
        }
        let plan = plan_route(&request);
        #[cfg(target_os = "macos")]
        let browser = if plan.browser && request.kind == ClientKind::Html5 {
            match tokio::task::spawn_blocking(crate::browser::plan).await {
                Ok(Some(crate::browser::Plan::Embedded(executable))) => Some(BrowserTarget::Embedded(
                    executable,
                    crate::browser::hotel_page(&request.target, &self.last_hotel()),
                )),
                Ok(Some(crate::browser::Plan::Start(executable))) => Some(BrowserTarget::Chromium(
                    executable,
                    crate::browser::hotel_page(&request.target, &self.last_hotel()),
                )),
                Ok(Some(crate::browser::Plan::Present)) => None,
                Ok(None) | Err(_) => {
                    let message = i18n::browser_missing(&lang).to_owned();
                    self.update_tab(slot, |tab| tab.error.clone_from(&message));
                    self.request_runtime_prompt(super::types::RuntimePrompt::for_browser(&lang));
                    return Err(message);
                }
            }
        } else {
            None
        };
        let conflict = self.routes.lock().ok().and_then(|routes| {
            routes.iter().find_map(|route| {
                if plan.browser && route.plan.browser {
                    return Some((route.id, true));
                }
                plan.domains
                    .iter()
                    .any(|domain| route.plan.domains.contains(domain))
                    .then_some((route.id, false))
            })
        });
        if let Some((route_id, browser)) = conflict {
            match self.tabs_snapshot().into_iter().find(|tab| tab.route == Some(route_id)) {
                Some(owner) => {
                    let session = owner.slot + 1;
                    let message =
                        if browser { i18n::browser_in_session(&lang, session) } else { i18n::hotel_in_session(&lang, session) };
                    self.update_tab(slot, |tab| tab.error.clone_from(&message));
                    return Err(message);
                }
                None => self.stop_route(route_id),
            }
        }
        let id = self.next_route.fetch_add(1, Ordering::Relaxed);
        self.update_tab(slot, |tab| {
            tab.route = Some(id);
            tab.error.clear();
            tab.auto = false;
        });
        let own: Vec<_> = self
            .routes
            .lock()
            .map(|routes| routes.iter().flat_map(|route| route.active.redirects.clone()).collect())
            .unwrap_or_default();
        let hook = self.core.route_hook(id);
        #[cfg(target_os = "macos")]
        let register_system_pac = browser.is_none();
        #[cfg(not(target_os = "macos"))]
        let register_system_pac = true;
        let outcome = launch_proxy(&request, self.ca(), hook, &own, register_system_pac).await;
        match outcome {
            Ok(started) => {
                let pac_url = started.active.pac_url.clone();
                #[cfg(target_os = "macos")]
                let proxy_addr = started.active.proxies.first().map(|proxy| proxy.local_addr());
                #[cfg(target_os = "macos")]
                let match_domains = started.active.intercept_hosts.clone();
                let sys_proxy_ok = started.active.system_proxy.is_some();
                crate::logfile::write(
                    "proxy",
                    &format!(
                        "started route={id} pac={} sys_proxy={sys_proxy_ok}",
                        pac_url.as_deref().unwrap_or("none")
                    ),
                );
                let proxy_warning = if let (Some(source), Some(message)) = (started.log_source, started.log_message) {
                    crate::logfile::write(source, &message);
                    push_console(&self.console, &self.changes, source.to_owned(), message.clone());
                    Some(message)
                } else {
                    None
                };
                let redirected = !started.active.redirects.is_empty();
                if let Ok(mut routes) = self.routes.lock() {
                    routes.push(Route { id, request, plan, active: started.active });
                }
                if redirected {
                    self.reconcile_hosts();
                }
                if !self.tabs_snapshot().iter().any(|tab| tab.route == Some(id)) {
                    self.stop_route(id);
                    return Ok(());
                }
                #[cfg(target_os = "macos")]
                if let Some(target) = browser {
                    let open_result = match target {
                        BrowserTarget::Embedded(executable, page) => match proxy_addr {
                            Some(addr) => {
                                let runtime_cb = Arc::downgrade(self);
                                crate::browser::open_embedded(
                                    &executable,
                                    slot + 1,
                                    page,
                                    addr,
                                    &self.cert_dir.join("sulaq-root-ca.pem"),
                                    &match_domains,
                                    move |closed_slot| {
                                        if let Some(rt) = runtime_cb.upgrade()
                                            && !rt.close_tab(closed_slot)
                                        {
                                            rt.disconnect_tab(closed_slot);
                                        }
                                    },
                                )
                            }
                            None => Err(std::io::Error::other("proxy address missing")),
                        },
                        BrowserTarget::Chromium(executable, page) => crate::browser::open(
                            &executable,
                            &self.data_dir.join("browser"),
                            page,
                            pac_url.as_deref(),
                        ),
                    };
                    match open_result {
                        Ok(opened) => {
                            if let Ok(mut browsers) = self.browsers.lock() {
                                browsers.insert(id, opened);
                            }
                        }
                        Err(error) => {
                            let detail = format!("the browser could not be started: {error}");
                            crate::logfile::write("browser", &detail);
                            push_console(
                                &self.console,
                                &self.changes,
                                "proxy".to_owned(),
                                format!("[yellow]{detail}"),
                            );
                            self.set_traffic_notice(detail);
                        }
                    }
                } else if !sys_proxy_ok
                    && let Some(warning) = proxy_warning
                {
                    let clean = warning.strip_prefix("[yellow]").unwrap_or(&warning).to_owned();
                    self.set_traffic_notice(clean);
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = pac_url;
                    if !sys_proxy_ok
                        && let Some(warning) = proxy_warning
                    {
                        let clean = warning.strip_prefix("[yellow]").unwrap_or(&warning).to_owned();
                        self.set_traffic_notice(clean);
                    }
                }
                Ok(())
            }
            Err(failure) => {
                if !plan.domains.is_empty() {
                    self.reconcile_hosts();
                }
                let message = failure.describe(&lang);
                crate::logfile::write("proxy", &format!("connect failed: {message}"));
                let current = self.connect_current(slot, token);
                self.update_tab(slot, |tab| {
                    if tab.route == Some(id) {
                        tab.route = None;
                    }
                    if current {
                        tab.error.clone_from(&message);
                    }
                });
                Err(message)
            }
        }
    }

    pub fn disconnect_tab(&self, slot: usize) {
        self.clear_traffic_notice();
        if let Ok(mut guard) = self.connecting.lock() {
            guard.remove(&slot);
        }
        let route = self.update_tab(slot, |tab| {
            tab.error.clear();
            tab.route.take()
        });
        if let Some(session) = self.core.session_in_slot(slot) {
            self.core.close_session(session);
        }
        if let Some(Some(id)) = route {
            if !self.tabs_snapshot().iter().any(|tab| tab.route == Some(id)) {
                self.stop_route(id);
            } else {
                #[cfg(target_os = "macos")]
                self.close_browser_tab(id, slot + 1);
            }
        }
        self.changes.bump_status();
    }

    #[cfg(target_os = "macos")]
    async fn open_browser_tab(self: &Arc<Self>, route_id: u64, slot_num: usize, target: &str) {
        let page = crate::browser::hotel_page(target, &self.last_hotel());
        if let Ok(mut browsers) = self.browsers.lock()
            && let Some(opened) = browsers.get_mut(&route_id)
            && opened.open_tab(slot_num, page.as_deref())
        {
            return;
        }
        let info = self.routes.lock().ok().and_then(|routes| {
            routes.iter().find(|route| route.id == route_id).map(|route| {
                (
                    route.plan.browser,
                    route.active.proxies.first().map(|proxy| proxy.local_addr()),
                    route.active.intercept_hosts.clone(),
                    route.active.pac_url.clone(),
                )
            })
        });
        let Some((uses_browser, proxy_addr, match_domains, pac_url)) = info else {
            return;
        };
        if !uses_browser {
            return;
        }
        let Ok(Some(plan)) = tokio::task::spawn_blocking(crate::browser::plan).await else {
            return;
        };
        let open_result = match plan {
            crate::browser::Plan::Embedded(executable) => match proxy_addr {
                Some(addr) => {
                    let runtime_cb = Arc::downgrade(self);
                    crate::browser::open_embedded(
                        &executable,
                        slot_num,
                        page,
                        addr,
                        &self.cert_dir.join("sulaq-root-ca.pem"),
                        &match_domains,
                        move |closed_slot| {
                            if let Some(rt) = runtime_cb.upgrade()
                                && !rt.close_tab(closed_slot)
                            {
                                rt.disconnect_tab(closed_slot);
                            }
                        },
                    )
                }
                None => return,
            },
            crate::browser::Plan::Start(executable) => crate::browser::open(
                &executable,
                &self.data_dir.join(format!("browser-{slot_num}")),
                page,
                pac_url.as_deref(),
            ),
            crate::browser::Plan::Present => return,
        };
        if let Ok(opened) = open_result
            && let Ok(mut browsers) = self.browsers.lock()
        {
            browsers.insert(route_id, opened);
        }
    }

    #[cfg(target_os = "macos")]
    fn close_browser_tab(&self, route_id: u64, slot_num: usize) {
        if let Ok(mut browsers) = self.browsers.lock()
            && let Some(opened) = browsers.get_mut(&route_id)
        {
            opened.close_tab(slot_num);
        }
    }

    fn reconcile_hosts(&self) {
        let _gate = self.hosts_gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let wanted: Vec<_> =
            self.routes.lock().map(|routes| routes.iter().flat_map(|route| route.active.redirects.clone()).collect()).unwrap_or_default();
        restore_hosts(&HostsFile::system(), &wanted);
    }

    fn stop_route(&self, id: u64) {
        let removed = {
            let Ok(mut routes) = self.routes.lock() else {
                return;
            };
            let Some(index) = routes.iter().position(|route| route.id == id) else {
                return;
            };
            routes.remove(index)
        };
        #[cfg(target_os = "macos")]
        if let Ok(mut browsers) = self.browsers.lock() {
            browsers.remove(&id);
        }
        let redirected = !removed.active.redirects.is_empty();
        shut_down(removed.active);
        if redirected {
            self.reconcile_hosts();
        }
    }

    pub fn stop_proxies(&self) {
        if let Ok(mut tabs) = self.tabs.lock() {
            for tab in tabs.iter_mut() {
                tab.route = None;
            }
        }
        let drained: Vec<Route> = self.routes.lock().map(|mut routes| routes.drain(..).collect()).unwrap_or_default();
        #[cfg(target_os = "macos")]
        if let Ok(mut browsers) = self.browsers.lock() {
            browsers.clear();
        }
        let redirected = drained.iter().any(|route| !route.active.redirects.is_empty());
        for route in drained {
            shut_down(route.active);
        }
        if redirected {
            self.reconcile_hosts();
        }
        self.scheduler.stop_all();
    }

    pub async fn find_listing(&self, title: &str) -> Result<Listing, String> {
        if let Ok(guard) = self.cached_catalogue.lock()
            && let Some(catalogue) = guard.as_ref()
            && let Some(found) = catalogue.listings.iter().find(|item| item.title == title)
        {
            return Ok(found.clone());
        }
        let fresh = self
            .store
            .catalogue()
            .await
            .map_err(|error| error.to_string())?;
        let found = fresh
            .listings
            .iter()
            .find(|item| item.title == title)
            .cloned()
            .ok_or_else(|| format!("extension {title} not found"))?;
        if let Ok(mut guard) = self.cached_catalogue.lock() {
            *guard = Some(fresh);
        }
        Ok(found)
    }

    pub fn ca(&self) -> Arc<LocalCa> {
        self.ca
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn ensure_ca_for_target(&self, target: &str) -> Result<bool, String> {
        let trimmed = target.trim();
        if trimmed.is_empty() || crate::proxy_control::is_auto_target_label(trimmed) {
            return Ok(false);
        }
        let Some((host, _)) = crate::proxy_control::parse_target_host_port(trimmed, 30001) else {
            return Ok(false);
        };
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Ok(false);
        }
        let current = self.ca();
        if current.permits_host(&host) {
            return Ok(false);
        }
        let updated = current
            .ensure_domains(&self.cert_dir, &[host])
            .map_err(|error| error.to_string())?;
        if let Some(fresh) = updated {
            let mut guard = self.ca.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Arc::new(fresh);
            return Ok(true);
        }
        Ok(false)
    }

    pub fn is_root_ca_installed(&self) -> bool {
        self.ca().is_user_trusted()
    }

    pub fn install_root_ca(&self) -> Result<String, String> {
        let cert_path = self.cert_dir.join("sulaq-root-ca.pem");
        let _ = std::fs::create_dir_all(&self.cert_dir);
        let ca = self.ca();
        write_atomic(&cert_path, ca.cert_pem().as_bytes())
            .map_err(|error| error.to_string())?;
        LocalCa::install_user_trust(&cert_path).map_err(|error| error.to_string())?;
        Ok(i18n::ca_installed(&self.current_language()).to_owned())
    }

    pub fn remove_root_ca(&self) -> Result<String, String> {
        LocalCa::remove_user_trust().map_err(|error| error.to_string())?;
        Ok(i18n::ca_removed(&self.current_language()).to_owned())
    }
}
