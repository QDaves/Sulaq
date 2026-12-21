use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sulaq_core::{CatalogLookup, CoreEvent, CoreHub, ExtensionHubBridge};
use sulaq_extensions::{Catalogue, ExtensionSlots, HubEvent, LaunchEvent, Launcher, Stream};
use sulaq_headers::{Catalog, Origin, Prefetch, Resolved};
use sulaq_packet::{ClientKind, Direction};
use sulaq_transport::{CloseReason, SessionInfo};
use tokio::runtime::Runtime;
use tokio::sync::broadcast::error::RecvError;

use crate::headers_sync;

use super::types::{CONSOLE_CAP, CONSOLE_LINE_CAP, ChangeCounters, ConsoleEntry, RevokedEntry, RuntimePrompt, VerifyState};

pub(super) fn load_cached_catalogue(cache_dir: &std::path::Path) -> Option<Catalogue> {
    let raw = std::fs::read(cache_dir.join("store-cache.json")).ok()?;
    let mut catalogue: Catalogue = serde_json::from_slice(&raw).ok()?;
    catalogue.stale = true;
    Some(catalogue)
}

pub(super) fn push_console(
    console: &Mutex<VecDeque<ConsoleEntry>>,
    changes: &ChangeCounters,
    source: String,
    text: String,
) {
    push_console_on(console, changes, source, None, text);
}

fn push_console_on(
    console: &Mutex<VecDeque<ConsoleEntry>>,
    changes: &ChangeCounters,
    source: String,
    port: Option<u16>,
    mut text: String,
) {
    if text.len() > CONSOLE_LINE_CAP {
        let mut end = CONSOLE_LINE_CAP;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    if let Ok(mut guard) = console.lock() {
        if guard.len() >= CONSOLE_CAP {
            guard.pop_front();
        }
        guard.push_back(ConsoleEntry { source, text, port });
    }
    changes.bump_logs();
}

fn close_colour(reason: &CloseReason) -> &'static str {
    match reason {
        CloseReason::Shutdown => "[gray]",
        _ => "[red]",
    }
}


pub(super) fn spawn_extension_listener(
    tokio: &Runtime,
    extensions: &Arc<ExtensionSlots>,
    console: &Arc<Mutex<VecDeque<ConsoleEntry>>>,
    changes: &Arc<ChangeCounters>,
) {
    let console_ext = Arc::clone(console);
    let changes_ext = Arc::clone(changes);
    let ext_names = Arc::clone(extensions);
    let mut ext_rx = extensions.subscribe();
    tokio.spawn(async move {
        loop {
            let event = match ext_rx.recv().await {
                Ok(event) => event,
                Err(RecvError::Lagged(_)) => {
                    changes_ext.bump_extensions();
                    changes_ext.bump_logs();
                    continue;
                }
                Err(RecvError::Closed) => break,
            };
            let origin = |id| {
                ext_names
                    .extensions()
                    .into_iter()
                    .find(|(_, ext_id, _)| *ext_id == id)
                    .map(|(slot, _, info)| (ext_names.port(slot), info.file.unwrap_or(info.title)))
                    .unwrap_or_else(|| (None, format!("ext-{id}")))
            };
            match event {
                HubEvent::Console { id, text } => {
                    let (port, source) = origin(id);
                    push_console_on(&console_ext, &changes_ext, source, port, text);
                }
                HubEvent::Joined { .. } | HubEvent::Left { .. } => {
                    changes_ext.bump_extensions();
                }
                HubEvent::Refused {
                    id,
                    direction,
                    header,
                } => {
                    let (port, source) = origin(id);
                    push_console_on(&console_ext, &changes_ext, source, port, format!("[yellow]refused {direction:?} #{header}"));
                }
            }
        }
    });
}

fn is_java_reflection_noise(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("WARNING: An illegal reflective access operation has occurred")
        || trimmed.starts_with("WARNING: Illegal reflective access by ")
        || trimmed.starts_with("WARNING: Please consider reporting this to the maintainers of ")
        || trimmed.starts_with("WARNING: Use --illegal-access=warn to enable warnings of further illegal reflective access operations")
        || trimmed.starts_with("WARNING: All illegal access operations will be denied in a future release")
}

pub(super) fn spawn_launcher_listener(
    tokio: &Runtime,
    launcher: &Arc<Launcher>,
    console: &Arc<Mutex<VecDeque<ConsoleEntry>>>,
    changes: &Arc<ChangeCounters>,
    runtime_prompt: &Arc<Mutex<Option<RuntimePrompt>>>,
    language: &Arc<RwLock<String>>,
) {
    let console_launch = Arc::clone(console);
    let changes_launch = Arc::clone(changes);
    let prompt_launch = Arc::clone(runtime_prompt);
    let lang_launch = Arc::clone(language);
    let launcher_ref = Arc::clone(launcher);
    let mut launch_rx = launcher.subscribe();
    tokio.spawn(async move {
        let mut javafx_missing: HashSet<(String, u16)> = HashSet::new();
        let mut java_too_old: std::collections::HashMap<(String, u16), u32> = std::collections::HashMap::new();
        loop {
            let event = match launch_rx.recv().await {
                Ok(event) => event,
                Err(RecvError::Lagged(_)) => {
                    changes_launch.bump_extensions();
                    changes_launch.bump_logs();
                    continue;
                }
                Err(RecvError::Closed) => break,
            };
            match event {
                LaunchEvent::Output {
                    filename,
                    port,
                    stream,
                    line,
                } => {
                    if stream == Stream::Stderr && is_java_reflection_noise(&line) {
                        continue;
                    }
                    if line.contains("javafx/")
                        && (line.contains("NoClassDefFoundError") || line.contains("ClassNotFoundException"))
                    {
                        javafx_missing.insert((filename.clone(), port));
                    }
                    if let Some(version) = parse_unsupported_class_version(&line) {
                        java_too_old.insert((filename.clone(), port), version);
                    } else if line.contains("Unable to locate a Java Runtime") {
                        let version = launcher_ref.recommended_java_version(&filename);
                        java_too_old.insert((filename.clone(), port), version);
                    }
                    let prefix = if stream == Stream::Stderr { "[red]" } else { "" };
                    push_console_on(
                        &console_launch,
                        &changes_launch,
                        filename,
                        Some(port),
                        format!("{prefix}{line}"),
                    );
                }
                LaunchEvent::Exited { filename, port, code } => {
                    let key = (filename.clone(), port);
                    if let Some(version) = java_too_old.remove(&key) {
                        let lang = lang_launch.read().map(|guard| guard.clone()).unwrap_or_else(|_| "en".to_owned());
                        if let Ok(mut slot) = prompt_launch.lock() {
                            *slot = Some(RuntimePrompt::for_missing(
                                sulaq_extensions::MissingRuntime::Java { version },
                                &lang,
                            ));
                        }
                        changes_launch.bump_status();
                    } else if javafx_missing.remove(&key) {
                        let version = launcher_ref.recommended_java_version(&filename);
                        push_console_on(
                            &console_launch,
                            &changes_launch,
                            filename.clone(),
                            Some(port),
                            format!("[yellow]JavaFX runtime missing — install Liberica Full JDK {version}"),
                        );
                        let lang = lang_launch.read().map(|guard| guard.clone()).unwrap_or_else(|_| "en".to_owned());
                        if let Ok(mut slot) = prompt_launch.lock() {
                            *slot = Some(RuntimePrompt::for_missing(
                                sulaq_extensions::MissingRuntime::JavaFx { version },
                                &lang,
                            ));
                        }
                        changes_launch.bump_status();
                    }
                    let detail = code
                        .map(|exit_code| format!("exited ({exit_code})"))
                        .unwrap_or_else(|| "stopped".to_owned());
                    push_console_on(
                        &console_launch,
                        &changes_launch,
                        filename,
                        Some(port),
                        format!("[gray]{detail}"),
                    );
                    changes_launch.bump_extensions();
                }
                LaunchEvent::Started { filename, port } => {
                    let key = (filename, port);
                    javafx_missing.remove(&key);
                    java_too_old.remove(&key);
                    changes_launch.bump_extensions();
                }
            }
        }
    });
}

fn parse_unsupported_class_version(line: &str) -> Option<u32> {
    let (_, after) = line.split_once("class file version ")?;
    let major_str = after.split(['.', ' ', ')']).next()?;
    let class_major: u32 = major_str.parse().ok()?;
    Some(sulaq_extensions::lts_for_class_version(class_major))
}

pub(super) fn reconcile_rules_with_catalog(core: &CoreHub, catalog: &Catalog, version: &str) -> bool {
    if catalog.entries().is_empty() {
        return false;
    }
    core.rules().reconcile_catalog(version, |dir, name| match dir {
        Some(side) => catalog.by_label(side, name).map(|entry| entry.id),
        None => catalog
            .by_label(Direction::ToServer, name)
            .or_else(|| catalog.by_label(Direction::ToClient, name))
            .map(|entry| entry.id),
    })
}

fn origin_label(origin: Origin) -> &'static str {
    match origin {
        Origin::Cache => "cache",
        Origin::Embedded => "embedded",
        Origin::Server => "server",
        Origin::Local => "extracted",
    }
}

const PREFETCH_INTERVAL: Duration = Duration::from_secs(15 * 60);
const PREFETCH_SETTLE: Duration = Duration::from_secs(2);

pub(super) fn spawn_prefetcher(
    tokio: &Runtime,
    initial: ClientKind,
    console: &Arc<Mutex<VecDeque<ConsoleEntry>>>,
    changes: &Arc<ChangeCounters>,
    data_dir: PathBuf,
) -> tokio::sync::watch::Sender<(ClientKind, String)> {
    let (sender, mut target) = tokio::sync::watch::channel((initial, String::new()));
    let console = Arc::clone(console);
    let changes = Arc::clone(changes);
    tokio.spawn(async move {
        let mut last_error: Option<String> = None;
        loop {
            let (kind, hotel) = target.borrow_and_update().clone();
            if let Some(outcome) = headers_sync::prefetch(&data_dir, kind, &hotel).await {
                let line = match outcome {
                    Ok(Prefetch::Fetched { version, took }) => {
                        last_error = None;
                        Some(format!("[green]prefetched {version} in {} ms, ready before connect", took.as_millis()))
                    }
                    Ok(Prefetch::Known { .. }) => {
                        last_error = None;
                        None
                    }
                    Err(error) if last_error.as_deref() != Some(error.as_str()) => {
                        last_error = Some(error.clone());
                        Some(format!("[gray]build prefetch skipped: {error}"))
                    }
                    Err(_) => None,
                };
                if let Some(line) = line {
                    push_console(&console, &changes, "headers".to_owned(), line);
                }
            }
            tokio::select! {
                () = tokio::time::sleep(PREFETCH_INTERVAL) => {}
                changed = target.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    tokio::time::sleep(PREFETCH_SETTLE).await;
                }
            }
        }
    });
    sender
}

struct CatalogLoadingGuard {
    active: Arc<AtomicUsize>,
    changes: Arc<ChangeCounters>,
}

impl CatalogLoadingGuard {
    fn enter(active: Arc<AtomicUsize>, changes: Arc<ChangeCounters>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        changes.bump_status();
        Self { active, changes }
    }
}

impl Drop for CatalogLoadingGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        self.changes.bump_status();
    }
}

pub(super) struct CoreListener<'a> {
    pub(super) core: &'a Arc<CoreHub>,
    pub(super) catalog: &'a Arc<CatalogLookup>,
    pub(super) catalog_loading: &'a Arc<AtomicUsize>,
    pub(super) bridge: &'a Arc<ExtensionHubBridge>,
    pub(super) api_url: &'a Arc<RwLock<String>>,
    pub(super) use_custom_server: &'a Arc<AtomicBool>,
    pub(super) use_sulek: &'a Arc<AtomicBool>,
    pub(super) console: &'a Arc<Mutex<VecDeque<ConsoleEntry>>>,
    pub(super) verify: &'a Arc<Mutex<VerifyState>>,
    pub(super) changes: &'a Arc<ChangeCounters>,
    pub(super) traffic_notice: &'a Arc<Mutex<(u64, String)>>,
    #[cfg(target_os = "macos")]
    pub(super) browsers: &'a Arc<Mutex<HashMap<u64, crate::browser::Opened>>>,
    pub(super) data_dir: PathBuf,
}

pub(super) fn spawn_core_listener(tokio: &Runtime, deps: CoreListener<'_>) {
    let CoreListener {
        core,
        catalog,
        catalog_loading,
        bridge,
        api_url,
        use_custom_server,
        use_sulek,
        console,
        verify,
        changes,
        traffic_notice,
        #[cfg(target_os = "macos")]
        browsers,
        data_dir,
    } = deps;
    let report_target: Arc<Mutex<Option<headers_sync::ReportTarget>>> = Arc::new(Mutex::new(None));
    let live_sessions: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
    let reporter_id = Arc::new(headers_sync::load_or_create_reporter(&data_dir));
    let primed: Arc<Mutex<HashMap<u64, (Resolved, Duration)>>> = Arc::new(Mutex::new(HashMap::new()));
    {
        let primed = Arc::clone(&primed);
        let data_dir = data_dir.clone();
        let api_url = Arc::clone(api_url);
        let use_custom = Arc::clone(use_custom_server);
        let use_sulek = Arc::clone(use_sulek);
        catalog.set_primer(Some(Box::new(move |info: &SessionInfo| {
            let started = Instant::now();
            let sulek = use_sulek.load(Ordering::Relaxed);
            let api = if !sulek && use_custom.load(Ordering::Relaxed) {
                api_url.read().map(|guard| guard.clone()).unwrap_or_default()
            } else {
                String::new()
            };
            let found = headers_sync::resolve_now(&data_dir, &api, sulek, info.client_kind, &info.hotel_version)?;
            let ready = Arc::clone(&found.catalog);
            if let Ok(mut slots) = primed.lock() {
                slots.insert(info.id, (found, started.elapsed()));
            }
            Some(ready)
        })));
    }

    let verify_bg = Arc::clone(verify);
    let console_bg = Arc::clone(console);
    let changes_bg = Arc::clone(changes);
    let notice_bg = Arc::clone(traffic_notice);
    #[cfg(target_os = "macos")]
    let browsers_bg = Arc::clone(browsers);
    let catalog_bg = Arc::clone(catalog);
    let loading_bg = Arc::clone(catalog_loading);
    let bridge_bg = Arc::clone(bridge);
    let api_url_bg = Arc::clone(api_url);
    let use_custom_bg = Arc::clone(use_custom_server);
    let use_sulek_bg = Arc::clone(use_sulek);
    let log_bg = Arc::clone(core.log());
    let core_bg = Arc::downgrade(core);
    let mut core_rx = core.subscribe();
    let (ended_tx, ended_rx) = tokio::sync::watch::channel(0u64);

    tokio.spawn(async move {
        loop {
            let event = match core_rx.recv().await {
                Ok(event) => event,
                Err(RecvError::Lagged(_)) => {
                    if let Some(core) = core_bg.upgrade() {
                        let open: HashSet<u64> = core.active_sessions().into_iter().map(|session| session.id).collect();
                        if let Ok(mut set) = live_sessions.lock() {
                            set.retain(|id| open.contains(id));
                        }
                        if let Ok(mut slots) = primed.lock() {
                            slots.retain(|id, _| open.contains(id));
                        }
                    }
                    ended_tx.send_modify(|count| *count = count.wrapping_add(1));
                    changes_bg.bump_status();
                    changes_bg.bump_extensions();
                    continue;
                }
                Err(RecvError::Closed) => break,
            };
            match event {
                CoreEvent::SessionClosed { session_id, reason } => {
                    if let Ok(mut set) = live_sessions.lock() {
                        set.remove(&session_id);
                    }
                    ended_tx.send_modify(|count| *count = count.wrapping_add(1));
                    crate::logfile::write("proxy", &format!("session {session_id} ended: {reason}"));
                    push_console(
                        &console_bg,
                        &changes_bg,
                        "proxy".to_owned(),
                        format!(
                            "{}connection ended (session {session_id}): {reason}",
                            close_colour(&reason)
                        ),
                    );
                    changes_bg.bump_status();
                }
                CoreEvent::ConnectFailed { host, reason, .. } => {
                    let detail = format!("{host}: {reason}");
                    crate::logfile::write("proxy", &format!("connect failed ({detail})"));
                    push_console(
                        &console_bg,
                        &changes_bg,
                        "proxy".to_owned(),
                        format!("[red]connection failed ({host}): {reason}"),
                    );
                    if let Ok(mut guard) = notice_bg.lock() {
                        guard.0 = guard.0.wrapping_add(1);
                        guard.1 = detail;
                    }
                    changes_bg.bump_status();
                }
                CoreEvent::SessionOpened { session: info, slot, .. } => {
                    let sid = info.id;
                    crate::logfile::write(
                        "proxy",
                        &format!("session {sid} opened host={} build={}", info.host, info.hotel_version),
                    );
                    if let Ok(mut guard) = notice_bg.lock()
                        && !guard.1.is_empty()
                    {
                        guard.0 = guard.0.wrapping_add(1);
                        guard.1.clear();
                    }
                    if let Ok(mut set) = live_sessions.lock() {
                        set.insert(sid);
                    }
                    if let Ok(mut state) = verify_bg.lock() {
                        state.confirmed = 0;
                        state.revoked.clear();
                    }
                    if let Ok(mut slot) = report_target.lock() {
                        *slot = None;
                    }
                    changes_bg.bump_status();
                    let data_dir_task = data_dir.clone();
                    let sulek = use_sulek_bg.load(Ordering::Relaxed);
                    let api = if !sulek && use_custom_bg.load(Ordering::Relaxed) {
                        api_url_bg
                            .read()
                            .map(|guard| guard.clone())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let catalog_swap = Arc::clone(&catalog_bg);
                    let core_reconcile = core_bg.clone();
                    let loading_res = Arc::clone(&loading_bg);
                    let log_res = Arc::clone(&log_bg);
                    let bridge_notify = Arc::clone(&bridge_bg);
                    let target_slot = Arc::clone(&report_target);
                    let sessions_check = Arc::clone(&live_sessions);
                    let console_res = Arc::clone(&console_bg);
                    let verify_res = Arc::clone(&verify_bg);
                    let changes_res = Arc::clone(&changes_bg);
                    let api_reval = Arc::clone(&api_url_bg);
                    let custom_reval = Arc::clone(&use_custom_bg);
                    let sulek_reval = Arc::clone(&use_sulek_bg);
                    let mut ended = ended_rx.clone();
                    let primed_now = primed.lock().ok().and_then(|mut slots| slots.remove(&sid));
                    let loading_guard = primed_now
                        .is_none()
                        .then(|| CatalogLoadingGuard::enter(Arc::clone(&loading_res), Arc::clone(&changes_res)));
                    tokio::spawn(async move {
                        let loading_guard = loading_guard;
                        if let Err(error) = bridge_notify.slots().ensure(slot).await {
                            push_console(
                                &console_res,
                                &changes_res,
                                "extensions".to_owned(),
                                format!("[red]no extension port for session {}: {error}", slot + 1),
                            );
                        }
                        changes_res.bump_extensions();
                        let was_primed = primed_now.is_some();
                        let started = Instant::now();
                        let resolved_outcome = match primed_now {
                            Some((found, took)) => Ok((found, took)),
                            None => {
                                push_console(
                                    &console_res,
                                    &changes_res,
                                    "headers".to_owned(),
                                    format!(
                                        "[yellow]no local catalog for {}, extracting now; extensions start once it is ready",
                                        info.hotel_version
                                    ),
                                );
                                headers_sync::resolve_for_session(
                                    &data_dir_task,
                                    &api,
                                    sulek,
                                    info.client_kind,
                                    &info.hotel_version,
                                    &info.host,
                                )
                                .await
                                .map(|found| (found, started.elapsed()))
                            }
                        };
                        let still_open = sessions_check.lock().is_ok_and(|set| set.contains(&sid));
                        if !still_open {
                            if let Ok((resolved, _)) = resolved_outcome {
                                catalog_swap.install_for(&info.hotel_version, Arc::clone(&resolved.catalog));
                                let relabelled = log_res.backfill_session_meta(sid, |dir, id| {
                                    resolved.catalog.describe(dir, id)
                                });
                                changes_res.bump_status();
                                push_console(
                                    &console_res,
                                    &changes_res,
                                    "headers".to_owned(),
                                    format!(
                                        "[gray]loaded {} after session end ({relabelled} rows relabelled)",
                                        info.hotel_version
                                    ),
                                );
                            }
                            drop(loading_guard);
                            return;
                        }
                        match resolved_outcome {
                            Ok((resolved, took)) => {
                                let count = resolved.catalog.entries().len();
                                let trust = resolved.catalog.trust();
                                let origin = resolved.origin;
                                if !was_primed {
                                    catalog_swap.install_for(&info.hotel_version, Arc::clone(&resolved.catalog));
                                    log_res.backfill_session_meta(sid, |dir, id| {
                                        resolved.catalog.describe(dir, id)
                                    });
                                }
                                if let Some(core_live) = core_reconcile.upgrade()
                                    && reconcile_rules_with_catalog(&core_live, &resolved.catalog, &info.hotel_version)
                                {
                                    changes_res.mark_rules_dirty();
                                }
                                drop(loading_guard);
                                bridge_notify.publish_connection_started(&info);
                                let provisional = resolved.is_provisional();
                                if let Ok(mut slot) = target_slot.lock() {
                                    *slot = Some(headers_sync::ReportTarget::of(&resolved));
                                }
                                changes_res.bump_status();
                                push_console(
                                    &console_res,
                                    &changes_res,
                                    "headers".to_owned(),
                                    format!(
                                        "[green]headers ready in {} ms ({})",
                                        took.as_millis(),
                                        origin_label(origin)
                                    ),
                                );
                                push_console(
                                    &console_res,
                                    &changes_res,
                                    "headers".to_owned(),
                                    format!(
                                        "[green]loaded {} ({count} entries, {trust:?} via {origin:?})",
                                        info.hotel_version
                                    ),
                                );
                                if provisional {
                                    let mut wait = Duration::from_secs(30);
                                    loop {
                                        let expired = tokio::time::sleep(wait);
                                        tokio::pin!(expired);
                                        let alive = loop {
                                            if !sessions_check.lock().is_ok_and(|set| set.contains(&sid)) {
                                                break false;
                                            }
                                            tokio::select! {
                                                () = &mut expired => break true,
                                                changed = ended.changed() => {
                                                    if changed.is_err() {
                                                        break false;
                                                    }
                                                }
                                            }
                                        };
                                        if !alive {
                                            break;
                                        }
                                        if sulek_reval.load(Ordering::Relaxed) || !custom_reval.load(Ordering::Relaxed) {
                                            wait = (wait * 2).min(Duration::from_secs(300));
                                            continue;
                                        }
                                        let api_now = api_reval
                                            .read()
                                            .map(|guard| guard.clone())
                                            .unwrap_or_default();
                                        if let Some(promoted) = headers_sync::revalidate_provisional(
                                            &data_dir_task,
                                            &api_now,
                                            &resolved,
                                        )
                                        .await
                                        {
                                            catalog_swap.install_for(&info.hotel_version, Arc::clone(&promoted.catalog));
                                            if let Some(core_live) = core_reconcile.upgrade()
                                                && reconcile_rules_with_catalog(&core_live, &promoted.catalog, &info.hotel_version)
                                            {
                                                changes_res.mark_rules_dirty();
                                            }
                                            log_res.backfill_session_meta(sid, |dir, id| {
                                                promoted.catalog.describe(dir, id)
                                            });
                                            if let Ok(mut state) = verify_res.lock() {
                                                state.confirmed = 0;
                                                state.revoked.clear();
                                            }
                                            if let Ok(mut slot) = target_slot.lock() {
                                                *slot = Some(headers_sync::ReportTarget::of(&promoted));
                                            }
                                            changes_res.bump_status();
                                            push_console(
                                                &console_res,
                                                &changes_res,
                                                "headers".to_owned(),
                                                "[green]catalog promoted to Verified".to_owned(),
                                            );
                                            break;
                                        }
                                        wait = (wait * 2).min(Duration::from_secs(300));
                                    }
                                }
                            }
                            Err(error) => {
                                drop(loading_guard);
                                bridge_notify.publish_connection_started(&info);
                                changes_res.bump_status();
                                push_console(
                                    &console_res,
                                    &changes_res,
                                    "headers".to_owned(),
                                    format!("[yellow]catalog resolution skipped: {error}"),
                                );
                            }
                        }
                    });
                }
                CoreEvent::HeaderConfirmed {
                    direction,
                    header_id,
                    name,
                } => {
                    if let Ok(mut state) = verify_bg.lock() {
                        state.confirmed += 1;
                    }
                    changes_bg.bump_status();
                    let current = report_target.lock().ok().and_then(|guard| guard.clone());
                    if let Some(target) = current
                        && !use_sulek_bg.load(Ordering::Relaxed)
                        && use_custom_bg.load(Ordering::Relaxed)
                    {
                        let api = api_url_bg
                            .read()
                            .map(|guard| guard.clone())
                            .unwrap_or_default();
                        let reporter = Arc::clone(&reporter_id);
                        tokio::spawn(async move {
                            headers_sync::send_finding(
                                &api,
                                &reporter,
                                &target,
                                headers_sync::FindingReport {
                                    direction,
                                    id: header_id,
                                    name: &name,
                                    revoked: false,
                                    structure: None,
                                },
                            )
                            .await;
                        });
                    }
                }
                CoreEvent::HeaderRevoked {
                    direction,
                    header_id,
                    name,
                    structure,
                } => {
                    if let Ok(mut state) = verify_bg.lock() {
                        state.revoked.push(RevokedEntry {
                            direction,
                            header_id,
                            name: name.clone(),
                            structure: structure.clone(),
                        });
                    }
                    changes_bg.bump_status();
                    push_console(
                        &console_bg,
                        &changes_bg,
                        "verifier".to_owned(),
                        format!(
                            "[yellow]revoked {direction:?} #{header_id} ({name}) — mismatch against {structure}"
                        ),
                    );
                    let current = report_target.lock().ok().and_then(|guard| guard.clone());
                    if let Some(target) = current
                        && !use_sulek_bg.load(Ordering::Relaxed)
                        && use_custom_bg.load(Ordering::Relaxed)
                    {
                        let api = api_url_bg
                            .read()
                            .map(|guard| guard.clone())
                            .unwrap_or_default();
                        let reporter = Arc::clone(&reporter_id);
                        tokio::spawn(async move {
                            headers_sync::send_finding(
                                &api,
                                &reporter,
                                &target,
                                headers_sync::FindingReport {
                                    direction,
                                    id: header_id,
                                    name: &name,
                                    revoked: true,
                                    structure: Some(&structure),
                                },
                            )
                            .await;
                        });
                    }
                }
                CoreEvent::SessionMoved { session_id, slot } => {
                    push_console(
                        &console_bg,
                        &changes_bg,
                        "proxy".to_owned(),
                        format!("[gray]session {session_id} continues as session {}", slot + 1),
                    );
                    changes_bg.bump_status();
                    changes_bg.bump_extensions();
                }
                CoreEvent::AccountKnown { session_id, account } => {
                    #[cfg(target_os = "macos")]
                    if let Some(core) = core_bg.upgrade()
                        && let Some(slot) = core.session_slot(session_id)
                        && let Ok(mut guard) = browsers_bg.lock()
                    {
                        for opened in guard.values_mut() {
                            opened.label_tab(slot + 1, &account);
                        }
                    }
                    push_console(
                        &console_bg,
                        &changes_bg,
                        "proxy".to_owned(),
                        format!("[gray]session {session_id}: signed in as {account}"),
                    );
                    changes_bg.bump_status();
                }
            }
        }
    });
}
