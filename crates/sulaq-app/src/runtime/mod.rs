mod listeners;
mod prefs;
mod sessions;
mod types;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use directories::ProjectDirs;
use sulaq_core::{CatalogLookup, CoreHub, ExtensionHubBridge, PacketScheduler};
use sulaq_extensions::{Catalogue, CookieJar, ExtensionSlots, HostInfo, Launcher, Store, UnverifiedPolicy};
use sulaq_headers::Catalog;
use sulaq_packet::ClientKind;
use sulaq_transport::hosts::HostsFile;
use sulaq_transport::process::is_sulaq_process;
use sulaq_transport::proxy::SystemProxyRegistration;
use sulaq_transport::{LocalCa, ProxyMode};
use tokio::runtime::Runtime;

use crate::ext_icons::IconStore;
use crate::headers_sync;
use crate::i18n;
use crate::settings::{SavedHistoryItem, SavedLayout, SavedSocks, load_settings};
use crate::updates::UpdateWatch;
use crate::views::client_index;

pub use crate::proxy_control::{
    hotel_list_for, is_custom_target_label, parse_cli_connect_args,
};
pub use types::{
    ChangeCounters, ConsoleEntry, Desk, PendingConnect, RuntimePrompt, SessionTab, VerifyState,
    parse_liberica_version, resolve_liberica_download,
};

use listeners::{
    CoreListener, load_cached_catalogue, spawn_core_listener, spawn_extension_listener,
    spawn_launcher_listener, spawn_prefetcher,
};
use types::{CONSOLE_CAP, HISTORY_CAP, Route, assign_slot, initial_tabs};

pub struct AppRuntime {
    tokio: Option<Runtime>,
    tokio_handle: tokio::runtime::Handle,
    pub core: Arc<CoreHub>,
    pub scheduler: Arc<PacketScheduler>,
    pub extensions: Arc<ExtensionSlots>,
    pub launcher: Arc<Launcher>,
    pub store: Arc<Store>,
    pub icons: Arc<IconStore>,
    pub cached_catalogue: Mutex<Option<Catalogue>>,
    pub ext_info_cache: Mutex<HashMap<String, sulaq_extensions::ExtensionInfo>>,
    _bridge: Arc<ExtensionHubBridge>,
    pub catalog: Arc<CatalogLookup>,
    catalog_loading: Arc<AtomicUsize>,
    ca: RwLock<Arc<LocalCa>>,
    pub ca_busy: Arc<AtomicBool>,
    pub pending_connect: Mutex<Option<(usize, PendingConnect)>>,
    pub data_dir: PathBuf,
    pub cert_dir: PathBuf,
    pub api_url: Arc<RwLock<String>>,
    pub use_custom_server: Arc<AtomicBool>,
    pub use_sulek: Arc<AtomicBool>,
    pub proxy_mode: RwLock<ProxyMode>,
    pub language: Arc<RwLock<String>>,
    pub cli_args: Vec<String>,
    dark_theme: AtomicBool,
    dark_theme_saved: RwLock<Option<bool>>,
    last_client: AtomicI32,
    custom_hotel: RwLock<String>,
    always_on_top: AtomicBool,
    always_admin: AtomicBool,
    packet_view: AtomicI32,
    layout: Mutex<SavedLayout>,
    packet_wrap: AtomicBool,
    socks: RwLock<SavedSocks>,
    inject_history: Mutex<Vec<SavedHistoryItem>>,
    pub tabs: Arc<Mutex<Vec<SessionTab>>>,
    routes: Mutex<Vec<Route>>,
    next_route: AtomicU64,
    connecting: Mutex<HashMap<usize, u64>>,
    connect_tokens: AtomicU64,
    connect_gate: Arc<tokio::sync::Mutex<()>>,
    hosts_gate: Mutex<()>,
    prefetch_target: tokio::sync::watch::Sender<(ClientKind, String)>,
    pub console: Arc<Mutex<VecDeque<ConsoleEntry>>>,
    pub verify: Arc<Mutex<VerifyState>>,
    pub changes: Arc<ChangeCounters>,
    traffic_notice: Arc<Mutex<(u64, String)>>,
    runtime_prompt: Arc<Mutex<Option<RuntimePrompt>>>,
    pub updates: Arc<UpdateWatch>,
    last_hotel: RwLock<String>,
    #[cfg(target_os = "macos")]
    browsers: Arc<Mutex<HashMap<u64, crate::browser::Opened>>>,
}

pub fn resolve_data_dir() -> PathBuf {
    isolated_data_dir().unwrap_or_else(|| {
        ProjectDirs::from("dev", "sulaq", "Sulaq")
            .map(|dirs| dirs.data_local_dir().to_path_buf())
            .unwrap_or_else(|| std::env::temp_dir().join("sulaq"))
    })
}

#[cfg(feature = "debug-tools")]
pub(crate) fn isolated_data_dir() -> Option<PathBuf> {
    std::env::var_os("SULAQ_DATA_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(feature = "debug-tools"))]
fn isolated_data_dir() -> Option<PathBuf> {
    None
}


impl AppRuntime {
    pub fn init() -> Result<Arc<Self>, String> {
        let tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;

        let data_dir = resolve_data_dir();
        let cert_dir = data_dir.join("certs");
        let ext_dir = data_dir.join("extensions");
        let cache_dir = data_dir.join("cache");
        let saved = load_settings(&data_dir);
        let mut extra_domains = Vec::new();
        if let Some((custom_host, _)) =
            crate::proxy_control::parse_target_host_port(&saved.custom_hotel, 30001)
            && custom_host.parse::<std::net::IpAddr>().is_err()
        {
            extra_domains.push(custom_host);
        }
        let permitted_domains = LocalCa::default_permitted_domains(&extra_domains);
        let ca = Arc::new(
            LocalCa::load_or_create_constrained(&cert_dir, &permitted_domains)
                .map_err(|error| error.to_string())?,
        );

        let core = Arc::new(CoreHub::default());
        #[cfg(feature = "debug-tools")]
        match sulaq_core::recorder::Recorder::start(data_dir.join("captures"), Default::default()) {
            Ok(recorder) => core.log().set_recorder(Some(Arc::new(recorder))),
            Err(error) => tracing::warn!(%error, "session recorder unavailable"),
        }
        let initial_language = saved
            .chosen_language()
            .map(i18n::normalize)
            .map(str::to_owned)
            .unwrap_or_else(i18n::detect_system_language);
        core.set_developer_mode(true);
        core.set_always_admin(saved.always_admin);
        let starting_tabs = initial_tabs(&saved);
        for mut rule in saved.rules {
            rule.hits = 0;
            core.rules().add(rule);
        }

        let scheduler = Arc::new(PacketScheduler::new());
        let empty = Arc::new(Catalog::empty(ClientKind::Html5, "pending"));
        let catalog = Arc::new(CatalogLookup::new(empty));
        let initial_host_info = HostInfo {
            language: initial_language.clone(),
            ..HostInfo::default()
        };
        let cli_args: Vec<String> = std::env::args().skip(1).collect();
        let cookies = Arc::new(CookieJar::default());
        let extensions = {
            let cookies = Arc::clone(&cookies);
            let flags = cli_args.clone();
            tokio.block_on(async move {
                ExtensionSlots::start(
                    initial_host_info,
                    flags,
                    cookies,
                    UnverifiedPolicy::Accept,
                )
                    .await
                    .map_err(|error| error.to_string())
            })?
        };
        extensions.set_developer_mode(true);
        let bridge = ExtensionHubBridge::attach(&core, Arc::clone(&extensions), Arc::clone(&catalog));
        let tabs = Arc::new(Mutex::new(starting_tabs));
        {
            let policy_tabs = Arc::clone(&tabs);
            core.set_slot_policy(Some(Box::new(move |route, info, occupied| {
                assign_slot(&policy_tabs, route, info, occupied)
            })));
            let home_tabs = Arc::clone(&tabs);
            core.set_home_policy(Some(Box::new(move |from, to| {
                home_tabs.lock().is_ok_and(|tabs| {
                    let route = |slot: usize| tabs.iter().find(|tab| tab.slot == slot).and_then(|tab| tab.route);
                    route(to).is_some() && route(to) == route(from)
                })
            })));
        }

        let console = Arc::new(Mutex::new(VecDeque::with_capacity(CONSOLE_CAP)));
        let verify = Arc::new(Mutex::new(VerifyState::default()));
        let changes = Arc::new(ChangeCounters::default());

        let launcher = Launcher::new(ext_dir, cookies).map_err(|error| error.to_string())?;
        let store = Arc::new(
            Store::new(Arc::clone(&launcher), &cache_dir).map_err(|error| error.to_string())?,
        );
        let icons = Arc::new(IconStore::new(cache_dir.join("icons"), store.asset_url(&[])));
        let preloaded_catalogue = load_cached_catalogue(&cache_dir);

        let language = Arc::new(RwLock::new(initial_language));
        let runtime_prompt = Arc::new(Mutex::new(None));
        spawn_extension_listener(&tokio, &extensions, &console, &changes);
        spawn_launcher_listener(&tokio, &launcher, &console, &changes, &runtime_prompt, &language);

        let api_url = Arc::new(RwLock::new(saved.api_url));
        let use_sulek = Arc::new(AtomicBool::new(saved.use_sulek));
        let use_custom_server = Arc::new(AtomicBool::new(saved.use_custom_server && !saved.use_sulek));
        let catalog_loading = Arc::new(AtomicUsize::new(0));
        let traffic_notice = Arc::new(Mutex::new((0u64, String::new())));
        #[cfg(target_os = "macos")]
        let browsers = Arc::new(Mutex::new(HashMap::new()));
        spawn_core_listener(
            &tokio,
            CoreListener {
                core: &core,
                catalog: &catalog,
                catalog_loading: &catalog_loading,
                bridge: &bridge,
                api_url: &api_url,
                use_custom_server: &use_custom_server,
                use_sulek: &use_sulek,
                console: &console,
                verify: &verify,
                changes: &changes,
                traffic_notice: &traffic_notice,
                #[cfg(target_os = "macos")]
                browsers: &browsers,
                data_dir: data_dir.clone(),
            },
        );

        let connect_gate = Arc::new(tokio::sync::Mutex::new(()));
        {
            let gate = Arc::clone(&connect_gate);
            tokio.spawn(async move {
                let _lock = gate.lock().await;
                let _ = tokio::task::spawn_blocking(|| {
                    let _ = HostsFile::system().release(is_sulaq_process);
                    SystemProxyRegistration::cleanup_stale();
                })
                .await;
            });
        }
        let tokio_handle = tokio.handle().clone();
        let updates = UpdateWatch::start(&tokio_handle, saved.update_check, Arc::clone(&changes));

        let mut initial_history = saved.inject_history;
        initial_history.truncate(HISTORY_CAP);
        headers_sync::prune_cache(&data_dir);
        let prefetch_target = spawn_prefetcher(
            &tokio,
            saved.last_client,
            &console,
            &changes,
            data_dir.clone(),
        );

        Ok(Arc::new(Self {
            tokio: Some(tokio),
            tokio_handle,
            core,
            scheduler,
            extensions,
            launcher,
            store,
            icons,
            cached_catalogue: Mutex::new(preloaded_catalogue),
            ext_info_cache: Mutex::new(HashMap::new()),
            _bridge: bridge,
            catalog,
            catalog_loading,
            ca: RwLock::new(ca),
            ca_busy: Arc::new(AtomicBool::new(false)),
            pending_connect: Mutex::new(None),
            data_dir,
            cert_dir,
            api_url,
            use_custom_server,
            use_sulek,
            proxy_mode: RwLock::new(saved.proxy_mode),
            language,
            cli_args,
            dark_theme: AtomicBool::new(saved.dark_theme.unwrap_or(true)),
            dark_theme_saved: RwLock::new(saved.dark_theme),
            last_client: AtomicI32::new(client_index(saved.last_client)),
            custom_hotel: RwLock::new(saved.custom_hotel),
            always_on_top: AtomicBool::new(saved.always_on_top),
            always_admin: AtomicBool::new(saved.always_admin),
            packet_view: AtomicI32::new(saved.packet_view.clamp(0, 2)),
            layout: Mutex::new(saved.layout),
            packet_wrap: AtomicBool::new(saved.packet_wrap),
            socks: RwLock::new(saved.socks),
            inject_history: Mutex::new(initial_history),
            tabs,
            routes: Mutex::new(Vec::new()),
            next_route: AtomicU64::new(1),
            connecting: Mutex::new(HashMap::new()),
            connect_tokens: AtomicU64::new(1),
            connect_gate,
            hosts_gate: Mutex::new(()),
            prefetch_target,
            console,
            verify,
            changes,
            traffic_notice,
            runtime_prompt,
            updates,
            last_hotel: RwLock::new(saved.last_hotel),
            #[cfg(target_os = "macos")]
            browsers,
        }))
    }

    pub fn request_runtime_prompt(&self, prompt: RuntimePrompt) {
        if let Ok(mut guard) = self.runtime_prompt.lock() {
            *guard = Some(prompt);
        }
        self.changes.bump_status();
    }

    pub fn take_runtime_prompt(&self) -> Option<RuntimePrompt> {
        self.runtime_prompt.lock().ok()?.take()
    }

    pub fn traffic_notice_state(&self) -> (u64, String) {
        self.traffic_notice
            .lock()
            .map(|guard| (guard.0, guard.1.clone()))
            .unwrap_or_default()
    }

    pub(super) fn set_traffic_notice(&self, text: String) {
        if let Ok(mut guard) = self.traffic_notice.lock() {
            guard.0 = guard.0.wrapping_add(1);
            guard.1 = text;
        }
        self.changes.bump_status();
    }

    pub(super) fn clear_traffic_notice(&self) {
        if let Ok(mut guard) = self.traffic_notice.lock()
            && !guard.1.is_empty()
        {
            guard.0 = guard.0.wrapping_add(1);
            guard.1.clear();
            self.changes.bump_status();
        }
    }

    pub fn set_prefetch_target(&self, kind: ClientKind, hotel: &str) {
        let hotel = if is_custom_target_label(hotel) || !hotel.ends_with(".habbo.com") {
            String::new()
        } else {
            hotel.to_owned()
        };
        self.prefetch_target.send_if_modified(|current| {
            let changed = *current != (kind, hotel.clone());
            if changed {
                *current = (kind, hotel);
            }
            changed
        });
    }

    pub fn tokio_handle(&self) -> &tokio::runtime::Handle {
        &self.tokio_handle
    }

    pub fn catalog_loading(&self) -> bool {
        self.catalog_loading.load(Ordering::Acquire) > 0
    }

    pub fn auto_start_extensions(&self) {
        #[cfg(feature = "debug-tools")]
        if std::env::var_os("SULAQ_CAPTURE_SHOTS").is_some()
            || std::env::var_os("SULAQ_BENCH_SEED").is_some()
        {
            return;
        }
        let Ok(installed) = self.launcher.installed() else {
            return;
        };
        let Some(port) = self.extensions.port(0) else {
            return;
        };
        let _guard = self.tokio_handle.enter();
        for item in installed {
            let filename = item.filename();
            if !self.launcher.is_running(filename, port) && self.launcher.missing_runtime(filename).is_none() {
                let _ = self.launcher.start(filename, port);
            }
        }
        self.changes.bump_extensions();
    }

}

impl Drop for AppRuntime {
    fn drop(&mut self) {
        self.flush_pending_settings();
        self.launcher.stop_all();
        self.stop_proxies();
        if let Some(runtime) = self.tokio.take() {
            runtime.shutdown_background();
        }
    }
}

