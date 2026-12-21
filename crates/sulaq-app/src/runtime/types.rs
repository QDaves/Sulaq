use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use sulaq_packet::{ClientKind, Direction};
use sulaq_transport::{ProxyMode, SessionInfo, SocksConfig};

use crate::proxy_control::{ActiveProxy, RoutePlan, effective_proxy_mode};
use crate::settings::SavedSettings;
use crate::views::client_index;

pub(super) const CONSOLE_CAP: usize = 1500;
pub(super) const CONSOLE_LINE_CAP: usize = 8 * 1024;
pub(super) const HISTORY_CAP: usize = 69;

#[derive(Debug, Clone)]
pub struct PendingConnect {
    pub kind: ClientKind,
    pub target: String,
    pub mode: ProxyMode,
    pub socks: Option<SocksConfig>,
}

impl PendingConnect {
    pub(super) fn same_endpoint(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.target.trim().eq_ignore_ascii_case(other.target.trim())
            && effective_proxy_mode(self.kind, self.mode) == effective_proxy_mode(other.kind, other.mode)
    }

    pub(super) fn same_route(&self, other: &Self) -> bool {
        self.same_endpoint(other) && self.socks == other.socks
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTab {
    pub slot: usize,
    pub client: i32,
    pub hotel: i32,
    pub custom: String,
    pub route: Option<u64>,
    pub error: String,
    pub auto: bool,
    pub waiting_since: Option<Instant>,
    pub desk: Desk,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Desk {
    pub draft: Arc<str>,
    pub direction: i32,
    pub selected: Option<u64>,
}

pub(super) struct Route {
    pub(super) id: u64,
    pub(super) request: PendingConnect,
    pub(super) plan: RoutePlan,
    pub(super) active: ActiveProxy,
}

pub(super) fn initial_tabs(saved: &SavedSettings) -> Vec<SessionTab> {
    vec![SessionTab {
        slot: 0,
        client: client_index(saved.last_client),
        hotel: 0,
        custom: saved.custom_hotel.clone(),
        route: None,
        error: String::new(),
        auto: false,
        waiting_since: None,
        desk: Desk::default(),
    }]
}

pub(super) fn assign_slot(tabs: &Mutex<Vec<SessionTab>>, route: u64, info: &SessionInfo, occupied: &HashSet<usize>) -> Option<usize> {
    let mut tabs = tabs.lock().ok()?;
    if let Some(tab) = tabs.iter().find(|tab| tab.route == Some(route) && !occupied.contains(&tab.slot)) {
        return Some(tab.slot);
    }
    if route == 0 {
        return None;
    }
    let template = tabs.iter().find(|tab| tab.route == Some(route)).cloned();
    let slot = (0..).find(|slot| !occupied.contains(slot) && tabs.iter().all(|tab| tab.slot != *slot))?;
    insert_tab(
        &mut tabs,
        SessionTab {
            slot,
            client: template.as_ref().map_or_else(|| client_index(info.client_kind), |tab| tab.client),
            hotel: template.as_ref().map_or(0, |tab| tab.hotel),
            custom: template.map(|tab| tab.custom).unwrap_or_default(),
            route: Some(route),
            error: String::new(),
            auto: true,
            waiting_since: None,
            desk: Desk::default(),
        },
    );
    Some(slot)
}

pub(super) fn shut_down(mut active: ActiveProxy) {
    if let Some(mut system_proxy) = active.system_proxy.take() {
        system_proxy.unregister();
    }
    for proxy in &active.proxies {
        proxy.stop();
    }
}

pub(super) fn insert_tab(tabs: &mut Vec<SessionTab>, tab: SessionTab) {
    let index = tabs.partition_point(|existing| existing.slot < tab.slot);
    tabs.insert(index, tab);
}

const LIBERICA_URL_PREFIX: &str = "https://bell-sw.com/pages/downloads/#jdk-";

pub fn liberica_fallback_url(version: u32) -> String {
    format!("{LIBERICA_URL_PREFIX}{version}-lts")
}

pub fn parse_liberica_version(url: &str) -> Option<u32> {
    let rest = url.strip_prefix(LIBERICA_URL_PREFIX)?;
    rest.strip_suffix("-lts")?.parse().ok()
}

#[derive(serde::Deserialize)]
struct LibericaRelease {
    #[serde(rename = "downloadUrl")]
    download_url: String,
}

pub async fn resolve_liberica_download(version: u32) -> Option<String> {
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") { "arm" } else { "x86" };
    let pkg = liberica_package_type();
    let endpoint = format!(
        "https://api.bell-sw.com/v1/liberica/releases?version-feature={version}&version-modifier=latest&os={os}&arch={arch}&bitness=64&bundle-type=jdk-full&package-type={pkg}&fields=downloadUrl"
    );
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .build()
        .ok()?;
    let releases: Vec<LibericaRelease> = client
        .get(&endpoint)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    releases
        .into_iter()
        .map(|entry| entry.download_url)
        .find(|url| url.starts_with("https://"))
}

fn liberica_package_type() -> &'static str {
    if cfg!(target_os = "macos") {
        "pkg"
    } else if cfg!(windows) {
        "msi"
    } else {
        let info = std::fs::read_to_string("/etc/os-release")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if info.contains("debian") || info.contains("ubuntu") || info.contains("mint") {
            "deb"
        } else if info.contains("fedora") || info.contains("rhel") || info.contains("centos") || info.contains("suse") {
            "rpm"
        } else {
            "tar.gz"
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimePrompt {
    pub title: String,
    pub detail: String,
    pub action: String,
    pub url: String,
}

impl RuntimePrompt {
    pub fn for_missing(missing: sulaq_extensions::MissingRuntime, lang: &str) -> Self {
        let de = lang == "de";
        match missing {
            sulaq_extensions::MissingRuntime::JavaFx { version } => Self {
                title: if de { "JavaFX ist nicht installiert" } else { "JavaFX is not installed" }.to_owned(),
                detail: if de {
                    format!(
                        "Diese Extension benötigt Java {version} mit JavaFX. Klicke auf Herunterladen, um BellSoft Liberica Full JDK {version} direkt zu laden."
                    )
                } else {
                    format!(
                        "This extension requires Java {version} with JavaFX. Click Download to get BellSoft Liberica Full JDK {version} directly."
                    )
                },
                action: if de { "Herunterladen" } else { "Download" }.to_owned(),
                url: liberica_fallback_url(version),
            },
            sulaq_extensions::MissingRuntime::Java { version } => Self {
                title: if de {
                    format!("Java {version} erforderlich")
                } else {
                    format!("Java {version} required")
                },
                detail: if de {
                    format!(
                        "Diese Extension benötigt Java {version}. Klicke auf Herunterladen, um BellSoft Liberica Full JDK {version} (inkl. JavaFX) direkt zu laden."
                    )
                } else {
                    format!(
                        "This extension requires Java {version}. Click Download to get BellSoft Liberica Full JDK {version} (includes JavaFX)."
                    )
                },
                action: if de { "Herunterladen" } else { "Download" }.to_owned(),
                url: liberica_fallback_url(version),
            },
            sulaq_extensions::MissingRuntime::Python => Self {
                title: if de { "Python ist nicht installiert" } else { "Python is not installed" }.to_owned(),
                detail: if de {
                    "Diese Extension benötigt Python. Lade Python von python.org herunter und installiere es."
                } else {
                    "This extension requires Python. Download and install Python from python.org."
                }
                .to_owned(),
                action: if de { "Herunterladen" } else { "Download" }.to_owned(),
                url: "https://www.python.org/downloads/".to_owned(),
            },
            sulaq_extensions::MissingRuntime::Node => Self {
                title: if de { "Node.js ist nicht installiert" } else { "Node.js is not installed" }.to_owned(),
                detail: if de {
                    "Diese Extension benötigt Node.js. Lade Node.js von nodejs.org herunter und installiere es."
                } else {
                    "This extension requires Node.js. Download and install Node.js from nodejs.org."
                }
                .to_owned(),
                action: if de { "Herunterladen" } else { "Download" }.to_owned(),
                url: "https://nodejs.org/en/download".to_owned(),
            },
        }
    }

    #[cfg(target_os = "macos")]
    pub fn for_browser(lang: &str) -> Self {
        let de = lang == "de";
        Self {
            title: if de { "Browser erforderlich" } else { "Browser required" }.to_owned(),
            detail: if de {
                "Auf dieser macOS-Version wird ein Chromium-Browser (z. B. Google Chrome oder Brave) benötigt."
            } else {
                "This macOS version requires a Chromium browser (such as Google Chrome or Brave)."
            }
            .to_owned(),
            action: if de { "Herunterladen" } else { "Download" }.to_owned(),
            url: "https://www.google.com/chrome/".to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConsoleEntry {
    pub source: String,
    pub text: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct RevokedEntry {
    pub direction: Direction,
    pub header_id: u16,
    pub name: String,
    pub structure: String,
}

#[derive(Default)]
pub struct VerifyState {
    pub confirmed: usize,
    pub revoked: Vec<RevokedEntry>,
}

#[derive(Default)]
pub struct ChangeCounters {
    status: AtomicU64,
    extensions: AtomicU64,
    icons: AtomicU64,
    logs: AtomicU64,
    rules: AtomicU64,
    rules_dirty: AtomicBool,
    schedules: AtomicU64,
}

impl ChangeCounters {
    pub fn bump_status(&self) {
        self.status.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bump_extensions(&self) {
        self.extensions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bump_icons(&self) {
        self.icons.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bump_logs(&self) {
        self.logs.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bump_rules(&self) {
        self.rules.fetch_add(1, Ordering::Relaxed);
    }

    pub fn mark_rules_dirty(&self) {
        self.rules_dirty.store(true, Ordering::Release);
        self.bump_rules();
    }

    pub fn take_rules_dirty(&self) -> bool {
        self.rules_dirty.swap(false, Ordering::AcqRel)
    }

    pub fn bump_schedules(&self) {
        self.schedules.fetch_add(1, Ordering::Relaxed);
    }

    pub fn status(&self) -> u64 {
        self.status.load(Ordering::Relaxed)
    }

    pub fn extensions(&self) -> u64 {
        self.extensions.load(Ordering::Relaxed)
    }

    pub fn icons(&self) -> u64 {
        self.icons.load(Ordering::Relaxed)
    }

    pub fn logs(&self) -> u64 {
        self.logs.load(Ordering::Relaxed)
    }

    pub fn rules(&self) -> u64 {
        self.rules.load(Ordering::Relaxed)
    }

    pub fn schedules(&self) -> u64 {
        self.schedules.load(Ordering::Relaxed)
    }
}

