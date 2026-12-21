use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sulaq_packet::ClientKind;
use tracing::warn;

use crate::launch::Launcher;

pub const STORE_REPOSITORY: &str = "sirjonasxx/G-ExtensionStore";
pub const STORE_BRANCH: &str = "repo/1.5.3";
const COMMAND_FILE: &str = "command.txt";
const WORKDIR: &str = "extension";
const CACHE_FILE: &str = "store-cache.json";
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Author {
    pub name: String,
    pub discord: Option<String>,
    pub hotel: Option<String>,
    pub username: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Framework {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Commands {
    pub default: Vec<String>,
    pub windows: Option<Vec<String>>,
    pub linux: Option<Vec<String>>,
    pub mac: Option<Vec<String>>,
}

impl Commands {
    pub fn for_this_system(&self) -> &[String] {
        let specific = if cfg!(target_os = "macos") {
            self.mac.as_ref()
        } else if cfg!(unix) {
            self.linux.as_ref()
        } else if cfg!(windows) {
            self.windows.as_ref()
        } else {
            None
        };
        specific.unwrap_or(&self.default)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Compatibility {
    pub systems: Vec<String>,
    pub clients: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct Listing {
    pub title: String,
    pub description: String,
    pub authors: Vec<Author>,
    pub version: String,
    pub categories: Vec<String>,
    pub source: String,
    pub readme: Option<String>,
    pub stable: bool,
    pub framework: Framework,
    pub language: String,
    pub commands: Commands,
    pub compatibility: Compatibility,
    pub submission_date: String,
    pub update_date: String,
    pub is_outdated: bool,
    pub rating: i64,
}

impl Listing {
    pub fn folder_name(&self) -> Result<String, StoreError> {
        if !safe_component(&self.title) || !safe_component(&self.version) {
            return Err(StoreError::Invalid(format!("unsafe extension name {:?} {:?}", self.title, self.version)));
        }
        Ok(format!("{}_{}", self.title, self.version))
    }

    pub fn supports(&self, client: ClientKind) -> bool {
        let wanted = match client {
            ClientKind::Html5 => "Flash",
        };
        self.compatibility.clients.iter().any(|name| name.eq_ignore_ascii_case(wanted))
    }

    pub fn runs_here(&self) -> bool {
        let system = if cfg!(windows) {
            "Windows"
        } else if cfg!(target_os = "macos") {
            "Mac"
        } else {
            "Linux"
        };
        self.compatibility.systems.iter().any(|name| name.eq_ignore_ascii_case(system))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Category {
    pub name: String,
    pub description: String,
    pub icon: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FrameworkInfo {
    pub name: String,
    pub description: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct StoreConfig {
    pub categories: Vec<Category>,
    pub frameworks: Vec<FrameworkInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Catalogue {
    pub config: StoreConfig,
    pub listings: Vec<Listing>,
    pub stale: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installation {
    Absent,
    Current,
    Different,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("store request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("store data is invalid: {0}")]
    Invalid(String),
    #[error("{0} is already installed")]
    AlreadyInstalled(String),
    #[error("archive entry {0} escapes the extension folder")]
    UnsafeEntry(String),
    #[error("archive exceeds the size limit")]
    TooLarge,
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub struct Store {
    http: reqwest::Client,
    base: String,
    cache: PathBuf,
    launcher: Arc<Launcher>,
}

impl Store {
    pub fn new(launcher: Arc<Launcher>, cache_dir: &Path) -> Result<Self, StoreError> {
        Self::with_base(
            launcher,
            cache_dir,
            format!("https://raw.githubusercontent.com/{STORE_REPOSITORY}/{STORE_BRANCH}"),
        )
    }

    pub fn with_base(launcher: Arc<Launcher>, cache_dir: &Path, base: String) -> Result<Self, StoreError> {
        std::fs::create_dir_all(cache_dir)?;
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .user_agent("Sulaq")
            .build()?;
        Ok(Self { http, base, cache: cache_dir.join(CACHE_FILE), launcher })
    }

    pub async fn catalogue(&self) -> Result<Catalogue, StoreError> {
        match self.fetch().await {
            Ok(catalogue) => {
                if let Ok(raw) = serde_json::to_vec(&catalogue)
                    && let Err(error) = write_atomic(&self.cache, &raw)
                {
                    warn!(%error, "failed to write extension catalogue cache");
                }
                Ok(catalogue)
            }
            Err(error) => {
                warn!(%error, "store unreachable, using cached catalogue");
                let raw = std::fs::read(&self.cache).map_err(|_| error)?;
                let mut catalogue: Catalogue =
                    serde_json::from_slice(&raw).map_err(|err| StoreError::Invalid(err.to_string()))?;
                catalogue.stale = true;
                Ok(catalogue)
            }
        }
    }

    async fn fetch(&self) -> Result<Catalogue, StoreError> {
        let config = self.get_json::<StoreConfig>("store/config.json").await?;
        let listings = self.get_json::<Vec<Listing>>(".auto-generated/extensions.json").await?;
        Ok(Catalogue { config, listings, stale: false })
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, StoreError> {
        let url = format!("{}/{path}", self.base);
        let body = self.http.get(url).send().await?.error_for_status()?.bytes().await?;
        serde_json::from_slice(&body).map_err(|err| StoreError::Invalid(format!("{path}: {err}")))
    }

    pub fn archive_url(&self, listing: &Listing) -> String {
        format!("{}/store/extensions/{}/extension.zip", self.base, encode_component(&listing.title))
    }

    pub fn asset_url(&self, segments: &[&str]) -> String {
        let path: Vec<String> = segments.iter().map(|segment| encode_component(segment)).collect();
        format!("{}/{}", self.base, path.join("/"))
    }

    pub fn installation(&self, listing: &Listing) -> Installation {
        let installed = self.installed_versions(&listing.title);
        if installed.is_empty() {
            Installation::Absent
        } else if installed.iter().any(|version| version == &listing.version) {
            Installation::Current
        } else {
            Installation::Different
        }
    }

    fn installed_versions(&self, title: &str) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.launcher.root()) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                let (folder_title, version) = name.rsplit_once('_')?;
                (folder_title == title).then(|| version.to_owned())
            })
            .collect()
    }

    pub async fn install(&self, listing: &Listing) -> Result<String, StoreError> {
        let folder_name = listing.folder_name()?;
        if self.launcher.root().join(&folder_name).exists() {
            return Err(StoreError::AlreadyInstalled(folder_name));
        }
        let archive = self.download(&self.archive_url(listing)).await?;
        self.place(listing, folder_name, archive).await
    }

    pub async fn update(&self, listing: &Listing) -> Result<String, StoreError> {
        let folder_name = listing.folder_name()?;
        let archive = self.download(&self.archive_url(listing)).await?;
        for version in self.installed_versions(&listing.title) {
            let name = format!("{}_{version}", listing.title);
            self.launcher.uninstall(&name)?;
        }
        self.place(listing, folder_name, archive).await
    }

    async fn place(&self, listing: &Listing, folder_name: String, archive: Vec<u8>) -> Result<String, StoreError> {
        let folder = self.launcher.root().join(&folder_name);
        let staging = self.launcher.root().join(format!(".{folder_name}.partial"));
        let command = serde_json::to_vec(listing.commands.for_this_system())
            .map_err(|err| StoreError::Invalid(err.to_string()))?;
        let result = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(&staging);
            let outcome = unpack(&archive, &staging.join(WORKDIR)).and_then(|()| {
                std::fs::write(staging.join(COMMAND_FILE), command)?;
                std::fs::rename(&staging, &folder)?;
                Ok(())
            });
            if outcome.is_err() {
                let _ = std::fs::remove_dir_all(&staging);
            }
            outcome
        })
        .await
        .map_err(|err| StoreError::Invalid(err.to_string()))?;
        result.map(|()| folder_name)
    }

    async fn download(&self, url: &str) -> Result<Vec<u8>, StoreError> {
        let mut response = self.http.get(url).send().await?.error_for_status()?;
        if response.content_length().is_some_and(|len| len > MAX_ARCHIVE) {
            return Err(StoreError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            if body.len() as u64 > MAX_ARCHIVE {
                return Err(StoreError::TooLarge);
            }
        }
        Ok(body)
    }
}

fn unpack(archive: &[u8], target: &Path) -> Result<(), StoreError> {
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).map_err(|err| StoreError::Invalid(err.to_string()))?;
    std::fs::create_dir_all(target)?;
    let mut written: u64 = 0;
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index).map_err(|err| StoreError::Invalid(err.to_string()))?;
        let relative = safe_relative(entry.name()).ok_or_else(|| StoreError::UnsafeEntry(entry.name().to_owned()))?;
        let destination = target.join(relative);
        if entry.is_dir() {
            std::fs::create_dir_all(&destination)?;
            continue;
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::create(&destination)?;
        let remaining = MAX_ARCHIVE.saturating_sub(written);
        let copied = io::copy(&mut (&mut entry).take(remaining + 1), &mut file)?;
        written += copied;
        if written > MAX_ARCHIVE {
            return Err(StoreError::TooLarge);
        }
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(mode & 0o777))?;
        }
    }
    Ok(())
}

pub(crate) fn safe_component(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name != "."
        && name != ".."
        && !name.ends_with('.')
        && name.len() <= 128
        && !name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

fn safe_relative(name: &str) -> Option<PathBuf> {
    let normalized = name.replace('\\', "/");
    let mut path = PathBuf::new();
    for component in Path::new(&normalized).components() {
        match component {
            Component::Normal(part) => path.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!path.as_os_str().is_empty()).then_some(path)
}

fn encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("cache");
    let temp = path.with_file_name(format!("{name}.tmp.{}.{seq}", std::process::id()));
    std::fs::write(&temp, data)?;
    if let Err(err) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    Ok(())
}
