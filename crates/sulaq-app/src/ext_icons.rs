use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use sulaq_core::write_atomic;
use tokio::sync::Semaphore;

const MAX_ICON_BYTES: usize = 512 * 1024;
const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DECODED_IMAGES: usize = 512;
const MAX_CONCURRENT_FETCHES: usize = 6;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const KNOWN_EXTS: [&str; 4] = ["png", "jpg", "webp", "gif"];

#[derive(Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

thread_local! {
    static DECODED: RefCell<HashMap<CacheKey, Option<slint::Image>>> = RefCell::new(HashMap::new());
}

#[derive(Default)]
struct FetchState {
    in_flight: HashSet<String>,
    failed: HashSet<String>,
}

pub struct IconStore {
    dir: PathBuf,
    allowed_prefix: String,
    http: reqwest::Client,
    limiter: Arc<Semaphore>,
    state: Arc<Mutex<FetchState>>,
}

impl IconStore {
    pub fn new(dir: PathBuf, allowed_prefix: String) -> Self {
        let _ = fs::create_dir_all(&dir);
        let http = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("Sulaq")
            .build()
            .unwrap_or_default();
        Self {
            dir,
            allowed_prefix,
            http,
            limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
            state: Arc::new(Mutex::new(FetchState::default())),
        }
    }

    pub fn local_image(&self, path: &Path) -> Option<slint::Image> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_ICON_BYTES as u64 {
            return None;
        }
        decode_cached(path, meta.len(), meta.modified().unwrap_or(SystemTime::UNIX_EPOCH))
    }

    pub fn cached_for_url(&self, url: &str) -> Option<slint::Image> {
        let path = self.cached_path(url)?;
        let meta = fs::metadata(&path).ok()?;
        decode_cached(&path, meta.len(), meta.modified().unwrap_or(SystemTime::UNIX_EPOCH))
    }

    pub fn clear_failed(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.failed.clear();
        }
    }

    pub fn queue_downloads(
        self: &Arc<Self>,
        tokio: &tokio::runtime::Handle,
        urls: Vec<String>,
        on_ready: Arc<dyn Fn() + Send + Sync>,
    ) {
        for url in urls {
            if !is_fetchable_url(&url, &self.allowed_prefix) || self.cached_path(&url).is_some() {
                continue;
            }
            let key = url_digest(&url);
            {
                let Ok(mut state) = self.state.lock() else {
                    continue;
                };
                if state.in_flight.contains(&key) || state.failed.contains(&key) {
                    continue;
                }
                state.in_flight.insert(key.clone());
            }

            let store = Arc::clone(self);
            let ready = Arc::clone(&on_ready);
            tokio.spawn(async move {
                let Ok(_permit) = store.limiter.acquire().await else {
                    if let Ok(mut state) = store.state.lock() {
                        state.in_flight.remove(&key);
                    }
                    return;
                };
                let fetched = fetch_icon_bytes(&store.http, &url).await;
                let stored = match fetched {
                    Some((ext, bytes)) => {
                        let target = store.dir.join(format!("{key}.{ext}"));
                        if write_atomic(&target, &bytes).is_ok() {
                            enforce_cache_limit(&store.dir, MAX_CACHE_BYTES);
                            true
                        } else {
                            false
                        }
                    }
                    None => false,
                };
                if let Ok(mut state) = store.state.lock() {
                    state.in_flight.remove(&key);
                    if !stored {
                        state.failed.insert(key);
                    }
                }
                if stored {
                    ready();
                }
            });
        }
    }

    fn cached_path(&self, url: &str) -> Option<PathBuf> {
        let digest = url_digest(url);
        for ext in KNOWN_EXTS {
            let candidate = self.dir.join(format!("{digest}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
}

fn decode_cached(path: &Path, size: u64, modified: SystemTime) -> Option<slint::Image> {
    let key = CacheKey {
        path: path.to_path_buf(),
        size,
        modified,
    };
    DECODED.with(|slot| {
        let mut map = slot.borrow_mut();
        if let Some(existing) = map.get(&key) {
            return existing.clone();
        }
        let loaded = slint::Image::load_from_path(path).ok();
        if map.len() >= MAX_DECODED_IMAGES {
            map.clear();
        }
        map.insert(key, loaded.clone());
        loaded
    })
}

async fn fetch_icon_bytes(http: &reqwest::Client, url: &str) -> Option<(&'static str, Vec<u8>)> {
    let mut response = http.get(url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_ICON_BYTES as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len().saturating_add(chunk.len()) > MAX_ICON_BYTES {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let ext = detect_image_ext(&bytes)?;
    Some((ext, bytes))
}

fn is_fetchable_url(url: &str, allowed_prefix: &str) -> bool {
    url.len() <= 2048
        && url.starts_with("https://")
        && allowed_prefix.ends_with('/')
        && url.starts_with(allowed_prefix)
        && !url[allowed_prefix.len()..].contains(['?', '#', '@', '\\'])
}

fn url_digest(url: &str) -> String {
    let hash = Sha256::digest(url.as_bytes());
    let mut out = String::with_capacity(32);
    for byte in &hash[..16] {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn detect_image_ext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("png");
    }
    if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("jpg");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("webp");
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some("gif");
    }
    None
}

fn enforce_cache_limit(dir: &Path, limit: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let size = meta.len();
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        total = total.saturating_add(size);
        files.push((path, size, modified));
    }
    if total <= limit {
        return;
    }
    files.sort_by_key(|(_, _, modified)| *modified);
    for (path, size, _) in files {
        if total <= limit {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(size);
        }
    }
}
