use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use reqwest::StatusCode;
use reqwest::header::{ETAG, IF_NONE_MATCH, LOCATION};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tracing::{debug, warn};

use crate::catalog::{Catalog, Trust};
use crate::document::{CATALOG_SCHEMA, Document, Kind, Message, Side, TrustedKey};
use crate::extract::{self, Extraction};

pub const DEFAULT_SERVER: &str = "http://127.0.0.1:47820/v1";
const SERVER_TIMEOUT: Duration = Duration::from_secs(3);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
pub const CLIENT_URLS: &str ="https://www.habbo.com/gamedata/clienturls";
pub const SANDBOX_URLS: &str = "https://sandbox.habbo.com/gamedata/clienturls";
const TRUSTED_HOSTS: &[&str] = &["images.habbo.com", "www.habbo.com"];
const MAX_BUNDLE: u64 = 256 * 1024 * 1024;
const KEPT_CATALOGS: usize = 12;
const ABANDONED_AFTER: Duration = Duration::from_secs(3600);
const RETIRED_FOLDERS: [&str; 2] = ["air-win", "air-osx"];
const EXTRACTOR_REVISION: &str = env!("SULAQ_EXTRACTOR_REVISION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Cache,
    Embedded,
    Server,
    Local,
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub catalog: Arc<Catalog>,
    pub document: Document,
    pub origin: Origin,
}

impl Resolved {
    pub fn is_provisional(&self) -> bool {
        self.catalog.trust() == Trust::Provisional
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Locator {
    Revision(String),
    Version(String),
}

#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("no catalog source could serve {kind} {locator}")]
    Unavailable { kind: &'static str, locator: String },
    #[error("local extraction failed: {0}")]
    Extract(#[from] extract::ExtractError),
    #[error("download failed: {0}")]
    Download(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Aliases(HashMap<String, String>);

pub type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, ResolveError>> + Send + 'a>>;

pub trait Fetcher: Send + Sync {
    fn json<'a>(&'a self, url: &'a str) -> Pending<'a, serde_json::Value>;
    fn bytes<'a>(&'a self, url: &'a str) -> Pending<'a, Vec<u8>>;
}

struct HttpFetcher(reqwest::Client);

impl Fetcher for HttpFetcher {
    fn json<'a>(&'a self, url: &'a str) -> Pending<'a, serde_json::Value> {
        Box::pin(async move {
            self.0
                .get(url)
                .timeout(SERVER_TIMEOUT * 5)
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|error| ResolveError::Download(error.to_string()))?
                .json()
                .await
                .map_err(|error| ResolveError::Download(error.to_string()))
        })
    }

    fn bytes<'a>(&'a self, url: &'a str) -> Pending<'a, Vec<u8>> {
        Box::pin(async move {
            let mut response = self
                .0
                .get(url)
                .timeout(DOWNLOAD_TIMEOUT)
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|error| ResolveError::Download(error.to_string()))?;
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|error| ResolveError::Download(error.to_string()))? {
                body.extend_from_slice(&chunk);
                if body.len() as u64 > MAX_BUNDLE {
                    return Err(ResolveError::Download("artifact too large".into()));
                }
            }
            Ok(body)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prefetch {
    Known { version: String },
    Fetched { version: String, took: Duration },
}

pub struct Resolver {
    cache: PathBuf,
    server: Option<String>,
    keys: Vec<TrustedKey>,
    http: reqwest::Client,
    fetcher: Arc<dyn Fetcher>,
    listing: String,
}

fn download_gate(kind: Kind) -> &'static tokio::sync::Mutex<()> {
    static GATES: OnceLock<[tokio::sync::Mutex<()>; 2]> = OnceLock::new();
    let gates = GATES.get_or_init(Default::default);
    &gates[match kind {
        Kind::HtmlWin => 0,
        Kind::HtmlOsx => 1,
    }]
}

fn listing_key(kind: Kind) -> &'static str {
    match kind {
        Kind::HtmlWin => "html-windows",
        Kind::HtmlOsx => "html-osx",
    }
}

impl Resolver {
    pub fn new(cache: PathBuf, server: Option<String>, keys: Vec<TrustedKey>) -> Result<Self, ResolveError> {
        std::fs::create_dir_all(&cache)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("Sulaq/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_millis(800))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| ResolveError::Download(error.to_string()))?;
        let fetcher: Arc<dyn Fetcher> = Arc::new(HttpFetcher(http.clone()));
        Ok(Self { cache, server, keys, http, fetcher, listing: CLIENT_URLS.to_owned() })
    }

    pub fn with_fetcher(mut self, fetcher: Arc<dyn Fetcher>) -> Self {
        self.fetcher = fetcher;
        self
    }

    pub fn with_listing(mut self, listing: impl Into<String>) -> Self {
        self.listing = listing.into();
        self
    }

    pub async fn prefetch(&self, kind: Kind) -> Result<Prefetch, ResolveError> {
        let unavailable = || ResolveError::Unavailable { kind: kind.as_str(), locator: self.listing.clone() };
        let key = listing_key(kind);
        let listing = self.fetcher.json(&self.listing).await?;
        let url = listing.get(key).and_then(|value| value.as_str()).filter(|url| trusted_host(url)).ok_or_else(unavailable)?;
        let listed = listing.get(format!("{key}-version")).and_then(|value| value.as_str()).unwrap_or_default().to_owned();
        let marker = format!("listing:{url}");
        let known = |resolver: &Self| {
            resolver
                .aliases(kind)
                .0
                .get(&marker)
                .is_some_and(|revision| resolver.resolve_now(kind, &Locator::Revision(revision.clone())).is_some())
                || (!listed.is_empty() && resolver.resolve_now(kind, &Locator::Version(listed.clone())).is_some())
        };
        if known(self) {
            return Ok(Prefetch::Known { version: listed });
        }
        let _gate = download_gate(kind).lock().await;
        if known(self) {
            return Ok(Prefetch::Known { version: listed });
        }
        let started = Instant::now();
        let artifact = self.download_listed(url).await?;
        let document = self.extract_artifact(kind, artifact).await?;
        if !listed.is_empty() && !document.versions.contains(&listed) {
            return Err(unavailable());
        }
        self.store(&document);
        self.remember(kind, &marker, &document.revision);
        let version = document.versions.first().cloned().unwrap_or(listed);
        Ok(Prefetch::Fetched { version, took: started.elapsed() })
    }

    fn remember(&self, kind: Kind, alias: &str, revision: &str) {
        let mut aliases = self.aliases(kind);
        aliases.0.insert(alias.to_owned(), revision.to_owned());
        let dir = self.cache.join(kind.as_str());
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| serde_json::to_vec(&aliases).map_err(std::io::Error::other))
            .and_then(|raw| write_atomic(&dir.join("aliases.json"), &raw));
        if let Err(error) = written {
            warn!(%error, "catalog alias write failed");
        }
    }

    pub async fn resolve(&self, kind: Kind, locator: &Locator) -> Result<Resolved, ResolveError> {
        if let Some(found) = self.resolve_now(kind, locator) {
            return Ok(found);
        }
        match self.remote(kind, locator).await {
            Some(found) => return Ok(found),
            None => debug!(kind = kind.as_str(), "catalog server unavailable, extracting locally"),
        }
        self.extract_locally(kind, locator).await
    }

    pub fn resolve_now(&self, kind: Kind, locator: &Locator) -> Option<Resolved> {
        let revision = self.cached_revision(kind, locator);
        if let Some(found) = revision.as_deref().and_then(|revision| self.signed_cache(kind, revision)) {
            return Some(found);
        }
        if let Locator::Version(version) = locator
            && let Some(found) = embedded(kind, version)
        {
            return Some(found);
        }
        revision.as_deref().and_then(|revision| self.provisional_cache(kind, revision))
    }

    pub fn resolve_cached(&self, kind: Kind, locator: &Locator) -> Option<Resolved> {
        let revision = self.cached_revision(kind, locator)?;
        self.signed_cache(kind, &revision).or_else(|| self.provisional_cache(kind, &revision))
    }

    pub fn resolve_stale(&self, kind: Kind, locator: &Locator) -> Option<Resolved> {
        self.unsigned_cache(kind, &self.cached_revision(kind, locator)?)
    }

    fn cached_revision(&self, kind: Kind, locator: &Locator) -> Option<String> {
        match locator {
            Locator::Revision(revision) => Some(revision.clone()),
            Locator::Version(version) => self.aliases(kind).0.get(version).cloned(),
        }
    }

    pub fn keep(&self, document: &Document) {
        self.store(document);
    }

    pub async fn confirm(&self, current: &Resolved) -> Option<Resolved> {
        if current.origin != Origin::Embedded {
            return None;
        }
        let kind = current.document.client_kind;
        let key = listing_key(kind);
        let version = current.document.versions.first()?;
        let listing = self.get_json(&self.listing).await.ok()?;
        if listing.get(format!("{key}-version")).and_then(|value| value.as_str()) != Some(version.as_str()) {
            return None;
        }
        let url = listing.get(key).and_then(|value| value.as_str()).filter(|url| trusted_host(url))?;
        let manifest = self.get_json(url).await.ok()?;
        if manifest.get("releaseId").and_then(|value| value.as_str()) != Some(version.as_str()) {
            return None;
        }
        let published = manifest.get("clientAsar")?.get("sha256")?.as_str()?.to_ascii_lowercase();
        if published == current.document.revision {
            return None;
        }
        warn!(%version, %published, embedded = %current.document.revision, "embedded catalog does not match the published client");
        self.extract_locally(kind, &Locator::Version(version.clone())).await.ok()
    }

    pub async fn revalidate(&self, current: &Resolved) -> Option<Resolved> {
        if !current.is_provisional() {
            return None;
        }
        let server = self.server.as_ref()?;
        let kind = current.document.client_kind;
        let url = format!("{server}/catalogs/{}/{}", kind.as_str(), current.document.revision);
        let response = self
            .http
            .get(url)
            .timeout(SERVER_TIMEOUT)
            .header(IF_NONE_MATCH, format!("\"{}\"", current.document.content_sha256))
            .send()
            .await
            .ok()?;
        let fetched = match response.status() {
            StatusCode::NOT_MODIFIED => self.fetch(kind, &current.document.revision).await?,
            StatusCode::OK => self.accept(response.bytes().await.ok()?.as_ref())?,
            _ => return None,
        };
        self.store(&fetched.document);
        Some(fetched)
    }

    fn signed_cache(&self, kind: Kind, revision: &str) -> Option<Resolved> {
        if self.keys.is_empty() {
            return None;
        }
        let signed = self.path(kind, revision, false);
        let raw = std::fs::read(&signed).ok()?;
        match self.verify(&raw) {
            Some(document) => Some(Resolved {
                catalog: Arc::new(document.catalog(Trust::Verified)),
                document,
                origin: Origin::Cache,
            }),
            None => {
                warn!(path = %signed.display(), "discarding cached catalog with bad signature");
                let _ = std::fs::remove_file(&signed);
                None
            }
        }
    }

    fn provisional_cache(&self, kind: Kind, revision: &str) -> Option<Resolved> {
        self.unsigned_cache(kind, revision).filter(|found| !outdated(&found.document))
    }

    fn unsigned_cache(&self, kind: Kind, revision: &str) -> Option<Resolved> {
        let raw = std::fs::read(self.path(kind, revision, true)).ok()?;
        let document = Document::parse(&raw).ok()?;
        document.check_content().ok()?;
        Some(Resolved { catalog: Arc::new(document.catalog(Trust::Provisional)), document, origin: Origin::Cache })
    }

    async fn remote(&self, kind: Kind, locator: &Locator) -> Option<Resolved> {
        let server = self.server.as_ref()?;
        let revision = match locator {
            Locator::Revision(revision) => revision.clone(),
            Locator::Version(version) => {
                let url = format!("{server}/catalogs/{}", kind.as_str());
                let response = self
                    .http
                    .get(url)
                    .query(&[("version", version)])
                    .timeout(SERVER_TIMEOUT)
                    .send()
                    .await
                    .ok()?;
                if response.status() != StatusCode::FOUND {
                    return None;
                }
                let location = response.headers().get(LOCATION)?.to_str().ok()?;
                location.rsplit('/').next()?.to_owned()
            }
        };
        let found = self.fetch(kind, &revision).await?;
        self.store(&found.document);
        Some(found)
    }

    async fn fetch(&self, kind: Kind, revision: &str) -> Option<Resolved> {
        let server = self.server.as_ref()?;
        let url = format!("{server}/catalogs/{}/{revision}", kind.as_str());
        let response = self.http.get(url).timeout(SERVER_TIMEOUT).send().await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let etag = response.headers().get(ETAG).and_then(|value| value.to_str().ok()).map(str::to_owned);
        let found = self.accept(response.bytes().await.ok()?.as_ref())?;
        if let Some(etag) = etag
            && etag.trim_matches('"') != found.document.content_sha256
        {
            return None;
        }
        (found.document.client_kind == kind && found.document.revision == revision).then_some(found)
    }

    fn accept(&self, raw: &[u8]) -> Option<Resolved> {
        let document = self.verify(raw)?;
        Some(Resolved { catalog: Arc::new(document.catalog(Trust::Verified)), document, origin: Origin::Server })
    }

    fn verify(&self, raw: &[u8]) -> Option<Document> {
        let document = Document::parse(raw).ok()?;
        match document.check_signature(&self.keys) {
            Ok(()) => Some(document),
            Err(error) => {
                warn!(%error, "rejecting catalog");
                None
            }
        }
    }

    async fn extract_locally(&self, kind: Kind, locator: &Locator) -> Result<Resolved, ResolveError> {
        let unavailable = || ResolveError::Unavailable { kind: kind.as_str(), locator: format!("{locator:?}") };
        let _gate = download_gate(kind).lock().await;
        if let Some(found) = self.resolve_now(kind, locator)
            && found.origin != Origin::Embedded
        {
            return Ok(found);
        }
        let wanted = match locator {
            Locator::Version(version) => Some(version.as_str()),
            Locator::Revision(_) => None,
        };
        let artifact = self.download(kind, wanted).await?;
        let mut document = self.extract_artifact(kind, artifact).await?;
        match locator {
            Locator::Revision(revision) if revision != &document.revision => return Err(unavailable()),
            Locator::Version(version) if !document.versions.contains(version) => {
                if !document.versions.is_empty() {
                    return Err(unavailable());
                }
                document.versions.push(version.clone());
                document.content_sha256 = document.computed_sha256().unwrap_or_default();
            }
            _ => {}
        }
        self.store(&document);
        Ok(Resolved { catalog: Arc::new(document.catalog(Trust::Provisional)), document, origin: Origin::Local })
    }

    async fn extract_artifact(&self, kind: Kind, artifact: Vec<u8>) -> Result<Document, ResolveError> {
        let extraction = tokio::task::spawn_blocking(move || -> Result<Extraction, ResolveError> {
            let target = extract::html5::extract_asar(&artifact)?;
            Ok(extract::html5_catalog(&target, extract::embedded_references()))
        })
        .await
        .map_err(|error| ResolveError::Download(error.to_string()))??;
        Ok(provisional(kind, &extraction))
    }

    fn listings(&self) -> Vec<&str> {
        let mut listings = vec![self.listing.as_str()];
        for other in [CLIENT_URLS, SANDBOX_URLS] {
            if !listings.contains(&other) {
                listings.push(other);
            }
        }
        listings
    }

    async fn download(&self, kind: Kind, wanted: Option<&str>) -> Result<Vec<u8>, ResolveError> {
        let key = listing_key(kind);
        let mut failure = None;
        for listing in self.listings() {
            let listed = match self.get_json(listing).await {
                Ok(listed) => listed,
                Err(error) => {
                    failure.get_or_insert(error);
                    continue;
                }
            };
            let Some(url) = listed.get(key).and_then(|value| value.as_str()).filter(|url| trusted_host(url)) else {
                continue;
            };
            let version = listed.get(format!("{key}-version")).and_then(|value| value.as_str());
            if let (Some(wanted), Some(version)) = (wanted, version)
                && wanted != version
            {
                failure.get_or_insert_with(|| ResolveError::Download(format!("{wanted} is not listed, {listing} has {version}")));
                continue;
            }
            return self.download_listed(url).await;
        }
        Err(failure.unwrap_or_else(|| ResolveError::Download(format!("{key} missing in clienturls"))))
    }

    async fn download_listed(&self, url: &str) -> Result<Vec<u8>, ResolveError> {
        let manifest: serde_json::Value = self.get_json(url).await?;
        let asar = manifest.get("clientAsar").ok_or_else(|| ResolveError::Download("clientAsar missing".into()))?;
        let name = asar.get("archive").and_then(|v| v.as_str()).unwrap_or("app.asar");
        let expected = asar
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ResolveError::Download("clientAsar.sha256 missing".into()))?
            .to_ascii_lowercase();
        if name.contains(['/', '\\']) {
            return Err(ResolveError::Download("unexpected asar path".into()));
        }
        let base = url.rsplit_once('/').map_or(url, |(base, _)| base);
        let body = self.fetch_bytes(&format!("{base}/{name}")).await?;
        if extract::sha256_hex(&body) != expected {
            return Err(ResolveError::Download("bundle hash mismatch".into()));
        }
        Ok(body)
    }

    async fn fetch_bytes(&self, url: &str) -> Result<Vec<u8>, ResolveError> {
        self.fetcher.bytes(url).await
    }

    async fn get_json(&self, url: &str) -> Result<serde_json::Value, ResolveError> {
        self.fetcher.json(url).await
    }

    fn path(&self, kind: Kind, revision: &str, provisional: bool) -> PathBuf {
        let suffix = if provisional { "provisional.json" } else { "json" };
        self.cache.join(kind.as_str()).join(format!("{revision}.{suffix}"))
    }

    fn aliases(&self, kind: Kind) -> Aliases {
        std::fs::read(self.cache.join(kind.as_str()).join("aliases.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    fn store(&self, document: &Document) {
        if !is_revision(&document.revision) {
            return;
        }
        let kind = document.client_kind;
        let provisional = document.signature.is_none();
        let Ok(raw) = serde_json::to_vec(document) else {
            return;
        };
        let dir = self.cache.join(kind.as_str());
        let mut aliases = self.aliases(kind);
        for version in &document.versions {
            aliases.0.insert(version.clone(), document.revision.clone());
        }
        let stored = std::fs::create_dir_all(&dir)
            .and_then(|()| write_atomic(&self.path(kind, &document.revision, provisional), &raw))
            .and_then(|()| {
                let raw = serde_json::to_vec(&aliases).map_err(std::io::Error::other)?;
                write_atomic(&dir.join("aliases.json"), &raw)
            });
        if let Err(error) = stored {
            warn!(%error, "catalog cache write failed");
        }
        if !provisional {
            let _ = std::fs::remove_file(self.path(kind, &document.revision, true));
        }
    }
}

pub fn prune_cache(cache: &Path) {
    for retired in RETIRED_FOLDERS {
        let _ = std::fs::remove_dir_all(cache.join(retired));
    }
    for kind in [Kind::HtmlWin, Kind::HtmlOsx] {
        prune_folder(&cache.join(kind.as_str()));
    }
}

fn prune_folder(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    let now = SystemTime::now();
    let mut catalogs: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok(modified) = entry.metadata().and_then(|meta| meta.modified()) else {
            continue;
        };
        if name.contains(".partial.") {
            if now.duration_since(modified).is_ok_and(|age| age > ABANDONED_AFTER) {
                let _ = std::fs::remove_file(&path);
            }
        } else if name != "aliases.json" && name.ends_with(".json") {
            catalogs.push((modified, path));
        }
    }
    if catalogs.len() <= KEPT_CATALOGS {
        return;
    }
    catalogs.sort_by_key(|(modified, _)| std::cmp::Reverse(*modified));
    for (_, path) in catalogs.drain(KEPT_CATALOGS..) {
        let _ = std::fs::remove_file(path);
    }
    let kept: HashSet<&str> = catalogs
        .iter()
        .filter_map(|(_, path)| path.file_name()?.to_str()?.split('.').next())
        .collect();
    let listing = folder.join("aliases.json");
    let Some(mut aliases) = std::fs::read(&listing).ok().and_then(|raw| serde_json::from_slice::<Aliases>(&raw).ok()) else {
        return;
    };
    let known = aliases.0.len();
    aliases.0.retain(|_, revision| kept.contains(revision.as_str()));
    if aliases.0.len() != known
        && let Ok(raw) = serde_json::to_vec(&aliases)
        && let Err(error) = write_atomic(&listing, &raw)
    {
        tracing::warn!(%error, "failed to update catalog aliases");
    }
}

fn outdated(document: &Document) -> bool {
    document.signature.is_none() && document.extractor.get("revision").and_then(|revision| revision.as_str()) != Some(EXTRACTOR_REVISION)
}

fn embedded(kind: Kind, version: &str) -> Option<Resolved> {
    let extraction = extract::html5_known(version)?;
    let mut document = provisional(kind, &extraction);
    if !document.versions.iter().any(|known| known == version) {
        return None;
    }
    document.versions.retain(|known| known == version);
    document.content_sha256 = document.computed_sha256().unwrap_or_default();
    Some(Resolved { catalog: Arc::new(document.catalog(Trust::Provisional)), document, origin: Origin::Embedded })
}

pub fn warm() {
    extract::known::warm();
    let _ = extract::embedded_references();
}

fn provisional(kind: Kind, extraction: &Extraction) -> Document {
    let messages = extraction
        .records
        .iter()
        .map(|record| Message {
            direction: match record.side {
                extract::Side::In => Side::In,
                extract::Side::Out => Side::Out,
            },
            id: record.id,
            name: record.proposed.clone().unwrap_or_else(|| synthetic(record)),
            hash: record.hash.clone(),
            structure: record.structure.clone(),
            class_name: Some(record.class.clone()),
            parser: record.parser.clone(),
            name_source: serde_json::to_value(record.name_source)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| "synthetic".to_owned()),
            confidence: record.confidence,
            aliases: record.paired.iter().filter(|name| record.name.as_ref() != Some(*name)).cloned().collect(),
            paired_confidence: record
                .paired
                .as_ref()
                .filter(|name| record.name.as_ref() != Some(*name))
                .and_then(|_| extract::paired_confidence(record)),
        })
        .collect();
    let mut document = Document {
        schema: CATALOG_SCHEMA.to_owned(),
        client_kind: kind,
        revision: extraction.source_sha256.clone(),
        versions: extraction.build.clone().into_iter().collect(),
        protocol: extraction.protocol.clone(),
        catalog_revision: 0,
        generated_at: String::new(),
        extractor: json!({"name": "sulaq-local", "revision": EXTRACTOR_REVISION}),
        source: json!({"bundle_sha256": extraction.source_sha256}),
        messages,
        content_sha256: String::new(),
        signature: None,
    };
    document.content_sha256 = document.computed_sha256().unwrap_or_default();
    document
}

fn synthetic(record: &extract::Record) -> String {
    let prefix = match record.side {
        extract::Side::In => "H5In",
        extract::Side::Out => "H5Out",
    };
    let tail = record.hash.as_deref().and_then(|hash| hash.rsplit(':').next()).unwrap_or("");
    format!("{prefix}_{}", if tail.is_empty() { record.id.to_string() } else { tail.chars().take(16).collect() })
}

fn trusted_host(url: &str) -> bool {
    url.strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|host| TRUSTED_HOSTS.contains(&host))
}

fn is_revision(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("catalog");
    let temp = path.with_file_name(format!("{name}.partial.{pid}.{seq}"));
    if let Err(error) = std::fs::write(&temp, data) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}
