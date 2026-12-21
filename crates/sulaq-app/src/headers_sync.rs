use std::io::Read;
use std::path::Path;
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sulaq_core::write_atomic;
use tokio::io::AsyncReadExt;
use sulaq_headers::{Kind, Locator, Origin, Prefetch, Resolved, Resolver, TrustedKey};
use sulaq_packet::{ClientKind, Direction};

const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const LOOPBACK_PROBE: Duration = Duration::from_millis(150);
const WORKER_FLAG: &str = "--catalog-worker";
const WORKER_TIMEOUT: Duration = Duration::from_secs(300);
static HTTP_CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
static WORKER_GATES: OnceLock<[tokio::sync::Mutex<()>; 2]> = OnceLock::new();

fn worker_gate(kind: Kind) -> &'static tokio::sync::Mutex<()> {
    let gates = WORKER_GATES.get_or_init(Default::default);
    match kind {
        Kind::HtmlWin => &gates[0],
        Kind::HtmlOsx => &gates[1],
    }
}

fn shared_client() -> Option<&'static reqwest::Client> {
    HTTP_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .user_agent(concat!("Sulaq/", env!("CARGO_PKG_VERSION")))
                .connect_timeout(CONNECT_TIMEOUT)
                .timeout(HTTP_TIMEOUT)
                .build()
                .ok()
        })
        .as_ref()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinnedKey {
    key_id: String,
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct RemoteKeyEntry {
    key_id: String,
    alg: String,
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct RemoteKeySet {
    keys: Vec<RemoteKeyEntry>,
}

#[derive(Debug, Serialize)]
struct FindingPayload<'a> {
    direction: &'static str,
    id: u16,
    name: &'a str,
    verdict: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    structure: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct ReportPayload<'a> {
    reporter: &'a str,
    findings: Vec<FindingPayload<'a>>,
}

pub fn normalize_api_base(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with("/v1") {
        Some(trimmed.to_owned())
    } else {
        Some(format!("{trimmed}/v1"))
    }
}

fn loopback_target(base: &str) -> Option<(String, u16)> {
    let parsed = reqwest::Url::parse(base).ok()?;
    let host = parsed.host_str()?;
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    if !matches!(stripped, "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    let port = parsed.port_or_known_default()?;
    Some((stripped.to_owned(), port))
}

pub async fn reachable_server(api_url: &str) -> Option<String> {
    let base = normalize_api_base(api_url)?;
    if let Some((host, port)) = loopback_target(&base) {
        tokio::time::timeout(
            LOOPBACK_PROBE,
            tokio::net::TcpStream::connect((host.as_str(), port)),
        )
        .await
        .ok()?
        .ok()?;
    }
    Some(base)
}

pub fn load_or_create_reporter(data_dir: &Path) -> String {
    let path = data_dir.join("reporter_id");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if (16..=128).contains(&trimmed.len())
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return trimmed.to_owned();
        }
    }
    let bytes: [u8; 16] = rand::random();
    let mut id = String::with_capacity(32);
    for b in bytes {
        id.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        id.push(char::from_digit(u32::from(b & 15), 16).unwrap_or('0'));
    }
    if let Err(error) = write_atomic(&path, id.as_bytes()) {
        crate::logfile::write("headers", &format!("reporter_id save failed: {error}"));
    }
    id
}

pub async fn load_trusted_keys(data_dir: &Path, server_v1: Option<&str>) -> Vec<TrustedKey> {
    if let Some(keys) = local_trusted_keys(data_dir, server_v1) {
        return keys;
    }
    let path = data_dir.join("trusted_keys.json");
    let Some(base) = server_v1 else {
        return Vec::new();
    };
    let Some(client) = shared_client() else {
        return Vec::new();
    };
    let Ok(resp) = client.get(format!("{base}/keys")).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(key_set) = resp.json::<RemoteKeySet>().await else {
        return Vec::new();
    };
    let mut pinned = Vec::new();
    let mut trusted = Vec::new();
    for entry in key_set.keys {
        if entry.alg != "ed25519" {
            continue;
        }
        if let Some(key) = TrustedKey::from_base64(&entry.key_id, &entry.public_key) {
            pinned.push(PinnedKey {
                key_id: entry.key_id,
                public_key: entry.public_key,
            });
            trusted.push(key);
        }
    }
    if !pinned.is_empty()
        && let Ok(encoded) = serde_json::to_vec_pretty(&pinned)
        && let Err(error) = write_atomic(&path, &encoded)
    {
        crate::logfile::write("headers", &format!("trusted_keys save failed: {error}"));
    }
    trusted
}

fn local_trusted_keys(data_dir: &Path, server_v1: Option<&str>) -> Option<Vec<TrustedKey>> {
    if let (Some(id), Some(pub_b64)) = (
        option_env!("SULAQ_PROD_KEY_ID"),
        option_env!("SULAQ_PROD_PUBLIC_KEY"),
    ) && let Some(prod) = TrustedKey::from_base64(id, pub_b64)
        && server_v1.is_none_or(|url| !is_custom_server(url))
    {
        return Some(vec![prod]);
    }
    if let Ok(explicit) = std::env::var("SULAQ_KEYS_FILE")
        && let Some(keys) = read_key_set_file(Path::new(&explicit))
    {
        return Some(keys);
    }
    if let Some(keys) = read_key_set_file(&data_dir.join("public_keys.json")) {
        return Some(keys);
    }
    let raw = std::fs::read(data_dir.join("trusted_keys.json")).ok()?;
    let pinned = serde_json::from_slice::<Vec<PinnedKey>>(&raw).ok()?;
    let keys: Vec<TrustedKey> = pinned
        .iter()
        .filter_map(|k| TrustedKey::from_base64(&k.key_id, &k.public_key))
        .collect();
    (!keys.is_empty()).then_some(keys)
}

fn is_custom_server(url: &str) -> bool {
    url != sulaq_headers::DEFAULT_SERVER
        && !url.starts_with("http://127.0.0.1:")
        && !url.starts_with("http://localhost:")
}

fn read_key_set_file(path: &Path) -> Option<Vec<TrustedKey>> {
    let raw = std::fs::read(path).ok()?;
    let key_set: RemoteKeySet = serde_json::from_slice(&raw).ok()?;
    let keys: Vec<TrustedKey> = key_set
        .keys
        .into_iter()
        .filter(|e| e.alg == "ed25519")
        .filter_map(|e| TrustedKey::from_base64(&e.key_id, &e.public_key))
        .collect();
    (!keys.is_empty()).then_some(keys)
}

pub fn resolve_now(
    data_dir: &Path,
    api_url: &str,
    use_sulek: bool,
    client_kind: ClientKind,
    hotel_version: &str,
) -> Option<Resolved> {
    let kind = Kind::for_client(client_kind)?;
    if hotel_version.is_empty() {
        return None;
    }
    let locator = Locator::Version(hotel_version.to_owned());
    if use_sulek {
        return sulek_cache_resolver(data_dir)?.resolve_cached(kind, &locator);
    }
    cache_resolver(data_dir, api_url)?.resolve_cached(kind, &locator)
}

fn cache_resolver(data_dir: &Path, api_url: &str) -> Option<Resolver> {
    let server_v1 = normalize_api_base(api_url);
    let keys = local_trusted_keys(data_dir, server_v1.as_deref()).unwrap_or_default();
    Resolver::new(catalog_dir(data_dir), server_v1, keys).ok()
}

fn sulek_cache_resolver(data_dir: &Path) -> Option<Resolver> {
    Resolver::new(sulek_catalog_dir(data_dir), None, Vec::new()).ok()
}

pub async fn resolve_for_session(
    data_dir: &Path,
    api_url: &str,
    use_sulek: bool,
    client_kind: ClientKind,
    hotel_version: &str,
    hotel: &str,
) -> Result<Resolved, String> {
    if let Some(found) = resolve_now(data_dir, api_url, use_sulek, client_kind, hotel_version) {
        return Ok(found);
    }
    let kind = Kind::for_client(client_kind)
        .ok_or_else(|| format!("no catalog resolver for {client_kind:?}"))?;
    let _gate = worker_gate(kind).lock().await;
    if let Some(found) = resolve_now(data_dir, api_url, use_sulek, client_kind, hotel_version) {
        return Ok(found);
    }
    let data = data_dir.to_string_lossy();
    let mode = if use_sulek { "1" } else { "0" };
    let outcome = run_worker(&["resolve", &data, kind.as_str(), hotel_version, api_url, &listing_url(hotel), mode]).await;
    if let Some(found) = resolve_now(data_dir, api_url, use_sulek, client_kind, hotel_version) {
        return Ok(found);
    }
    let locator = Locator::Version(hotel_version.to_owned());
    if use_sulek
        && let Some(found) = cache_resolver(data_dir, "").and_then(|resolver| resolver.resolve_cached(kind, &locator))
    {
        return Ok(found);
    }
    cache_resolver(data_dir, api_url)
        .and_then(|resolver| resolver.resolve_stale(kind, &locator))
        .ok_or_else(|| outcome.err().unwrap_or_else(|| format!("no catalog for {hotel_version} after the worker finished")))
}

pub fn listing_url(hotel: &str) -> String {
    let region = hotel
        .trim()
        .strip_prefix("game-")
        .and_then(|rest| rest.strip_suffix(".habbo.com"))
        .unwrap_or_default();
    let domain = match region {
        "s2" => return sulaq_headers::SANDBOX_URLS.to_owned(),
        "de" => "habbo.de",
        "br" => "habbo.com.br",
        "tr" => "habbo.com.tr",
        "es" => "habbo.es",
        "fi" => "habbo.fi",
        "fr" => "habbo.fr",
        "it" => "habbo.it",
        "nl" => "habbo.nl",
        _ => return sulaq_headers::CLIENT_URLS.to_owned(),
    };
    format!("https://www.{domain}/gamedata/clienturls")
}

pub async fn prefetch(data_dir: &Path, client_kind: ClientKind, hotel: &str) -> Option<Result<Prefetch, String>> {
    let kind = Kind::for_client(client_kind)?;
    let _gate = worker_gate(kind).lock().await;
    let data = data_dir.to_string_lossy();
    let outcome = run_worker(&["prefetch", &data, kind.as_str(), &listing_url(hotel)]).await;
    Some(outcome.and_then(|line| parse_prefetch(&line)))
}

fn parse_prefetch(line: &str) -> Result<Prefetch, String> {
    let mut parts = line.splitn(3, ' ');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("known"), version, None) => Ok(Prefetch::Known { version: version.unwrap_or_default().to_owned() }),
        (Some("fetched"), Some(millis), Some(version)) => Ok(Prefetch::Fetched {
            version: version.to_owned(),
            took: Duration::from_millis(millis.parse().unwrap_or_default()),
        }),
        _ => Err(format!("unexpected catalog worker reply: {line}")),
    }
}

async fn run_worker(args: &[&str]) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut command = tokio::process::Command::new(exe);
    command
        .arg(WORKER_FLAG)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let lifeline = child.stdin.take();
    let mut stdout = child.stdout.take().ok_or_else(|| "catalog worker has no output".to_owned())?;
    let finished = tokio::time::timeout(WORKER_TIMEOUT, async {
        let mut captured = Vec::new();
        stdout.read_to_end(&mut captured).await?;
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, captured))
    })
    .await;
    drop(lifeline);
    let (status, captured) = finished
        .map_err(|_| "catalog worker timed out".to_owned())?
        .map_err(|error| error.to_string())?;
    let stdout = String::from_utf8_lossy(&captured);
    let line = stdout.lines().last().unwrap_or_default().trim().to_owned();
    if status.success() {
        Ok(line)
    } else {
        Err(line.strip_prefix("error ").unwrap_or(&line).to_owned())
    }
}

pub fn worker_main() -> Option<ExitCode> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some(WORKER_FLAG) {
        return None;
    }
    let args: Vec<String> = args.collect();
    std::thread::spawn(|| {
        let mut stdin = std::io::stdin();
        let mut ignored = [0u8; 64];
        while matches!(stdin.read(&mut ignored), Ok(count) if count > 0) {}
        std::process::exit(3);
    });
    let outcome = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())
        .and_then(|runtime| runtime.block_on(work(&args)));
    Some(match outcome {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("error {error}");
            ExitCode::FAILURE
        }
    })
}

async fn work(args: &[String]) -> Result<String, String> {
    let kind_of = |name: &str| Kind::from_name(name).ok_or_else(|| format!("unknown client kind {name}"));
    match args {
        [command, data_dir, kind, listing] if command == "prefetch" => {
            let resolver = Resolver::new(catalog_dir(Path::new(data_dir)), None, Vec::new())
                .map_err(|error| error.to_string())?
                .with_listing(listing.clone());
            match resolver.prefetch(kind_of(kind)?).await.map_err(|error| error.to_string())? {
                Prefetch::Known { version } => Ok(format!("known {version}")),
                Prefetch::Fetched { version, took } => Ok(format!("fetched {} {version}", took.as_millis())),
            }
        }
        [command, data_dir, kind, version, api_url, listing, mode] if command == "resolve" => {
            let data_dir = Path::new(data_dir);
            let kind = kind_of(kind)?;
            if mode == "1" {
                if let Some(client) = shared_client()
                    && let Ok(resolved) = sulaq_headers::fetch_sulek(client, kind, version).await
                {
                    let cache = Resolver::new(sulek_catalog_dir(data_dir), None, Vec::new())
                        .map_err(|error| error.to_string())?;
                    cache.keep(&resolved.document);
                    return Ok(format!("resolved {}", resolved.document.revision));
                }
                let resolver = Resolver::new(catalog_dir(data_dir), None, Vec::new())
                    .map_err(|error| error.to_string())?
                    .with_listing(listing.clone());
                let mut resolved = resolver
                    .resolve(kind, &Locator::Version(version.clone()))
                    .await
                    .map_err(|error| error.to_string())?;
                if resolved.origin == Origin::Embedded
                    && let Some(confirmed) = resolver.confirm(&resolved).await
                {
                    resolved = confirmed;
                }
                resolver.keep(&resolved.document);
                return Ok(format!("resolved {}", resolved.document.revision));
            }
            let server_v1 = reachable_server(api_url).await;
            let keys = load_trusted_keys(data_dir, server_v1.as_deref()).await;
            let resolver = Resolver::new(catalog_dir(data_dir), server_v1, keys)
                .map_err(|error| error.to_string())?
                .with_listing(listing.clone());
            let mut resolved = resolver
                .resolve(kind, &Locator::Version(version.clone()))
                .await
                .map_err(|error| error.to_string())?;
            if resolved.origin == Origin::Embedded
                && let Some(confirmed) = resolver.confirm(&resolved).await
            {
                resolved = confirmed;
            }
            resolver.keep(&resolved.document);
            Ok(format!("resolved {}", resolved.document.revision))
        }
        _ => Err("unknown catalog worker command".to_owned()),
    }
}

fn catalog_dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("cache").join("catalogs")
}

fn sulek_catalog_dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("cache").join("catalogs-sulek")
}

pub fn prune_cache(data_dir: &Path) {
    sulaq_headers::prune_cache(&catalog_dir(data_dir));
    sulaq_headers::prune_cache(&sulek_catalog_dir(data_dir));
}

pub async fn revalidate_provisional(
    data_dir: &Path,
    api_url: &str,
    current: &Resolved,
) -> Option<Resolved> {
    if !current.is_provisional() {
        return None;
    }
    let server_v1 = reachable_server(api_url).await?;
    let keys = load_trusted_keys(data_dir, Some(&server_v1)).await;
    if keys.is_empty() {
        return None;
    }
    let resolver = Resolver::new(catalog_dir(data_dir), Some(server_v1), keys).ok()?;
    resolver.revalidate(current).await
}

pub struct FindingReport<'a> {
    pub direction: Direction,
    pub id: u16,
    pub name: &'a str,
    pub revoked: bool,
    pub structure: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct ReportTarget {
    kind: Kind,
    revision: Arc<str>,
}

impl ReportTarget {
    pub fn of(resolved: &Resolved) -> Self {
        Self { kind: resolved.document.client_kind, revision: Arc::from(resolved.document.revision.as_str()) }
    }
}

pub async fn send_finding(
    api_url: &str,
    reporter: &str,
    target: &ReportTarget,
    report: FindingReport<'_>,
) {
    let Some(base) = reachable_server(api_url).await else {
        return;
    };
    let Some(client) = shared_client() else {
        return;
    };
    let dir = match report.direction {
        Direction::ToClient => "in",
        Direction::ToServer => "out",
    };
    let payload = ReportPayload {
        reporter,
        findings: vec![FindingPayload {
            direction: dir,
            id: report.id,
            name: report.name,
            verdict: if report.revoked { "revoked" } else { "confirmed" },
            structure: report.structure,
        }],
    };
    let url = format!("{base}/catalogs/{}/{}/reports", target.kind.as_str(), target.revision);
    let _ = client.post(url).json(&payload).send().await;
}
