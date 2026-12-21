use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Notify;

use crate::runtime::ChangeCounters;

const DEFAULT_REPO: &str = "QDaves/Sulaq";
const BUILT_FOR: Option<&str> = option_env!("SULAQ_UPDATE_REPO");
const SERVICE: &str = "https://api.github.com";
const FIRST_LOOK: Duration = Duration::from_secs(15);
const NEXT_LOOK: Duration = Duration::from_secs(6 * 60 * 60);
const RETRY: Duration = Duration::from_secs(20 * 60);
const PATIENCE: Duration = Duration::from_secs(20);
const LARGEST_ANSWER: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let mut parts = text.strip_prefix(['v', 'V']).unwrap_or(text).split('.');
        let mut number = || {
            let part = parts.next()?;
            let plain = !part.is_empty() && part.len() <= 9 && part.bytes().all(|byte| byte.is_ascii_digit());
            plain.then(|| part.parse::<u64>().ok()).flatten()
        };
        let version = Self { major: number()?, minor: number()?, patch: number()? };
        parts.next().is_none().then_some(version)
    }

    pub fn own() -> Option<Self> {
        Self::parse(env!("CARGO_PKG_VERSION"))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

pub fn newest_in(answer: &[u8]) -> Option<Version> {
    let release: Release = serde_json::from_slice(answer).ok()?;
    if release.draft || release.prerelease {
        return None;
    }
    Version::parse(&release.tag_name)
}

pub fn is_repository(name: &str) -> bool {
    let plain = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part != "."
            && part != ".."
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    name.split_once('/').is_some_and(|(owner, project)| plain(owner) && plain(project))
}

#[cfg(feature = "debug-tools")]
fn chosen(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|value| value.trim().to_owned()).filter(|value| !value.is_empty())
}

fn repository() -> Option<String> {
    #[cfg(feature = "debug-tools")]
    if let Some(named) = chosen("SULAQ_UPDATE_REPO") {
        return is_repository(&named).then_some(named);
    }
    BUILT_FOR
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .or(Some(DEFAULT_REPO))
        .filter(|name| is_repository(name))
        .map(str::to_owned)
}

fn service() -> String {
    #[cfg(feature = "debug-tools")]
    if let Some(address) = chosen("SULAQ_UPDATE_API") {
        return address.trim_end_matches('/').to_owned();
    }
    SERVICE.to_owned()
}

pub struct UpdateWatch {
    repository: Option<String>,
    wanted: AtomicBool,
    newer: Mutex<Option<Version>>,
    nudge: Notify,
}

impl UpdateWatch {
    pub fn start(tokio: &tokio::runtime::Handle, wanted: bool, changes: Arc<ChangeCounters>) -> Arc<Self> {
        let watch = Arc::new(Self {
            repository: repository(),
            wanted: AtomicBool::new(wanted),
            newer: Mutex::new(None),
            nudge: Notify::new(),
        });
        if let (Some(repository), Some(own)) = (watch.repository.clone(), Version::own()) {
            let address = format!("{}/repos/{repository}/releases/latest", service());
            tokio.spawn(Arc::clone(&watch).run(address, own, changes));
        }
        watch
    }

    pub fn offered(&self) -> bool {
        self.repository.is_some()
    }

    pub fn wanted(&self) -> bool {
        self.wanted.load(Ordering::Relaxed)
    }

    pub fn set_wanted(&self, wanted: bool) {
        if self.wanted.swap(wanted, Ordering::Relaxed) != wanted && wanted {
            self.nudge.notify_one();
        }
    }

    pub fn newer(&self) -> Option<String> {
        if !self.wanted() {
            return None;
        }
        self.newer.lock().ok().and_then(|found| found.map(|version| version.to_string()))
    }

    #[cfg(feature = "debug-tools")]
    pub fn pretend(&self, version: &str) {
        if let Ok(mut newer) = self.newer.lock() {
            *newer = Version::parse(version);
        }
    }

    pub fn page(&self) -> Option<String> {
        self.repository.as_ref().map(|repository| format!("https://github.com/{repository}/releases/latest"))
    }

    async fn run(self: Arc<Self>, address: String, own: Version, changes: Arc<ChangeCounters>) {
        let Ok(client) = reqwest::Client::builder()
            .user_agent(concat!("Sulaq/", env!("CARGO_PKG_VERSION")))
            .timeout(PATIENCE)
            .build()
        else {
            return;
        };
        let mut pause = FIRST_LOOK;
        loop {
            tokio::select! {
                () = tokio::time::sleep(pause) => {}
                () = self.nudge.notified() => {}
            }
            if !self.wanted() {
                pause = NEXT_LOOK;
                continue;
            }
            pause = match newest(&client, &address).await {
                Ok(released) => {
                    let found = released.filter(|version| *version > own);
                    let changed = self.newer.lock().is_ok_and(|mut newer| std::mem::replace(&mut *newer, found) != found);
                    if changed {
                        changes.bump_status();
                    }
                    NEXT_LOOK
                }
                Err(_) => RETRY,
            };
        }
    }
}

async fn newest(client: &reqwest::Client, address: &str) -> Result<Option<Version>, reqwest::Error> {
    let answer = client
        .get(address)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await?;
    if answer.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let answer = answer.error_for_status()?;
    if answer.content_length().is_some_and(|length| length > LARGEST_ANSWER as u64) {
        return Ok(None);
    }
    let body = answer.bytes().await?;
    Ok((body.len() <= LARGEST_ANSWER).then(|| newest_in(&body)).flatten())
}
