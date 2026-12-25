use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::TransportError;

const SCHEMA: &str = "org.gnome.system.proxy";
const MODE: &str = "mode";
const PAC: &str = "autoconfig-url";
const AUTOMATIC: &str = "auto";
const BACKUP_FILE: &str = "system-proxy";
const SNAPSHOT_V2: &str = "v2";
const KDE_FILE: &str = "kioslaverc";
const KDE_GROUP: &str = "Proxy Settings";
const KDE_TYPE: &str = "ProxyType";
const KDE_PAC: &str = "Proxy Config Script";
const KDE_AUTOMATIC: &str = "2";

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedState {
    gnome_mode: String,
    gnome_pac: String,
    kde_type: String,
    kde_pac: String,
}

impl Default for SavedState {
    fn default() -> Self {
        Self {
            gnome_mode: "none".to_owned(),
            gnome_pac: String::new(),
            kde_type: "0".to_owned(),
            kde_pac: String::new(),
        }
    }
}

pub fn active_pac() -> Option<String> {
    if is_kde()
        && let Some(pac) = kde_active_pac()
    {
        return Some(pac);
    }
    gnome_active_pac().or_else(|| if is_kde() { None } else { kde_active_pac() })
}

pub fn snapshot() -> Option<String> {
    let gnome = read_gnome(MODE).map(|mode| (mode, read_gnome(PAC).unwrap_or_default()));
    let kde = is_kde().then(|| {
        let proxy_type = read_kde(KDE_TYPE).filter(|val| !val.is_empty()).unwrap_or_else(|| "0".to_owned());
        let pac = read_kde(KDE_PAC).unwrap_or_default();
        (proxy_type, pac)
    });
    if gnome.is_none() && kde.is_none() {
        return None;
    }
    let (gnome_mode, gnome_pac) = gnome.unwrap_or_else(|| ("none".to_owned(), String::new()));
    let (kde_type, kde_pac) = kde.unwrap_or_else(|| ("0".to_owned(), String::new()));
    Some(encode(&SavedState {
        gnome_mode,
        gnome_pac,
        kde_type,
        kde_pac,
    }))
}

pub fn apply(pac_url: &str) -> Result<(), TransportError> {
    if is_kde() {
        apply_kde(pac_url)?;
        let _ = apply_gnome(pac_url);
        Ok(())
    } else {
        apply_gnome(pac_url)
    }
}

pub fn restore(previous: Option<&str>) {
    let state = previous.and_then(decode).unwrap_or_default();
    if is_kde() {
        let _ = write_kde(KDE_PAC, &state.kde_pac);
        let _ = write_kde(KDE_TYPE, &state.kde_type);
        notify_kde();
    }
    let _ = write_gnome(PAC, &state.gnome_pac);
    let _ = write_gnome(MODE, &state.gnome_mode);
}

pub fn saved_backup() -> Option<Option<String>> {
    let saved = std::fs::read_to_string(backup_path()?).ok()?;
    Some(Some(saved.trim_end().to_owned()).filter(|state| !state.is_empty()))
}

pub fn save_backup(previous: Option<&str>) -> Result<(), TransportError> {
    let path = backup_path().ok_or_else(|| TransportError::SystemProxy("no state directory for the proxy backup".to_owned()))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, previous.unwrap_or_default())?;
    Ok(())
}

pub fn drop_backup() {
    if let Some(path) = backup_path() {
        let _ = std::fs::remove_file(path);
    }
}

fn backup_path() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))?;
    Some(state.join("sulaq").join(BACKUP_FILE))
}

fn encode(state: &SavedState) -> String {
    format!(
        "{SNAPSHOT_V2}\n{}\n{}\n{}\n{}",
        state.gnome_mode, state.gnome_pac, state.kde_type, state.kde_pac
    )
}

fn decode(raw: &str) -> Option<SavedState> {
    let mut lines = raw.split('\n');
    let first = lines.next()?;
    if first == SNAPSHOT_V2 {
        let gnome_mode = lines.next().unwrap_or("none");
        let gnome_pac = lines.next().unwrap_or("");
        let kde_type = lines.next().unwrap_or("0");
        let kde_pac = lines.next().unwrap_or("");
        if !matches!(gnome_mode, "none" | "manual" | "auto") {
            return None;
        }
        let valid_kde = matches!(kde_type, "0" | "1" | "2" | "3" | "4");
        return Some(SavedState {
            gnome_mode: gnome_mode.to_owned(),
            gnome_pac: gnome_pac.to_owned(),
            kde_type: if valid_kde { kde_type.to_owned() } else { "0".to_owned() },
            kde_pac: kde_pac.to_owned(),
        });
    }
    let pac = lines.next().unwrap_or("");
    matches!(first, "none" | "manual" | "auto").then(|| SavedState {
        gnome_mode: first.to_owned(),
        gnome_pac: pac.to_owned(),
        ..SavedState::default()
    })
}

fn is_kde() -> bool {
    is_kde_env(
        std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref(),
        std::env::var("DESKTOP_SESSION").ok().as_deref(),
    )
}

fn is_kde_env(current_desktop: Option<&str>, session: Option<&str>) -> bool {
    [current_desktop, session]
        .into_iter()
        .flatten()
        .any(|value| {
            let lower = value.to_ascii_lowercase();
            lower.contains("kde") || lower.contains("plasma")
        })
}

fn kde_tools() -> Option<(&'static str, &'static str)> {
    const PAIRS: &[(&str, &str)] = &[
        ("kreadconfig6", "kwriteconfig6"),
        ("kreadconfig5", "kwriteconfig5"),
    ];
    PAIRS.iter().copied().find(|(_, writer)| command_on_path(writer))
}

fn command_on_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| dir.join(name).is_file())
    })
}

fn kde_active_pac() -> Option<String> {
    (read_kde(KDE_TYPE)?.trim() == KDE_AUTOMATIC)
        .then(|| read_kde(KDE_PAC))
        .flatten()
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
}

fn read_kde(key: &str) -> Option<String> {
    let (reader, _) = kde_tools()?;
    let output = Command::new(reader)
        .args(["--file", KDE_FILE, "--group", KDE_GROUP, "--key", key])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn write_kde(key: &str, value: &str) -> Result<(), TransportError> {
    let (_, writer) = kde_tools()
        .ok_or_else(|| TransportError::SystemProxy("kwriteconfig is not available".to_owned()))?;
    let status = Command::new(writer)
        .args(["--file", KDE_FILE, "--group", KDE_GROUP, "--key", key, value])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| TransportError::SystemProxy(format!("{writer} failed: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(TransportError::SystemProxy(format!("{writer} could not set {key}")))
    }
}

fn apply_kde(pac_url: &str) -> Result<(), TransportError> {
    write_kde(KDE_PAC, pac_url)?;
    write_kde(KDE_TYPE, KDE_AUTOMATIC)?;
    notify_kde();
    Ok(())
}

fn notify_kde() {
    let _ = Command::new("dbus-send")
        .args([
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn gnome_active_pac() -> Option<String> {
    (read_gnome(MODE)? == AUTOMATIC).then(|| read_gnome(PAC)).flatten().filter(|url| !url.is_empty())
}

fn apply_gnome(pac_url: &str) -> Result<(), TransportError> {
    write_gnome(PAC, pac_url)?;
    write_gnome(MODE, AUTOMATIC)
}

fn read_gnome(key: &str) -> Option<String> {
    let output = Command::new("gsettings").args(["get", SCHEMA, key]).stderr(Stdio::null()).output().ok()?;
    output.status.success().then(|| unquote(String::from_utf8_lossy(&output.stdout).trim()))
}

fn write_gnome(key: &str, value: &str) -> Result<(), TransportError> {
    let status = Command::new("gsettings")
        .args(["set", SCHEMA, key, value])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| TransportError::SystemProxy(format!("gsettings is not available: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(TransportError::SystemProxy(format!("gsettings could not set {key}")))
    }
}

fn unquote(printed: &str) -> String {
    let single = printed.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\''));
    let double = printed.strip_prefix('"').and_then(|rest| rest.strip_suffix('"'));
    let Some(inner) = single.or(double) else {
        return printed.to_owned();
    };
    let mut plain = String::with_capacity(inner.len());
    let mut escaped = false;
    for character in inner.chars() {
        if escaped || character != '\\' {
            plain.push(character);
            escaped = false;
        } else {
            escaped = true;
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_v2_and_legacy_proxy_snapshots() {
        let state = SavedState {
            gnome_mode: "auto".to_owned(),
            gnome_pac: "http://127.0.0.1:8088/a.pac".to_owned(),
            kde_type: "2".to_owned(),
            kde_pac: "http://127.0.0.1:8088/b.pac".to_owned(),
        };
        assert_eq!(decode(&encode(&state)), Some(state));
        assert_eq!(
            decode("manual\nhttp://old.pac"),
            Some(SavedState {
                gnome_mode: "manual".to_owned(),
                gnome_pac: "http://old.pac".to_owned(),
                kde_type: "0".to_owned(),
                kde_pac: String::new(),
            })
        );
    }

    #[test]
    fn detects_kde_desktop_environment() {
        assert!(is_kde_env(Some("KDE"), None));
        assert!(is_kde_env(None, Some("plasma")));
        assert!(!is_kde_env(Some("ubuntu:GNOME"), Some("ubuntu")));
    }
}
