use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::TransportError;

const SCHEMA: &str = "org.gnome.system.proxy";
const MODE: &str = "mode";
const PAC: &str = "autoconfig-url";
const AUTOMATIC: &str = "auto";
const BACKUP_FILE: &str = "system-proxy";

pub fn active_pac() -> Option<String> {
    (read(MODE)? == AUTOMATIC).then(|| read(PAC)).flatten().filter(|url| !url.is_empty())
}

pub fn snapshot() -> Option<String> {
    let mode = read(MODE)?;
    Some(encode(&mode, &read(PAC).unwrap_or_default()))
}

pub fn apply(pac_url: &str) -> Result<(), TransportError> {
    write(PAC, pac_url)?;
    write(MODE, AUTOMATIC)
}

pub fn restore(previous: Option<&str>) {
    let (mode, pac) = previous.and_then(decode).unwrap_or(("none", ""));
    let _ = write(PAC, pac);
    let _ = write(MODE, mode);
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

fn encode(mode: &str, pac: &str) -> String {
    format!("{mode}\n{pac}")
}

fn decode(state: &str) -> Option<(&str, &str)> {
    let (mode, pac) = state.split_once('\n').unwrap_or((state, ""));
    matches!(mode, "none" | "manual" | "auto").then_some((mode, pac))
}

fn read(key: &str) -> Option<String> {
    let output = Command::new("gsettings").args(["get", SCHEMA, key]).stderr(Stdio::null()).output().ok()?;
    output.status.success().then(|| unquote(String::from_utf8_lossy(&output.stdout).trim()))
}

fn write(key: &str, value: &str) -> Result<(), TransportError> {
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
