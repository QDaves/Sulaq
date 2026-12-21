use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sulaq_core::{InterceptRule, write_atomic};
use sulaq_packet::{ClientKind, Direction};
use sulaq_transport::ProxyMode;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedSocks {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_socks_port")]
    pub port: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub pass: String,
}

fn default_socks_port() -> String {
    "1080".to_owned()
}

impl Default for SavedSocks {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: default_socks_port(),
            user: String::new(),
            pass: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedHistoryItem {
    pub direction: Direction,
    pub expression: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedSettings {
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub use_custom_server: bool,
    #[serde(default)]
    pub use_sulek: bool,
    pub proxy_mode: ProxyMode,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub ui_language: Option<String>,
    #[serde(default)]
    pub dark_theme: Option<bool>,
    #[serde(default = "default_client", with = "stored_client")]
    pub last_client: ClientKind,
    #[serde(default)]
    pub custom_hotel: String,
    #[serde(default = "default_developer_mode")]
    pub developer_mode: bool,
    #[serde(default)]
    pub always_on_top: bool,
    #[serde(default)]
    pub always_admin: bool,
    #[serde(default)]
    pub packet_view: i32,
    #[serde(default)]
    pub layout: SavedLayout,
    #[serde(default = "default_packet_wrap")]
    pub packet_wrap: bool,
    #[serde(default)]
    pub socks: SavedSocks,
    #[serde(default)]
    pub inject_history: Vec<SavedHistoryItem>,
    #[serde(default)]
    pub rules: Vec<InterceptRule>,
    #[serde(default = "default_update_check")]
    pub update_check: bool,
    #[serde(default)]
    pub last_hotel: String,
}

fn default_developer_mode() -> bool {
    true
}

fn default_packet_wrap() -> bool {
    true
}

fn default_update_check() -> bool {
    true
}

fn default_client() -> ClientKind {
    ClientKind::Html5
}

mod stored_client {
    use serde::de::IgnoredAny;
    use serde::{Deserialize, Deserializer, Serializer};
    use sulaq_packet::ClientKind;

    pub fn serialize<S: Serializer>(kind: &ClientKind, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(match kind {
            ClientKind::Html5 => 0,
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ClientKind, D::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Ok(ClientKind::Html5)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SavedLayout {
    #[serde(default = "default_shown")]
    pub sidebar_open: bool,
    #[serde(default = "default_shown")]
    pub inspector_open: bool,
    #[serde(default = "default_inspector_width")]
    pub inspector_width: f32,
}

fn default_shown() -> bool {
    true
}

fn default_inspector_width() -> f32 {
    360.0
}

impl Default for SavedLayout {
    fn default() -> Self {
        Self {
            sidebar_open: true,
            inspector_open: true,
            inspector_width: default_inspector_width(),
        }
    }
}

impl SavedSettings {
    pub fn chosen_language(&self) -> Option<&str> {
        self.ui_language
            .as_deref()
            .or_else(|| self.language.as_deref().filter(|code| *code != "en"))
    }
}

impl Default for SavedSettings {
    fn default() -> Self {
        Self {
            api_url: String::new(),
            use_custom_server: false,
            use_sulek: false,
            proxy_mode: ProxyMode::Hosts,
            language: None,
            ui_language: None,
            dark_theme: None,
            last_client: default_client(),
            custom_hotel: String::new(),
            developer_mode: default_developer_mode(),
            always_on_top: false,
            always_admin: false,
            packet_view: 0,
            layout: SavedLayout::default(),
            packet_wrap: default_packet_wrap(),
            socks: SavedSocks::default(),
            inject_history: Vec::new(),
            rules: Vec::new(),
            update_check: default_update_check(),
            last_hotel: String::new(),
        }
    }
}

pub fn load_settings(dir: &Path) -> SavedSettings {
    let path = dir.join("settings.json");
    let raw = match read_patiently(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return SavedSettings::default(),
        Err(_) => {
            keep_copy(dir, &path);
            return SavedSettings::default();
        }
    };
    serde_json::from_slice(&raw).unwrap_or_else(|_| {
        keep_copy(dir, &path);
        SavedSettings::default()
    })
}

fn read_patiently(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut attempts = 0;
    loop {
        match fs::read(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound && attempts < 4 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            outcome => return outcome,
        }
    }
}

fn keep_copy(dir: &Path, path: &Path) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    if let Err(error) = fs::copy(path, dir.join(format!("settings.json.corrupt-{stamp}"))) {
        crate::logfile::write("settings", &format!("corrupt backup failed: {error}"));
    }
}

pub fn save_settings(dir: &Path, settings: &SavedSettings) {
    let json = match serde_json::to_string_pretty(settings) {
        Ok(text) => text,
        Err(error) => {
            crate::logfile::write("settings", &format!("serialize failed: {error}"));
            return;
        }
    };
    if let Err(error) = write_atomic(&dir.join("settings.json"), json.as_bytes()) {
        crate::logfile::write("settings", &format!("save failed: {error}"));
    }
}
