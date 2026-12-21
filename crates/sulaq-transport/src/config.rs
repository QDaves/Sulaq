use serde::{Deserialize, Serialize};
use sulaq_packet::ClientKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotelTarget {
    pub domain: String,
    pub port: u16,
    pub client: ClientKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    Hosts,
    HttpMitm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub fn default_html5_hotels() -> Vec<HotelTarget> {
    const DOMAINS: &[&str] = &[
        "game-us.habbo.com",
        "game-de.habbo.com",
        "game-br.habbo.com",
        "game-es.habbo.com",
        "game-fi.habbo.com",
        "game-fr.habbo.com",
        "game-it.habbo.com",
        "game-nl.habbo.com",
        "game-tr.habbo.com",
        "game-s2.habbo.com",
    ];
    DOMAINS
        .iter()
        .map(|&d| HotelTarget {
            domain: d.to_owned(),
            port: 30001,
            client: ClientKind::Html5,
        })
        .collect()
}
