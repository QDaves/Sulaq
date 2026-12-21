pub mod align;
pub mod export;
mod flow;
pub mod html5;
pub mod known;
pub mod live;
mod model;
mod output;
mod structure;
pub mod transfer;

pub use output::{
    CATALOG_SOURCE, Candidate, Extraction, LOCKED_NAMES, NameSource, Record, alignment_reference, candidate, html5_catalog,
    html5_catalog_fresh, html5_catalog_static, html5_known, paired_confidence, html5_inherit, html5_second_round, html5_second_round_fresh, html5_second_round_static, is_releasable, round_two_confidence,
};

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub use model::{ClassNode, Construction, FieldNode, Message, MethodContext, MethodNode, Platform, Profile, Side, number_text};
pub use structure::to_structure;

#[derive(Debug, Error)]
pub enum ExtractError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("asar: {0}")]
    Asar(String),
    #[error("javascript: {0}")]
    Script(String),
    #[error("registry: {0}")]
    Registry(String),
}

const EMBEDDED_REFERENCES: &[u8] = include_bytes!("../../data/air_references.json.gz");

pub fn embedded_references() -> &'static [Profile] {
    static PROFILES: std::sync::OnceLock<Vec<Profile>> = std::sync::OnceLock::new();
    PROFILES.get_or_init(|| {
        use std::io::Read;
        let mut raw = Vec::new();
        if flate2::read::GzDecoder::new(EMBEDDED_REFERENCES).read_to_end(&mut raw).is_err() {
            return Vec::new();
        }
        serde_json::from_slice(&raw).unwrap_or_default()
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 15), 16).unwrap_or('0'));
    }
    text
}

pub fn fingerprint(platform: Platform, message: &Message) -> String {
    let prefix = match (platform, message.side) {
        (Platform::Html5, Side::In) => "h5in1",
        (Platform::Html5, Side::Out) => "h5out1",
        (Platform::Air, Side::In) => "airin1",
        (Platform::Air, Side::Out) => "airout1",
    };
    let canonical = match message.side {
        Side::In => format!("in|{}", message.tokens),
        Side::Out => format!(
            "out|{}|{}|{}|{}",
            message.arity,
            message.elements,
            message.loops,
            message.literals.join("\u{1f}")
        ),
    };
    format!("{prefix}:{}", &sha256_hex(canonical.as_bytes())[..32])
}

pub fn unique_fingerprints(platform: Platform, messages: &[Message]) -> HashMap<(Side, u16), String> {
    let mut counts: HashMap<(Side, String), usize> = HashMap::new();
    let prints: Vec<_> = messages.iter().map(|message| (message.side, message.id, fingerprint(platform, message))).collect();
    for (side, _, print) in &prints {
        *counts.entry((*side, print.clone())).or_default() += 1;
    }
    prints
        .into_iter()
        .filter(|(side, _, print)| counts.get(&(*side, print.clone())) == Some(&1))
        .map(|(side, id, print)| ((side, id), print))
        .collect()
}
