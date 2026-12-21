use std::io::{Read, Write};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use super::output::Record;
use super::Profile;

const EMBEDDED: &[u8] = include_bytes!("../../data/html5_known.json.gz");
const EMBEDDED_SECOND: &[u8] = include_bytes!("../../data/html5_known_second.json.gz");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownBuild {
    pub target: String,
    pub references: Vec<String>,
    pub records: Vec<Record>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

fn decode(bytes: &[u8]) -> Vec<KnownBuild> {
    let mut raw = Vec::new();
    if flate2::read::GzDecoder::new(bytes).read_to_end(&mut raw).is_err() {
        return Vec::new();
    }
    serde_json::from_slice(&raw).unwrap_or_default()
}

pub fn builds() -> &'static [KnownBuild] {
    embedded()
}

fn embedded() -> &'static [KnownBuild] {
    static BUILDS: OnceLock<Vec<KnownBuild>> = OnceLock::new();
    BUILDS.get_or_init(|| decode(EMBEDDED))
}

pub fn key(target: &Profile, references: &[Profile]) -> Option<(String, Vec<String>)> {
    if target.source_sha256.is_empty() || references.iter().any(|reference| reference.source_sha256.is_empty()) {
        return None;
    }
    Some((target.source_sha256.clone(), references.iter().map(|reference| reference.source_sha256.clone()).collect()))
}

fn second_round() -> &'static [KnownBuild] {
    static BUILDS: OnceLock<Vec<KnownBuild>> = OnceLock::new();
    BUILDS.get_or_init(|| decode(EMBEDDED_SECOND))
}

fn find(builds: &'static [KnownBuild], target: &Profile, references: &[Profile]) -> Option<&'static [Record]> {
    let (target, references) = key(target, references)?;
    builds.iter().find(|build| build.target == target && build.references == references).map(|build| build.records.as_slice())
}

pub fn lookup(target: &Profile, references: &[Profile]) -> Option<&'static [Record]> {
    find(embedded(), target, references)
}

pub fn lookup_second_round(target: &Profile, references: &[Profile]) -> Option<&'static [Record]> {
    find(second_round(), target, references)
}

pub fn by_build(build: &str, references: &[Profile]) -> Option<&'static KnownBuild> {
    if build.is_empty() || references.iter().any(|reference| reference.source_sha256.is_empty()) {
        return None;
    }
    embedded().iter().find(|known| {
        known.build.as_deref() == Some(build)
            && known.references.len() == references.len()
            && known.references.iter().zip(references).all(|(hash, reference)| *hash == reference.source_sha256)
    })
}

pub fn warm() {
    let _ = embedded();
}

pub fn encode(builds: &[KnownBuild]) -> std::io::Result<Vec<u8>> {
    let json = serde_json::to_vec(builds).map_err(std::io::Error::other)?;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&json)?;
    encoder.finish()
}
