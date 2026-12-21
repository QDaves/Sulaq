use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize};
use sulaq_packet::ClientKind;

use super::Side;
use super::output::{NameSource, Record};

pub const LIVE_CONFIDENCE: f64 = 0.99;
pub const CLUSTER_CONFIDENCE: f64 = 0.96;
pub const CODE_CONFIDENCE: f64 = 0.97;
pub const CAPTURE_VERSION: u32 = 2;
const EMBEDDED: &str = include_str!("../../data/html5_live.json");

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTag {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "known_client")]
    pub client: Option<ClientKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotel: Option<String>,
}

fn known_client<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<ClientKind>, D::Error> {
    let stored = Option::<String>::deserialize(deserializer)?;
    Ok(stored.and_then(|name| serde_json::from_value(serde_json::Value::String(name)).ok()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Basis {
    Marker,
    Sequence,
    Content,
    Assigned,
    Cluster,
    Code,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveName {
    pub side: Side,
    pub id: u16,
    pub name: String,
    pub marker: String,
    pub basis: Basis,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clash {
    Released(String),
    Taken(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub found: LiveName,
    pub clash: Clash,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub found: Vec<LiveName>,
    pub confirmed: Vec<LiveName>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone)]
pub struct Ledger {
    released: HashMap<(Side, u16), String>,
    owners: HashMap<(Side, String), u16>,
}

pub fn is_open(record: &Record) -> bool {
    record.name.is_none() || record.name_source == NameSource::Derived
}

impl Ledger {
    pub fn new(records: &[Record]) -> Self {
        let mut released = HashMap::new();
        let mut owners = HashMap::new();
        for record in records.iter().filter(|record| !is_open(record)) {
            if let Some(name) = &record.name {
                released.insert((record.side, record.id), name.clone());
                owners.insert((record.side, name.clone()), record.id);
            }
        }
        Self { released, owners }
    }

    fn judge(&self, found: LiveName, outcome: &mut Outcome) {
        if let Some(released) = self.released.get(&(found.side, found.id)) {
            if *released == found.name {
                outcome.confirmed.push(found);
            } else {
                let clash = Clash::Released(released.clone());
                outcome.conflicts.push(Conflict { found, clash });
            }
            return;
        }
        if let Some(&other) = self.owners.get(&(found.side, found.name.clone())) {
            outcome.conflicts.push(Conflict { found, clash: Clash::Taken(other) });
            return;
        }
        outcome.found.push(found);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    pub side: Side,
    pub id: u16,
    pub name: String,
    pub marker: String,
    pub basis: Basis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
}

pub fn embedded() -> &'static [Entry] {
    static ENTRIES: OnceLock<Vec<Entry>> = OnceLock::new();
    ENTRIES.get_or_init(|| serde_json::from_str(EMBEDDED).unwrap_or_default())
}

const ANCHOR_CONFIDENCE: f64 = 0.96;

fn build_number(build: Option<&str>) -> u64 {
    build.and_then(|value| value.split('_').next()).and_then(|value| value.parse().ok()).unwrap_or(0)
}

fn shape(record: &Record) -> (Side, Option<&str>, bool) {
    (record.side, record.structure.as_deref(), record.parser.is_some())
}

fn in_registry_order(records: &[Record]) -> Option<Vec<&Record>> {
    let mut ordered: Vec<&Record> = records.iter().collect();
    ordered.sort_by_key(|record| record.ordinal);
    let distinct: HashSet<i32> = ordered.iter().map(|record| record.ordinal).collect();
    (distinct.len() == ordered.len() && ordered.len() > 1).then_some(ordered)
}

fn anchors<'a>(records: &[&'a Record]) -> HashMap<(Side, &'a str), usize> {
    let mut seen: HashMap<(Side, &str), Option<usize>> = HashMap::new();
    for (index, record) in records.iter().enumerate() {
        if record.confidence < ANCHOR_CONFIDENCE {
            continue;
        }
        if let Some(name) = record.name.as_deref() {
            seen.entry((record.side, name)).and_modify(|slot| *slot = None).or_insert(Some(index));
        }
    }
    seen.into_iter().filter_map(|(key, index)| index.map(|index| (key, index))).collect()
}

fn match_gap(previous: &[&Record], current: &[&Record], pairs: &mut Vec<(usize, usize)>, offset: (usize, usize)) {
    if previous.len() == current.len() {
        for (index, (left, right)) in previous.iter().zip(current).enumerate() {
            if shape(left) == shape(right) {
                pairs.push((offset.0 + index, offset.1 + index));
            }
        }
        return;
    }
    let shapes: HashMap<_, usize> = previous.iter().map(|record| shape(record)).fold(HashMap::new(), |mut counts, key| {
        *counts.entry(key).or_insert(0) += 1;
        counts
    });
    let mut current_counts: HashMap<_, usize> = HashMap::new();
    for record in current {
        *current_counts.entry(shape(record)).or_insert(0) += 1;
    }
    for (left_index, left) in previous.iter().enumerate() {
        let key = shape(left);
        if shapes.get(&key) == Some(&1) && current_counts.get(&key) == Some(&1)
            && let Some(right_index) = current.iter().position(|record| shape(record) == key)
        {
            pairs.push((offset.0 + left_index, offset.1 + right_index));
        }
    }
}

fn align_builds(previous: &[&Record], current: &[&Record]) -> Vec<(usize, usize)> {
    let left = anchors(previous);
    let right = anchors(current);
    let mut fixed: Vec<(usize, usize)> = left
        .iter()
        .filter_map(|(key, index)| right.get(key).map(|other| (*index, *other)))
        .collect();
    fixed.sort_unstable();
    let mut monotone: Vec<(usize, usize)> = Vec::with_capacity(fixed.len());
    for pair in fixed {
        if monotone.last().is_none_or(|last| pair.1 > last.1) {
            monotone.push(pair);
        }
    }
    let mut pairs = monotone.clone();
    let mut start = (0usize, 0usize);
    for &(left_index, right_index) in monotone.iter().chain(std::iter::once(&(previous.len(), current.len()))) {
        if left_index >= start.0 && right_index >= start.1 {
            match_gap(&previous[start.0..left_index], &current[start.1..right_index], &mut pairs, start);
        }
        start = (left_index + 1, right_index + 1);
    }
    pairs
}

pub fn carry(records: &[Record], target: &str, build: Option<&str>, entries: &[Entry], known: &[super::known::KnownBuild]) -> Vec<Entry> {
    let Some(current) = in_registry_order(records) else {
        return Vec::new();
    };
    let wanted = build_number(build);
    let Some(source) = known
        .iter()
        .filter(|candidate| candidate.target != target && entries.iter().any(|entry| entry.target == candidate.target))
        .filter(|candidate| wanted == 0 || build_number(candidate.build.as_deref()) < wanted)
        .max_by_key(|candidate| build_number(candidate.build.as_deref()))
    else {
        return Vec::new();
    };
    let Some(previous) = in_registry_order(&source.records) else {
        return Vec::new();
    };
    let mapping: HashMap<(Side, u16), (Side, u16)> = align_builds(&previous, &current)
        .into_iter()
        .map(|(left, right)| ((previous[left].side, previous[left].id), (current[right].side, current[right].id)))
        .collect();
    let origin = source.build.clone().unwrap_or_else(|| source.target.clone());
    entries
        .iter()
        .filter(|entry| entry.target == source.target)
        .filter_map(|entry| {
            let (side, id) = mapping.get(&(entry.side, entry.id))?;
            (*side == entry.side).then(|| Entry {
                target: target.to_owned(),
                build: build.map(str::to_owned),
                side: *side,
                id: *id,
                name: entry.name.clone(),
                marker: format!("carry:{origin}:{}", entry.id),
                basis: entry.basis,
                confidence: entry.confidence,
            })
        })
        .collect()
}

pub fn overlay(records: &mut [Record], target: &str, entries: &[Entry]) -> Vec<Conflict> {
    let mut outcome = Outcome::default();
    let ledger = Ledger::new(records);
    let wanted: HashMap<(Side, u16), f64> = entries
        .iter()
        .filter(|entry| entry.target == target)
        .filter_map(|entry| entry.confidence.map(|confidence| ((entry.side, entry.id), confidence.clamp(0.0, LIVE_CONFIDENCE))))
        .collect();
    for entry in entries.iter().filter(|entry| entry.target == target) {
        let found = LiveName {
            side: entry.side,
            id: entry.id,
            name: entry.name.clone(),
            marker: entry.marker.clone(),
            basis: entry.basis,
        };
        if records.iter().any(|record| record.side == found.side && record.id == found.id) {
            ledger.judge(found, &mut outcome);
        }
    }
    let mut taken: HashSet<(Side, String)> = HashSet::new();
    for found in outcome.found {
        if !taken.insert((found.side, found.name.clone())) {
            continue;
        }
        if let Some(record) = records.iter_mut().find(|record| record.side == found.side && record.id == found.id) {
            let basis = match found.basis {
                Basis::Marker => "marker",
                Basis::Sequence => "sequence",
                Basis::Content => "content",
                Basis::Assigned => "assigned",
                Basis::Cluster => "cluster",
                Basis::Code => "code",
            };
            record.name = Some(found.name.clone());
            record.proposed = Some(found.name.clone());
            record.paired = None;
            record.confidence = wanted.get(&(found.side, found.id)).copied().unwrap_or(match found.basis {
                Basis::Cluster => CLUSTER_CONFIDENCE,
                Basis::Code => CODE_CONFIDENCE,
                _ => LIVE_CONFIDENCE,
            });
            record.name_source = NameSource::Live;
            record.method = Some(format!("live:{basis}:{}", found.marker));
        }
    }
    outcome.conflicts
}
