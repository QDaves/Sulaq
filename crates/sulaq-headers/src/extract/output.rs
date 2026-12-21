use std::collections::{BTreeMap, HashMap};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sulaq_packet::ClientKind;

use super::align::{self, Evidence, NameList as AlignNames, Rule};
use super::transfer::{self, RELEASE_THRESHOLD};
use crate::RELEASE_CONFIDENCE;
use super::{Platform, Profile, Side, to_structure, unique_fingerprints};
use crate::catalog::{Catalog, Entry, Trust};

pub const CATALOG_SOURCE: &str = "Sulek";
pub const LOCKED_NAMES: [&str; 3] = ["ObjectAdd", "ObjectRemove", "ObjectUpdate"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    Class,
    PrivateNs,
    Constructor,
    ParserNs,
    SignatureDb,
    StructureHash,
    Usage,
    CrossClient,
    Aligned,
    ErrorText,
    NameList,
    Derived,
    Inherited,
    Live,
    Synthetic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub side: Side,
    pub id: u16,
    pub name: Option<String>,
    pub proposed: Option<String>,
    pub confidence: f64,
    pub name_source: NameSource,
    pub method: Option<String>,
    pub class: String,
    pub parser: Option<String>,
    pub hash: Option<String>,
    pub structure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired: Option<String>,
    #[serde(default)]
    pub ordinal: i32,
}

#[derive(Debug, Clone)]
pub struct Extraction {
    pub catalog: Catalog,
    pub records: Vec<Record>,
    pub build: Option<String>,
    pub protocol: Option<String>,
    pub source_sha256: String,
}

impl Extraction {
    pub fn record(&self, side: Side, id: u16) -> Option<&Record> {
        self.records
            .binary_search_by(|record| (record.side, record.id).cmp(&(side, id)))
            .ok()
            .and_then(|slot| self.records.get(slot))
    }

    pub fn named(&self, side: Side) -> usize {
        self.records.iter().filter(|record| record.side == side && record.name.is_some()).count()
    }
}

pub fn is_releasable(name: &str, confidence: f64) -> bool {
    confidence >= RELEASE_THRESHOLD - 1e-9 && !LOCKED_NAMES.contains(&name)
}

const ALIGNED_CAP: f64 = 0.97;
const AGREED_CAP: f64 = 0.99;
const NAME_LIST_CONFIDENCE: f64 = 0.9;
const DERIVED_CONFIDENCE: f64 = 0.5;
const CONTESTED_CAP: f64 = 0.5;
const MINIMUM_SAMPLE: f64 = 100.0;
const CALIBRATED_GROUPS: &[(&str, f64, f64)] = &[
    ("settled", 687.0, 1.01),
    ("transfer", 933.0, 2.53),
    ("order", 530.0, 0.0),
    ("unsettled", 265.0, 38.25),
    ("conflict", 54.0, 4.6),
];
const ROUND_TWO: (f64, f64) = (79.0, 1.0);
const WILSON_Z: f64 = 1.96;
const UNRELIABLE_KINDS: &[&str] = &["align:arguments+flow", "align:call", "align:flow", "transfer:residual_unique"];
const SITE_FLOW: (f64, f64, f64) = (491.0, 0.0, 28.0);
const SITE_FLOW_AGREED: (f64, f64, f64) = (5055.0, 0.0, 339.0);
const NEIGHBOR_FLOW: (f64, f64, f64) = (32.0, 0.0, 6.0);
const NEIGHBOR_FLOW_AGREED: (f64, f64, f64) = (1236.0, 0.0, 123.0);
const CALLER_FLOW: (f64, f64, f64) = (98.0, 0.0, 19.0);
const CALLER_FLOW_AGREED: (f64, f64, f64) = (689.0, 0.0, 202.0);
const POOLED_FLOW: (f64, f64, f64) = (519.0, 0.0, 79.0);
const ORDER: (f64, f64, f64) = (4570.0, 0.0, 530.0);

fn rule_confidence(rule: Rule) -> f64 {
    let (good, bad, distinct): (f64, f64, f64) = match rule {
        Rule::Site => (5679.0, 0.0, 345.0),
        Rule::Neighbor => (3850.0, 0.0, 194.0),
        Rule::Caller => (736.0, 0.0, 232.0),
        Rule::Similar => (1485.0, 0.0, 79.0),
        Rule::Constant => (79.0, 0.0, 18.0),
        Rule::Arguments => (58.0, 0.0, 23.0),
        Rule::Reference => (94.0, 0.0, 9.0),
        Rule::Call => (42.0, 0.0, 8.0),
        Rule::Body => (16.0, 0.0, 8.0),
        Rule::Order | Rule::OrderRun => ORDER,
        Rule::Hub | Rule::Flow => (0.0, 0.0, 0.0),
    };
    if !rule.calibrated() || bad > 0.0 || distinct < MINIMUM_SAMPLE {
        return CONTESTED_CAP;
    }
    ((good + 1.0) / (good + bad + 2.0)).min(ALIGNED_CAP)
}

fn flow_confidence(rule: Rule, agreed: bool) -> f64 {
    let (good, bad, distinct): (f64, f64, f64) = match (rule, agreed) {
        (Rule::Site, true) => (SITE_FLOW_AGREED.0, SITE_FLOW_AGREED.1, SITE_FLOW_AGREED.2),
        (Rule::Site, false) => (SITE_FLOW.0, SITE_FLOW.1, SITE_FLOW.2),
        (Rule::Neighbor, true) => (NEIGHBOR_FLOW_AGREED.0, NEIGHBOR_FLOW_AGREED.1, NEIGHBOR_FLOW_AGREED.2),
        (Rule::Neighbor, false) => (NEIGHBOR_FLOW.0, NEIGHBOR_FLOW.1, NEIGHBOR_FLOW.2),
        (Rule::Caller, true) => (CALLER_FLOW_AGREED.0, CALLER_FLOW_AGREED.1, CALLER_FLOW_AGREED.2),
        (Rule::Caller, false) => (CALLER_FLOW.0, CALLER_FLOW.1, CALLER_FLOW.2),
        (Rule::Reference | Rule::Similar | Rule::Arguments | Rule::Constant | Rule::Flow, _) => (POOLED_FLOW.0, POOLED_FLOW.1, POOLED_FLOW.2),
        (Rule::Call | Rule::Body | Rule::Hub | Rule::Order | Rule::OrderRun, _) => (0.0, 0.0, 0.0),
    };
    if bad > 0.0 || distinct < MINIMUM_SAMPLE {
        return CONTESTED_CAP;
    }
    ((good + 1.0) / (good + bad + 2.0)).min(ALIGNED_CAP)
}

fn aligned_confidence(found: &align::Aligned, agreed: bool) -> f64 {
    if found.contested {
        return CONTESTED_CAP;
    }
    if found.flow {
        return match found.evidence {
            Evidence::Aligned(rule) => flow_confidence(rule, agreed),
            _ => CONTESTED_CAP,
        };
    }
    match found.evidence {
        Evidence::Aligned(Rule::Site) if !agreed => CONTESTED_CAP,
        Evidence::Aligned(rule) => rule_confidence(rule),
        Evidence::ErrorText => AGREED_CAP,
        Evidence::NameList => NAME_LIST_CONFIDENCE,
        Evidence::Derived(_) => DERIVED_CONFIDENCE,
    }
}

fn evidence_confidence(found: &align::Aligned) -> f64 {
    aligned_confidence(found, false)
}

fn transfer_confidence(found: &transfer::Assignment) -> f64 {
    let proven = found.method.split('+').all(|part| {
        let label = part.split('@').next().unwrap_or_default();
        transfer::proven(found.side, label)
    });
    if proven { found.confidence } else { CONTESTED_CAP.min(found.confidence) }
}

fn evidence_source(evidence: Evidence) -> NameSource {
    match evidence {
        Evidence::Aligned(_) => NameSource::Aligned,
        Evidence::ErrorText => NameSource::ErrorText,
        Evidence::NameList => NameSource::NameList,
        Evidence::Derived(_) => NameSource::Derived,
    }
}

struct Choice {
    name: String,
    confidence: f64,
    source: NameSource,
    method: String,
    unlocked: bool,
    fallback: Option<(String, String)>,
}

fn choose(transferred: Option<&transfer::Assignment>, aligned: Option<&align::Aligned>) -> Option<Choice> {
    match (transferred, aligned) {
        (None, None) => None,
        (_, Some(found)) if found.evidence == Evidence::ErrorText => Some(Choice {
            name: found.name.clone(),
            confidence: AGREED_CAP,
            source: NameSource::ErrorText,
            method: found.label(),
            unlocked: true,
            fallback: None,
        }),
        (Some(found), None) => Some(Choice {
            name: found.name.clone(),
            confidence: transfer_confidence(found),
            source: NameSource::CrossClient,
            method: found.method.clone(),
            unlocked: false,
            fallback: None,
        }),
        (None, Some(found)) => Some(Choice {
            name: found.name.clone(),
            confidence: evidence_confidence(found),
            source: evidence_source(found.evidence),
            method: found.label(),
            unlocked: found.confirmed,
            fallback: found.fallback.clone().map(|(name, basis)| (name, Evidence::Derived(basis).label())),
        }),
        (Some(left), Some(right)) if matches!(right.evidence, Evidence::Derived(_)) => Some(Choice {
            name: left.name.clone(),
            confidence: transfer_confidence(left),
            source: NameSource::CrossClient,
            method: left.method.clone(),
            unlocked: false,
            fallback: Some((right.name.clone(), right.label())),
        }),
        (Some(left), Some(right))
            if (left.name == right.name || right.alias.as_deref() == Some(left.name.as_str())) && !right.contested =>
        {
            let aligned = matches!(right.evidence, Evidence::Aligned(_));
            let reproducible = !left.method.contains("ctx");
            let confidence = transfer_confidence(left).max(aligned_confidence(right, reproducible));
            Some(Choice {
                name: right.name.clone(),
                confidence,
                source: if aligned { NameSource::Aligned } else { NameSource::CrossClient },
                method: format!("{}+{}", left.method, right.label()),
                unlocked: right.confirmed || matches!(right.evidence, Evidence::Aligned(_)),
                fallback: right.fallback.clone().map(|(name, basis)| (name, Evidence::Derived(basis).label())),
            })
        }
        (Some(left), Some(right)) => {
            let (left_value, right_value) = (transfer_confidence(left), evidence_confidence(right));
            let proven = |value: f64| value >= RELEASE_THRESHOLD - 1e-9;
            if proven(left_value) && !proven(right_value) {
                return Some(Choice {
                    name: left.name.clone(),
                    confidence: left_value,
                    source: NameSource::CrossClient,
                    method: format!("{}|over:{}", left.method, right.label()),
                    unlocked: false,
                    fallback: None,
                });
            }
            if proven(right_value) && !proven(left_value) {
                return Some(Choice {
                    name: right.name.clone(),
                    confidence: right_value,
                    source: evidence_source(right.evidence),
                    method: format!("{}|over:{}", right.label(), left.method),
                    unlocked: right.confirmed,
                    fallback: None,
                });
            }
            Some(Choice {
                name: right.name.clone(),
                confidence: CONTESTED_CAP.min(right_value),
                source: evidence_source(right.evidence),
                method: format!("conflict:{}|{}", left.method, right.label()),
                unlocked: false,
                fallback: right.fallback.clone().map(|(name, basis)| (name, Evidence::Derived(basis).label())),
            })
        }
    }
}

pub fn alignment_reference(references: &[Profile]) -> Option<&Profile> {
    references.iter().filter(|profile| !profile.classes.is_empty()).max_by_key(|profile| profile.build.clone())
}

fn structure_of(side: Side, tokens: &str, unresolved: u32) -> Option<String> {
    match side {
        Side::In => to_structure(tokens, unresolved),
        Side::Out => None,
    }
}

pub fn html5_catalog(target: &Profile, references: &[Profile]) -> Extraction {
    match super::known::lookup(target, references) {
        Some(records) => finish(ClientKind::Html5, target, with_live(target, records.to_vec())),
        None => html5_catalog_fresh(target, references),
    }
}

pub fn html5_known(build: &str) -> Option<Extraction> {
    let known = super::known::by_build(build, super::embedded_references())?;
    let target = Profile {
        platform: Platform::Html5,
        build: known.build.clone(),
        protocol: known.protocol.clone(),
        source_sha256: known.target.clone(),
        messages: Vec::new(),
        contexts: Vec::new(),
        classes: Vec::new(),
    };
    Some(finish(ClientKind::Html5, &target, with_live(&target, known.records.clone())))
}

pub fn paired_confidence(record: &Record) -> Option<f64> {
    let name = record.paired.as_ref()?;
    if record.name.is_none() {
        return Some(record.confidence);
    }
    let method = record.method.as_deref().unwrap_or_default();
    let inner = method.split_once("|unreleased:").map_or(method, |(_, rest)| rest);
    let inner = inner.strip_suffix(&format!(":{name}")).unwrap_or(inner);
    Some(kind_confidence(&release_kind(inner), true).map_or(CONTESTED_CAP, |(_, confidence)| confidence))
}

pub fn html5_catalog_fresh(target: &Profile, references: &[Profile]) -> Extraction {
    catalog(target, references, DICTIONARY_ROUNDS)
}

pub fn html5_catalog_static(target: &Profile, references: &[Profile]) -> Vec<Record> {
    static_records(target, references, DICTIONARY_ROUNDS)
}

const DICTIONARY_ROUNDS: usize = 1;

type FirstRound = (HashMap<(Side, u16), String>, HashMap<(Side, u16), transfer::Assignment>);

pub(crate) fn catalog(target: &Profile, references: &[Profile], rounds: usize) -> Extraction {
    finish(ClientKind::Html5, target, with_live(target, static_records(target, references, rounds)))
}

fn static_records(target: &Profile, references: &[Profile], rounds: usize) -> Vec<Record> {
    let mut graphs: Vec<&Profile> = references.iter().filter(|profile| !profile.classes.is_empty()).collect();
    graphs.sort_by(|left, right| right.build.cmp(&left.build));
    if graphs.len() < 2 || target.classes.is_empty() {
        return aligned_records(target, references, graphs.first().copied().filter(|_| !target.classes.is_empty()), rounds);
    }
    let runs: Vec<Vec<Record>> = graphs.par_iter().map(|reference| aligned_records(target, references, Some(*reference), rounds)).collect();
    merge_references(runs)
}

fn released_static(record: &Record) -> bool {
    record.name.is_some() && !matches!(record.name_source, NameSource::Derived | NameSource::Synthetic)
}

fn strongest<'a>(list: &[&'a Record], score: impl Fn(&Record) -> f64) -> Option<&'a Record> {
    list.iter().copied().reduce(|best, next| if score(next) > score(best) { next } else { best })
}

fn merge_references(runs: Vec<Vec<Record>>) -> Vec<Record> {
    let mut runs = runs.into_iter();
    let Some(newest) = runs.next() else { return Vec::new() };
    let older: Vec<Vec<Record>> = runs.collect();
    newest
        .into_iter()
        .enumerate()
        .map(|(index, own)| {
            let all: Vec<&Record> = std::iter::once(&own)
                .chain(older.iter().filter_map(|run| run.get(index)))
                .filter(|record| record.side == own.side && record.id == own.id)
                .collect();
            let released: Vec<&Record> = all.iter().copied().filter(|record| released_static(record)).collect();
            let Some(best) = strongest(&released, |record| record.confidence) else {
                return strongest(&all, |record| candidate(record).map_or(-1.0, |found| found.confidence)).cloned().unwrap_or(own);
            };
            if released.iter().all(|record| record.name == best.name) {
                return best.clone();
            }
            let names: Vec<&str> = released.iter().filter_map(|record| record.name.as_deref()).collect();
            Record {
                name: None,
                proposed: best.name.clone(),
                paired: best.name.clone(),
                confidence: CONTESTED_CAP.min(best.confidence),
                method: Some(format!("conflict:references|{}", names.join("|"))),
                ..best.clone()
            }
        })
        .collect()
}

fn aligned_records(target: &Profile, references: &[Profile], reference: Option<&Profile>, rounds: usize) -> Vec<Record> {
    let mut seeds: HashMap<String, String> = HashMap::new();
    let mut pins: Vec<align::Pin> = Vec::new();
    let mut round = 0;
    let mut first: Option<FirstRound> = None;
    let (alignment, found) = loop {
        let mut alignment = match reference {
            Some(reference) => align::align_seeded(reference, target, AlignNames::embedded(), &seeds, &pins),
            None => align::Alignment::default(),
        };
        if rounds == 0 {
            alignment.labels.clear();
        }
        let (found, grown) = transfer::transfer_learning(target, references, &alignment.labels);
        let found = match &first {
            Some((names, assigned)) => extend_round(names, assigned, found),
            None => found,
        };
        round += 1;
        if round >= rounds || grown.len() <= seeds.len() {
            break (alignment, found);
        }
        seeds = grown;
        pins = aligned_pairs(target, &alignment);
        if first.is_none() {
            let names = alignment.named.iter().map(|item| ((item.side, item.id), item.name.clone())).collect();
            let assigned = found.into_iter().map(|assignment| ((assignment.side, assignment.id), assignment)).collect();
            first = Some((names, assigned));
        }
    };
    let assignments: HashMap<(Side, u16), transfer::Assignment> =
        found.into_iter().map(|assignment| ((assignment.side, assignment.id), assignment)).collect();
    let aligned: HashMap<(Side, u16), align::Aligned> =
        alignment.named.into_iter().map(|found| ((found.side, found.id), found)).collect();
    let hashes = unique_fingerprints(Platform::Html5, &target.messages);
    target
        .messages
        .iter()
        .map(|message| {
            let key = (message.side, message.id);
            let choice = choose(assignments.get(&key), aligned.get(&key));
            let confidence = choice.as_ref().map_or(0.0, |found| found.confidence);
            let proposed = choice.as_ref().map(|found| found.name.clone());
            let releasable = choice.as_ref().is_some_and(|found| {
                matches!(found.source, NameSource::Derived)
                    || if found.unlocked {
                        confidence >= RELEASE_THRESHOLD - 1e-9
                    } else {
                        is_releasable(&found.name, confidence)
                    }
            });
            if !releasable && let Some(Choice { fallback: Some((name, label)), method, .. }) = &choice {
                return Record {
                    side: message.side,
                    id: message.id,
                    name: Some(name.clone()),
                    proposed: Some(name.clone()),
                    confidence: DERIVED_CONFIDENCE,
                    name_source: NameSource::Derived,
                    method: Some(format!("{label}|unreleased:{method}:{}", proposed.clone().unwrap_or_default())),
                    paired: proposed.clone(),
                    class: message.class.clone(),
                    parser: message.parser.clone(),
                    hash: hashes.get(&key).cloned(),
                    structure: structure_of(message.side, &message.tokens, message.unresolved),
                    ordinal: message.ordinal,
                };
            }
            let paired = proposed.clone().filter(|_| !releasable);
            Record {
                side: message.side,
                id: message.id,
                name: proposed.clone().filter(|_| releasable),
                proposed,
                confidence,
                name_source: choice.as_ref().map_or(NameSource::Synthetic, |found| found.source),
                method: choice.map(|found| found.method),
                class: message.class.clone(),
                parser: message.parser.clone(),
                hash: hashes.get(&key).cloned(),
                structure: structure_of(message.side, &message.tokens, message.unresolved),
                paired,
                ordinal: message.ordinal,
            }
        })
        .map(calibrate)
        .collect()
}

fn with_live(target: &Profile, mut records: Vec<Record>) -> Vec<Record> {
    let entries = super::live::embedded();
    let carried;
    let applied = if entries.iter().any(|entry| entry.target == target.source_sha256) {
        entries
    } else {
        carried = super::live::carry(&records, &target.source_sha256, target.build.as_deref(), entries, super::known::builds());
        if !carried.is_empty() {
            tracing::info!(count = carried.len(), "live names carried from a previous build");
        }
        carried.as_slice()
    };
    for conflict in super::live::overlay(&mut records, &target.source_sha256, applied) {
        tracing::warn!(?conflict, "live name rejected");
    }
    records
}

fn extend_round(
    names: &HashMap<(Side, u16), String>,
    assigned: &HashMap<(Side, u16), transfer::Assignment>,
    found: Vec<transfer::Assignment>,
) -> Vec<transfer::Assignment> {
    let mut merged: HashMap<(Side, u16), transfer::Assignment> = assigned.clone();
    for assignment in found {
        let key = (assignment.side, assignment.id);
        if merged.contains_key(&key) || names.get(&key).is_some_and(|name| *name != assignment.name) {
            continue;
        }
        merged.insert(key, assignment);
    }
    let mut merged: Vec<transfer::Assignment> = merged.into_values().collect();
    merged.sort_by_key(|assignment| (assignment.side, assignment.id));
    merged
}

fn aligned_pairs(target: &Profile, alignment: &align::Alignment) -> Vec<align::Pin> {
    let classes: HashMap<(Side, u16), &str> = target.messages.iter().map(|message| ((message.side, message.id), message.class.as_str())).collect();
    alignment
        .named
        .iter()
        .filter_map(|found| {
            let Evidence::Aligned(rule) = found.evidence else {
                return None;
            };
            Some((found.reference_class.clone()?, (*classes.get(&(found.side, found.id))?).to_owned(), rule))
        })
        .collect()
}

fn calibrate(mut record: Record) -> Record {
    let method = record.method.clone().unwrap_or_default();
    let (held, inner, name) = match (record.name_source, record.paired.clone(), record.name.clone()) {
        (NameSource::ErrorText | NameSource::Synthetic, ..) => return record,
        (NameSource::Derived, Some(name), _) => {
            let inner = method.split_once("|unreleased:").map_or(method.as_str(), |(_, rest)| rest);
            (true, inner.strip_suffix(&format!(":{name}")).unwrap_or(inner).to_owned(), name)
        }
        (NameSource::Derived, None, _) | (_, _, None) => return record,
        (_, _, Some(name)) => (false, method.clone(), name),
    };
    let kind = release_kind(&inner);
    let Some((group, confidence)) = kind_confidence(&kind, held) else {
        return record;
    };
    if !held {
        record.confidence = confidence;
        if confidence < RELEASE_CONFIDENCE - 1e-9 {
            record.name = None;
        }
        return record;
    }
    if confidence < RELEASE_CONFIDENCE - 1e-9 || LOCKED_NAMES.contains(&name.as_str()) {
        return record;
    }
    record.name_source = if kind.contains("transfer:") { NameSource::CrossClient } else { NameSource::Aligned };
    record.name = Some(name.clone());
    record.proposed = Some(name);
    record.paired = None;
    record.confidence = confidence;
    record.method = Some(format!("{inner}|calibrated:{group}"));
    record
}

#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub name: String,
    pub evidence: &'static str,
    pub confidence: f64,
}

pub fn candidate(record: &Record) -> Option<Candidate> {
    let method = record.method.as_deref().unwrap_or_default();
    match record.name_source {
        NameSource::Synthetic => None,
        NameSource::Derived => {
            let name = record.paired.clone()?;
            let inner = method.split_once("|unreleased:").map_or(method, |(_, rest)| rest);
            let inner = inner.strip_suffix(&format!(":{name}")).unwrap_or(inner);
            let (evidence, confidence) = kind_confidence(&release_kind(inner), true)?;
            Some(Candidate { name, evidence, confidence })
        }
        NameSource::Live => Some(Candidate {
            name: record.name.clone()?,
            evidence: if method.starts_with("live:assigned:") {
                "assigned"
            } else if method.starts_with("live:cluster:") {
                "cluster"
            } else if method.starts_with("live:code:") {
                "code"
            } else {
                "live"
            },
            confidence: record.confidence,
        }),
        NameSource::ErrorText => Some(Candidate { name: record.name.clone()?, evidence: "error_text", confidence: record.confidence }),
        _ => {
            let name = record.name.clone().or_else(|| record.proposed.clone())?;
            let evidence = match method.rsplit_once("|calibrated:") {
                Some((_, group)) => CALIBRATED_GROUPS.iter().find(|(known, ..)| *known == group).map(|(known, ..)| *known)?,
                None => kind_group(&release_kind(method), false)?,
            };
            Some(Candidate { name, evidence, confidence: record.confidence })
        }
    }
}

pub fn html5_second_round(target: &Profile, references: &[Profile]) -> Extraction {
    match super::known::lookup_second_round(target, references) {
        Some(records) => finish(ClientKind::Html5, target, with_live(target, records.to_vec())),
        None => html5_second_round_fresh(target, references),
    }
}

pub fn html5_second_round_fresh(target: &Profile, references: &[Profile]) -> Extraction {
    catalog(target, references, 2)
}

pub fn html5_second_round_static(target: &Profile, references: &[Profile]) -> Vec<Record> {
    static_records(target, references, 2)
}

pub fn round_two_confidence() -> f64 {
    ((1.0 - wilson_upper(ROUND_TWO.1, ROUND_TWO.0)) * 10_000.0).floor() / 10_000.0
}

fn kind_group(kind: &str, held: bool) -> Option<&'static str> {
    if held && UNRELIABLE_KINDS.contains(&kind) {
        return None;
    }
    let base = kind.strip_prefix("over:").unwrap_or(kind);
    Some(match (held, base) {
        (_, "conflict") => "conflict",
        (_, "error_text" | "name_list" | "none") => return None,
        (_, rule) if rule.starts_with("align:order") || rule.starts_with("agree:order") => "order",
        (true, _) => "unsettled",
        (false, rule) if rule.starts_with("agree:") || rule.starts_with("align:") => "settled",
        (false, _) => "transfer",
    })
}

fn kind_confidence(kind: &str, held: bool) -> Option<(&'static str, f64)> {
    let group = kind_group(kind, held)?;
    let &(_, messages, errors) = CALIBRATED_GROUPS.iter().find(|(name, ..)| *name == group)?;
    let confidence = ((1.0 - wilson_upper(errors, messages)) * 10_000.0).floor() / 10_000.0;
    Some((group, confidence))
}

fn wilson_upper(errors: f64, total: f64) -> f64 {
    if total <= 0.0 {
        return 1.0;
    }
    let rate = errors / total;
    let square = WILSON_Z * WILSON_Z;
    let centre = rate + square / (2.0 * total);
    let spread = WILSON_Z * (rate * (1.0 - rate) / total + square / (4.0 * total * total)).sqrt();
    ((centre + spread) / (1.0 + square / total)).min(1.0)
}

pub fn html5_inherit(previous: &Extraction, labels: &HashMap<String, String>, target: &Profile) -> Extraction {
    let by_class: HashMap<&str, &Record> = previous
        .records
        .iter()
        .filter(|record| record.proposed.is_some())
        .filter_map(|record| align::relabel(labels, &record.class).map(|class| (class, record)))
        .collect();
    let hashes = unique_fingerprints(Platform::Html5, &target.messages);
    let records = target
        .messages
        .iter()
        .map(|message| {
            let found = by_class.get(message.class.as_str()).filter(|record| record.side == message.side);
            Record {
                side: message.side,
                id: message.id,
                name: found.and_then(|record| record.name.clone()),
                proposed: found.and_then(|record| record.proposed.clone()),
                confidence: found.map_or(0.0, |record| record.confidence),
                name_source: if found.is_some() { NameSource::Inherited } else { NameSource::Synthetic },
                method: found.map(|record| format!("inherit:{}", record.method.clone().unwrap_or_default())),
                class: message.class.clone(),
                parser: message.parser.clone(),
                hash: hashes.get(&(message.side, message.id)).cloned(),
                structure: structure_of(message.side, &message.tokens, message.unresolved),
                paired: found.and_then(|record| record.paired.clone()),
                ordinal: message.ordinal,
            }
        })
        .collect();
    finish(ClientKind::Html5, target, records)
}

fn finish(client: ClientKind, profile: &Profile, mut records: Vec<Record>) -> Extraction {
    records.sort_by_key(|record| (record.side, record.id));
    records.dedup_by(|later, earlier| later.side == earlier.side && later.id == earlier.id);
    let mut best: BTreeMap<(Side, String), (f64, u16)> = BTreeMap::new();
    for record in &records {
        if let Some(name) = &record.name {
            let slot = best.entry((record.side, name.clone())).or_insert((record.confidence, record.id));
            if record.confidence > slot.0 {
                *slot = (record.confidence, record.id);
            }
        }
    }
    for record in &mut records {
        if let Some(name) = &record.name
            && best.get(&(record.side, name.clone())).map(|slot| slot.1) != Some(record.id)
        {
            record.name = None;
        }
    }
    let entries = records
        .iter()
        .map(|record| Entry {
            id: record.id,
            direction: record.side.direction(),
            name: record.name.clone(),
            hash: record.hash.clone(),
            structure: record.structure.clone(),
            source: CATALOG_SOURCE.to_owned(),
        })
        .collect();
    let version = profile.build.clone().unwrap_or_default();
    Extraction {
        catalog: Catalog::new(client, version, Trust::Provisional, entries),
        records,
        build: profile.build.clone(),
        protocol: profile.protocol.clone(),
        source_sha256: profile.source_sha256.clone(),
    }
}

pub(crate) fn release_kind(method: &str) -> String {
    if method.starts_with("conflict:") {
        return "conflict".to_owned();
    }
    if method.contains("code:error_text") {
        return "error_text".to_owned();
    }
    if method.starts_with("name_list") {
        return "name_list".to_owned();
    }
    let (head, over) = method.split_once("|over:").map_or((method, false), |(head, _)| (head, true));
    let (transfer, align) = match head.find("align:") {
        Some(at) => (head[..at].trim_end_matches(['+', '|']), Some(&head[at + 6..])),
        None => (head, None),
    };
    let label = transfer.split(['+', '|', '@']).next().unwrap_or_default();
    let rule = align.map(|rest| {
        let rule = rest.split(['+', '|']).next().unwrap_or_default();
        if rest.contains("+flow") { format!("{rule}+flow") } else { rule.to_owned() }
    });
    let kind = match (label.is_empty(), rule) {
        (false, Some(rule)) => format!("agree:{rule}"),
        (true, Some(rule)) => format!("align:{rule}"),
        (false, None) => format!("transfer:{label}"),
        (true, None) => "none".to_owned(),
    };
    if over { format!("over:{kind}") } else { kind }
}
