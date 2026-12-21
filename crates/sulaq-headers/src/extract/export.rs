use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use super::output::{Candidate, Record, candidate, html5_catalog, html5_second_round, round_two_confidence};
use super::{Message, NameSource, Profile, Side};

#[derive(Debug, Serialize)]
pub struct Export {
    pub revision: Option<String>,
    pub protocol: Option<String>,
    pub asar_sha256: String,
    pub air_reference_build: Option<String>,
    pub threshold: u8,
    pub stats: Stats,
    pub incoming: Vec<Named>,
    pub outgoing: Vec<Named>,
    pub unnamed: Vec<Unnamed>,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub total: usize,
    pub mapped: usize,
    pub coverage_percent: f64,
    pub incoming_mapped: usize,
    pub incoming_total: usize,
    pub outgoing_mapped: usize,
    pub outgoing_total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<BTreeMap<&'static str, usize>>,
}

#[derive(Debug, Serialize)]
pub struct Named {
    pub id: u16,
    pub name: String,
    pub confidence: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structure: Option<String>,
    pub h5: H5Class,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub air: Option<AirMessage>,
}

#[derive(Debug, Serialize)]
pub struct Unnamed {
    pub direction: Side,
    pub id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structure: Option<String>,
    pub h5: H5Class,
    pub candidate: Option<Proposal>,
}

#[derive(Debug, Serialize)]
pub struct Proposal {
    pub name: String,
    pub confidence: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct H5Class {
    pub class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parser: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AirMessage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    pub id: u16,
    pub class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parser: Option<String>,
    pub usage: Vec<Usage>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub class: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

pub fn parse_usage(side: Side, raw: &str) -> Option<Usage> {
    let mut parts = raw.splitn(3, '|');
    let class = parts.next().filter(|class| !class.is_empty())?.to_owned();
    let method = parts.next()?.to_owned();
    let tail = parts.next().unwrap_or_default();
    let filled = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    Some(match side {
        Side::In => {
            let (callback, field) = tail.split_once('+').unwrap_or((tail, ""));
            Usage { class, method, callback: filled(callback), field: filled(field), fields: Vec::new() }
        }
        Side::Out => Usage {
            class,
            method,
            callback: None,
            field: None,
            fields: tail.split('+').filter(|field| !field.is_empty()).map(str::to_owned).collect(),
        },
    })
}

pub fn percent(confidence: f64) -> u8 {
    (confidence * 100.0).round().clamp(0.0, 100.0) as u8
}

fn released(record: &Record) -> bool {
    record.name.is_some() && !matches!(record.name_source, NameSource::Derived | NameSource::Synthetic)
}

fn air_index(references: &[Profile]) -> HashMap<(Side, &str), (&str, &Message)> {
    let mut ordered: Vec<&Profile> = references.iter().collect();
    ordered.sort_by(|left, right| right.build.cmp(&left.build));
    let mut index = HashMap::new();
    for profile in ordered {
        let build = profile.build.as_deref().unwrap_or_default();
        for message in &profile.messages {
            if let Some(name) = message.name.as_deref() {
                index.entry((message.side, name)).or_insert((build, message));
            }
        }
    }
    index
}

fn choose(record: &Record, second: Option<&Record>, ceiling: f64, threshold: f64) -> (Option<Candidate>, bool) {
    let first = candidate(record);
    let extended = second
        .filter(|_| !released(record))
        .filter(|other| released(other))
        .and_then(candidate)
        .map(|found| Candidate { confidence: found.confidence.min(ceiling), evidence: "round2", ..found });
    let accepted = [first.clone(), extended.clone()]
        .into_iter()
        .flatten()
        .filter(|found| found.confidence >= threshold - 1e-9)
        .max_by(|left, right| left.confidence.total_cmp(&right.confidence));
    match accepted {
        Some(found) => (Some(found), true),
        None => ([first, extended].into_iter().flatten().max_by(|left, right| left.confidence.total_cmp(&right.confidence)), false),
    }
}

pub fn export(target: &Profile, references: &[Profile], threshold: f64, with_evidence: bool) -> Export {
    let extraction = html5_catalog(target, references);
    let ceiling = round_two_confidence();
    let needed = threshold <= ceiling + 1e-9 && extraction.records.iter().any(|record| !released(record));
    let second = needed.then(|| html5_second_round(target, references));
    let second_records: HashMap<(Side, u16), &Record> =
        second.iter().flat_map(|found| found.records.iter()).map(|record| ((record.side, record.id), record)).collect();

    let mut picks: Vec<(&Record, Option<Candidate>, bool)> = extraction
        .records
        .iter()
        .map(|record| {
            let (found, accepted) = choose(record, second_records.get(&(record.side, record.id)).copied(), ceiling, threshold);
            (record, found, accepted)
        })
        .collect();
    let mut order: Vec<usize> = (0..picks.len()).collect();
    order.sort_by(|&left, &right| {
        let score = |slot: usize| picks[slot].1.as_ref().map_or(0.0, |found| found.confidence);
        score(right).total_cmp(&score(left)).then(left.cmp(&right))
    });
    let mut taken: HashSet<(Side, String)> = HashSet::new();
    for slot in order {
        let (record, found, accepted) = &mut picks[slot];
        if !*accepted {
            continue;
        }
        let Some(name) = found.as_ref().map(|found| found.name.clone()) else { continue };
        if !taken.insert((record.side, name)) {
            *accepted = false;
        }
    }

    let air = air_index(references);
    let reference_build = super::alignment_reference(references).and_then(|profile| profile.build.clone());
    let (mut incoming, mut outgoing, mut unnamed) = (Vec::new(), Vec::new(), Vec::new());
    let mut evidence: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (record, found, accepted) in picks {
        let h5 = H5Class { class: record.class.clone(), parser: record.parser.clone() };
        match found.filter(|_| accepted) {
            Some(found) => {
                *evidence.entry(found.evidence).or_default() += 1;
                let air = air.get(&(record.side, found.name.as_str())).map(|(build, message)| AirMessage {
                    build: Some(*build).filter(|build| reference_build.as_deref() != Some(*build)).map(str::to_owned),
                    id: message.id,
                    class: message.class.clone(),
                    parser: message.parser.clone(),
                    usage: message.usage.iter().filter_map(|raw| parse_usage(message.side, raw)).collect(),
                });
                let named = Named {
                    id: record.id,
                    name: found.name,
                    confidence: percent(found.confidence),
                    evidence: with_evidence.then_some(found.evidence),
                    structure: record.structure.clone(),
                    h5,
                    air,
                };
                match record.side {
                    Side::In => incoming.push(named),
                    Side::Out => outgoing.push(named),
                }
            }
            None => {
                let best = choose(record, second_records.get(&(record.side, record.id)).copied(), ceiling, 0.0).0;
                unnamed.push(Unnamed {
                    direction: record.side,
                    id: record.id,
                    structure: record.structure.clone(),
                    h5,
                    candidate: best.map(|found| Proposal {
                        name: found.name,
                        confidence: percent(found.confidence),
                        evidence: with_evidence.then_some(found.evidence),
                    }),
                });
            }
        }
    }

    let total = extraction.records.len();
    let side_total = |side: Side| extraction.records.iter().filter(|record| record.side == side).count();
    let mapped = incoming.len() + outgoing.len();
    let coverage = if total == 0 { 0.0 } else { (mapped as f64 * 10_000.0 / total as f64).round() / 100.0 };
    Export {
        revision: extraction.build.clone(),
        protocol: extraction.protocol.clone(),
        asar_sha256: extraction.source_sha256.clone(),
        air_reference_build: reference_build,
        threshold: percent(threshold),
        stats: Stats {
            total,
            mapped,
            coverage_percent: coverage,
            incoming_mapped: incoming.len(),
            incoming_total: side_total(Side::In),
            outgoing_mapped: outgoing.len(),
            outgoing_total: side_total(Side::Out),
            evidence: with_evidence.then_some(evidence),
        },
        incoming,
        outgoing,
        unnamed,
    }
}
