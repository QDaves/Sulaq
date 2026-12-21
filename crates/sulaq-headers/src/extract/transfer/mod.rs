mod calibration;
mod common;
mod context;
mod engine;
mod labels;
mod random;
mod sequence;

use std::collections::{HashMap, HashSet};

use super::{Message, MethodContext, Platform, Profile, Side};
use common::{Dictionary, Key, Pairs, common_names};
use context::Context;
use engine::{Engine, Matching, target_plain_with_context};
use random::Twister;

pub use calibration::proven;

pub const RELEASE_THRESHOLD: f64 = 0.93;
pub const LOCKED_CAP: f64 = 0.5;
const LOCKED: [&str; 3] = ["ObjectAdd", "ObjectRemove", "ObjectUpdate"];
const CONTEXT_ROUNDS: usize = 12;
const CHECK_SEEDS: u32 = 20;
const CHECK_FRACTION: f64 = 0.3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agreement {
    Agree,
    Single,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Confirmed,
    Contested,
    Unchecked,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    pub side: Side,
    pub id: u16,
    pub name: String,
    pub confidence: f64,
    pub method: String,
    pub agreement: Agreement,
    pub check: Check,
    pub check_votes: (u32, u32),
    pub reference_ids: Vec<Option<u16>>,
}

impl Assignment {
    pub fn is_released(&self) -> bool {
        self.confidence >= RELEASE_THRESHOLD - 1e-9
    }
}

pub fn is_locked(name: &str) -> bool {
    LOCKED.contains(&name)
}

#[derive(Default)]
struct Outcome {
    first: Pairs,
    pairs: Vec<(Key, Key, String)>,
    checks: HashMap<Key, (u32, u32)>,
    learned: HashMap<String, String>,
}

fn is_release_id(literal: &str) -> bool {
    let Some((number, hash)) = literal.split_once("_classic-js-") else { return false };
    !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && !hash.is_empty()
        && hash.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_build_id(literal: &str) -> bool {
    let Some(rest) = literal.strip_prefix("WIN63-").or_else(|| literal.strip_prefix("MAC63-")) else {
        return false;
    };
    let Some((left, right)) = rest.split_once('-') else { return false };
    [left, right].iter().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn hello(messages: &[Message], test: fn(&str) -> bool) -> Option<u16> {
    let found: Vec<u16> = messages
        .iter()
        .filter(|message| message.side == Side::Out && message.literals.iter().any(|literal| test(literal)))
        .map(|message| message.id)
        .collect();
    match found.as_slice() {
        [id] => Some(*id),
        _ => None,
    }
}

fn normalized_rows(profile: &Profile) -> Vec<MethodContext> {
    profile
        .contexts
        .iter()
        .map(|row| {
            let mut row = row.clone();
            match profile.platform {
                Platform::Air => {
                    if let Some((_, short)) = row.owner.rsplit_once('.') {
                        row.owner = short.to_owned();
                    }
                }
                Platform::Html5 => {
                    if let Some(stripped) = row.method.strip_prefix("get ").or_else(|| row.method.strip_prefix("set ")) {
                        row.method = stripped.to_owned();
                    }
                }
            }
            row
        })
        .collect()
}

fn learn(engine: &Engine<'_>, pairs: &Pairs) -> Dictionary {
    let mut dictionary = engine.dictionary();
    for (target, reference) in pairs.iter() {
        if let (Some(left), Some(right)) = (engine.reference().get(&reference), engine.target().get(&target)) {
            dictionary.learn_pair(left, right);
        }
    }
    dictionary
}

fn collect(matching: &Matching) -> Pairs {
    let mut pairs = Pairs::default();
    for side in [Side::In, Side::Out] {
        for (target, reference) in matching.pairs.iter().filter(|(target, _)| target.0 == side) {
            pairs.insert(target, reference);
        }
    }
    pairs
}

fn resolve(
    target: &Profile,
    target_rows: &[MethodContext],
    reference: &Profile,
    common: &HashSet<String>,
    prior: &HashMap<String, String>,
    hello_id: Option<u16>,
) -> Outcome {
    let engine = Engine::new(&reference.messages, &target.messages, common, prior.clone());
    let reference_rows = normalized_rows(reference);
    let context = Context::new(engine.reference(), engine.target(), &reference_rows, target_rows);
    let base_plain = common::plain_target_names(&target.messages, common);
    let target_plain = target_plain_with_context(
        &base_plain,
        target_rows
            .iter()
            .flat_map(|row| [row.owner.clone(), row.method.clone()].into_iter().chain(row.props.iter().cloned())),
    );
    let mut anchors: Vec<(Side, u16, u16)> = Vec::new();
    if let (Some(target_hello), Some(reference_hello)) = (hello_id, hello(&reference.messages, is_build_id)) {
        anchors.push((Side::Out, reference_hello, target_hello));
    }
    let mut added_order: Vec<Key> = Vec::new();
    let mut added: HashMap<Key, (Key, String)> = HashMap::new();
    let mut first: Option<Pairs> = None;
    let mut matching = engine.run(&anchors);
    for round in 0..CONTEXT_ROUNDS {
        if round > 0 {
            let mut round_anchors = anchors.clone();
            round_anchors.extend(added_order.iter().filter_map(|key| added.get(key).map(|(reference, _)| (key.0, reference.1, key.1))));
            matching = engine.run(&round_anchors);
        }
        let pairs = collect(&matching);
        if first.is_none() {
            first = Some(pairs.clone());
        }
        let accepted = context.round(&pairs, &matching.dictionary, &target_plain);
        if accepted.is_empty() {
            break;
        }
        for (key, found) in accepted {
            if added.insert(key, (found.reference, found.label)).is_none() {
                added_order.push(key);
            }
        }
    }
    let mut pairs = Vec::new();
    for side in [Side::In, Side::Out] {
        for (target_key, reference_key) in matching.pairs.iter().filter(|(target, _)| target.0 == side) {
            let method = added
                .get(&target_key)
                .map(|(_, label)| label.clone())
                .or_else(|| matching.methods.get(&target_key).cloned())
                .unwrap_or_default();
            pairs.push((target_key, reference_key, method));
        }
    }
    let checks = cross_check(&engine, &context, &pairs, &target_plain, hello_id);
    Outcome { first: first.unwrap_or_default(), pairs, checks, learned: matching.dictionary.entries() }
}

fn cross_check(
    engine: &Engine<'_>,
    context: &Context<'_>,
    pairs: &[(Key, Key, String)],
    target_plain: &HashSet<String>,
    hello_id: Option<u16>,
) -> HashMap<Key, (u32, u32)> {
    let full: HashMap<Key, Key> = pairs.iter().map(|(target, reference, _)| (*target, *reference)).collect();
    let full = &full;
    let rounds: Vec<Vec<(Key, bool)>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..CHECK_SEEDS)
            .map(|seed| scope.spawn(move || check_seed(engine, context, pairs, full, target_plain, hello_id, seed)))
            .collect();
        workers.into_iter().map(|worker| worker.join().unwrap_or_default()).collect()
    });
    let mut verdicts: HashMap<Key, (u32, u32)> = HashMap::new();
    for (target, agrees) in rounds.into_iter().flatten() {
        let entry = verdicts.entry(target).or_default();
        if agrees {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }
    verdicts
}

fn check_seed(
    engine: &Engine<'_>,
    context: &Context<'_>,
    pairs: &[(Key, Key, String)],
    full: &HashMap<Key, Key>,
    target_plain: &HashSet<String>,
    hello_id: Option<u16>,
    seed: u32,
) -> Vec<(Key, bool)> {
    let mut twister = Twister::seeded(seed);
    let hidden: HashSet<Key> = pairs
        .iter()
        .filter(|(target, _, _)| Some(target.1) != hello_id && twister.next_float() < CHECK_FRACTION)
        .map(|(target, _, _)| *target)
        .collect();
    let mut visible = Pairs::default();
    for (target, reference, method) in pairs {
        if !hidden.contains(target) && !method.starts_with("ctx_") {
            visible.insert(*target, *reference);
        }
    }
    let dictionary = learn(engine, &visible);
    context
        .round(&visible, &dictionary, target_plain)
        .into_iter()
        .filter(|(target, _)| hidden.contains(target))
        .map(|(target, found)| (target, full.get(&target) == Some(&found.reference)))
        .collect()
}

pub struct LabelDictionary {
    pub entries: HashMap<String, String>,
    pub anchors: usize,
    pub learned: usize,
    pub conflicts: usize,
}

pub fn label_dictionary(target: &Profile, references: &[Profile], learned: &HashMap<String, String>) -> LabelDictionary {
    let anchored = super::alignment_reference(references).map(|reference| labels::anchors(reference, target)).unwrap_or_default();
    let anchors = anchored.len();
    let (entries, conflicts) = labels::merge(anchored, learned);
    LabelDictionary { entries, anchors, learned: learned.len(), conflicts }
}

pub fn transfer(target: &Profile, references: &[Profile]) -> Vec<Assignment> {
    transfer_with(target, references, &HashMap::new())
}

pub fn transfer_with(target: &Profile, references: &[Profile], learned: &HashMap<String, String>) -> Vec<Assignment> {
    transfer_learning(target, references, learned).0
}

pub fn transfer_learning(target: &Profile, references: &[Profile], learned: &HashMap<String, String>) -> (Vec<Assignment>, HashMap<String, String>) {
    let Some(first_reference) = references.first() else {
        return (Vec::new(), HashMap::new());
    };
    let common = common_names(&target.messages, &first_reference.messages);
    let target_rows = normalized_rows(target);
    let hello_id = hello(&target.messages, is_release_id);
    let prior = label_dictionary(target, references, learned).entries;
    let outcomes: Vec<Outcome> = std::thread::scope(|scope| {
        let workers: Vec<_> = references
            .iter()
            .map(|reference| {
                let (target_rows, common, prior) = (&target_rows, &common, &prior);
                scope.spawn(move || resolve(target, target_rows, reference, common, prior, hello_id))
            })
            .collect();
        workers.into_iter().map(|worker| worker.join().unwrap_or_default()).collect()
    });
    let lookups: Vec<HashMap<Key, (Key, &str)>> = outcomes
        .iter()
        .map(|outcome| outcome.pairs.iter().map(|(target, reference, method)| (*target, (*reference, method.as_str()))).collect())
        .collect();
    let names: Vec<HashMap<Key, &str>> = references
        .iter()
        .map(|reference| {
            reference
                .messages
                .iter()
                .filter_map(|message| message.name.as_deref().filter(|name| !name.is_empty()).map(|name| ((message.side, message.id), name)))
                .collect()
        })
        .collect();
    let penalised = references.len() >= 2;
    let mut ordered: Vec<&Message> = target.messages.iter().collect();
    ordered.sort_by_key(|message| (message.side, message.ordinal));
    let mut seen: HashSet<Key> = HashSet::new();
    let mut out = Vec::new();
    for message in ordered {
        let key = (message.side, message.id);
        if !seen.insert(key) {
            continue;
        }
        let mut hits: Vec<(usize, &str, u16, &str)> = Vec::new();
        let mut reference_ids = Vec::with_capacity(references.len());
        for (index, lookup) in lookups.iter().enumerate() {
            let found = lookup.get(&key);
            reference_ids.push(found.map(|(reference, _)| reference.1));
            if let Some((reference, method)) = found
                && let Some(name) = names[index].get(reference)
            {
                hits.push((index, name, reference.1, method));
            }
        }
        let Some(&(first_index, name, _, first_method)) = hits.first() else { continue };
        if hits.iter().any(|(_, other, _, _)| *other != name) {
            continue;
        }
        let side = message.side;
        let (mut confidence, mut method, agreement) = if hits.len() >= 2 {
            let best = hits.iter().map(|(_, _, _, method)| calibration::confidence(side, method)).fold(0.0, f64::max);
            let joined = hits.iter().map(|(_, _, _, method)| *method).collect::<Vec<_>>().join("+");
            (best, joined, Agreement::Agree)
        } else {
            let factor = if penalised { 0.95 } else { 1.0 };
            let suffix = if penalised { format!("@{first_index}") } else { String::new() };
            (calibration::confidence(side, first_method) * factor, format!("{first_method}{suffix}"), Agreement::Single)
        };
        let votes = outcomes.iter().fold((0u32, 0u32), |total, outcome| {
            let found = outcome.checks.get(&key).copied().unwrap_or_default();
            (total.0 + found.0, total.1 + found.1)
        });
        let check = if votes.1 > 0 {
            Check::Contested
        } else if votes.0 > 0 {
            Check::Confirmed
        } else {
            Check::Unchecked
        };
        if check == Check::Contested {
            confidence = confidence.min(0.5);
        } else if check == Check::Confirmed && votes.0 >= 3 && confidence < 0.9 && !method.contains("ctx_") {
            confidence = 0.9;
            method.push_str("|ctxconfirmed");
        }
        let synthetic_before = outcomes
            .iter()
            .enumerate()
            .all(|(index, outcome)| outcome.first.get(&key).is_none_or(|reference| !names[index].contains_key(&reference)));
        if synthetic_before && !method.contains("ctx_") {
            confidence = confidence.min(0.93);
            method.push_str("|via_ctx_anchor");
        }
        if is_locked(name) {
            confidence = confidence.min(LOCKED_CAP);
        }
        out.push(Assignment {
            side,
            id: message.id,
            name: name.to_owned(),
            confidence,
            method,
            agreement,
            check,
            check_votes: votes,
            reference_ids,
        });
    }
    let mut votes: HashMap<&str, HashSet<&str>> = HashMap::new();
    for outcome in &outcomes {
        for (name, label) in &outcome.learned {
            votes.entry(name).or_default().insert(label);
        }
    }
    let agreed: HashMap<String, String> = votes
        .into_iter()
        .filter_map(|(name, labels)| {
            let mut labels = labels.into_iter();
            let label = labels.next()?;
            labels.next().is_none().then(|| (name.to_owned(), label.to_owned()))
        })
        .collect();
    let (grown, _) = labels::merge(prior, &agreed);
    (out, grown)
}
