use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::super::{Message, Side};

pub type Key = (Side, u16);

pub fn is_obfuscated_h5(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 16
        && bytes[0] == b'_'
        && matches!(bytes[1], b'r' | b'i')
        && bytes[2..].iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn air_useless(name: &str) -> bool {
    name.is_empty() || name.starts_with("_-") || name.starts_with('§') || name.chars().count() < 3 || name.starts_with('<')
}

pub fn strip_markers(tokens: &str, markers: &str) -> String {
    tokens.chars().filter(|ch| !markers.contains(*ch)).collect()
}

pub fn shape(message: &Message) -> String {
    match message.side {
        Side::In => message.tokens.clone(),
        Side::Out => format!("{}/{}/{}", message.arity.max(0), message.elements, message.loops),
    }
}

pub fn literals_key(message: &Message) -> String {
    let mut literals: Vec<&str> = message.literals.iter().map(String::as_str).filter(|literal| !literal.is_empty()).collect();
    literals.sort_unstable();
    literals.dedup();
    literals.join("|")
}

pub fn compatible_tokens(left: &str, right: &str) -> u8 {
    if left == right {
        return if left.is_empty() { 1 } else { 3 };
    }
    if strip_markers(left, "?") == strip_markers(right, "?") {
        return 2;
    }
    if strip_markers(left, "?()[]") == strip_markers(right, "?()[]") {
        return 1;
    }
    0
}

pub fn compatible(reference: &Message, target: &Message) -> u8 {
    if reference.side == Side::In {
        return compatible_tokens(&reference.tokens, &target.tokens);
    }
    let mut score = 0;
    if reference.arity.max(0) == target.arity.max(0) {
        score += 1;
    }
    if reference.elements == target.elements {
        score += 1;
    }
    if literals_key(reference) == literals_key(target) {
        score += 1;
    }
    score
}

pub fn split_usage(usage: &str) -> [&str; 3] {
    let mut parts = usage.split('|');
    [parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("")]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Air,
    Html5,
}

pub fn idents(message: &Message, origin: Origin, common: &HashSet<String>) -> HashSet<String> {
    let mut names: Vec<String> = message.fields.iter().chain(&message.members).cloned().collect();
    for usage in &message.usage {
        let [owner, method, callbacks] = split_usage(usage);
        names.push(owner.to_owned());
        names.push(method.to_owned());
        names.push(format!("{owner}::{method}"));
        names.extend(callbacks.split('+').filter(|callback| !callback.is_empty()).map(str::to_owned));
    }
    let mut result = HashSet::new();
    for name in names {
        if name.is_empty() || name.starts_with('<') || name.ends_with("::") || name.starts_with("::") {
            continue;
        }
        if origin == Origin::Air && name.split("::").any(|part| air_useless(part) && !part.starts_with('<')) {
            continue;
        }
        if common.contains(&name) {
            continue;
        }
        result.insert(name);
    }
    result
}

pub fn common_names(target: &[Message], reference: &[Message]) -> HashSet<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for message in target.iter().chain(reference) {
        let unique: HashSet<&str> = message.members.iter().map(String::as_str).collect();
        for name in unique {
            *counts.entry(name).or_default() += 1;
        }
    }
    counts.into_iter().filter(|(_, count)| *count > 24).map(|(name, _)| name.to_owned()).collect()
}

pub fn plain_target_names(target: &[Message], common: &HashSet<String>) -> HashSet<String> {
    let mut names = HashSet::new();
    for message in target {
        names.extend(
            idents(message, Origin::Html5, common)
                .into_iter()
                .filter(|name| !is_obfuscated_h5(name) && !name.contains("::")),
        );
    }
    names
}

#[derive(Debug, Default, Clone)]
pub struct Dictionary {
    votes: HashMap<String, HashMap<String, u32>>,
    prior: Arc<HashMap<String, String>>,
}

impl Dictionary {
    pub fn seeded(prior: Arc<HashMap<String, String>>) -> Self {
        Self { votes: HashMap::new(), prior }
    }

    pub fn learn_pair(&mut self, reference: &Message, target: &Message) {
        if reference.fields.len() == target.fields.len() {
            for (left, right) in reference.fields.iter().zip(&target.fields) {
                self.vote(left, right);
            }
        }
        if let ([reference_usage], [target_usage]) = (reference.usage.as_slice(), target.usage.as_slice()) {
            let left = split_usage(reference_usage);
            let right = split_usage(target_usage);
            self.vote(left[0], right[0]);
            self.vote(left[1], right[1]);
            let left_callbacks: Vec<&str> = left[2].split('+').filter(|name| !name.is_empty()).collect();
            let right_callbacks: Vec<&str> = right[2].split('+').filter(|name| !name.is_empty()).collect();
            if let ([left_callback], [right_callback]) = (left_callbacks.as_slice(), right_callbacks.as_slice()) {
                self.vote(left_callback, right_callback);
            }
        }
    }

    fn vote(&mut self, reference: &str, target: &str) {
        if air_useless(reference) || target.is_empty() || target.starts_with('<') {
            return;
        }
        *self
            .votes
            .entry(reference.to_owned())
            .or_default()
            .entry(target.to_owned())
            .or_default() += 1;
    }

    pub fn best(&self, reference: &str) -> Option<&str> {
        let Some(counts) = self.votes.get(reference) else {
            return self.prior.get(reference).map(String::as_str);
        };
        let mut top: Option<(&str, u32)> = None;
        let mut tied = false;
        for (name, &count) in counts {
            match top {
                Some((_, best)) if count < best => {}
                Some((_, best)) if count == best => tied = true,
                _ => {
                    top = Some((name, count));
                    tied = false;
                }
            }
        }
        if tied { None } else { top.map(|(name, _)| name) }
    }

    pub fn entries(&self) -> HashMap<String, String> {
        self.votes
            .keys()
            .filter_map(|name| {
                let best = self.best(name)?;
                is_obfuscated_h5(best).then(|| (name.clone(), best.to_owned()))
            })
            .collect()
    }

    pub fn translate_one<'a>(&'a self, name: &'a str, target_plain: &HashSet<String>) -> Option<&'a str> {
        if name.starts_with('<') {
            return Some(name);
        }
        if let Some(best) = self.best(name) {
            return Some(best);
        }
        target_plain.contains(name).then_some(name)
    }

    pub fn translate(&self, names: &HashSet<String>, target_plain: &HashSet<String>) -> HashSet<String> {
        let mut out = HashSet::new();
        for name in names {
            let mut parts = Vec::new();
            let mut complete = true;
            for part in name.split("::") {
                match self.translate_one(part, target_plain) {
                    Some(found) if !found.is_empty() => parts.push(found),
                    _ => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                out.insert(parts.join("::"));
            }
        }
        out
    }
}

#[derive(Debug, Default, Clone)]
pub struct Pairs {
    order: Vec<Key>,
    map: HashMap<Key, Key>,
}

impl Pairs {
    pub fn insert(&mut self, target: Key, reference: Key) {
        if self.map.insert(target, reference).is_none() {
            self.order.push(target);
        }
    }

    pub fn get(&self, target: &Key) -> Option<Key> {
        self.map.get(target).copied()
    }

    pub fn contains(&self, target: &Key) -> bool {
        self.map.contains_key(target)
    }

    pub fn iter(&self) -> impl Iterator<Item = (Key, Key)> + '_ {
        self.order.iter().filter_map(|key| self.map.get(key).map(|value| (*key, *value)))
    }

    pub fn inverse(&self) -> HashMap<Key, Key> {
        self.iter().map(|(target, reference)| (reference, target)).collect()
    }
}
