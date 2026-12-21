use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::super::Profile;
use super::common::{air_useless, is_obfuscated_h5};

type Reads<'a> = HashMap<(&'a str, bool), BTreeSet<&'a str>>;

fn accessor_reads(profile: &Profile, plain: impl Fn(&str) -> bool) -> Reads<'_> {
    let mut found: Reads<'_> = HashMap::new();
    for class in &profile.classes {
        for method in &class.methods {
            let getter = match method.kind.as_str() {
                "get" => true,
                "set" => false,
                _ => continue,
            };
            if !plain(&method.name) {
                continue;
            }
            if let [op] = method.ops.as_slice()
                && let Some(field) = op.strip_prefix("k:")
            {
                found.entry((method.name.as_str(), getter)).or_default().insert(field);
            }
        }
    }
    found
}

fn single<'a>(items: &BTreeSet<&'a str>) -> Option<&'a str> {
    let mut iter = items.iter();
    let first = *iter.next()?;
    iter.next().is_none().then_some(first)
}

pub fn anchors(reference: &Profile, target: &Profile) -> HashMap<String, String> {
    let left = accessor_reads(reference, |name| !name.starts_with("_-") && !is_obfuscated_h5(name));
    let right = accessor_reads(target, |name| !is_obfuscated_h5(name) && !name.starts_with("_-"));
    let mut forward: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut backward: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for (key, fields) in &left {
        let (Some(field), Some(label)) = (single(fields), right.get(key).and_then(single)) else {
            continue;
        };
        if air_useless(field) || !is_obfuscated_h5(label) {
            continue;
        }
        forward.entry(field).or_default().insert(label);
        backward.entry(label).or_default().insert(field);
    }
    forward
        .into_iter()
        .filter_map(|(field, labels)| {
            let label = single(&labels)?;
            (backward[label].len() == 1).then(|| (field.to_owned(), label.to_owned()))
        })
        .collect()
}

pub fn merge(anchored: HashMap<String, String>, learned: &HashMap<String, String>) -> (HashMap<String, String>, usize) {
    let taken: HashMap<&str, &str> = anchored.iter().map(|(name, label)| (label.as_str(), name.as_str())).collect();
    let mut merged = anchored.clone();
    let mut clashes = 0;
    for (name, label) in learned {
        let clash = anchored.get(name).is_some_and(|other| other != label) || taken.get(label.as_str()).is_some_and(|other| other != name);
        if clash {
            clashes += 1;
            merged.remove(name);
            if let Some(other) = taken.get(label.as_str()) {
                merged.remove(*other);
            }
            continue;
        }
        merged.insert(name.clone(), label.clone());
    }
    (merged, clashes)
}
