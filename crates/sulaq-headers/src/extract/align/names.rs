use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::extract::Side;

const NAME_LIST: &str = include_str!("../../../data/message_names.txt");
const NOISE: [&str; 12] = ["on", "send", "request", "message", "event", "composer", "get", "handle", "init", "click", "refresh", "update"];

pub struct NameList {
    pub incoming: Vec<Vec<String>>,
    pub outgoing: Vec<Vec<String>>,
}

impl NameList {
    pub fn embedded() -> &'static NameList {
        static LIST: std::sync::OnceLock<NameList> = std::sync::OnceLock::new();
        LIST.get_or_init(|| NameList::parse(NAME_LIST))
    }

    pub fn parse(text: &str) -> Self {
        let mut list = NameList { incoming: Vec::new(), outgoing: Vec::new() };
        let mut side = None;
        for line in text.lines() {
            let line = line.trim().trim_start_matches('\u{feff}');
            if line.starts_with('[') {
                side = Some(if line.contains("Incoming") { Side::In } else { Side::Out });
                continue;
            }
            let Some(side) = side else {
                continue;
            };
            let group: Vec<String> = line
                .split_whitespace()
                .filter_map(|part| part.strip_prefix("f:").filter(|name| !name.is_empty()))
                .map(str::to_owned)
                .collect();
            if !group.is_empty() {
                list.side_mut(side).push(group);
            }
        }
        list
    }

    pub fn side(&self, side: Side) -> &[Vec<String>] {
        match side {
            Side::In => &self.incoming,
            Side::Out => &self.outgoing,
        }
    }

    fn side_mut(&mut self, side: Side) -> &mut Vec<Vec<String>> {
        match side {
            Side::In => &mut self.incoming,
            Side::Out => &mut self.outgoing,
        }
    }
}

pub fn words(text: &str) -> HashSet<String> {
    split(text).into_iter().filter(|word| !NOISE.contains(&word.as_str())).collect()
}

pub fn split(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut current = String::new();
    for (slot, &letter) in chars.iter().enumerate() {
        let next = chars.get(slot + 1).copied();
        let previous = slot.checked_sub(1).and_then(|before| chars.get(before)).copied();
        let boundary = if letter.is_ascii_digit() {
            previous.is_some_and(|before| !before.is_ascii_digit())
        } else if letter.is_ascii_uppercase() {
            previous.is_some_and(|before| {
                before.is_ascii_lowercase()
                    || before.is_ascii_digit()
                    || (before.is_ascii_uppercase() && next.is_some_and(|after| after.is_ascii_lowercase()))
            })
        } else if letter.is_ascii_lowercase() {
            previous.is_some_and(|before| before.is_ascii_digit())
        } else {
            true
        };
        if boundary && !current.is_empty() {
            found.push(std::mem::take(&mut current));
        }
        if letter.is_ascii_alphanumeric() {
            current.push(letter.to_ascii_lowercase());
        }
    }
    if !current.is_empty() {
        found.push(current);
    }
    found
}

pub struct Evidence {
    pub texts: Vec<String>,
}

pub fn choose(evidence: &Evidence, pool: &BTreeSet<String>) -> Option<String> {
    let wanted: HashSet<String> = evidence.texts.iter().flat_map(|text| words(text)).collect();
    let mut ranked: Vec<(usize, &String)> = pool.iter().map(|name| (words(name).intersection(&wanted).count(), name)).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(a.1)));
    let (score, best) = *ranked.first()?;
    if wanted.is_empty() {
        return None;
    }
    let second = ranked.get(1).map_or(0, |entry| entry.0);
    let exact = evidence.texts.iter().any(|text| text == best || format!("Get{text}") == *best || text.ends_with(best.as_str()));
    let needed = words(best).len() as f64 * 0.6;
    (score >= 2 && (score > second || exact) && score as f64 >= needed).then(|| best.clone())
}

pub fn unused(list: &NameList, used: &BTreeMap<Side, HashSet<String>>, side: Side) -> BTreeSet<String> {
    let taken: HashSet<String> = used.get(&side).map(|names| names.iter().map(|name| name.to_ascii_lowercase()).collect()).unwrap_or_default();
    list.side(side)
        .iter()
        .filter(|group| group.iter().all(|name| !taken.contains(&name.to_ascii_lowercase())))
        .filter_map(|group| group.first().cloned())
        .collect()
}
