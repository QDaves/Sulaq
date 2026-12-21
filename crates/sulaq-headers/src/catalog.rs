use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sulaq_packet::{ClientKind, Direction, HeaderMeta};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Verified,
    Provisional,
    Paired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: u16,
    pub direction: Direction,
    pub name: Option<String>,
    pub hash: Option<String>,
    pub structure: Option<String>,
    pub source: String,
}

impl Entry {
    pub fn meta(&self) -> HeaderMeta {
        HeaderMeta {
            id: self.id,
            direction: self.direction,
            name: self.name.clone(),
            hash: self.hash.clone(),
            structure: self.structure.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Index {
    by_id: HashMap<(Direction, u16), usize>,
    by_label: HashMap<(Direction, String), usize>,
    paired: HashMap<(Direction, String), usize>,
}

#[derive(Debug, Clone)]
pub struct Catalog {
    client: ClientKind,
    hotel_version: String,
    trust: Trust,
    entries: Vec<Entry>,
    index: Index,
    tentative: HashMap<(Direction, u16), (String, u8)>,
}

impl Catalog {
    pub fn new(client: ClientKind, hotel_version: impl Into<String>, trust: Trust, entries: Vec<Entry>) -> Self {
        let index = build_index(&entries);
        Self {
            client,
            hotel_version: hotel_version.into(),
            trust,
            entries,
            index,
            tentative: HashMap::new(),
        }
    }

    pub fn with_tentative(mut self, names: Vec<(Direction, u16, String, u8)>) -> Self {
        for (direction, id, name, percent) in names {
            if self.is_named(direction, id) {
                continue;
            }
            self.tentative.insert((direction, id), (name, percent.min(95)));
        }
        self
    }

    pub fn tentative(&self, direction: Direction, id: u16) -> Option<(&str, u8)> {
        if self.is_named(direction, id) {
            return None;
        }
        self.tentative.get(&(direction, id)).map(|(name, percent)| (name.as_str(), *percent))
    }

    pub fn tentative_matching(&self, query: &str) -> Vec<(Direction, u16)> {
        let needle = query.trim().as_bytes();
        if needle.is_empty() {
            return Vec::new();
        }
        let mut found: Vec<(Direction, u16)> = self
            .tentative
            .iter()
            .filter(|(key, (name, _))| {
                !self.is_named(key.0, key.1)
                    && name
                        .as_bytes()
                        .windows(needle.len())
                        .any(|window| window.eq_ignore_ascii_case(needle))
            })
            .map(|(key, _)| *key)
            .collect();
        found.sort_unstable_by_key(|&(direction, id)| (direction == Direction::ToServer, id));
        found
    }

    fn is_named(&self, direction: Direction, id: u16) -> bool {
        self.by_id(direction, id).is_some_and(|entry| entry.name.is_some())
    }

    pub fn tentative_names(&self) -> Vec<(Direction, u16, String, u8)> {
        self.tentative
            .iter()
            .map(|(&(direction, id), (name, percent))| (direction, id, name.clone(), *percent))
            .collect()
    }

    pub fn empty(client: ClientKind, hotel_version: impl Into<String>) -> Self {
        Self::new(client, hotel_version, Trust::Provisional, Vec::new())
    }

    pub fn client(&self) -> ClientKind {
        self.client
    }

    pub fn hotel_version(&self) -> &str {
        &self.hotel_version
    }

    pub fn trust(&self) -> Trust {
        self.trust
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn by_id(&self, direction: Direction, id: u16) -> Option<&Entry> {
        self.index.by_id.get(&(direction, id)).map(|&slot| &self.entries[slot])
    }

    pub fn by_label(&self, direction: Direction, label: &str) -> Option<&Entry> {
        let key = (direction, label.to_owned());
        self.index.by_label.get(&key).or_else(|| self.index.paired.get(&key)).map(|&slot| &self.entries[slot])
    }

    pub fn label_trust(&self, direction: Direction, label: &str) -> Option<Trust> {
        let key = (direction, label.to_owned());
        if self.index.by_label.contains_key(&key) {
            return Some(self.trust);
        }
        self.index.paired.contains_key(&key).then_some(Trust::Paired)
    }

    pub fn with_paired(mut self, paired: Vec<(Direction, u16, String)>) -> Self {
        for (direction, id, name) in paired {
            let key = (direction, name);
            if self.index.by_label.contains_key(&key) || self.index.paired.contains_key(&key) {
                continue;
            }
            let slot = self.entries.iter().position(|entry| entry.direction == direction && entry.id == id);
            let slot = slot.unwrap_or_else(|| {
                self.entries.push(Entry {
                    id,
                    direction,
                    name: None,
                    hash: None,
                    structure: None,
                    source: "Sulaq".to_owned(),
                });
                self.entries.len() - 1
            });
            self.index.paired.insert(key, slot);
        }
        self
    }

    pub fn describe(&self, direction: Direction, id: u16) -> Option<HeaderMeta> {
        let mut found = self
            .entries
            .iter()
            .filter(|entry| entry.direction == direction && entry.id == id);
        let first = found.next()?;
        let preferred = std::iter::once(first)
            .chain(found)
            .find(|entry| entry.structure.is_some())
            .unwrap_or(first);
        Some(preferred.meta())
    }
}

fn build_index(entries: &[Entry]) -> Index {
    let mut index = Index::default();
    for (slot, entry) in entries.iter().enumerate() {
        if entry.name.is_none() && entry.hash.is_none() {
            continue;
        }
        index.by_id.entry((entry.direction, entry.id)).or_insert(slot);
        for label in [&entry.name, &entry.hash].into_iter().flatten() {
            index
                .by_label
                .entry((entry.direction, label.clone()))
                .or_insert(slot);
        }
    }
    index
}
