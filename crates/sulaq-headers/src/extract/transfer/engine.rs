use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::super::{Message, Side};
use super::common::{
    Dictionary, Key, Origin, Pairs, compatible, idents, is_obfuscated_h5, literals_key, plain_target_names, shape,
    strip_markers,
};

pub struct Table<'a> {
    pub order: Vec<Key>,
    pub by_key: HashMap<Key, &'a Message>,
}

impl<'a> Table<'a> {
    pub fn new(messages: &'a [Message]) -> Self {
        let mut order = Vec::with_capacity(messages.len());
        let mut by_key = HashMap::with_capacity(messages.len());
        for message in messages {
            let key = (message.side, message.id);
            if by_key.insert(key, message).is_none() {
                order.push(key);
            }
        }
        Self { order, by_key }
    }

    pub fn get(&self, key: &Key) -> Option<&'a Message> {
        self.by_key.get(key).copied()
    }

    pub fn tokens(&self, key: &Key) -> &'a str {
        self.by_key.get(key).map_or("", |message| message.tokens.as_str())
    }
}

pub struct Matching {
    pub pairs: Pairs,
    pub methods: HashMap<Key, String>,
    pub dictionary: Dictionary,
}

pub struct Engine<'a> {
    reference: Table<'a>,
    target: Table<'a>,
    reference_idents: HashMap<Key, HashSet<String>>,
    target_idents: HashMap<Key, HashSet<String>>,
    target_plain: HashSet<String>,
    prior: Arc<HashMap<String, String>>,
}

type KeyFn = fn(&Message) -> String;

fn strict_key(message: &Message) -> String {
    message.tokens.clone()
}

fn nocond_key(message: &Message) -> String {
    strip_markers(&message.tokens, "?")
}

fn flat_key(message: &Message) -> String {
    strip_markers(&message.tokens, "?()")
}

fn literal_key(message: &Message) -> String {
    let literals = literals_key(message);
    if literals.is_empty() { String::new() } else { format!("{literals}#{}", shape(message)) }
}

fn residual_out_key(message: &Message) -> String {
    format!("{}#{}", shape(message), literals_key(message))
}

impl<'a> Engine<'a> {
    pub fn new(reference: &'a [Message], target: &'a [Message], common: &HashSet<String>, prior: HashMap<String, String>) -> Self {
        let reference_table = Table::new(reference);
        let target_table = Table::new(target);
        let reference_idents = reference_table
            .by_key
            .iter()
            .map(|(key, message)| (*key, idents(message, Origin::Air, common)))
            .collect();
        let target_idents = target_table
            .by_key
            .iter()
            .map(|(key, message)| (*key, idents(message, Origin::Html5, common)))
            .collect();
        Self {
            reference: reference_table,
            target: target_table,
            reference_idents,
            target_idents,
            target_plain: plain_target_names(target, common),
            prior: Arc::new(prior),
        }
    }

    pub fn reference(&self) -> &Table<'a> {
        &self.reference
    }

    pub fn target(&self) -> &Table<'a> {
        &self.target
    }

    pub fn dictionary(&self) -> Dictionary {
        Dictionary::seeded(Arc::clone(&self.prior))
    }

    fn learn(&self, pairs: &Pairs) -> Dictionary {
        let mut dictionary = self.dictionary();
        for (target, reference) in pairs.iter() {
            if let (Some(left), Some(right)) = (self.reference.get(&reference), self.target.get(&target)) {
                dictionary.learn_pair(left, right);
            }
        }
        dictionary
    }

    fn unique_round(&self, pairs: &mut Pairs, methods: &mut HashMap<Key, String>, side: Side, key_of: KeyFn, label: &str) -> usize {
        let used: HashSet<Key> = pairs.iter().map(|(_, reference)| reference).collect();
        let mut reference_groups: HashMap<String, Vec<Key>> = HashMap::new();
        for key in &self.reference.order {
            if key.0 == side
                && !used.contains(key)
                && let Some(message) = self.reference.get(key)
            {
                reference_groups.entry(key_of(message)).or_default().push(*key);
            }
        }
        let mut target_order: Vec<String> = Vec::new();
        let mut target_groups: HashMap<String, Vec<Key>> = HashMap::new();
        for key in &self.target.order {
            if key.0 == side
                && !pairs.contains(key)
                && let Some(message) = self.target.get(key)
            {
                let group = key_of(message);
                let entry = target_groups.entry(group.clone()).or_default();
                if entry.is_empty() {
                    target_order.push(group);
                }
                entry.push(*key);
            }
        }
        let mut added = 0;
        for group in target_order {
            if group.trim_matches(|ch| matches!(ch, '#' | '/' | '0' | '-')).is_empty() {
                continue;
            }
            let targets = &target_groups[&group];
            if let ([target], Some([reference])) = (targets.as_slice(), reference_groups.get(&group).map(Vec::as_slice)) {
                pairs.insert(*target, *reference);
                methods.insert(*target, label.to_owned());
                added += 1;
            }
        }
        added
    }

    fn ident_round(&self, pairs: &mut Pairs, methods: &mut HashMap<Key, String>, dictionary: &Dictionary, side: Side) -> usize {
        let used: HashSet<Key> = pairs.iter().map(|(_, reference)| reference).collect();
        let mut inverted: HashMap<String, Vec<Key>> = HashMap::new();
        for key in &self.reference.order {
            if key.0 != side || used.contains(key) {
                continue;
            }
            let Some(names) = self.reference_idents.get(key) else { continue };
            for name in dictionary.translate(names, &self.target_plain) {
                inverted.entry(name).or_default().push(*key);
            }
        }
        struct Best {
            value: u32,
            other: Key,
            shared: u32,
            compat: u8,
            tied: bool,
        }
        let mut best_target: Vec<(Key, Best)> = Vec::new();
        let mut best_reference: HashMap<Key, Best> = HashMap::new();
        for target_key in &self.target.order {
            if target_key.0 != side || pairs.contains(target_key) {
                continue;
            }
            let (Some(names), Some(target)) = (self.target_idents.get(target_key), self.target.get(target_key)) else {
                continue;
            };
            let mut shared: HashMap<Key, u32> = HashMap::new();
            for name in names {
                if let Some(keys) = inverted.get(name) {
                    for key in keys {
                        *shared.entry(*key).or_default() += 1;
                    }
                }
            }
            let mut current: Option<Best> = None;
            for (reference_key, count) in shared {
                let Some(reference) = self.reference.get(&reference_key) else { continue };
                let compat = compatible(reference, target);
                let value = count * 4 + u32::from(compat);
                match &mut current {
                    Some(best) if value < best.value => {}
                    Some(best) if value == best.value => best.tied = true,
                    _ => current = Some(Best { value, other: reference_key, shared: count, compat, tied: false }),
                }
                match best_reference.get_mut(&reference_key) {
                    Some(best) if value < best.value => {}
                    Some(best) if value == best.value => best.tied = true,
                    _ => {
                        best_reference.insert(
                            reference_key,
                            Best { value, other: *target_key, shared: count, compat, tied: false },
                        );
                    }
                }
            }
            if let Some(best) = current {
                best_target.push((*target_key, best));
            }
        }
        let mut added = 0;
        for (target_key, best) in best_target {
            if best.tied {
                continue;
            }
            match best_reference.get(&best.other) {
                Some(back) if !back.tied && back.other == target_key => {}
                _ => continue,
            }
            let accepted = match side {
                Side::In => best.shared >= 2 && best.compat >= 1 || best.shared >= 1 && best.compat >= 3,
                Side::Out => best.shared >= 2 && best.compat >= 2 || best.shared >= 1 && best.compat >= 3,
            };
            if accepted {
                pairs.insert(target_key, best.other);
                let label = if best.shared >= 2 { "ident_strong" } else { "ident_weak" };
                methods.insert(target_key, label.to_owned());
                added += 1;
            }
        }
        added
    }

    pub fn run(&self, anchors: &[(Side, u16, u16)]) -> Matching {
        let mut pairs = Pairs::default();
        let mut methods = HashMap::new();
        for &(side, reference_id, target_id) in anchors {
            let reference = (side, reference_id);
            let target = (side, target_id);
            if self.reference.by_key.contains_key(&reference) && self.target.by_key.contains_key(&target) {
                pairs.insert(target, reference);
                methods.insert(target, "anchor".to_owned());
            }
        }
        self.unique_round(&mut pairs, &mut methods, Side::In, strict_key, "unique_strict");
        self.unique_round(&mut pairs, &mut methods, Side::In, nocond_key, "unique_nocond");
        self.unique_round(&mut pairs, &mut methods, Side::In, flat_key, "unique_flat");
        self.unique_round(&mut pairs, &mut methods, Side::Out, literal_key, "unique_literals");
        for _ in 0..40 {
            let dictionary = self.learn(&pairs);
            let mut added = self.ident_round(&mut pairs, &mut methods, &dictionary, Side::In);
            let dictionary = self.learn(&pairs);
            added += self.ident_round(&mut pairs, &mut methods, &dictionary, Side::Out);
            if added == 0 {
                added += self.unique_round(&mut pairs, &mut methods, Side::In, strict_key, "residual_unique");
                added += self.unique_round(&mut pairs, &mut methods, Side::Out, residual_out_key, "residual_unique");
            }
            if added == 0 {
                break;
            }
        }
        let dictionary = self.learn(&pairs);
        Matching { pairs, methods, dictionary }
    }
}

pub fn target_plain_with_context(base: &HashSet<String>, owners_methods_props: impl Iterator<Item = String>) -> HashSet<String> {
    let mut names = base.clone();
    names.extend(owners_methods_props.filter(|name| !name.is_empty() && !is_obfuscated_h5(name)));
    names
}
