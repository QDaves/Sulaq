use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::{Engine, MethodCache, Rule, is_obfuscated};
use crate::extract::align::program::{Class, ClassId, Kind, Method, Op, Program, Symbol};

impl Engine<'_> {
    pub fn status(&self, reference: ClassId) -> (bool, bool) {
        let (strict, loose) = self.settled_pair(reference);
        if strict || !loose {
            return (strict, false);
        }
        let resolved = self.twins.get(&reference).is_none_or(|group| {
            group.iter().all(|&twin| {
                let (strict, loose) = self.settled_pair(twin);
                strict || loose
            })
        });
        (false, resolved)
    }

    fn settled_pair(&self, reference: ClassId) -> (bool, bool) {
        let Some(target) = self.classes[reference as usize] else {
            return (false, false);
        };
        let built = self.builder_match(reference, target);
        if built == Some(false) {
            return (false, false);
        }
        let twins = self.twins.get(&reference).map_or(&[][..], Vec::as_slice);
        let callers = self.caller_match(reference, target) == Some(true);
        let built = built == Some(true);
        let mut own = None;
        let mut overlap = || *own.get_or_insert_with(|| self.ident_overlap(reference, target));
        let (mut strict, mut loose) = (true, true);
        for rival in self.reference.messages.keys().copied().filter(|&rival| rival != reference) {
            if !(twins.contains(&rival) || self.message_ok(rival, target)) {
                continue;
            }
            let held = (callers && self.caller_match(rival, target) == Some(false))
                || (self.classes[rival as usize].is_some() && overlap() > self.ident_overlap(rival, target));
            if held {
                continue;
            }
            strict = false;
            if !(built && self.builder_match(rival, target) == Some(false)) {
                return (false, false);
            }
        }
        for rival in self.target.messages.keys().copied().filter(|&rival| rival != target) {
            if !self.message_ok(reference, rival) {
                continue;
            }
            let held = (callers && self.caller_match(reference, rival) == Some(false))
                || (self.owners[rival as usize].is_some() && overlap() > self.ident_overlap(reference, rival));
            if held {
                continue;
            }
            strict = false;
            if !(built && self.builder_match(reference, rival) == Some(false)) {
                loose = false;
                break;
            }
        }
        (strict, loose)
    }

    fn ident_overlap(&self, reference: ClassId, target: ClassId) -> usize {
        let gather = |class: &Class, reference: bool| -> HashSet<Symbol> {
            let mut found = HashSet::new();
            for field in &class.fields {
                found.extend(self.ident(field.name, reference));
            }
            for method in &class.methods {
                found.extend(self.ident(method.name, reference));
                for op in &method.ops {
                    if let Op::Key(symbol) = op {
                        found.extend(self.ident(*symbol, reference));
                    }
                }
            }
            found
        };
        let left = gather(self.reference.class(reference), true);
        let right = gather(self.target.class(target), false);
        left.intersection(&right).count()
    }

    pub fn caller_match(&self, reference: ClassId, target: ClassId) -> Option<bool> {
        let left = self.callers[0].get(&reference)?;
        let right = self.callers[1].get(&target)?;
        let mapped: BTreeSet<ClassId> = left.iter().filter_map(|&class| self.classes[class as usize]).collect();
        let known: BTreeSet<ClassId> = right.iter().copied().filter(|&class| self.owners[class as usize].is_some()).collect();
        if mapped.is_empty() && known.is_empty() {
            return None;
        }
        if mapped != known {
            return Some(false);
        }
        (mapped.len() == left.len() && known.len() == right.len()).then_some(true)
    }

    pub fn sites(&self, target: ClassId) -> Vec<(String, String, Vec<String>, Vec<String>)> {
        let Some(owners) = self.callers[1].get(&target) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for &owner in owners {
            let right = self.target.class(owner);
            let paired = self.owners[owner as usize];
            let owner_text = match paired {
                Some(reference) if !is_obfuscated(&self.reference.class(reference).short) => {
                    self.reference.class(reference).short.clone()
                }
                Some(reference) => self
                    .reference
                    .class(reference)
                    .package
                    .rsplit('.')
                    .find(|part| !part.is_empty() && !is_obfuscated(part))
                    .unwrap_or_default()
                    .to_owned(),
                None if !(self.target_opaque)(&right.short) && !right.short.starts_with("_i") => right.short.clone(),
                None => String::new(),
            };
            let pairs = paired.map(|reference| self.method_pairs(reference, owner)).unwrap_or_default();
            for (slot, method) in right.methods.iter().enumerate() {
                if !method.ops.iter().any(|op| matches!(op, Op::New(class) | Op::Class(class) if *class == target)) {
                    continue;
                }
                let own = self.symbols.name(method.name);
                let method_text = if matches!(method.kind, Kind::Init | Kind::Static) {
                    String::new()
                } else if !(self.target_opaque)(own) {
                    own.to_owned()
                } else if let Some(&mapped) =
                    self.backward.get(&method.name).filter(|&&mapped| !is_obfuscated(self.symbols.name(mapped)))
                {
                    self.symbols.name(mapped).to_owned()
                } else {
                    pairs
                        .iter()
                        .find(|pair| pair.1 == slot)
                        .and_then(|pair| {
                            paired.map(|reference| self.symbols.name(self.reference.class(reference).methods[pair.0].name))
                        })
                        .filter(|name| !is_obfuscated(name) && !name.starts_with('<'))
                        .unwrap_or_default()
                        .to_owned()
                };
                let (texts, idents) = self.texts_near(method, target);
                found.push((owner_text.clone(), method_text, texts, idents));
            }
        }
        found
    }

    fn texts_near(&self, method: &Method, target: ClassId) -> (Vec<String>, Vec<String>) {
        const COMMON: [&str; 16] = [
            "send",
            "connection",
            "length",
            "push",
            "data",
            "_communication",
            "communication",
            "dispose",
            "disposed",
            "events",
            "dispatchEvent",
            "getParser",
            "addMessageEvent",
            "windowManager",
            "localization",
            "sessionDataManager",
        ];
        let Some(start) = method.ops.iter().position(|op| matches!(op, Op::New(class) | Op::Class(class) if *class == target))
        else {
            return (Vec::new(), Vec::new());
        };
        let plain = |symbol: Symbol| {
            let name = self.symbols.name(symbol);
            (name.len() >= 4 && !(self.target_opaque)(name) && !name.starts_with('_') && !COMMON.contains(&name))
                .then(|| name.to_owned())
        };
        let begin = method.ops[..start]
            .iter()
            .rposition(|op| matches!(op, Op::New(class) | Op::Class(class) if self.target.messages.contains_key(class)))
            .map_or(0, |slot| slot + 1);
        let mut idents: Vec<String> = method.ops[begin..start]
            .iter()
            .filter_map(|op| match op {
                Op::Key(symbol) => plain(*symbol),
                _ => None,
            })
            .collect();
        let mut found = Vec::new();
        for op in &method.ops[start + 1..] {
            match op {
                Op::New(class) | Op::Class(class) if self.target.messages.contains_key(class) => {
                    break;
                }
                Op::Text(symbol) => {
                    let text = self.symbols.name(*symbol);
                    if text.contains(['.', '_'])
                        && text.chars().any(|letter| letter.is_ascii_lowercase())
                        && !(self.target_opaque)(text)
                        && !text.contains(' ')
                    {
                        found.push(text.to_owned());
                    }
                }
                Op::Key(symbol) => idents.extend(plain(*symbol)),
                _ => {}
            }
        }
        (found, idents)
    }

    fn call_sites(&self, reference: bool) -> HashMap<Symbol, BTreeSet<(ClassId, usize)>> {
        let program = if reference { self.reference } else { self.target };
        let mut found: HashMap<Symbol, BTreeSet<(ClassId, usize)>> = HashMap::new();
        for (class, entry) in program.classes.iter().enumerate() {
            for (slot, method) in entry.methods.iter().enumerate() {
                for op in &method.ops {
                    if let Op::Key(symbol) = op {
                        found.entry(*symbol).or_default().insert((class as ClassId, slot));
                    }
                }
            }
        }
        found
    }

    fn senders(&self, program: &Program, owner: ClassId, message: ClassId) -> Vec<Symbol> {
        program
            .class(owner)
            .methods
            .iter()
            .filter(|method| !matches!(method.kind, Kind::Init | Kind::Static))
            .filter(|method| method.ops.iter().any(|op| matches!(op, Op::New(class) if *class == message)))
            .map(|method| method.name)
            .collect()
    }

    fn constants(&self, reference: bool) -> HashMap<ClassId, BTreeSet<Symbol>> {
        let program = if reference { self.reference } else { self.target };
        let mut spread: HashMap<Symbol, usize> = HashMap::new();
        let mut found: HashMap<ClassId, BTreeSet<Symbol>> = HashMap::new();
        for class in &program.classes {
            for method in &class.methods {
                let texts: BTreeSet<Symbol> = method
                    .ops
                    .iter()
                    .filter_map(|op| match op {
                        Op::Text(symbol) if self.symbols.name(*symbol).len() >= 4 => Some(*symbol),
                        _ => None,
                    })
                    .collect();
                for &text in &texts {
                    *spread.entry(text).or_default() += 1;
                }
                for op in &method.ops {
                    if let Op::New(target) | Op::Class(target) = op
                        && program.messages.contains_key(target)
                    {
                        found.entry(*target).or_default().extend(texts.iter().copied());
                    }
                }
            }
        }
        for texts in found.values_mut() {
            texts.retain(|text| spread.get(text).is_some_and(|&count| count <= 2));
        }
        found.retain(|_, texts| !texts.is_empty());
        found
    }

    pub(super) fn constant_round(&mut self) -> usize {
        let left = self.constants(true);
        let right = self.constants(false);
        let mut proposals: BTreeMap<ClassId, BTreeSet<ClassId>> = BTreeMap::new();
        let mut back: HashMap<ClassId, BTreeSet<ClassId>> = HashMap::new();
        for (&reference, texts) in &left {
            if self.classes[reference as usize].is_some() {
                continue;
            }
            for (&target, other) in &right {
                if self.owners[target as usize].is_none() && !texts.is_disjoint(other) && self.message_ok(reference, target) {
                    proposals.entry(reference).or_default().insert(target);
                    back.entry(target).or_default().insert(reference);
                }
            }
        }
        let mut added = 0;
        for (reference, targets) in proposals {
            let [target] = targets.iter().copied().collect::<Vec<_>>()[..] else {
                continue;
            };
            if back.get(&target).is_some_and(|set| set.len() == 1) && self.pair(reference, target, Rule::Constant) {
                added += 1;
            }
        }
        added
    }

    pub(super) fn argument_round(&mut self) -> usize {
        let mut spread: HashMap<Symbol, usize> = HashMap::new();
        for (&class, names) in &self.arguments[1] {
            if self.owners[class as usize].is_none() {
                for &name in names {
                    *spread.entry(name).or_default() += 1;
                }
            }
        }
        let signature = |class: ClassId| -> BTreeSet<Symbol> {
            self.arguments[0]
                .get(&class)
                .into_iter()
                .flatten()
                .filter_map(|name| self.forward.get(name).copied())
                .filter(|name| !self.small.contains(name) && spread.get(name).is_some_and(|&count| count <= 2))
                .collect()
        };
        let mut proposals: BTreeMap<ClassId, BTreeSet<ClassId>> = BTreeMap::new();
        let mut back: HashMap<ClassId, BTreeSet<ClassId>> = HashMap::new();
        let open_target: Vec<ClassId> =
            self.arguments[1].keys().copied().filter(|&class| self.owners[class as usize].is_none()).collect();
        for &reference in self.arguments[0].keys() {
            if self.classes[reference as usize].is_some() || !self.reference.messages.contains_key(&reference) {
                continue;
            }
            let wanted = signature(reference);
            if wanted.is_empty() {
                continue;
            }
            for &target in &open_target {
                let shared = self.arguments[1][&target].intersection(&wanted).count();
                if shared > 0 && self.message_ok(reference, target) {
                    proposals.entry(reference).or_default().insert(target);
                    back.entry(target).or_default().insert(reference);
                }
            }
        }
        let mut added = 0;
        for (reference, targets) in proposals {
            let [target] = targets.iter().copied().collect::<Vec<_>>()[..] else {
                continue;
            };
            if back.get(&target).is_some_and(|set| set.len() == 1) && self.pair(reference, target, Rule::Arguments) {
                added += 1;
            }
        }
        added
    }

    pub(super) fn call_round(&mut self) -> usize {
        let left_sites = self.call_sites(true);
        let right_sites = self.call_sites(false);
        let mut cache = MethodCache::new();
        let mut scores: Vec<(ClassId, ClassId, usize)> = Vec::new();
        let open_reference: Vec<ClassId> =
            self.reference.messages.keys().copied().filter(|&class| self.classes[class as usize].is_none()).collect();
        let open_target: Vec<ClassId> =
            self.target.messages.keys().copied().filter(|&class| self.owners[class as usize].is_none()).collect();
        for &reference in &open_reference {
            let Some(owners) = self.callers[0].get(&reference) else {
                continue;
            };
            let mut mapped: BTreeSet<(ClassId, usize)> = BTreeSet::new();
            for &owner in owners {
                for name in self.senders(self.reference, owner, reference) {
                    for &(class, slot) in left_sites.get(&name).into_iter().flatten() {
                        if class == owner {
                            continue;
                        }
                        let Some(other) = self.classes[class as usize] else {
                            continue;
                        };
                        let pairs = cache.entry((class, other)).or_insert_with(|| self.method_pairs(class, other));
                        if let Some(pair) = pairs.iter().find(|pair| pair.0 == slot) {
                            mapped.insert((other, pair.1));
                        }
                    }
                }
            }
            if mapped.is_empty() {
                continue;
            }
            for &target in &open_target {
                if self.caller_match(reference, target) != Some(true) || !self.loose_ok(reference, target) {
                    continue;
                }
                let mut shared = 0;
                for &owner in self.callers[1].get(&target).into_iter().flatten() {
                    for name in self.senders(self.target, owner, target) {
                        shared += right_sites.get(&name).into_iter().flatten().filter(|site| site.0 != owner && mapped.contains(site)).count();
                    }
                }
                if shared > 0 {
                    scores.push((reference, target, shared));
                }
            }
        }
        let mut added = 0;
        for &(reference, target, shared) in &scores {
            let rivals = scores.iter().filter(|item| (item.0 == reference) != (item.1 == target) && (item.0 == reference || item.1 == target));
            if rivals.clone().any(|item| item.2 >= shared) {
                continue;
            }
            if self.pair(reference, target, Rule::Call) {
                added += 1;
            }
        }
        added
    }

    fn body_texts(&self, reference: bool) -> HashMap<ClassId, BTreeSet<Symbol>> {
        let program = if reference { self.reference } else { self.target };
        let keep = |symbol: Symbol| {
            let text = self.symbols.name(symbol);
            text.len() >= 4 && text.chars().any(|letter| letter.is_ascii_alphabetic()) && !(self.target_opaque)(text)
        };
        let mut found: HashMap<ClassId, BTreeSet<Symbol>> = HashMap::new();
        for class in &program.classes {
            for method in &class.methods {
                for (slot, op) in method.ops.iter().enumerate() {
                    let (Op::New(message) | Op::Class(message)) = *op else {
                        continue;
                    };
                    if !program.messages.contains_key(&message) {
                        continue;
                    }
                    let entry = found.entry(message).or_default();
                    if reference {
                        let Some(Op::Key(callback)) = slot.checked_sub(1).map(|before| method.ops[before]) else {
                            continue;
                        };
                        for other in class.methods.iter().filter(|other| other.name == callback) {
                            entry.extend(other.ops.iter().filter_map(|op| match op {
                                Op::Text(symbol) if keep(*symbol) => Some(*symbol),
                                _ => None,
                            }));
                        }
                    } else {
                        for op in &method.ops[slot + 1..] {
                            match op {
                                Op::New(other) | Op::Class(other) if program.messages.contains_key(other) => break,
                                Op::Text(symbol) if keep(*symbol) => {
                                    entry.insert(*symbol);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        found.retain(|_, texts| !texts.is_empty());
        found
    }

    pub(super) fn body_round(&mut self) -> usize {
        let mut added = 0;
        for (reference, target) in self.body_pairs(true) {
            if self.pair(reference, target, Rule::Body) {
                added += 1;
            }
        }
        added
    }

    fn body_pairs(&self, open: bool) -> Vec<(ClassId, ClassId)> {
        let left = self.body_texts(true);
        let right = self.body_texts(false);
        let mut scores: Vec<(ClassId, ClassId, usize)> = Vec::new();
        for (&reference, texts) in &left {
            if open && self.classes[reference as usize].is_some() {
                continue;
            }
            for (&target, other) in &right {
                if (open && self.owners[target as usize].is_some())
                    || self.caller_match(reference, target) == Some(false)
                    || !self.loose_ok(reference, target)
                {
                    continue;
                }
                let shared = texts.intersection(other).count();
                if shared > 0 {
                    scores.push((reference, target, shared));
                }
            }
        }
        let best = |key: &dyn Fn(&(ClassId, ClassId, usize)) -> ClassId| {
            let mut top: HashMap<ClassId, (usize, usize)> = HashMap::new();
            for item in &scores {
                let slot = top.entry(key(item)).or_default();
                if item.2 > slot.0 {
                    *slot = (item.2, slot.0);
                } else if item.2 > slot.1 {
                    slot.1 = item.2;
                }
            }
            top
        };
        let by_reference = best(&|item| item.0);
        let by_target = best(&|item| item.1);
        scores
            .iter()
            .filter(|(reference, target, shared)| {
                by_reference[reference] == (*shared, by_reference[reference].1)
                    && by_reference[reference].1 < *shared
                    && by_target[target].0 == *shared
                    && by_target[target].1 < *shared
            })
            .map(|item| (item.0, item.1))
            .collect()
    }

    pub(super) fn caller_round(&mut self) -> usize {
        let open_reference: Vec<ClassId> =
            self.reference.messages.keys().copied().filter(|&class| self.classes[class as usize].is_none()).collect();
        let mut forward: BTreeMap<ClassId, Vec<(ClassId, bool)>> = BTreeMap::new();
        let mut backward: HashMap<ClassId, Vec<(ClassId, bool)>> = HashMap::new();
        let mut cache = MethodCache::new();
        for &target in self.target.messages.keys() {
            if self.owners[target as usize].is_some() {
                continue;
            }
            for &reference in &open_reference {
                if self.caller_match(reference, target) != Some(true) || !self.loose_ok(reference, target) {
                    continue;
                }
                let link = self.method_link(reference, target, &mut cache);
                let strict = self.message_ok(reference, target) || self.opaque_ok(reference, target);
                if link == Some(false) || (!strict && link != Some(true)) {
                    continue;
                }
                forward.entry(target).or_default().push((reference, link.is_some()));
                backward.entry(reference).or_default().push((target, link.is_some()));
            }
        }
        let narrowed = |list: &[(ClassId, bool)]| -> Vec<ClassId> {
            let strong: Vec<ClassId> = list.iter().filter(|item| item.1).map(|item| item.0).collect();
            if strong.is_empty() { list.iter().map(|item| item.0).collect() } else { strong }
        };
        let mut added = 0;
        for (target, candidates) in forward {
            let [reference] = narrowed(&candidates)[..] else {
                continue;
            };
            if backward.get(&reference).map(|list| narrowed(list)) != Some(vec![target]) {
                continue;
            }
            if self.pair(reference, target, Rule::Caller) {
                added += 1;
            }
        }
        added
    }
}
