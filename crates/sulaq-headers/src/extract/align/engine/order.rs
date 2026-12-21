use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{Engine, Rule};
use crate::extract::Side;
use crate::extract::align::program::{Class, ClassId};

pub fn sort_key(class: &Class, side: Side, name: &str) -> String {
    if !class.short.starts_with("_-") && (class.short.ends_with("Event") || class.short.ends_with("Composer")) {
        return class.short.clone();
    }
    let suffix = match side {
        Side::In => "MessageEvent",
        Side::Out => "MessageComposer",
    };
    format!("{name}{suffix}")
}

pub struct Layout {
    rows: Vec<ClassId>,
    keys: HashMap<ClassId, String>,
    members: HashMap<String, Vec<ClassId>>,
}

impl Layout {
    pub fn new(engine: &Engine<'_>) -> Self {
        let rows = (0..engine.target.len() as ClassId).filter(|class| engine.target.messages.contains_key(class)).collect();
        let keys = engine
            .reference
            .messages
            .iter()
            .filter_map(|(&class, message)| {
                let name = message.name.as_deref().filter(|name| !name.is_empty())?;
                Some((class, sort_key(engine.reference.class(class), message.side, name)))
            })
            .collect();
        let mut members: HashMap<String, Vec<ClassId>> = HashMap::new();
        for &class in engine.reference.messages.keys() {
            members.entry(engine.reference.class(class).package.clone()).or_default().push(class);
        }
        for list in members.values_mut() {
            list.sort_unstable();
        }
        Self { rows, keys, members }
    }
}

type Span<'k> = (&'k str, Option<&'k str>, Option<&'k str>);

impl Engine<'_> {
    pub fn order_fill(&mut self) -> usize {
        let layout = Layout::new(self);
        let mut total = 0;
        loop {
            let found = self.order_candidates(&layout);
            let mut added = 0;
            for (reference, target, rule) in found {
                if self.pair(reference, target, rule) {
                    added += 1;
                }
            }
            if added == 0 {
                return total;
            }
            total += added;
        }
    }

    fn anchor<'k>(&self, layout: &'k Layout, target: ClassId) -> Option<(ClassId, &'k str)> {
        let reference = self.owners[target as usize]?;
        Some((reference, layout.keys.get(&reference)?.as_str()))
    }

    fn order_candidates(&self, layout: &Layout) -> Vec<(ClassId, ClassId, Rule)> {
        let rows = &layout.rows;
        let anchors: Vec<usize> = (0..rows.len()).filter(|&slot| self.anchor(layout, rows[slot]).is_some()).collect();
        let mut proposals: BTreeMap<ClassId, BTreeSet<Option<ClassId>>> = BTreeMap::new();
        let mut back: HashMap<ClassId, BTreeSet<ClassId>> = HashMap::new();
        let mut runs: Vec<(ClassId, ClassId)> = Vec::new();
        for pair in anchors.windows(2) {
            let (low, high) = (pair[0], pair[1]);
            if high - low < 2 {
                continue;
            }
            let (Some((upper_class, upper)), Some((lower_class, lower))) = (self.anchor(layout, rows[low]), self.anchor(layout, rows[high])) else {
                continue;
            };
            let upper_package = self.reference.class(upper_class).package.as_str();
            let lower_package = self.reference.class(lower_class).package.as_str();
            let spans: Vec<Span<'_>> = if upper_package == lower_package && upper > lower {
                vec![(upper_package, Some(lower), Some(upper))]
            } else {
                vec![(upper_package, None, Some(upper)), (lower_package, Some(lower), None)]
            };
            let gap: Vec<ClassId> = (low + 1..high).map(|slot| rows[slot]).filter(|&class| self.owners[class as usize].is_none()).collect();
            if let [(package, Some(floor), Some(ceiling))] = spans.as_slice() {
                runs.extend(self.order_run(layout, package, floor, ceiling, &gap));
            }
            for &target in &gap {
                let side = self.target.messages[&target].side;
                let mut candidates: BTreeSet<Option<ClassId>> = BTreeSet::new();
                for (package, floor, ceiling) in &spans {
                    let Some(list) = layout.members.get(*package) else {
                        continue;
                    };
                    for &class in list {
                        if self.classes[class as usize].is_some()
                            || self.reference.messages[&class].side != side
                            || !self.message_ok(class, target)
                        {
                            continue;
                        }
                        match layout.keys.get(&class) {
                            Some(key) => {
                                if floor.is_some_and(|floor| key.as_str() <= floor) || ceiling.is_some_and(|ceiling| key.as_str() >= ceiling) {
                                    continue;
                                }
                                candidates.insert(Some(class));
                            }
                            None if spans.len() > 1 => {
                                candidates.insert(None);
                            }
                            None => {
                                candidates.insert(Some(class));
                            }
                        }
                    }
                }
                for class in candidates.iter().flatten() {
                    back.entry(*class).or_default().insert(target);
                }
                proposals.entry(target).or_default().extend(candidates);
            }
        }
        let mut found = Vec::new();
        for (target, candidates) in proposals {
            let [Some(reference)] = candidates.iter().copied().collect::<Vec<_>>()[..] else {
                continue;
            };
            if back.get(&reference).is_some_and(|set| set.len() == 1 && set.contains(&target)) {
                found.push((reference, target, Rule::Order));
            }
        }
        let single: BTreeSet<ClassId> = found.iter().map(|(reference, ..)| *reference).collect();
        found.extend(runs.into_iter().filter(|(reference, _)| !single.contains(reference)).map(|(reference, target)| (reference, target, Rule::OrderRun)));
        found
    }

    fn order_run(&self, layout: &Layout, package: &str, floor: &str, ceiling: &str, gap: &[ClassId]) -> Vec<(ClassId, ClassId)> {
        let mut found = Vec::new();
        for side in [Side::In, Side::Out] {
            let slots: Vec<ClassId> = gap.iter().copied().filter(|class| self.target.messages[class].side == side).collect();
            let pool: Vec<ClassId> = layout
                .members
                .get(package)
                .map(|list| {
                    list.iter()
                        .copied()
                        .filter(|&class| self.reference.messages[&class].side == side && self.classes[class as usize].is_none())
                        .collect()
                })
                .unwrap_or_default();
            if slots.len() < 2 || pool.iter().any(|class| !layout.keys.contains_key(class)) {
                continue;
            }
            let mut inside: Vec<ClassId> = pool
                .into_iter()
                .filter(|class| {
                    let key = layout.keys[class].as_str();
                    floor < key && key < ceiling
                })
                .collect();
            inside.sort_by(|a, b| layout.keys[b].cmp(&layout.keys[a]));
            if inside.len() == slots.len() && inside.iter().zip(&slots).all(|(&a, &b)| self.message_ok(a, b)) {
                found.extend(inside.into_iter().zip(slots));
            }
        }
        found
    }
}
