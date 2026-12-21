use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rayon::prelude::*;

use super::graph::{field_kind_ok, increasing, kind_rank, similarity};
use super::{
    AGREEMENT, CANDIDATES, Engine, FEATURE_CAP, METHOD_MARGIN, METHOD_MIN, MIN_VOTES, MethodCache, Rule,
    SEQUENCE_CAP, SIMILARITY_MARGIN, SIMILARITY_MIN, Shapes, Token, VOTE_CAP, is_obfuscated, is_wild,
};
use crate::extract::align::matcher::{blocks, ratio};
use crate::extract::align::program::{ClassId, Kind, Method, Op, Program, Symbol};

impl Engine<'_> {
    pub(super) fn similar_round(&mut self) -> usize {
        let open_reference: Vec<ClassId> =
            (0..self.reference.len() as ClassId).filter(|&class| self.classes[class as usize].is_none()).collect();
        let open_target: Vec<ClassId> =
            (0..self.target.len() as ClassId).filter(|&class| self.owners[class as usize].is_none()).collect();
        let left: HashMap<ClassId, Vec<u64>> = open_reference.iter().map(|&class| (class, self.features(class, true))).collect();
        let right: HashMap<ClassId, Vec<u64>> = open_target.iter().map(|&class| (class, self.features(class, false))).collect();
        let mut left_counts: HashMap<u64, u32> = HashMap::new();
        let mut right_counts: HashMap<u64, u32> = HashMap::new();
        for list in left.values() {
            for &feature in list {
                *left_counts.entry(feature).or_default() += 1;
            }
        }
        for list in right.values() {
            for &feature in list {
                *right_counts.entry(feature).or_default() += 1;
            }
        }
        let population = (left.len() + right.len()) as f64;
        let mut weight: HashMap<u64, f64> = HashMap::new();
        for (&feature, &count) in &left_counts {
            if let Some(&other) = right_counts.get(&feature) {
                weight.insert(feature, (1.0 + population / f64::from(count + other)).ln());
            }
        }
        let mut inverted: HashMap<u64, Vec<ClassId>> = HashMap::new();
        for &class in &open_target {
            for &feature in &right[&class] {
                if weight.contains_key(&feature)
                    && right_counts[&feature] <= FEATURE_CAP
                    && left_counts.get(&feature).copied().unwrap_or(u32::MAX) <= FEATURE_CAP
                {
                    inverted.entry(feature).or_default().push(class);
                }
            }
        }
        let shortlists: Vec<(ClassId, Vec<ClassId>)> = open_reference
            .par_iter()
            .filter_map(|&class| {
                let mut scores: HashMap<ClassId, f64> = HashMap::new();
                for feature in &left[&class] {
                    if let Some(list) = inverted.get(feature) {
                        let amount = weight[feature];
                        for &candidate in list {
                            *scores.entry(candidate).or_default() += amount;
                        }
                    }
                }
                if scores.is_empty() {
                    return None;
                }
                let mut ranked: Vec<(ClassId, f64)> = scores.into_iter().collect();
                ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
                ranked.truncate(CANDIDATES);
                Some((class, ranked.into_iter().map(|(candidate, _)| candidate).collect()))
            })
            .collect();
        let needed: BTreeSet<ClassId> = shortlists.iter().flat_map(|(_, list)| list.iter().copied()).collect();
        let target_shapes: HashMap<ClassId, Shapes> =
            needed.par_iter().map(|&class| (class, self.shapes(class, false))).collect();
        let scored: Vec<(ClassId, Vec<(f64, ClassId)>)> = shortlists
            .par_iter()
            .map(|(class, list)| {
                let own = self.shapes(*class, true);
                let row = list
                    .iter()
                    .map(|candidate| {
                        (similarity(&left[class], &right[candidate], &weight, &own, &target_shapes[candidate]), *candidate)
                    })
                    .collect();
                (*class, row)
            })
            .collect();
        let mut by_reference: BTreeMap<ClassId, Vec<(f64, ClassId)>> = BTreeMap::new();
        let mut by_target: HashMap<ClassId, Vec<(f64, ClassId)>> = HashMap::new();
        for (class, row) in scored {
            for &(score, candidate) in &row {
                by_target.entry(candidate).or_default().push((score, class));
            }
            by_reference.insert(class, row);
        }
        let mut added = 0;
        for (class, mut row) in by_reference {
            row.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
            let (score, candidate) = row[0];
            if score < SIMILARITY_MIN || row.get(1).is_some_and(|second| second.0 > score - SIMILARITY_MARGIN) {
                continue;
            }
            let mut column = by_target[&candidate].clone();
            column.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
            if column[0].1 != class || column.get(1).is_some_and(|second| second.0 > score - SIMILARITY_MARGIN) {
                continue;
            }
            if self.shape_ok(class, candidate) && self.pair(class, candidate, Rule::Similar) {
                added += 1;
            }
        }
        added
    }

    pub(super) fn method_pairs(&self, reference: ClassId, target: ClassId) -> Vec<(usize, usize, bool)> {
        let left = self.reference.class(reference);
        let right = self.target.class(target);
        let mut pairs = Vec::new();
        let mut used_left = HashSet::new();
        let mut used_right = HashSet::new();
        let mut by_name: HashMap<(Symbol, Kind, bool), Vec<usize>> = HashMap::new();
        for (slot, method) in right.methods.iter().enumerate() {
            by_name.entry((method.name, method.kind, method.is_static)).or_default().push(slot);
        }
        for (slot, method) in left.methods.iter().enumerate() {
            let name = if matches!(method.kind, Kind::Init | Kind::Static) {
                method.name
            } else {
                match self.forward.get(&method.name) {
                    Some(&mapped) => mapped,
                    None => continue,
                }
            };
            if let Some([other]) = by_name.get(&(name, method.kind, method.is_static)).map(Vec::as_slice)
                && !used_right.contains(other)
            {
                pairs.push((slot, *other, true));
                used_left.insert(slot);
                used_right.insert(*other);
            }
        }
        let mut left_groups: BTreeMap<(u8, bool, u32), Vec<usize>> = BTreeMap::new();
        let mut right_groups: HashMap<(u8, bool, u32), Vec<usize>> = HashMap::new();
        for (slot, method) in left.methods.iter().enumerate() {
            if !used_left.contains(&slot) && !self.forward.contains_key(&method.name) {
                left_groups.entry((kind_rank(method.kind), method.is_static, method.params)).or_default().push(slot);
            }
        }
        for (slot, method) in right.methods.iter().enumerate() {
            if !used_right.contains(&slot) && !self.backward.contains_key(&method.name) {
                right_groups.entry((kind_rank(method.kind), method.is_static, method.params)).or_default().push(slot);
            }
        }
        for (key, lefts) in left_groups {
            let Some(rights) = right_groups.get(&key) else {
                continue;
            };
            if let ([one], [other]) = (lefts.as_slice(), rights.as_slice()) {
                pairs.push((*one, *other, false));
                continue;
            }
            let left_sequences: Vec<Vec<Token>> =
                lefts.iter().map(|&slot| self.sequence(&left.methods[slot], true, SEQUENCE_CAP)).collect();
            let right_sequences: Vec<Vec<Token>> =
                rights.iter().map(|&slot| self.sequence(&right.methods[slot], false, SEQUENCE_CAP)).collect();
            let table: Vec<Vec<f64>> = left_sequences
                .iter()
                .map(|a| right_sequences.iter().map(|b| ratio(a, b)).collect())
                .collect();
            for (row, &slot) in lefts.iter().enumerate() {
                let mut ranked: Vec<(f64, usize)> = table[row].iter().copied().zip(0..).collect();
                ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)));
                let (best, column) = ranked[0];
                if best < METHOD_MIN || ranked.get(1).is_some_and(|second| second.0 >= best - METHOD_MARGIN) {
                    continue;
                }
                let mut others: Vec<f64> = table.iter().map(|values| values[column]).collect();
                others.sort_by(|a, b| b.total_cmp(a));
                if others.get(1).is_some_and(|&second| second >= best - METHOD_MARGIN) {
                    continue;
                }
                pairs.push((slot, rights[column], false));
            }
        }
        self.pair_by_messages(reference, target, &mut pairs);
        pairs
    }

    fn pair_by_messages(&self, reference: ClassId, target: ClassId, pairs: &mut Vec<(usize, usize, bool)>) {
        let left = self.reference.class(reference);
        let right = self.target.class(target);
        let used_left: HashSet<usize> = pairs.iter().map(|pair| pair.0).collect();
        let used_right: HashSet<usize> = pairs.iter().map(|pair| pair.1).collect();
        let built = |method: &Method, reference: bool| -> BTreeSet<ClassId> {
            method
                .ops
                .iter()
                .filter_map(|op| match op {
                    Op::New(class) | Op::Class(class) => Some(*class),
                    _ => None,
                })
                .filter_map(|class| {
                    if reference {
                        self.reference.messages.contains_key(&class).then(|| self.classes[class as usize]).flatten()
                    } else {
                        (self.target.messages.contains_key(&class) && self.owners[class as usize].is_some()).then_some(class)
                    }
                })
                .collect()
        };
        let lefts: Vec<(usize, BTreeSet<ClassId>)> = left
            .methods
            .iter()
            .enumerate()
            .filter(|(slot, _)| !used_left.contains(slot))
            .map(|(slot, method)| (slot, built(method, true)))
            .filter(|(_, set)| set.len() >= 3)
            .collect();
        let rights: Vec<(usize, BTreeSet<ClassId>)> = right
            .methods
            .iter()
            .enumerate()
            .filter(|(slot, _)| !used_right.contains(slot))
            .map(|(slot, method)| (slot, built(method, false)))
            .filter(|(_, set)| set.len() >= 3)
            .collect();
        for (slot, set) in &lefts {
            let matches: Vec<usize> = rights.iter().filter(|(_, other)| other == set).map(|(other, _)| *other).collect();
            let [other] = matches[..] else {
                continue;
            };
            if lefts.iter().filter(|(_, candidate)| candidate == set).count() == 1
                && left.methods[*slot].kind == right.methods[other].kind
                && left.methods[*slot].params == right.methods[other].params
            {
                pairs.push((*slot, other, false));
            }
        }
    }

    pub(super) fn mapped_pairs(&self) -> Vec<(ClassId, ClassId)> {
        self.classes
            .iter()
            .enumerate()
            .filter_map(|(class, mapped)| mapped.map(|target| (class as ClassId, target)))
            .collect()
    }

    pub(super) fn vote_round(&mut self) -> usize {
        let mut ident_votes: HashMap<Symbol, HashMap<Symbol, u32>> = HashMap::new();
        let mut ident_strong: HashMap<(Symbol, Symbol), u32> = HashMap::new();
        let mut class_votes: BTreeMap<ClassId, HashMap<ClassId, u32>> = BTreeMap::new();
        let mut class_strong: HashMap<(ClassId, ClassId), u32> = HashMap::new();
        for (reference, target) in self.mapped_pairs() {
            let left = self.reference.class(reference);
            let right = self.target.class(target);
            if let (Some(a), Some(b)) = (left.super_class, right.super_class) {
                *class_votes.entry(a).or_default().entry(b).or_default() += 1;
            }
            for (slot, other, named) in self.method_pairs(reference, target) {
                let (a, b) = (&left.methods[slot], &right.methods[other]);
                if !named && !matches!(a.kind, Kind::Init | Kind::Static) {
                    *ident_votes.entry(a.name).or_default().entry(b.name).or_default() += 1;
                }
                let x = self.sequence(a, true, VOTE_CAP);
                let y = self.sequence(b, false, VOTE_CAP);
                if x.is_empty() || y.is_empty() {
                    continue;
                }
                for block in blocks(&x, &y) {
                    for offset in 0..block.size {
                        let item = x[block.left + offset];
                        if !is_wild(item) {
                            continue;
                        }
                        let left_known = offset > 0 && !is_wild(x[block.left + offset - 1]);
                        let right_known = offset + 1 < block.size && !is_wild(x[block.left + offset + 1]);
                        if !(left_known || right_known) {
                            continue;
                        }
                        let both = left_known && right_known;
                        match (a.ops[block.left + offset], b.ops[block.right + offset]) {
                            (Op::Key(p), Op::Key(q)) => {
                                *ident_votes.entry(p).or_default().entry(q).or_default() += 1;
                                if both {
                                    *ident_strong.entry((p, q)).or_default() += 1;
                                }
                            }
                            (Op::New(p) | Op::Class(p), Op::New(q) | Op::Class(q)) => {
                                *class_votes.entry(p).or_default().entry(q).or_default() += 1;
                                if both {
                                    *class_strong.entry((p, q)).or_default() += 1;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            let left_fields: Vec<_> = left.fields.iter().filter(|field| !self.forward.contains_key(&field.name)).collect();
            let right_fields: Vec<_> = right.fields.iter().filter(|field| !self.backward.contains_key(&field.name)).collect();
            if !left_fields.is_empty()
                && left_fields.len() == right_fields.len()
                && left_fields.iter().zip(&right_fields).all(|(x, y)| {
                    x.is_static == y.is_static && field_kind_ok(self.symbols.name(x.kind), self.symbols.name(y.kind))
                })
            {
                for (x, y) in left_fields.iter().zip(&right_fields) {
                    *ident_votes.entry(x.name).or_default().entry(y.name).or_default() += 1;
                }
            }
        }
        let mut added = self.accept_idents(&ident_votes, &ident_strong);
        let mut targets_seen: HashMap<ClassId, usize> = HashMap::new();
        for counts in class_votes.values() {
            for &target in counts.keys() {
                *targets_seen.entry(target).or_default() += 1;
            }
        }
        for (reference, counts) in class_votes {
            if self.classes[reference as usize].is_some() {
                continue;
            }
            let Some((&target, &best)) = counts.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))) else {
                continue;
            };
            let total: u32 = counts.values().sum();
            if self.owners[target as usize].is_some()
                || f64::from(best) < AGREEMENT * f64::from(total)
                || (best < MIN_VOTES && class_strong.get(&(reference, target)).copied().unwrap_or(0) < 1)
            {
                continue;
            }
            if targets_seen.get(&target).copied().unwrap_or(0) > 1 {
                continue;
            }
            if self.pair(reference, target, Rule::Reference) {
                added += 1;
            }
        }
        added
    }

    fn accept_idents(&mut self, votes: &HashMap<Symbol, HashMap<Symbol, u32>>, strong: &HashMap<(Symbol, Symbol), u32>) -> usize {
        let mut backward_votes: HashMap<Symbol, HashMap<Symbol, u32>> = HashMap::new();
        for (&left, counts) in votes {
            for (&right, &count) in counts {
                *backward_votes.entry(right).or_default().entry(left).or_default() += count;
            }
        }
        let mut ordered: Vec<&Symbol> = votes.keys().collect();
        ordered.sort_unstable();
        let mut added = 0;
        for &left in ordered {
            if self.forward.contains_key(&left) {
                continue;
            }
            let counts = &votes[&left];
            let Some((&right, &best)) = counts.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))) else {
                continue;
            };
            let total: u32 = counts.values().sum();
            if self.backward.contains_key(&right) || f64::from(best) < AGREEMENT * f64::from(total) {
                continue;
            }
            let back = &backward_votes[&right];
            let back_total: u32 = back.values().sum();
            if f64::from(back.get(&left).copied().unwrap_or(0)) < AGREEMENT * f64::from(back_total) {
                continue;
            }
            if best < MIN_VOTES && strong.get(&(left, right)).copied().unwrap_or(0) < 1 {
                continue;
            }
            if !(self.target_opaque)(self.symbols.name(right)) && self.symbols.name(right) != self.symbols.name(left) {
                let plain_left = !is_obfuscated(self.symbols.name(left));
                if plain_left {
                    continue;
                }
            }
            self.forward.insert(left, right);
            self.backward.insert(right, left);
            added += 1;
        }
        added
    }

    pub(super) fn neighbor_round(&mut self) -> usize {
        let mut proposals: BTreeMap<ClassId, BTreeSet<ClassId>> = BTreeMap::new();
        for (reference, target) in self.mapped_pairs() {
            for side in 0..2 {
                let tables = if side == 0 { &self.references } else { &self.referrers };
                for kind in [true, false] {
                    let left: Vec<ClassId> = tables[0][reference as usize]
                        .iter()
                        .filter(|(is_super, class)| *is_super == kind && self.classes[*class as usize].is_none())
                        .map(|(_, class)| *class)
                        .collect();
                    let right: Vec<ClassId> = tables[1][target as usize]
                        .iter()
                        .filter(|(is_super, class)| *is_super == kind && self.owners[*class as usize].is_none())
                        .map(|(_, class)| *class)
                        .collect();
                    if let ([one], [other]) = (left.as_slice(), right.as_slice()) {
                        proposals.entry(*one).or_default().insert(*other);
                    }
                }
            }
        }
        let mut back: HashMap<ClassId, usize> = HashMap::new();
        for targets in proposals.values() {
            for &target in targets {
                *back.entry(target).or_default() += 1;
            }
        }
        let mut added = 0;
        for (reference, targets) in proposals {
            if targets.len() != 1 {
                continue;
            }
            let target = *targets.iter().next().unwrap_or(&0);
            if back.get(&target) != Some(&1) || !self.shape_ok(reference, target) {
                continue;
            }
            if self.pair(reference, target, Rule::Neighbor) {
                added += 1;
            }
        }
        added
    }

    fn gaps(&self, left: &Method, right: &Method) -> Vec<(Vec<ClassId>, Vec<ClassId>)> {
        let unique = |method: &Method| {
            let mut seen = HashSet::new();
            method
                .ops
                .iter()
                .filter_map(|op| match op {
                    Op::New(class) | Op::Class(class) => Some(*class),
                    _ => None,
                })
                .filter(|class| seen.insert(*class))
                .collect::<Vec<ClassId>>()
        };
        let a = unique(left);
        let b = unique(right);
        let whole = (
            a.iter().copied().filter(|&class| self.classes[class as usize].is_none()).collect(),
            b.iter().copied().filter(|&class| self.owners[class as usize].is_none()).collect(),
        );
        let position: HashMap<ClassId, usize> = b.iter().enumerate().map(|(slot, &class)| (class, slot)).collect();
        let anchors: Vec<(usize, usize)> = a
            .iter()
            .enumerate()
            .filter_map(|(slot, &class)| {
                let mapped = self.classes[class as usize]?;
                position.get(&mapped).map(|&other| (slot, other))
            })
            .collect();
        let anchors = increasing(&anchors);
        if anchors.len() < 2 {
            return vec![whole];
        }
        let mut bounds = vec![(-1isize, -1isize)];
        bounds.extend(anchors.iter().map(|&(x, y)| (x as isize, y as isize)));
        bounds.push((a.len() as isize, b.len() as isize));
        bounds
            .windows(2)
            .map(|pair| {
                let (start_a, start_b) = ((pair[0].0 + 1) as usize, (pair[0].1 + 1) as usize);
                let (end_a, end_b) = (pair[1].0 as usize, pair[1].1 as usize);
                (
                    a[start_a.min(end_a)..end_a].iter().copied().filter(|&class| self.classes[class as usize].is_none()).collect(),
                    b[start_b.min(end_b)..end_b].iter().copied().filter(|&class| self.owners[class as usize].is_none()).collect(),
                )
            })
            .collect()
    }

    pub(super) fn site_round(&mut self) -> usize {
        let mut target_sets: BTreeMap<ClassId, Vec<BTreeSet<ClassId>>> = BTreeMap::new();
        let mut reference_sets: HashMap<ClassId, Vec<BTreeSet<ClassId>>> = HashMap::new();
        for (reference, target) in self.mapped_pairs() {
            let left = self.reference.class(reference);
            let right = self.target.class(target);
            for (slot, other, _) in self.method_pairs(reference, target) {
                for (a, b) in self.gaps(&left.methods[slot], &right.methods[other]) {
                    if a.is_empty() || b.is_empty() {
                        continue;
                    }
                    let (a, b): (BTreeSet<ClassId>, BTreeSet<ClassId>) = (a.into_iter().collect(), b.into_iter().collect());
                    for &class in &b {
                        target_sets.entry(class).or_default().push(a.clone());
                    }
                    for &class in &a {
                        reference_sets.entry(class).or_default().push(b.clone());
                    }
                }
            }
        }
        let narrow = |lists: &[BTreeSet<ClassId>]| -> BTreeSet<ClassId> {
            let mut out = lists.first().cloned().unwrap_or_default();
            for list in &lists[1.min(lists.len())..] {
                out = out.intersection(list).copied().collect();
            }
            out
        };
        let mut added = 0;
        for (target, lists) in target_sets {
            let candidates: Vec<ClassId> = narrow(&lists)
                .into_iter()
                .filter(|&class| self.message_ok(class, target) && self.shape_ok(class, target))
                .collect();
            let [reference] = candidates.as_slice() else {
                continue;
            };
            let back: Vec<ClassId> = narrow(reference_sets.get(reference).map_or(&[][..], Vec::as_slice))
                .into_iter()
                .filter(|&class| self.message_ok(*reference, class) && self.shape_ok(*reference, class))
                .collect();
            if back != [target] {
                continue;
            }
            if self.pair(*reference, target, Rule::Site) {
                added += 1;
            }
        }
        added
    }

    pub(super) fn hub_round(&mut self) -> usize {
        let mut shared: BTreeMap<ClassId, HashMap<ClassId, u32>> = BTreeMap::new();
        let mut totals: [HashMap<ClassId, u32>; 2] = [HashMap::new(), HashMap::new()];
        for (&message, owners) in &self.callers[0] {
            let Some(target) = self.classes[message as usize] else {
                continue;
            };
            let open: Vec<ClassId> = owners.iter().copied().filter(|&owner| self.classes[owner as usize].is_none()).collect();
            for &owner in &open {
                *totals[0].entry(owner).or_default() += 1;
            }
            let Some(theirs) = self.callers[1].get(&target) else {
                continue;
            };
            for &owner in &open {
                for &other in theirs {
                    if self.owners[other as usize].is_none() {
                        *shared.entry(owner).or_default().entry(other).or_default() += 1;
                    }
                }
            }
        }
        for (&message, owners) in &self.callers[1] {
            if self.owners[message as usize].is_some() {
                for &owner in owners {
                    if self.owners[owner as usize].is_none() {
                        *totals[1].entry(owner).or_default() += 1;
                    }
                }
            }
        }
        let mut best_back: HashMap<ClassId, (u32, u32)> = HashMap::new();
        for counts in shared.values() {
            for (&other, &count) in counts {
                let slot = best_back.entry(other).or_default();
                if count > slot.0 {
                    *slot = (count, slot.0);
                } else if count > slot.1 {
                    slot.1 = count;
                }
            }
        }
        let mut added = 0;
        for (owner, counts) in shared {
            let mut ranked: Vec<(u32, ClassId)> = counts.into_iter().map(|(other, count)| (count, other)).collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let (count, other) = ranked[0];
            let second = ranked.get(1).map_or(0, |entry| entry.0);
            let largest = totals[0].get(&owner).copied().unwrap_or(0).max(totals[1].get(&other).copied().unwrap_or(0));
            if count < 3 || 2 * second >= count || f64::from(count) < 0.6 * f64::from(largest) {
                continue;
            }
            if best_back.get(&other).is_none_or(|&(top, runner)| top != count || 2 * runner >= count) {
                continue;
            }
            if self.pair(owner, other, Rule::Hub) {
                added += 1;
            }
        }
        added
    }

    pub(super) fn method_link(&self, reference: ClassId, target: ClassId, cache: &mut MethodCache) -> Option<bool> {
        let builds = |program: &Program, owner: ClassId, message: ClassId| -> HashSet<usize> {
            program
                .class(owner)
                .methods
                .iter()
                .enumerate()
                .filter(|(_, method)| {
                    method.ops.iter().any(|op| matches!(op, Op::New(class) | Op::Class(class) if *class == message))
                })
                .map(|(slot, _)| slot)
                .collect()
        };
        let owners = self.callers[0].get(&reference)?;
        let mut linked = true;
        for &owner in owners {
            let Some(other) = self.classes[owner as usize] else {
                linked = false;
                continue;
            };
            let pairs = cache.entry((owner, other)).or_insert_with(|| self.method_pairs(owner, other));
            let left = builds(self.reference, owner, reference);
            let right = builds(self.target, other, target);
            if pairs.iter().any(|&(x, y, _)| left.contains(&x) != right.contains(&y)) {
                return Some(false);
            }
            linked &= left.iter().all(|x| pairs.iter().any(|&(a, b, _)| a == *x && right.contains(&b)));
        }
        linked.then_some(true)
    }
}
