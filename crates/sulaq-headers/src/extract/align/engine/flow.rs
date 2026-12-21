use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::{Engine, Rule, Token, is_wild, token};
use crate::extract::align::program::{ClassId, Op, PART_GAP, PART_HANDLER, PART_NEW, PART_SCOPE, Part, Program};

pub type Facts = HashMap<ClassId, Vec<Vec<Part>>>;
pub type Builders = HashMap<ClassId, BTreeSet<ClassId>>;

pub fn builders(program: &Program) -> Builders {
    let mut found: Builders = HashMap::new();
    for (slot, class) in program.classes.iter().enumerate() {
        for method in &class.methods {
            for op in &method.ops {
                if let Op::New(message) = op
                    && program.messages.contains_key(message)
                    && *message != slot as ClassId
                {
                    found.entry(*message).or_default().insert(slot as ClassId);
                }
            }
        }
    }
    found
}

const FACTS_PER_MESSAGE: usize = 64;

fn handler(program: &Program, owner: ClassId, name: crate::extract::align::program::Symbol) -> Option<&crate::extract::align::program::Method> {
    let mut current = Some(owner);
    let mut steps = 0;
    while let Some(class) = current {
        if let Some(method) = program.class(class).methods.iter().find(|method| method.name == name) {
            return Some(method);
        }
        steps += 1;
        if steps > 8 {
            break;
        }
        current = program.class(class).super_class;
    }
    None
}

fn references(fact: &[Part]) -> Vec<crate::extract::align::program::Symbol> {
    let mut found = Vec::new();
    for window in fact.windows(4) {
        if let [Part::Fixed(PART_GAP), Part::Fixed(PART_SCOPE), Part::Op(Op::Key(name)), next] = window
            && matches!(next, Part::Fixed(PART_GAP))
        {
            found.push(*name);
        }
    }
    if let [.., Part::Fixed(PART_GAP), Part::Fixed(PART_SCOPE), Part::Op(Op::Key(name))] = fact {
        found.push(*name);
    }
    found
}

pub fn message_facts(program: &Program) -> Facts {
    let mut found: Facts = HashMap::new();
    for (slot, class) in program.classes.iter().enumerate() {
        let owner = slot as ClassId;
        for method in &class.methods {
            for fact in &method.flows {
                let [Part::Fixed(PART_NEW), Part::Op(Op::Class(message)), ..] = fact.as_slice() else {
                    continue;
                };
                if !program.messages.contains_key(message) {
                    continue;
                }
                let entry = found.entry(*message).or_default();
                if entry.len() >= FACTS_PER_MESSAGE {
                    continue;
                }
                entry.push(fact.clone());
                let mut context = vec![Part::Op(Op::Class(owner)), Part::Op(Op::Key(method.name))];
                context.extend(fact.iter().copied());
                entry.push(context);
                for name in references(fact) {
                    if let Some(target) = handler(program, owner, name) {
                        for inner in target.flows.iter().take(FACTS_PER_MESSAGE) {
                            let mut tagged = vec![Part::Fixed(PART_HANDLER)];
                            tagged.extend(inner.iter().copied());
                            entry.push(tagged);
                        }
                    }
                }
            }
        }
    }
    found
}

fn informative(item: Token) -> bool {
    !is_wild(item) && matches!(item >> 32, 1 | 3 | 4 | 8)
}

fn definitive(facts: &[Vec<Token>]) -> HashSet<Vec<Token>> {
    facts
        .iter()
        .filter(|fact| !fact.iter().any(|&item| is_wild(item)) && fact.iter().any(|&item| informative(item)))
        .cloned()
        .collect()
}

impl Engine<'_> {
    fn part_token(&self, part: Part, reference: bool) -> Token {
        match part {
            Part::Op(op) => {
                if reference {
                    self.reference_token(op)
                } else {
                    self.target_token(op)
                }
            }
            Part::Param(slot) => token(11, slot),
            Part::Fixed(kind) => token(12, u32::from(kind)),
        }
    }

    pub(super) fn flow_tokens(&self, class: ClassId, reference: bool) -> Cow<'_, [Vec<Token>]> {
        let side = usize::from(!reference);
        if let Some(found) = self.frozen[side].get(&class) {
            return Cow::Borrowed(found.as_slice());
        }
        Cow::Owned(self.fresh_tokens(class, reference))
    }

    pub fn freeze(&mut self) {
        let mut frozen: [HashMap<ClassId, Vec<Vec<Token>>>; 2] = [HashMap::new(), HashMap::new()];
        for (side, slot) in frozen.iter_mut().enumerate() {
            let reference = side == 0;
            for &class in self.flows[side].keys() {
                slot.insert(class, self.fresh_tokens(class, reference));
            }
        }
        self.frozen = frozen;
    }

    fn fresh_tokens(&self, class: ClassId, reference: bool) -> Vec<Vec<Token>> {
        let side = usize::from(!reference);
        self.flows[side]
            .get(&class)
            .map(|facts| facts.iter().map(|fact| fact.iter().map(|&part| self.part_token(part, reference)).collect()).collect())
            .unwrap_or_default()
    }

    pub fn builder_match(&self, reference: ClassId, target: ClassId) -> Option<bool> {
        let (left, right) = match (self.builders[0].get(&reference), self.builders[1].get(&target)) {
            (Some(left), Some(right)) => (left, right),
            (None, None) => return None,
            _ => return Some(false),
        };
        let known_left: BTreeSet<ClassId> = left.iter().filter_map(|&class| self.classes[class as usize]).collect();
        let known_right: BTreeSet<ClassId> = right.iter().copied().filter(|&class| self.owners[class as usize].is_some()).collect();
        if known_left.intersection(&known_right).next().is_some() {
            return Some(true);
        }
        let full = known_left.len() == left.len() || known_right.len() == right.len();
        full.then_some(false)
    }

    pub(super) fn flow_round(&mut self) -> usize {
        let open_reference: Vec<ClassId> = self
            .reference
            .messages
            .keys()
            .copied()
            .filter(|&class| self.classes[class as usize].is_none() && self.flows[0].contains_key(&class))
            .collect();
        let open_target: Vec<ClassId> = self
            .target
            .messages
            .keys()
            .copied()
            .filter(|&class| self.owners[class as usize].is_none() && self.flows[1].contains_key(&class))
            .collect();
        let mut index: HashMap<Vec<Token>, Vec<ClassId>> = HashMap::new();
        for &class in &open_reference {
            for fact in definitive(&self.flow_tokens(class, true)) {
                index.entry(fact).or_default().push(class);
            }
        }
        let mut forward: HashMap<ClassId, HashSet<ClassId>> = HashMap::new();
        let mut backward: HashMap<ClassId, HashSet<ClassId>> = HashMap::new();
        for &target in &open_target {
            for fact in definitive(&self.flow_tokens(target, false)) {
                for &reference in index.get(&fact).into_iter().flatten() {
                    if self.message_ok(reference, target) {
                        forward.entry(target).or_default().insert(reference);
                        backward.entry(reference).or_default().insert(target);
                    }
                }
            }
        }
        let mut chosen = Vec::new();
        for (&target, candidates) in &forward {
            if candidates.len() != 1 {
                continue;
            }
            let reference = *candidates.iter().next().unwrap_or(&0);
            if backward.get(&reference).is_some_and(|targets| targets.len() == 1) {
                chosen.push((reference, target));
            }
        }
        chosen.sort_unstable();
        let mut added = 0;
        for (reference, target) in chosen {
            if self.pair(reference, target, Rule::Flow) {
                added += 1;
            }
        }
        added
    }
}
