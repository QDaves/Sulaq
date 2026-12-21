mod derive;
mod engine;
mod inherit;
mod matcher;
mod names;
mod program;

use std::collections::{BTreeMap, HashMap, HashSet};

pub use engine::{Rule, is_hashed};
pub use inherit::{label_map, relabel};
pub use names::NameList;

use engine::Engine;
use program::{ClassId, Program, Symbols};

use super::{Profile, Side};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Aligned(Rule),
    ErrorText,
    NameList,
    Derived(&'static str),
}

impl Evidence {
    pub fn label(self) -> String {
        match self {
            Evidence::Aligned(rule) => format!("align:{}", rule.as_str()),
            Evidence::ErrorText => "code:error_text".to_owned(),
            Evidence::NameList => "name_list:evidence".to_owned(),
            Evidence::Derived(basis) => format!("derived:{basis}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Aligned {
    pub side: Side,
    pub id: u16,
    pub name: String,
    pub evidence: Evidence,
    pub contested: bool,
    pub flow: bool,
    pub confirmed: bool,
    pub alias: Option<String>,
    pub reference_class: Option<String>,
    pub fallback: Option<(String, &'static str)>,
}

impl Aligned {
    pub fn label(&self) -> String {
        let base = self.evidence.label();
        if self.flow { format!("{base}+flow") } else { base }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unnamed {
    NoCounterpart,
    ReferenceUnnamed,
}

#[derive(Debug, Clone, Default)]
pub struct Alignment {
    pub named: Vec<Aligned>,
    pub labels: HashMap<String, String>,
    pub unnamed: Vec<(Side, u16, Option<String>)>,
}

pub fn align(reference: &Profile, target: &Profile, names: &NameList) -> Alignment {
    align_seeded(reference, target, names, &HashMap::new(), &[])
}

pub type Pin = (String, String, Rule);

pub fn align_seeded(reference: &Profile, target: &Profile, names: &NameList, seeds: &HashMap<String, String>, pins: &[Pin]) -> Alignment {
    let mut symbols = Symbols::default();
    let left = Program::build(reference, &mut symbols);
    let right = Program::build(target, &mut symbols);
    if left.len() == 0 || right.len() == 0 {
        return Alignment::default();
    }
    let reference_arguments = site_arguments(reference, &left, &mut symbols);
    let target_arguments = site_arguments(target, &right, &mut symbols);
    let mut engine = Engine::new(&left, &right, &symbols, is_hashed).with_arguments(reference_arguments, target_arguments);
    let mut ordered: Vec<(&String, &String)> = seeds.iter().collect();
    ordered.sort_unstable();
    for (name, label) in ordered {
        if let (Some(left), Some(right)) = (symbols.index_of(name), symbols.index_of(label))
            && !engine.forward.contains_key(&left)
            && !engine.backward.contains_key(&right)
        {
            engine.forward.insert(left, right);
            engine.backward.insert(right, left);
        }
    }
    if !pins.is_empty() {
        let left_ids: HashMap<&str, ClassId> = left.classes.iter().enumerate().map(|(slot, class)| (class.name.as_str(), slot as ClassId)).collect();
        let right_ids: HashMap<&str, ClassId> = right.classes.iter().enumerate().map(|(slot, class)| (class.name.as_str(), slot as ClassId)).collect();
        for (from, to, rule) in pins {
            if let (Some(&from), Some(&to)) = (left_ids.get(from.as_str()), right_ids.get(to.as_str())) {
                engine.pin(from, to, *rule);
            }
        }
    }
    engine.run();
    engine.order_fill();

    let usage: HashMap<&str, &Vec<String>> =
        reference.messages.iter().map(|message| (message.class.as_str(), &message.usage)).collect();
    let mut used: BTreeMap<Side, HashSet<String>> = BTreeMap::new();
    for message in &reference.messages {
        if let Some(name) = message.name.as_deref().filter(|name| !name.is_empty()) {
            used.entry(message.side).or_default().insert(name.to_owned());
        }
    }
    let pools: BTreeMap<Side, _> = [Side::In, Side::Out].into_iter().map(|side| (side, names::unused(names, &used, side))).collect();

    let renamed = disambiguate(&left, &usage);
    let rows: Vec<ClassId> = (0..right.len() as ClassId).filter(|class| right.messages.contains_key(class)).collect();
    let mut alignment = Alignment {
        labels: engine
            .forward
            .iter()
            .filter(|&(&left, &right)| {
                let (left, right) = (symbols.name(left), symbols.name(right));
                is_hashed(right) && !engine::is_obfuscated(left) && !is_hashed(left)
            })
            .map(|(&left, &right)| (symbols.name(left).to_owned(), symbols.name(right).to_owned()))
            .collect(),
        ..Alignment::default()
    };
    let mut listed: Vec<(usize, Aligned)> = Vec::new();
    for &class in &rows {
        let message = &right.messages[&class];
        if let Some(name) = stated_name(&right, &symbols, class, message.side) {
            alignment.named.push(Aligned {
                side: message.side,
                id: message.id,
                name,
                evidence: Evidence::ErrorText,
                contested: false,
                flow: false,
                confirmed: true,
                alias: None,
                reference_class: engine.owners[class as usize].map(|owner| left.class(owner).name.clone()),
                fallback: None,
            });
            continue;
        }
        let owner = engine.owners[class as usize];
        let reference_message = owner.and_then(|owner| left.messages.get(&owner));
        if let (Some(owner), Some(found)) = (owner, reference_message)
            && let Some(name) = &found.name
            && found.side == message.side
        {
            let rule = engine.rules[owner as usize].unwrap_or(Rule::Similar);
            let (strict, flow) = if rule.positional() { (true, false) } else { engine.status(owner) };
            alignment.named.push(Aligned {
                side: message.side,
                id: message.id,
                name: renamed.get(&owner).cloned().unwrap_or_else(|| name.clone()),
                alias: renamed.contains_key(&owner).then(|| name.clone()),
                evidence: Evidence::Aligned(rule),
                contested: !strict && !flow,
                flow,
                confirmed: confirms(&left, &right, owner, class),
                reference_class: Some(left.class(owner).name.clone()),
                fallback: None,
            });
            continue;
        }
        let texts = owner
            .and_then(|owner| usage.get(left.class(owner).name.as_str()))
            .map(|uses| clues(uses))
            .unwrap_or_default();
        let evidence = names::Evidence { texts };
        let picked = pools.get(&message.side).and_then(|pool| names::choose(&evidence, pool));
        match picked {
            Some(name) => {
                listed.push((
                    alignment.unnamed.len(),
                    Aligned {
                        side: message.side,
                        id: message.id,
                        name,
                        evidence: Evidence::NameList,
                        contested: true,
                        flow: false,
                        confirmed: false,
                        alias: None,
                        reference_class: owner.map(|owner| left.class(owner).name.clone()),
                        fallback: None,
                    },
                ));
            }
            None => alignment.unnamed.push((message.side, message.id, owner.map(|owner| left.class(owner).name.clone()))),
        }
    }
    let mut seen: HashMap<(Side, String), usize> = HashMap::new();
    for (_, item) in &listed {
        *seen.entry((item.side, item.name.clone())).or_default() += 1;
    }
    for (_, item) in listed {
        if seen[&(item.side, item.name.clone())] == 1 {
            alignment.named.push(item);
        } else {
            alignment.unnamed.push((item.side, item.id, item.reference_class));
        }
    }
    let mut taken: BTreeMap<Side, HashSet<String>> = BTreeMap::new();
    for (side, list) in &used {
        taken.entry(*side).or_default().extend(list.iter().map(|name| name.to_ascii_lowercase()));
    }
    for side in [Side::In, Side::Out] {
        let entry = taken.entry(side).or_default();
        for group in names.side(side) {
            entry.extend(group.iter().map(|name| name.to_ascii_lowercase()));
        }
    }
    for item in &alignment.named {
        taken.entry(item.side).or_default().insert(item.name.to_ascii_lowercase());
    }
    let mut pending: Vec<(Side, u16, Option<String>, Option<usize>)> =
        std::mem::take(&mut alignment.unnamed).into_iter().map(|(side, id, class)| (side, id, class, None)).collect();
    pending.extend(
        alignment
            .named
            .iter()
            .enumerate()
            .filter(|(_, item)| item.contested || item.flow || matches!(item.evidence, Evidence::Aligned(rule) if !rule.calibrated() || rule == Rule::Site))
            .map(|(slot, item)| (item.side, item.id, item.reference_class.clone(), Some(slot))),
    );
    let by_id: HashMap<(Side, u16), ClassId> =
        rows.iter().map(|&class| ((right.messages[&class].side, right.messages[&class].id), class)).collect();
    pending.sort_by_key(|item| (item.0, item.1));
    for (side, id, reference_class, doubtful) in pending {
        let Some(&class) = by_id.get(&(side, id)) else {
            alignment.unnamed.push((side, id, reference_class));
            continue;
        };
        let callbacks: Vec<String> = reference_class
            .as_deref()
            .filter(|_| doubtful.is_none())
            .and_then(|name| usage.get(name))
            .map(|uses| {
                uses.iter()
                    .filter_map(|entry| {
                        let parts: Vec<&str> = entry.split('|').collect();
                        match side {
                            Side::In => parts
                                .get(2)
                                .and_then(|text| text.split('+').find(|part| part.starts_with("on")))
                                .map(str::to_owned),
                            Side::Out => parts
                                .get(1)
                                .filter(|text| !text.starts_with('<') && !engine::is_obfuscated(text))
                                .map(|text| (*text).to_owned()),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let sites = engine.sites(class);
        let package = reference_class
            .as_deref()
            .and_then(|name| name.rsplit_once('.').map(|(package, _)| package))
            .and_then(|package| package.rsplit('.').find(|part| !part.is_empty() && !engine::is_obfuscated(part)));
        let clues = derive::Clues {
            side,
            callbacks,
            sites: &sites,
            package,
            tokens: &right.messages[&class].tokens,
            arity: right.messages[&class].arity,
        };
        let found = derive::derive(&clues);
        let mut details = derive::details(&clues);
        if let Some(slot) = doubtful {
            details.push(alignment.named[slot].name.clone());
        }
        let name = derive::unique(&found.name, &details, taken.entry(side).or_default());
        if let Some(slot) = doubtful {
            alignment.named[slot].fallback = Some((name, found.basis));
            continue;
        }
        alignment.named.push(Aligned {
            side,
            id,
            name,
            evidence: Evidence::Derived(found.basis),
            contested: false,
            flow: false,
            confirmed: false,
            alias: None,
            reference_class,
            fallback: None,
        });
    }
    alignment.named.sort_by_key(|item| (item.side, item.id));
    alignment.unnamed.sort_by_key(|item| (item.0, item.1));
    alignment
}

fn disambiguate(program: &Program, usage: &HashMap<&str, &Vec<String>>) -> HashMap<ClassId, String> {
    let mut groups: BTreeMap<(Side, &str), Vec<ClassId>> = BTreeMap::new();
    for (&class, message) in &program.messages {
        if let Some(name) = message.name.as_deref() {
            groups.entry((message.side, name)).or_default().push(class);
        }
    }
    let taken: HashSet<(Side, &str)> = groups.keys().copied().collect();
    let mut renamed = HashMap::new();
    for ((side, name), classes) in groups.into_iter().filter(|(_, classes)| classes.len() > 1) {
        for class in classes {
            let callbacks: Vec<String> = usage
                .get(program.class(class).name.as_str())
                .into_iter()
                .flat_map(|uses| uses.iter())
                .filter_map(|entry| entry.split('|').nth(2).map(str::to_owned))
                .flat_map(|text| text.split('+').map(str::to_owned).collect::<Vec<_>>())
                .filter_map(|callback| callback.strip_prefix("on").map(str::to_owned))
                .map(|callback| match side {
                    Side::In => callback
                        .strip_suffix("Event")
                        .filter(|rest| rest.len() > name.len())
                        .map_or(callback.clone(), str::to_owned),
                    Side::Out => callback,
                })
                .collect();
            if let Some(alternative) = callbacks
                .iter()
                .find(|text| text.as_str() != name && text.starts_with(name) && !taken.contains(&(side, text.as_str())))
            {
                renamed.insert(class, alternative.clone());
            }
        }
    }
    renamed
}

fn site_arguments(profile: &Profile, program: &Program, symbols: &mut Symbols) -> HashMap<ClassId, std::collections::BTreeSet<program::Symbol>> {
    let by_name: HashMap<&str, ClassId> =
        program.classes.iter().enumerate().map(|(class, entry)| (entry.name.as_str(), class as ClassId)).collect();
    let mut found: HashMap<ClassId, std::collections::BTreeSet<program::Symbol>> = HashMap::new();
    for message in &profile.messages {
        let Some(&class) = by_name.get(message.class.as_str()) else {
            continue;
        };
        for entry in &message.usage {
            let Some(names) = entry.split('|').nth(2) else {
                continue;
            };
            for name in names.split('+').filter(|name| name.len() > 2) {
                found.entry(class).or_default().insert(symbols.intern(name));
            }
        }
    }
    found
}

fn stated_name(program: &Program, symbols: &Symbols, class: ClassId, side: Side) -> Option<String> {
    let suffix = match side {
        Side::In => "Event",
        Side::Out => "Composer",
    };
    let mut found: Option<String> = None;
    for method in &program.class(class).methods {
        for op in &method.ops {
            let program::Op::Text(symbol) = op else {
                continue;
            };
            let Some((subject, object)) = symbols.name(*symbol).split_once(" requires a ") else {
                continue;
            };
            let Some(base) = subject.strip_suffix(suffix) else {
                continue;
            };
            let base = base.strip_suffix("Message").unwrap_or(base);
            let valid = !base.is_empty() && base.chars().all(|letter| letter.is_ascii_alphanumeric());
            if !valid || object.strip_suffix("Parser").and_then(|rest| rest.strip_prefix(base)).is_none() {
                continue;
            }
            if found.as_deref().is_some_and(|other| other != base) {
                return None;
            }
            found = Some(base.to_owned());
        }
    }
    found
}

fn confirms(left: &Program, right: &Program, reference: ClassId, target: ClassId) -> bool {
    let (Some(a), Some(b)) = (left.messages.get(&reference), right.messages.get(&target)) else {
        return false;
    };
    let count = |program: &Program| {
        program.messages.values().filter(|message| message.side == a.side && message.tokens == a.tokens).count()
    };
    a.side == Side::In && a.tokens == b.tokens && a.tokens.len() >= 4 && count(left) == 1 && count(right) == 1
}

fn clues(uses: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for entry in uses {
        let parts: Vec<&str> = entry.split('|').collect();
        if parts.len() < 3 {
            continue;
        }
        for callback in parts[2].split('+') {
            if let Some(rest) = callback.strip_prefix("on")
                && rest.chars().next().is_some_and(|letter| letter.is_ascii_uppercase())
            {
                found.push(rest.to_owned());
            }
        }
        found.push(parts[1].to_owned());
    }
    found
}
