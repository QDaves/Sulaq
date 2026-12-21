use std::collections::{BTreeSet, HashMap};

use super::{Links, REGISTRY_SIZE, Token, TwinKey, WILD_CLASS, WILD_KEY, WILD_NEW, token};
use crate::extract::align::matcher::ratio;
use crate::extract::align::program::{ClassId, Kind, Op, Program, Symbol};

pub(super) fn twins(program: &Program) -> HashMap<ClassId, Vec<ClassId>> {
    let mut groups: HashMap<TwinKey<'_>, Vec<ClassId>> = HashMap::new();
    for (&class, message) in &program.messages {
        let entry = program.class(class);
        let mut kinds: Vec<Symbol> = entry.fields.iter().map(|field| field.kind).collect();
        kinds.sort_unstable();
        let mut bodies: Vec<Vec<Token>> = entry
            .methods
            .iter()
            .map(|method| {
                method
                    .ops
                    .iter()
                    .map(|&op| match op {
                        Op::Key(_) => WILD_KEY,
                        Op::New(_) => WILD_NEW,
                        Op::Class(_) => WILD_CLASS,
                        other => literal(other),
                    })
                    .collect()
            })
            .collect();
        bodies.sort_unstable();
        groups
            .entry((entry.package.as_str(), message.side, message.tokens.as_str(), message.arity, message.elements, kinds, bodies))
            .or_default()
            .push(class);
    }
    let mut found = HashMap::new();
    for members in groups.into_values().filter(|members| members.len() > 1) {
        for &class in &members {
            found.insert(class, members.iter().copied().filter(|&other| other != class).collect());
        }
    }
    found
}

pub(super) fn kind_rank(kind: Kind) -> u8 {
    match kind {
        Kind::Init => 0,
        Kind::Static => 1,
        Kind::Method => 2,
        Kind::Getter => 3,
        Kind::Setter => 4,
    }
}

pub(super) fn literal(op: Op) -> Token {
    match op {
        Op::Text(symbol) => token(8, symbol),
        Op::Number(symbol) => token(9, symbol),
        Op::Flag(symbol) => token(10, symbol),
        Op::Builtin(symbol) => token(7, symbol),
        Op::Key(symbol) => token(1, symbol),
        Op::Class(class) => token(4, class),
        Op::New(class) => token(3, class),
    }
}

pub(super) fn field_kind_ok(reference: &str, target: &str) -> bool {
    let allowed: &[&str] = match reference {
        "int" | "uint" => &["int"],
        "Number" => &["int", "num"],
        "Boolean" => &["bool"],
        "String" => &["str", "null"],
        _ => {
            return matches!(target, "null" | "none" | "new" | "array" | "object" | "other");
        }
    };
    allowed.contains(&target) || target == "none"
}

pub(super) fn similarity(
    left: &[u64],
    right: &[u64],
    weight: &HashMap<u64, f64>,
    own: &[(Kind, bool, u32, Vec<Token>)],
    theirs: &[(Kind, bool, u32, Vec<Token>)],
) -> f64 {
    let (mut shared, mut union) = (0.0, 0.0);
    let (mut x, mut y) = (0, 0);
    while x < left.len() || y < right.len() {
        let next = match (left.get(x), right.get(y)) {
            (Some(a), Some(b)) if a == b => {
                let amount = weight.get(a).copied().unwrap_or(1.0);
                shared += amount;
                x += 1;
                y += 1;
                amount
            }
            (Some(a), Some(b)) if a < b => {
                x += 1;
                weight.get(a).copied().unwrap_or(1.0)
            }
            (Some(a), None) => {
                x += 1;
                weight.get(a).copied().unwrap_or(1.0)
            }
            (_, Some(b)) => {
                y += 1;
                weight.get(b).copied().unwrap_or(1.0)
            }
            (None, None) => break,
        };
        union += next;
    }
    let feature = if union > 0.0 { shared / union } else { 0.0 };
    if own.is_empty() && theirs.is_empty() {
        return feature;
    }
    let mut total = 0.0;
    for (kind, is_static, params, sequence) in own {
        let mut best: f64 = 0.0;
        for (other_kind, other_static, other_params, other) in theirs {
            if other_kind != kind || other_static != is_static || other_params != params {
                continue;
            }
            if *kind == Kind::Init && sequence.is_empty() && other.is_empty() {
                best = 1.0;
                break;
            }
            let bound = if sequence.is_empty() && other.is_empty() {
                1.0
            } else {
                2.0 * sequence.len().min(other.len()) as f64 / (sequence.len() + other.len()) as f64
            };
            if bound <= best {
                continue;
            }
            best = best.max(ratio(sequence, other));
            if best >= 1.0 {
                break;
            }
        }
        total += best;
    }
    0.5 * feature + 0.5 * total / own.len().max(theirs.len()) as f64
}

pub(super) fn increasing(anchors: &[(usize, usize)]) -> Vec<(usize, usize)> {
    if anchors.windows(2).all(|pair| pair[0].1 < pair[1].1) {
        return anchors.to_vec();
    }
    let mut tails: Vec<usize> = Vec::new();
    let mut links: Vec<Option<usize>> = vec![None; anchors.len()];
    for (slot, &(_, value)) in anchors.iter().enumerate() {
        let at = tails.partition_point(|&tail| anchors[tail].1 < value);
        links[slot] = at.checked_sub(1).map(|before| tails[before]);
        if at == tails.len() {
            tails.push(slot);
        } else {
            tails[at] = slot;
        }
    }
    if (tails.len() as f64) < 0.9 * anchors.len() as f64 {
        return Vec::new();
    }
    let mut chain = Vec::with_capacity(tails.len());
    let mut cursor = tails.last().copied();
    while let Some(slot) = cursor {
        chain.push(anchors[slot]);
        cursor = links[slot];
    }
    chain.reverse();
    chain
}

pub(super) fn callers(program: &Program) -> HashMap<ClassId, BTreeSet<ClassId>> {
    let mut found: HashMap<ClassId, BTreeSet<ClassId>> = HashMap::new();
    for (slot, class) in program.classes.iter().enumerate() {
        let owner = slot as ClassId;
        if program.messages.contains_key(&owner) {
            continue;
        }
        let referenced: BTreeSet<ClassId> = class
            .methods
            .iter()
            .flat_map(|method| method.ops.iter())
            .filter_map(|op| match op {
                Op::New(other) | Op::Class(other) if program.messages.contains_key(other) => Some(*other),
                _ => None,
            })
            .collect();
        if referenced.len() > REGISTRY_SIZE {
            continue;
        }
        for other in referenced {
            found.entry(other).or_default().insert(owner);
        }
    }
    found
}

pub(super) fn edges(program: &Program) -> (Links, Links) {
    let mut outgoing = vec![Vec::new(); program.len()];
    let mut incoming = vec![Vec::new(); program.len()];
    for (slot, class) in program.classes.iter().enumerate() {
        let mut found: BTreeSet<(bool, ClassId)> = BTreeSet::new();
        if let Some(parent) = class.super_class {
            found.insert((true, parent));
        }
        for method in &class.methods {
            for op in &method.ops {
                if let Op::New(other) | Op::Class(other) = op
                    && *other as usize != slot
                {
                    found.insert((false, *other));
                }
            }
        }
        for (is_super, other) in found {
            outgoing[slot].push((is_super, other));
            incoming[other as usize].push((is_super, slot as ClassId));
        }
    }
    (outgoing, incoming)
}
