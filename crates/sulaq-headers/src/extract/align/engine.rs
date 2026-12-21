mod flow;
mod graph;
pub mod order;
mod rounds;
mod signals;

use std::collections::{BTreeSet, HashMap, HashSet};

use self::graph::{callers, edges, literal, twins};
use super::matcher::ratio;
use super::program::{ClassId, Kind, Method, Op, Program, Symbol, Symbols};
use crate::extract::Side;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Rule {
    Similar,
    Neighbor,
    Site,
    Reference,
    Caller,
    Hub,
    Body,
    Call,
    Arguments,
    Constant,
    Flow,
    Order,
    OrderRun,
}

impl Rule {
    pub fn calibrated(self) -> bool {
        matches!(self, Rule::Site | Rule::Neighbor | Rule::Caller | Rule::Order | Rule::OrderRun)
    }

    pub fn positional(self) -> bool {
        matches!(self, Rule::Order | Rule::OrderRun)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Rule::Similar => "similar",
            Rule::Neighbor => "neighbor",
            Rule::Site => "site",
            Rule::Reference => "reference",
            Rule::Caller => "caller",
            Rule::Hub => "hub",
            Rule::Body => "body",
            Rule::Call => "call",
            Rule::Arguments => "arguments",
            Rule::Constant => "constant",
            Rule::Flow => "flow",
            Rule::Order => "order",
            Rule::OrderRun => "order_run",
        }
    }
}

const MAXIMUM_ROUNDS: usize = 30;
const FEATURE_CAP: u32 = 60;
const CANDIDATES: usize = 10;
const SEQUENCE_CAP: usize = 200;
const VOTE_CAP: usize = 1500;
const SIMILARITY_MIN: f64 = 0.5;
const SIMILARITY_MARGIN: f64 = 0.12;
const METHOD_MIN: f64 = 0.6;
const METHOD_MARGIN: f64 = 0.15;
const MIN_VOTES: u32 = 2;
const AGREEMENT: f64 = 0.9;
const REGISTRY_SIZE: usize = 150;
const SMALL_NUMBERS: [&str; 13] = ["-2", "-1", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"];

type Token = u64;
type Links = Vec<Vec<(bool, ClassId)>>;
type Shapes = Vec<(Kind, bool, u32, Vec<Token>)>;
type TwinKey<'a> = (&'a str, Side, &'a str, i32, u32, Vec<Symbol>, Vec<Vec<Token>>);
type MethodCache = HashMap<(ClassId, ClassId), Vec<(usize, usize, bool)>>;

const WILD_KEY: u64 = 2 << 32;
const WILD_NEW: u64 = 5 << 32;
const WILD_CLASS: u64 = 6 << 32;

fn token(kind: u64, value: u32) -> Token {
    (kind << 32) | u64::from(value)
}

fn is_wild(item: Token) -> bool {
    matches!(item, WILD_KEY | WILD_NEW | WILD_CLASS)
}

pub struct Engine<'a> {
    pub reference: &'a Program,
    pub target: &'a Program,
    symbols: &'a Symbols,
    pub forward: HashMap<Symbol, Symbol>,
    pub backward: HashMap<Symbol, Symbol>,
    pub classes: Vec<Option<ClassId>>,
    pub owners: Vec<Option<ClassId>>,
    pub rules: Vec<Option<Rule>>,
    small: HashSet<Symbol>,
    target_opaque: fn(&str) -> bool,
    referrers: [Links; 2],
    references: [Links; 2],
    callers: [HashMap<ClassId, BTreeSet<ClassId>>; 2],
    twins: HashMap<ClassId, Vec<ClassId>>,
    arguments: [HashMap<ClassId, BTreeSet<Symbol>>; 2],
    flows: [flow::Facts; 2],
    builders: [flow::Builders; 2],
    frozen: [HashMap<ClassId, Vec<Vec<Token>>>; 2],
}

pub fn is_hashed(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 16
        && bytes[0] == b'_'
        && matches!(bytes[1], b'r' | b'i')
        && bytes[2..].iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_obfuscated(name: &str) -> bool {
    name.starts_with("_-")
}

impl<'a> Engine<'a> {
    pub fn new(
        reference: &'a Program,
        target: &'a Program,
        symbols: &'a Symbols,
        target_opaque: fn(&str) -> bool,
    ) -> Self {
        let mut forward = HashMap::new();
        let mut backward = HashMap::new();
        let plain: HashSet<Symbol> =
            target.idents.iter().copied().filter(|&symbol| !target_opaque(symbols.name(symbol))).collect();
        for &symbol in &reference.idents {
            if plain.contains(&symbol) && !is_obfuscated(symbols.name(symbol)) {
                forward.insert(symbol, symbol);
                backward.insert(symbol, symbol);
            }
        }
        let small = SMALL_NUMBERS.iter().filter_map(|text| symbols.index_of(text)).collect();
        let (reference_out, reference_in) = edges(reference);
        let (target_out, target_in) = edges(target);
        Self {
            reference,
            target,
            symbols,
            forward,
            backward,
            classes: vec![None; reference.len()],
            owners: vec![None; target.len()],
            rules: vec![None; reference.len()],
            small,
            target_opaque,
            referrers: [reference_in, target_in],
            references: [reference_out, target_out],
            callers: [callers(reference), callers(target)],
            twins: twins(reference),
            arguments: [HashMap::new(), HashMap::new()],
            flows: [flow::message_facts(reference), flow::message_facts(target)],
            builders: [flow::builders(reference), flow::builders(target)],
            frozen: [HashMap::new(), HashMap::new()],
        }
    }

    pub fn with_arguments(mut self, reference: HashMap<ClassId, BTreeSet<Symbol>>, target: HashMap<ClassId, BTreeSet<Symbol>>) -> Self {
        self.arguments = [reference, target];
        self
    }

    pub fn run(&mut self) {
        for _ in 0..MAXIMUM_ROUNDS {
            let mut added = self.similar_round();
            added += self.neighbor_round();
            added += self.site_round();
            added += self.hub_round();
            added += self.caller_round();
            added += self.body_round();
            added += self.call_round();
            added += self.argument_round();
            added += self.constant_round();
            added += self.flow_round();
            added += self.vote_round();
            if added == 0 {
                break;
            }
        }
        self.freeze();
    }

    fn message_ok(&self, reference: ClassId, target: ClassId) -> bool {
        let left = self.reference.messages.get(&reference);
        let right = self.target.messages.get(&target);
        match (left, right) {
            (None, None) => true,
            (Some(left), Some(right)) if left.side == right.side => match left.side {
                Side::Out => left.arity == right.arity && left.elements == right.elements,
                Side::In => {
                    if left.tokens == right.tokens {
                        return true;
                    }
                    let a: Vec<char> = left.tokens.chars().collect();
                    let b: Vec<char> = right.tokens.chars().collect();
                    let floor = if left.unresolved > 0 || right.unresolved > 0 { 0.6 } else { 0.85 };
                    ratio(&a, &b) >= floor
                }
            },
            _ => false,
        }
    }

    fn loose_ok(&self, reference: ClassId, target: ClassId) -> bool {
        match (self.reference.messages.get(&reference), self.target.messages.get(&target)) {
            (Some(left), Some(right)) if left.side == right.side => match left.side {
                Side::Out => left.arity == right.arity,
                Side::In => left.opaque || right.opaque || {
                    let a: Vec<char> = left.tokens.chars().collect();
                    let b: Vec<char> = right.tokens.chars().collect();
                    ratio(&a, &b) >= 0.6
                },
            },
            _ => false,
        }
    }

    fn opaque_ok(&self, reference: ClassId, target: ClassId) -> bool {
        match (self.reference.messages.get(&reference), self.target.messages.get(&target)) {
            (Some(left), Some(right)) => left.side == right.side && (left.opaque || right.opaque),
            _ => false,
        }
    }

    pub fn pin(&mut self, reference: ClassId, target: ClassId, rule: Rule) -> bool {
        self.pair(reference, target, rule)
    }

    fn pair(&mut self, reference: ClassId, target: ClassId, rule: Rule) -> bool {
        if self.classes[reference as usize].is_some() || self.owners[target as usize].is_some() {
            return false;
        }
        let structure = self.message_ok(reference, target) || (matches!(rule, Rule::Body | Rule::Call) && self.loose_ok(reference, target));
        if !structure {
            return false;
        }
        self.classes[reference as usize] = Some(target);
        self.owners[target as usize] = Some(reference);
        self.rules[reference as usize] = Some(rule);
        true
    }

    fn reference_token(&self, op: Op) -> Token {
        match op {
            Op::Key(symbol) => self.forward.get(&symbol).map_or(WILD_KEY, |&mapped| token(1, mapped)),
            Op::New(class) => self.classes[class as usize].map_or(WILD_NEW, |mapped| token(3, mapped)),
            Op::Class(class) => self.classes[class as usize].map_or(WILD_CLASS, |mapped| token(4, mapped)),
            other => literal(other),
        }
    }

    fn target_token(&self, op: Op) -> Token {
        match op {
            Op::Key(symbol) => {
                if self.backward.contains_key(&symbol) {
                    token(1, symbol)
                } else {
                    WILD_KEY
                }
            }
            Op::New(class) => self.owners[class as usize].map_or(WILD_NEW, |_| token(3, class)),
            Op::Class(class) => self.owners[class as usize].map_or(WILD_CLASS, |_| token(4, class)),
            other => literal(other),
        }
    }

    fn sequence(&self, method: &Method, reference: bool, cap: usize) -> Vec<Token> {
        method
            .ops
            .iter()
            .take(cap)
            .map(|&op| if reference { self.reference_token(op) } else { self.target_token(op) })
            .collect()
    }

    fn features(&self, class: ClassId, reference: bool) -> Vec<u64> {
        let program = if reference { self.reference } else { self.target };
        let entry = program.class(class);
        let mut found = BTreeSet::new();
        for method in &entry.methods {
            if !matches!(method.kind, Kind::Init | Kind::Static) {
                let name = self.ident(method.name, reference);
                if let Some(mapped) = name {
                    found.insert(token(20, mapped));
                }
            }
            for &op in &method.ops {
                let item = if reference { self.reference_token(op) } else { self.target_token(op) };
                match op {
                    Op::Text(symbol) if self.symbols.name(symbol).chars().count() >= 2 => {
                        found.insert(item);
                    }
                    Op::Number(symbol) if !self.small.contains(&symbol) => {
                        found.insert(item);
                    }
                    Op::Key(_) if !is_wild(item) => {
                        found.insert(item);
                    }
                    Op::New(_) | Op::Class(_) if !is_wild(item) => {
                        found.insert(token(21, item as u32));
                    }
                    _ => {}
                }
            }
        }
        for field in &entry.fields {
            if let Some(mapped) = self.ident(field.name, reference) {
                found.insert(token(22, mapped));
            }
        }
        if let Some(parent) = entry.super_class {
            let mapped = if reference { self.classes[parent as usize] } else { self.owners[parent as usize].map(|_| parent) };
            if let Some(mapped) = mapped {
                found.insert(token(23, mapped));
            }
        }
        found.into_iter().collect()
    }

    fn shapes(&self, class: ClassId, reference: bool) -> Shapes {
        let program = if reference { self.reference } else { self.target };
        program
            .class(class)
            .methods
            .iter()
            .filter(|method| method.kind != Kind::Static)
            .map(|method| (method.kind, method.is_static, method.params, self.sequence(method, reference, SEQUENCE_CAP)))
            .collect()
    }

    fn ident(&self, symbol: Symbol, reference: bool) -> Option<Symbol> {
        if reference {
            self.forward.get(&symbol).copied()
        } else {
            self.backward.contains_key(&symbol).then_some(symbol)
        }
    }

    fn shape_ok(&self, reference: ClassId, target: ClassId) -> bool {
        let left = self.reference.class(reference);
        let right = self.target.class(target);
        let count = |methods: &[Method]| methods.iter().filter(|method| method.kind != Kind::Static).count();
        let (a, b) = (count(&left.methods), count(&right.methods));
        if a.abs_diff(b) as f64 > f64::max(2.0, 0.35 * a.max(b) as f64) {
            return false;
        }
        let signature = |methods: &[Method]| {
            let mut bag: HashMap<(Kind, u32), usize> = HashMap::new();
            for method in methods.iter().filter(|method| matches!(method.kind, Kind::Method | Kind::Getter | Kind::Setter)) {
                *bag.entry((method.kind, method.params)).or_default() += 1;
            }
            bag
        };
        let (x, y) = (signature(&left.methods), signature(&right.methods));
        let common: usize = x.iter().map(|(key, count)| (*count).min(y.get(key).copied().unwrap_or(0))).sum();
        let total = x.values().sum::<usize>().max(y.values().sum::<usize>());
        total == 0 || common as f64 >= 0.6 * total as f64
    }
}
