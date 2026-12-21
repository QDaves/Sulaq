use std::collections::{HashMap, HashSet};

use crate::extract::{ClassNode, Profile, Side};

pub type Symbol = u32;
pub type ClassId = u32;

#[derive(Default)]
pub struct Symbols {
    index: HashMap<String, Symbol>,
    names: Vec<String>,
}

impl Symbols {
    pub fn intern(&mut self, text: &str) -> Symbol {
        if let Some(&symbol) = self.index.get(text) {
            return symbol;
        }
        let symbol = self.names.len() as Symbol;
        self.names.push(text.to_owned());
        self.index.insert(text.to_owned(), symbol);
        symbol
    }

    pub fn index_of(&self, text: &str) -> Option<Symbol> {
        self.index.get(text).copied()
    }

    pub fn name(&self, symbol: Symbol) -> &str {
        self.names.get(symbol as usize).map_or("", String::as_str)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    Key(Symbol),
    Text(Symbol),
    Number(Symbol),
    Flag(Symbol),
    Class(ClassId),
    New(ClassId),
    Builtin(Symbol),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Init,
    Static,
    Method,
    Getter,
    Setter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    Op(Op),
    Param(u32),
    Fixed(u8),
}

pub const PART_SCOPE: u8 = 0;
pub const PART_UNKNOWN: u8 = 1;
pub const PART_NULL: u8 = 2;
pub const PART_ARRAY: u8 = 3;
pub const PART_FUNCTION: u8 = 4;
pub const PART_GAP: u8 = 5;
pub const PART_CALL: u8 = 6;
pub const PART_WRITE: u8 = 7;
pub const PART_NEW: u8 = 8;
pub const PART_HANDLER: u8 = 9;

pub struct Method {
    pub name: Symbol,
    pub kind: Kind,
    pub is_static: bool,
    pub params: u32,
    pub ops: Vec<Op>,
    pub flows: Vec<Vec<Part>>,
}

pub struct Field {
    pub name: Symbol,
    pub is_static: bool,
    pub kind: Symbol,
}

pub struct Class {
    pub name: String,
    pub package: String,
    pub short: String,
    pub super_class: Option<ClassId>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
}

pub struct Message {
    pub side: Side,
    pub id: u16,
    pub tokens: String,
    pub arity: i32,
    pub elements: u32,
    pub unresolved: u32,
    pub opaque: bool,
    pub name: Option<String>,
}

pub struct Program {
    pub classes: Vec<Class>,
    pub messages: HashMap<ClassId, Message>,
    pub idents: HashSet<Symbol>,
}

const BUILTINS: [(&str, &str); 3] = [("Dictionary", "Map"), ("Vector", "Array"), ("Vector.<*>", "Array")];

fn builtin(name: &str) -> &str {
    BUILTINS.iter().find(|(from, _)| *from == name).map_or(name, |(_, to)| to)
}

fn kind_of(text: &str) -> Kind {
    match text {
        "init" => Kind::Init,
        "cinit" => Kind::Static,
        "get" => Kind::Getter,
        "set" => Kind::Setter,
        _ => Kind::Method,
    }
}

fn parse_part(text: &str, by_name: &HashMap<String, ClassId>, symbols: &mut Symbols) -> Option<Part> {
    let (tag, value) = text.split_once(':')?;
    Some(match tag {
        "k" | "m" | "g" => Part::Op(Op::Key(symbols.intern(value))),
        "s" => Part::Op(Op::Text(symbols.intern(value))),
        "d" => Part::Op(Op::Number(symbols.intern(value))),
        "b" => Part::Op(Op::Flag(symbols.intern(value))),
        "c" | "n" => match by_name.get(value) {
            Some(&class) => Part::Op(Op::Class(class)),
            None => Part::Op(Op::Builtin(symbols.intern(builtin(value)))),
        },
        "p" => Part::Param(value.parse().ok()?),
        "t" => Part::Fixed(PART_SCOPE),
        "z" => Part::Fixed(PART_NULL),
        "a" => Part::Fixed(PART_ARRAY),
        "f" => Part::Fixed(PART_FUNCTION),
        _ => Part::Fixed(PART_UNKNOWN),
    })
}

fn parse_flow(text: &str, by_name: &HashMap<String, ClassId>, symbols: &mut Symbols) -> Option<Vec<Part>> {
    let mut tokens = text.split(' ');
    let head = tokens.next()?;
    let (tag, value) = head.split_once(':')?;
    let mut parts = match tag {
        "n" => vec![Part::Fixed(PART_NEW), parse_part(head, by_name, symbols)?],
        "u" => vec![Part::Fixed(PART_CALL), Part::Op(Op::Key(symbols.intern(value)))],
        "w" => vec![Part::Fixed(PART_WRITE), Part::Op(Op::Key(symbols.intern(value)))],
        _ => return None,
    };
    for token in tokens {
        parts.push(Part::Fixed(PART_GAP));
        for piece in token.split('/') {
            parts.push(parse_part(piece, by_name, symbols)?);
        }
    }
    Some(parts)
}

impl Program {
    pub fn build(profile: &Profile, symbols: &mut Symbols) -> Self {
        Self::from_nodes(profile, &profile.classes, symbols)
    }

    pub fn from_nodes(profile: &Profile, nodes: &[ClassNode], symbols: &mut Symbols) -> Self {
        let mut by_name: HashMap<String, ClassId> = HashMap::new();
        let mut kept = Vec::new();
        for node in nodes {
            if !by_name.contains_key(&node.name) {
                by_name.insert(node.name.clone(), kept.len() as ClassId);
                kept.push(node);
            }
        }
        let mut idents = HashSet::new();
        let mut classes = Vec::with_capacity(kept.len());
        for node in kept {
            let mut fields = Vec::with_capacity(node.fields.len());
            for field in &node.fields {
                let name = symbols.intern(&field.name);
                idents.insert(name);
                fields.push(Field { name, is_static: field.is_static, kind: symbols.intern(&field.kind) });
            }
            let mut methods = Vec::with_capacity(node.methods.len());
            for method in &node.methods {
                let name = symbols.intern(&method.name);
                idents.insert(name);
                let mut ops = Vec::with_capacity(method.ops.len());
                for raw in &method.ops {
                    let Some((tag, value)) = raw.split_once(':') else {
                        continue;
                    };
                    let op = match tag {
                        "k" => {
                            let symbol = symbols.intern(value);
                            idents.insert(symbol);
                            Op::Key(symbol)
                        }
                        "s" => Op::Text(symbols.intern(value)),
                        "d" => Op::Number(symbols.intern(value)),
                        "b" => Op::Flag(symbols.intern(value)),
                        "c" | "n" => match by_name.get(value) {
                            Some(&class) if tag == "c" => Op::Class(class),
                            Some(&class) => Op::New(class),
                            None => Op::Builtin(symbols.intern(builtin(value))),
                        },
                        _ => continue,
                    };
                    ops.push(op);
                }
                let flows = method.flows.iter().filter_map(|text| parse_flow(text, &by_name, symbols)).collect();
                methods.push(Method {
                    name,
                    kind: kind_of(&method.kind),
                    is_static: method.is_static,
                    params: method.params,
                    ops,
                    flows,
                });
            }
            let (package, short) = match node.name.rsplit_once('.') {
                Some((package, short)) => (package.to_owned(), short.to_owned()),
                None => (String::new(), node.name.clone()),
            };
            classes.push(Class {
                name: node.name.clone(),
                package,
                short,
                super_class: by_name.get(&node.super_class).copied(),
                fields,
                methods,
            });
        }
        let mut messages = HashMap::new();
        for message in &profile.messages {
            if let Some(&class) = by_name.get(&message.class) {
                messages.insert(
                    class,
                    Message {
                        side: message.side,
                        id: message.id,
                        tokens: message.tokens.replace('?', ""),
                        arity: message.arity,
                        elements: message.elements,
                        unresolved: message.unresolved,
                        opaque: message.side == Side::In
                            && message.tokens.is_empty()
                            && message.parser.is_none()
                            && message.members.iter().any(|member| member != "flush" && member != "parse"),
                        name: message.name.clone().filter(|name| !name.is_empty()),
                    },
                );
            }
        }
        Self { classes, messages, idents }
    }

    pub fn class(&self, id: ClassId) -> &Class {
        &self.classes[id as usize]
    }

    pub fn len(&self) -> usize {
        self.classes.len()
    }
}
