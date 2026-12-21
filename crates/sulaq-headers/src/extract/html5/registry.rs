use std::collections::{BTreeSet, HashSet};

use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentOperator, AssignmentTarget, Expression, MethodDefinition,
    MethodDefinitionKind, NewExpression, Statement,
};

use super::program::{AddressMap, Program};
use super::tree::{Node, address, parameter_name, top_level_expressions};
use crate::extract::ExtractError;

const MINIMUM_REGISTRATIONS: usize = 64;
const MINIMUM_PER_DIRECTION: usize = 16;
const COMPOSER_METHOD: &str = "getMessageArray";
const PARSER_GETTER: &str = "parserClass";
const PARSER_METHOD: &str = "parse";
const MAXIMUM_FLOW_DEPTH: usize = 32;

#[derive(Clone)]
pub struct Registration {
    pub ordinal: usize,
    pub incoming: bool,
    pub id: u16,
    pub class: u32,
}

pub struct Registry {
    pub class: u32,
    pub event_field: String,
    pub composer_field: String,
    pub composer_method: String,
    pub parser_getters: Vec<String>,
    pub registrations: Vec<Registration>,
}

pub struct Survey<'a> {
    pub sites: AddressMap<Vec<&'a NewExpression<'a>>>,
    writes: Vec<&'a AssignmentExpression<'a>>,
}

struct RawRegistration<'a> {
    ordinal: usize,
    field: &'a str,
    raw: f64,
    value: &'a Expression<'a>,
    node: usize,
}

fn fail(message: impl Into<String>) -> ExtractError {
    ExtractError::Registry(message.into())
}

pub fn survey<'a>(program: &Program<'a>) -> Survey<'a> {
    let mut sites: AddressMap<Vec<&'a NewExpression<'a>>> = AddressMap::default();
    let mut writes = Vec::new();
    let mut stack: Vec<Node<'a>> = program.module.body.iter().map(Node::from_statement).collect();
    let mut children = Vec::new();
    while let Some(node) = stack.pop() {
        match node {
            Node::New(construct) => {
                if let Some(class) = program.class_of(&construct.callee) {
                    sites.entry(class as usize).or_default().push(construct);
                }
            }
            Node::Expression(Expression::AssignmentExpression(assignment)) => {
                if let AssignmentTarget::ComputedMemberExpression(member) = &assignment.left
                    && matches!(member.object, Expression::StaticMemberExpression(_))
                {
                    writes.push(&**assignment);
                }
            }
            _ => {}
        }
        children.clear();
        node.children(&mut children);
        stack.extend(children.iter().copied());
    }
    Survey { sites, writes }
}

fn read_registrations<'a>(method: &'a MethodDefinition<'a>) -> Vec<RawRegistration<'a>> {
    let mut registrations = Vec::new();
    let Some(body) = &method.value.body else {
        return registrations;
    };
    for expression in top_level_expressions(body) {
        let Expression::AssignmentExpression(assignment) = expression else {
            continue;
        };
        if assignment.operator != AssignmentOperator::Assign {
            continue;
        }
        let AssignmentTarget::ComputedMemberExpression(member) = &assignment.left else {
            continue;
        };
        let Expression::StaticMemberExpression(owner) = &member.object else {
            continue;
        };
        if !matches!(owner.object, Expression::ThisExpression(_)) {
            continue;
        }
        let Expression::NumericLiteral(id) = &member.expression else {
            continue;
        };
        if !matches!(assignment.right, Expression::Identifier(_)) {
            continue;
        }
        registrations.push(RawRegistration {
            ordinal: registrations.len(),
            field: owner.property.name.as_str(),
            raw: id.value,
            value: &assignment.right,
            node: address(&**assignment),
        });
    }
    registrations
}

fn chain_members(program: &Program<'_>, class: u32, kind: MethodDefinitionKind) -> Result<BTreeSet<String>, ExtractError> {
    let chain = program.chain(class).map_err(|_| fail("cyclic or unbounded class hierarchy"))?;
    Ok(chain.into_iter().flat_map(|item| program.member_names(item, kind)).collect())
}

#[derive(Default)]
struct FieldShape {
    total: usize,
    common_methods: Option<BTreeSet<String>>,
    any_methods: BTreeSet<String>,
    common_getters: Option<BTreeSet<String>>,
    any_getters: BTreeSet<String>,
}

impl FieldShape {
    fn add(&mut self, methods: BTreeSet<String>, getters: BTreeSet<String>) {
        self.total += 1;
        self.any_methods.extend(methods.iter().cloned());
        self.any_getters.extend(getters.iter().cloned());
        self.common_methods = Some(match self.common_methods.take() {
            Some(common) => common.intersection(&methods).cloned().collect(),
            None => methods,
        });
        self.common_getters = Some(match self.common_getters.take() {
            Some(common) => common.intersection(&getters).cloned().collect(),
            None => getters,
        });
    }

    fn exclusive_methods(&self, other: &FieldShape) -> BTreeSet<String> {
        self.common_methods.iter().flatten().filter(|name| !other.any_methods.contains(*name)).cloned().collect()
    }

    fn exclusive_getters(&self, other: &FieldShape) -> BTreeSet<String> {
        self.common_getters.iter().flatten().filter(|name| !other.any_getters.contains(*name)).cloned().collect()
    }
}

fn ranked(candidates: BTreeSet<String>, preferred: &str) -> Vec<String> {
    let mut names: Vec<String> = candidates.into_iter().collect();
    if let Some(position) = names.iter().position(|name| name == preferred) {
        let name = names.remove(position);
        names.insert(0, name);
    }
    names
}

pub fn wire_id(raw: f64) -> Option<u16> {
    if !(0.0..=f64::from(u16::MAX)).contains(&raw) || raw.fract() != 0.0 {
        return None;
    }
    Some(raw as u16)
}

fn classify(program: &Program<'_>, class: u32, raw: &[RawRegistration<'_>]) -> Result<Result<(Registry, Vec<usize>), String>, ExtractError> {
    let mut fields: Vec<&str> = Vec::new();
    for entry in raw {
        if !fields.contains(&entry.field) {
            fields.push(entry.field);
        }
    }
    if fields.len() != 2 {
        return Ok(Err(format!("{} registration fields", fields.len())));
    }
    let mut resolved = vec![0u32; raw.len()];
    let mut shapes = [FieldShape::default(), FieldShape::default()];
    for (slot, entry) in raw.iter().enumerate() {
        let message = match program.class_of(entry.value) {
            Some(message) if program.chain_resolves(message).map_err(|_| fail("cyclic class hierarchy"))? => message,
            _ => return Ok(Err(format!("{}[{}] does not resolve to a class", entry.field, entry.raw))),
        };
        resolved[slot] = message;
        let methods = chain_members(program, message, MethodDefinitionKind::Method)?;
        let getters = chain_members(program, message, MethodDefinitionKind::Get)?;
        shapes[usize::from(entry.field == fields[1])].add(methods, getters);
    }
    let mut roles = Vec::new();
    for (composers, events) in [(0usize, 1usize), (1, 0)] {
        let methods = shapes[composers].exclusive_methods(&shapes[events]);
        let getters = shapes[events].exclusive_getters(&shapes[composers]);
        if !methods.is_empty()
            && !getters.is_empty()
            && shapes[composers].total >= MINIMUM_PER_DIRECTION
            && shapes[events].total >= MINIMUM_PER_DIRECTION
        {
            roles.push((composers, events, ranked(methods, COMPOSER_METHOD), ranked(getters, PARSER_GETTER)));
        }
    }
    if roles.len() != 1 {
        return Ok(Err(if roles.is_empty() {
            "no field separates events from composers".to_owned()
        } else {
            "both fields could be events or composers".to_owned()
        }));
    }
    let (composers, events, methods, parser_getters) = roles.remove(0);
    if methods.len() > 1 && methods[0] != COMPOSER_METHOD {
        return Ok(Err(format!("composers share several exclusive methods: {}", methods.join(", "))));
    }
    let event_field = fields[events].to_owned();
    let composer_field = fields[composers].to_owned();
    let composer_method = methods[0].clone();
    let mut ids = HashSet::new();
    let mut classes = HashSet::new();
    let mut labels = HashSet::new();
    let mut registrations = Vec::with_capacity(raw.len());
    let mut nodes = Vec::with_capacity(raw.len());
    for (slot, entry) in raw.iter().enumerate() {
        let Some(id) = wire_id(entry.raw) else {
            return Ok(Err(format!("{}[{}] is outside the wire header range", entry.field, entry.raw)));
        };
        if !ids.insert((entry.field, id)) {
            return Ok(Err(format!("{}[{id}] is registered twice", entry.field)));
        }
        let message = resolved[slot];
        if !classes.insert(message) {
            return Ok(Err(format!("class {} is registered twice", program.class(message).display)));
        }
        match &program.class(message).label {
            Some(label) if labels.insert(label.as_str()) => {}
            _ => return Ok(Err("registered classes do not carry unique runtime names".into())),
        }
        registrations.push(Registration { ordinal: entry.ordinal, incoming: entry.field == event_field, id, class: message });
        nodes.push(entry.node);
    }
    Ok(Ok((Registry { class, event_field, composer_field, composer_method, parser_getters, registrations }, nodes)))
}

pub fn locate(program: &Program<'_>, survey: &Survey<'_>) -> Result<Registry, ExtractError> {
    let mut valid = Vec::new();
    let mut rejected = Vec::new();
    let mut candidates = 0usize;
    for index in 0..program.classes.len() as u32 {
        let Some(constructor) = program.constructor(index) else {
            continue;
        };
        let raw = read_registrations(constructor);
        if raw.len() < MINIMUM_REGISTRATIONS {
            continue;
        }
        candidates += 1;
        match classify(program, index, &raw)? {
            Ok(found) => valid.push(found),
            Err(reason) => rejected.push(format!("{}: {reason}", program.class(index).display)),
        }
    }
    if candidates == 0 {
        return Err(fail("the bundle contains no message registry"));
    }
    if valid.len() != 1 {
        return Err(if valid.is_empty() {
            fail(format!("no message registry candidate is valid ({})", rejected.join("; ")))
        } else {
            fail(format!("the bundle contains {} valid message registries", valid.len()))
        });
    }
    let Some((registry, nodes)) = valid.pop() else {
        return Err(fail("no message registry"));
    };
    require_complete(program, survey, &registry, &nodes)?;
    Ok(registry)
}

fn require_complete(program: &Program<'_>, survey: &Survey<'_>, registry: &Registry, nodes: &[usize]) -> Result<(), ExtractError> {
    let accepted: HashSet<usize> = nodes.iter().copied().collect();
    let registered: HashSet<u32> = registry.registrations.iter().map(|item| item.class).collect();
    for assignment in &survey.writes {
        if accepted.contains(&address(*assignment)) {
            continue;
        }
        let AssignmentTarget::ComputedMemberExpression(member) = &assignment.left else {
            continue;
        };
        let Expression::StaticMemberExpression(owner) = &member.object else {
            continue;
        };
        let field = owner.property.name.as_str();
        if field != registry.event_field && field != registry.composer_field {
            continue;
        }
        let inside = program.contains(registry.class, assignment.span.start, assignment.span.end)
            && matches!(owner.object, Expression::ThisExpression(_));
        let assigns_message = matches!(assignment.right, Expression::Identifier(_))
            && program.class_of(&assignment.right).is_some_and(|class| registered.contains(&class));
        if inside || assigns_message {
            return Err(fail(format!(
                "the message registry is modified outside its constructor at offset {}",
                assignment.span.start
            )));
        }
    }
    Ok(())
}

pub struct EventContract {
    pub base: u32,
    pub parameter: usize,
    pub getter: String,
}

pub fn event_contract(program: &Program<'_>, registry: &Registry) -> Result<EventContract, ExtractError> {
    let mut failure = None;
    for getter in &registry.parser_getters {
        match contract_for(program, registry, getter) {
            Ok(contract) => return Ok(contract),
            Err(error) => failure = Some(error),
        }
    }
    Err(failure.unwrap_or_else(|| fail("no parser getter candidate")))
}

fn contract_for(program: &Program<'_>, registry: &Registry, getter_name: &str) -> Result<EventContract, ExtractError> {
    let mut bases = BTreeSet::new();
    for registration in registry.registrations.iter().filter(|item| item.incoming) {
        let chain = program.chain(registration.class).map_err(|_| fail("cyclic class hierarchy"))?;
        let base = chain
            .into_iter()
            .find(|item| program.method(*item, getter_name, MethodDefinitionKind::Get).is_some())
            .ok_or_else(|| fail("event without parser getter"))?;
        bases.insert(base);
    }
    if bases.len() != 1 {
        return Err(fail(format!("registered events use {} different event base classes", bases.len())));
    }
    let base = bases.into_iter().next().ok_or_else(|| fail("no event base class"))?;
    let getter = program
        .method(base, getter_name, MethodDefinitionKind::Get)
        .ok_or_else(|| fail("event base lost its parser getter"))?;
    let field = getter
        .value
        .body
        .as_ref()
        .filter(|body| body.directives.is_empty() && body.statements.len() == 1)
        .and_then(|body| match &body.statements[0] {
            Statement::ReturnStatement(statement) => match &statement.argument {
                Some(Expression::StaticMemberExpression(member)) if matches!(member.object, Expression::ThisExpression(_)) => {
                    Some(member.property.name.as_str())
                }
                _ => None,
            },
            _ => None,
        })
        .ok_or_else(|| fail("the event base parser getter has an unsupported shape"))?;
    let constructor = program.constructor(base).ok_or_else(|| fail("the event base class has no constructor"))?;
    let mut parameter = None;
    if let Some(body) = &constructor.value.body {
        for expression in top_level_expressions(body) {
            let Expression::AssignmentExpression(assignment) = expression else {
                continue;
            };
            if assignment.operator != AssignmentOperator::Assign {
                continue;
            }
            let AssignmentTarget::StaticMemberExpression(target) = &assignment.left else {
                continue;
            };
            if !matches!(target.object, Expression::ThisExpression(_)) || target.property.name != field {
                continue;
            }
            let Expression::Identifier(value) = &assignment.right else {
                continue;
            };
            let index = parameter_index(&constructor.value.params, value.name.as_str());
            match (index, parameter) {
                (Some(index), None) => parameter = Some(index),
                _ => return Err(fail("the event base constructor stores its parser class ambiguously")),
            }
        }
    }
    let parameter = parameter.ok_or_else(|| fail("the event base constructor does not store a parser class"))?;
    for registration in registry.registrations.iter().filter(|item| item.incoming) {
        let chain = program.chain(registration.class).map_err(|_| fail("cyclic class hierarchy"))?;
        for item in chain.into_iter().take_while(|item| *item != base) {
            if program.declares(item, getter_name) || program.declares(item, field) {
                return Err(fail(format!("event {} overrides the parser contract", program.class(registration.class).display)));
            }
        }
    }
    Ok(EventContract { base, parameter, getter: getter_name.to_owned() })
}

fn parameter_index(params: &oxc_ast::ast::FormalParameters<'_>, name: &str) -> Option<usize> {
    (0..params.items.len()).find(|index| parameter_name(params, *index, true) == Some(name))
}

#[derive(Clone, Copy)]
enum Flow<'a> {
    Missing,
    Unknown,
    Value(&'a Expression<'a>),
}

struct ArgumentFlow<'p, 'a> {
    program: &'p Program<'a>,
    survey: &'p Survey<'a>,
    chain: Vec<u32>,
    depth: usize,
}

impl<'a> ArgumentFlow<'_, 'a> {
    fn super_argument(&mut self, level: usize, index: usize) -> Flow<'a> {
        self.depth += 1;
        if self.depth > MAXIMUM_FLOW_DEPTH {
            return Flow::Unknown;
        }
        let Some(constructor) = self.program.constructor(self.chain[level]) else {
            return self.constructor_argument(level, index);
        };
        let Some(body) = &constructor.value.body else {
            return Flow::Unknown;
        };
        let supers: Vec<_> = top_level_expressions(body)
            .into_iter()
            .filter_map(|expression| match expression {
                Expression::CallExpression(call) if matches!(call.callee, Expression::Super(_)) => Some(call),
                _ => None,
            })
            .collect();
        if supers.len() != 1 || supers[0].arguments.iter().take(index + 1).any(|item| matches!(item, Argument::SpreadElement(_))) {
            return Flow::Unknown;
        }
        let Some(argument) = supers[0].arguments.get(index).and_then(|item| item.as_expression()) else {
            return Flow::Missing;
        };
        self.resolve(level, constructor, argument)
    }

    fn resolve(&mut self, level: usize, constructor: &'a MethodDefinition<'a>, argument: &'a Expression<'a>) -> Flow<'a> {
        let Expression::Identifier(identifier) = argument else {
            return Flow::Value(argument);
        };
        let Some(binding) = self.program.binding_of(identifier) else {
            return Flow::Value(argument);
        };
        if binding.owner != address(&*constructor.value) {
            return Flow::Value(argument);
        }
        let params = &constructor.value.params;
        let Some(parameter) = parameter_index(params, identifier.name.as_str()) else {
            return Flow::Unknown;
        };
        if !binding.values.is_empty() {
            return Flow::Unknown;
        }
        match self.constructor_argument(level, parameter) {
            Flow::Missing => match params.items.get(parameter).and_then(|item| item.initializer.as_deref()) {
                Some(default) => Flow::Value(default),
                None => Flow::Missing,
            },
            other => other,
        }
    }

    fn constructor_argument(&mut self, level: usize, index: usize) -> Flow<'a> {
        self.depth += 1;
        if self.depth > MAXIMUM_FLOW_DEPTH {
            return Flow::Unknown;
        }
        if level == 0 {
            return instantiation_argument(self.program, self.survey, self.chain[0], index);
        }
        self.super_argument(level - 1, index)
    }
}

fn instantiation_argument<'a>(program: &Program<'a>, survey: &Survey<'a>, class: u32, index: usize) -> Flow<'a> {
    let Some(sites) = survey.sites.get(&(class as usize)).filter(|sites| !sites.is_empty()) else {
        return Flow::Missing;
    };
    let mut agreed = None;
    let mut first = None;
    let mut missing = false;
    let mut provided = false;
    for site in sites {
        if site.arguments.iter().take(index + 1).any(|item| matches!(item, Argument::SpreadElement(_))) {
            return Flow::Unknown;
        }
        let Some(argument) = site.arguments.get(index).and_then(|item| item.as_expression()) else {
            missing = true;
            continue;
        };
        provided = true;
        match program.class_of(argument) {
            Some(value) if agreed.is_none_or(|existing| existing == value) => agreed = Some(value),
            _ => return Flow::Unknown,
        }
        first.get_or_insert(argument);
    }
    if missing && provided {
        return Flow::Unknown;
    }
    match first {
        Some(value) if provided => Flow::Value(value),
        _ => Flow::Missing,
    }
}

pub fn resolve_parser(program: &Program<'_>, survey: &Survey<'_>, contract: &EventContract, message: u32) -> Option<u32> {
    let chain: Vec<u32> = program.chain(message).ok()?.into_iter().take_while(|item| *item != contract.base).collect();
    if chain.is_empty() {
        return None;
    }
    let top = chain.len() - 1;
    let mut flow = ArgumentFlow { program, survey, chain, depth: 0 };
    let Flow::Value(value) = flow.super_argument(top, contract.parameter) else {
        return None;
    };
    let parser = program.class_of(value)?;
    if !program.chain_resolves(parser).ok()? {
        return None;
    }
    let chain = program.chain(parser).ok()?;
    chain
        .into_iter()
        .any(|item| program.method(item, PARSER_METHOD, MethodDefinitionKind::Method).is_some())
        .then_some(parser)
}

pub fn is_build_id(value: &str) -> bool {
    let Some((number, rest)) = value.split_once('_') else {
        return false;
    };
    let Some(hash) = rest.strip_prefix("classic-js-") else {
        return false;
    };
    (1..=9).contains(&number.len())
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && (6..=64).contains(&hash.len())
        && hash.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_protocol(value: &str) -> bool {
    value.strip_prefix("FLASH").is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

#[derive(Default)]
struct Literals {
    builds: BTreeSet<String>,
    protocols: BTreeSet<String>,
}

fn collect_literals<'a>(root: Node<'a>, found: &mut Literals) {
    let mut stack = vec![root];
    let mut children = Vec::new();
    while let Some(node) = stack.pop() {
        let text = match node {
            Node::Expression(Expression::TemplateLiteral(template))
                if template.expressions.is_empty() && template.quasis.len() == 1 =>
            {
                template.quasis[0].value.cooked.map(|value| value.as_str())
            }
            other => other.string_literal().map(|literal| literal.value.as_str()),
        };
        if let Some(text) = text {
            if is_build_id(text) {
                found.builds.insert(text.to_owned());
            } else if is_protocol(text) {
                found.protocols.insert(text.to_owned());
            }
        }
        children.clear();
        node.children(&mut children);
        stack.extend(children.iter().copied());
    }
}

pub struct Identity {
    pub build: Option<String>,
    pub protocol: Option<String>,
}

pub fn identity(program: &Program<'_>, registry: &Registry) -> Result<Identity, ExtractError> {
    let mut found = Literals::default();
    for registration in registry.registrations.iter().filter(|item| !item.incoming) {
        collect_literals(Node::Class(program.class(registration.class).node), &mut found);
    }
    if found.builds.is_empty() {
        let mut everywhere = Literals::default();
        for statement in &program.module.body {
            collect_literals(Node::from_statement(statement), &mut everywhere);
        }
        found.builds = everywhere.builds;
        if found.protocols.is_empty() {
            found.protocols = everywhere.protocols;
        }
    }
    if found.builds.len() > 1 {
        return Err(fail(format!(
            "the bundle announces several builds: {}",
            found.builds.iter().cloned().collect::<Vec<_>>().join(", ")
        )));
    }
    Ok(Identity { build: found.builds.into_iter().next(), protocol: found.protocols.into_iter().next() })
}
