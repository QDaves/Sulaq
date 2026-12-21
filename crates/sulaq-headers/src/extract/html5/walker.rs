use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    Argument, AssignmentTarget, BindingPattern, ClassElement, Expression, FormalParameters, Function,
    MethodDefinitionKind, Statement,
};

use super::program::{Callable, Program};
use super::tree::{Node, address, arrow_body, element_key, key_name, parameter_name};

const MAXIMUM_DEPTH: usize = 12;

pub fn derive_reads(program: &Program<'_>, source: &str) -> HashMap<String, char> {
    let mut reads: HashMap<String, char> = [
        ("readBoolean", 'b'),
        ("readShort", 'h'),
        ("readByte", 'B'),
        ("readFloat", 'f'),
        ("readDouble", 'd'),
        ("readInteger", 'i'),
        ("readString", 's'),
        ("readLong", 'l'),
    ]
    .into_iter()
    .map(|(name, letter)| (name.to_owned(), letter))
    .collect();
    for class in &program.classes {
        let methods: Vec<_> = class
            .node
            .body
            .body
            .iter()
            .filter_map(|element| match element {
                ClassElement::MethodDefinition(method) => Some(method),
                _ => None,
            })
            .collect();
        let has = |name: &str| methods.iter().any(|method| key_name(&method.key, method.computed).as_deref() == Some(name));
        if !has("readBoolean") || !has("readShort") {
            continue;
        }
        for method in &methods {
            let Some(name) = key_name(&method.key, method.computed) else {
                continue;
            };
            if !name.starts_with("_r") {
                continue;
            }
            let Some(body) = source.get(method.span.start as usize..method.span.end as usize) else {
                continue;
            };
            if body.matches(".readUnsignedInt()").count() == 2 {
                reads.insert(name.into_owned(), 'l');
            } else if forwards(body, "readUTF") {
                reads.insert(name.into_owned(), 's');
            } else if forwards(body, "readInt") {
                reads.insert(name.into_owned(), 'i');
            }
        }
    }
    reads
}

fn word_prefix(text: &str) -> usize {
    text.char_indices()
        .find(|(_, character)| !(character.is_alphanumeric() || *character == '_'))
        .map_or(text.len(), |(index, _)| index)
}

fn forwards(body: &str, target: &str) -> bool {
    let name = word_prefix(body);
    if name == 0 {
        return false;
    }
    let Some(rest) = body[name..].strip_prefix("(){return this.") else {
        return false;
    };
    let rest = rest.strip_prefix('#').unwrap_or(rest);
    let field = word_prefix(rest);
    if field == 0 {
        return false;
    }
    rest[field..].strip_prefix('.').and_then(|tail| tail.strip_prefix(target)) == Some("()}")
}

pub fn members(program: &Program<'_>, classes: &[Option<u32>]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for class in classes.iter().flatten() {
        for element in &program.class(*class).node.body.body {
            if matches!(element, ClassElement::StaticBlock(_) | ClassElement::TSIndexSignature(_)) {
                continue;
            }
            if let Some(name) = element_key(element)
                && !name.is_empty()
                && name != "constructor"
                && !names.iter().any(|existing| existing == name.as_ref())
            {
                names.push(name.into_owned());
            }
        }
    }
    names
}

pub fn this_member<'a>(root: Node<'a>, found: &mut Vec<&'a str>) {
    let mut children = Vec::new();
    this_member_at(root, found, 0, &mut children);
}

fn this_member_at<'a>(node: Node<'a>, found: &mut Vec<&'a str>, depth: usize, scratch: &mut Vec<Node<'a>>) {
    if depth > 6 {
        return;
    }
    if let Some(member) = node.static_member()
        && matches!(member.object, Expression::ThisExpression(_))
    {
        let name = member.property.name.as_str();
        if !found.contains(&name) {
            found.push(name);
        }
        return;
    }
    let start = scratch.len();
    node.children(scratch);
    let children: Vec<Node<'a>> = scratch.drain(start..).collect();
    for child in children {
        this_member_at(child, found, depth + 1, scratch);
    }
}

type UsageFrame<'a> = (Node<'a>, Option<&'a str>, Option<std::borrow::Cow<'a, str>>);

pub fn collect_usage<'a>(program: &'a Program<'a>, messages: &HashMap<u32, String>) -> HashMap<String, Vec<String>> {
    let mut usage: HashMap<String, Vec<String>> = HashMap::new();
    let mut stack: Vec<UsageFrame<'a>> =
        program.module.body.iter().map(|statement| (Node::from_statement(statement), None, None)).collect();
    let mut children = Vec::new();
    while let Some((node, owner, method)) = stack.pop() {
        let mut next_owner = owner;
        let mut next_method = method;
        match node {
            Node::Class(class) => {
                if let Some(index) = program.class_index(class) {
                    let info = program.class(index);
                    next_owner = info.label.as_deref().or(class.id.as_ref().map(|id| id.name.as_str()));
                    next_method = None;
                }
            }
            Node::Element(ClassElement::MethodDefinition(definition)) => {
                next_method = Some(if definition.kind == MethodDefinitionKind::Constructor {
                    std::borrow::Cow::Borrowed("<init>")
                } else {
                    key_name(&definition.key, definition.computed).unwrap_or(std::borrow::Cow::Borrowed("?"))
                });
            }
            Node::Element(element @ (ClassElement::PropertyDefinition(_) | ClassElement::AccessorProperty(_))) => {
                next_method = Some(element_key(element).unwrap_or(std::borrow::Cow::Borrowed("?")));
            }
            Node::New(construct) => {
                if let Some(target) = program.class_of(&construct.callee)
                    && let Some(label) = messages.get(&target)
                {
                    let mut callbacks = Vec::new();
                    for argument in &construct.arguments {
                        let Some(expression) = argument_expression(argument) else {
                            continue;
                        };
                        let mut found = Vec::new();
                        this_member(Node::from_expression(expression), &mut found);
                        if let Some(last) = found.last() {
                            callbacks.push(*last);
                        }
                    }
                    usage.entry(label.clone()).or_default().push(format!(
                        "{}|{}|{}",
                        next_owner.unwrap_or(""),
                        next_method.as_deref().unwrap_or(""),
                        callbacks.join("+")
                    ));
                }
            }
            _ => {}
        }
        children.clear();
        node.children(&mut children);
        for child in &children {
            stack.push((*child, next_owner, next_method.clone()));
        }
    }
    usage
}

fn argument_expression<'a>(argument: &'a Argument<'a>) -> Option<&'a Expression<'a>> {
    match argument {
        Argument::SpreadElement(spread) => Some(&spread.argument),
        other => other.as_expression(),
    }
}

struct Frame<'a> {
    owner: Option<u32>,
    wrappers: HashSet<&'a str>,
    constructed: Vec<u32>,
    conditional: usize,
}

pub struct Walker<'p, 'a> {
    program: &'p Program<'a>,
    reads: &'p HashMap<String, char>,
    pub tokens: String,
    pub fields: Vec<String>,
    pub literals: Vec<String>,
    pub elements: u32,
    pub loops: u32,
    pub unresolved: u32,
    active: HashSet<usize>,
}

impl<'p, 'a> Walker<'p, 'a> {
    pub fn new(program: &'p Program<'a>, reads: &'p HashMap<String, char>) -> Self {
        Self {
            program,
            reads,
            tokens: String::new(),
            fields: Vec::new(),
            literals: Vec::new(),
            elements: 0,
            loops: 0,
            unresolved: 0,
            active: HashSet::new(),
        }
    }

    pub fn find_method(&self, start: u32, name: &str, is_static: bool) -> Option<(&'a Function<'a>, u32)> {
        let chain = self.program.chain(start).ok()?;
        chain
            .into_iter()
            .find_map(|class| self.program.first_method(class, name, is_static).map(|method| (&*method.value, class)))
    }

    pub fn find_constructor(&self, start: u32) -> Option<(&'a Function<'a>, u32)> {
        let chain = self.program.chain(start).ok()?;
        chain
            .into_iter()
            .find_map(|class| self.program.constructor(class).map(|method| (&*method.value, class)))
    }

    fn add_field(&mut self, name: &str) {
        if !self.fields.iter().any(|field| field == name) {
            self.fields.push(name.to_owned());
        }
    }

    pub fn walk(&mut self, callable: Callable<'a>, owner: Option<u32>, depth: usize, wrapper_index: usize) {
        let key = match callable {
            Callable::Function(function) => address(function),
            Callable::Arrow(arrow) => address(arrow),
        };
        if depth > MAXIMUM_DEPTH || !self.active.insert(key) {
            return;
        }
        let (params, body): (&'a FormalParameters<'a>, Option<Node<'a>>) = match callable {
            Callable::Function(function) => (&function.params, function.body.as_deref().map(Node::Body)),
            Callable::Arrow(arrow) => (&arrow.params, Some(arrow_body(arrow))),
        };
        let mut wrappers = HashSet::new();
        if let Some(name) = parameter_name(params, wrapper_index, false) {
            wrappers.insert(name);
        }
        let mut frame = Frame { owner, wrappers, constructed: Vec::new(), conditional: 0 };
        if let Some(body) = body {
            self.visit(body, &mut frame, depth);
        }
        self.active.remove(&key);
    }

    fn walk_with(&mut self, callable: Callable<'a>, owner: Option<u32>, depth: usize, wrapper_index: usize, conditional: bool) {
        if conditional {
            self.tokens.push('?');
        }
        self.tokens.push('(');
        self.walk(callable, owner, depth + 1, wrapper_index);
        self.tokens.push(')');
    }

    fn wrapper_argument(arguments: &[Argument<'a>], frame: &Frame<'a>) -> Option<usize> {
        arguments.iter().position(|argument| match argument {
            Argument::Identifier(identifier) => frame.wrappers.contains(identifier.name.as_str()),
            _ => false,
        })
    }

    fn visit_all(&mut self, node: Node<'a>, frame: &mut Frame<'a>, depth: usize) {
        let mut children = Vec::new();
        node.children(&mut children);
        for child in children {
            self.visit(child, frame, depth);
        }
    }

    fn visit_expression(&mut self, expression: &'a Expression<'a>, frame: &mut Frame<'a>, depth: usize) {
        self.visit(Node::from_expression(expression), frame, depth);
    }

    fn visit_statement(&mut self, statement: &'a Statement<'a>, frame: &mut Frame<'a>, depth: usize) {
        self.visit(Node::from_statement(statement), frame, depth);
    }

    fn loop_open(&mut self) {
        self.tokens.push('[');
        self.loops += 1;
    }

    fn visit(&mut self, node: Node<'a>, frame: &mut Frame<'a>, depth: usize) {
        match node {
            Node::Function(_) | Node::Arrow(_) | Node::Class(_) => {}
            Node::Statement(Statement::ForStatement(statement)) => {
                if let Some(init) = super::tree::for_init_node(&statement.init) {
                    self.visit(init, frame, depth);
                }
                self.loop_open();
                if let Some(test) = &statement.test {
                    self.visit_expression(test, frame, depth);
                }
                self.visit_statement(&statement.body, frame, depth);
                if let Some(update) = &statement.update {
                    self.visit_expression(update, frame, depth);
                }
                self.tokens.push(']');
            }
            Node::Statement(Statement::WhileStatement(statement)) => {
                self.loop_open();
                self.visit_expression(&statement.test, frame, depth);
                self.visit_statement(&statement.body, frame, depth);
                self.tokens.push(']');
            }
            Node::Statement(Statement::DoWhileStatement(statement)) => {
                self.loop_open();
                self.visit_statement(&statement.body, frame, depth);
                self.visit_expression(&statement.test, frame, depth);
                self.tokens.push(']');
            }
            Node::Statement(Statement::ForOfStatement(statement)) => {
                self.visit_expression(&statement.right, frame, depth);
                self.loop_open();
                self.visit_statement(&statement.body, frame, depth);
                self.tokens.push(']');
            }
            Node::Statement(Statement::ForInStatement(statement)) => {
                self.visit_expression(&statement.right, frame, depth);
                self.loop_open();
                self.visit_statement(&statement.body, frame, depth);
                self.tokens.push(']');
            }
            Node::Statement(Statement::IfStatement(statement)) => {
                self.visit_expression(&statement.test, frame, depth);
                frame.conditional += 1;
                self.visit_statement(&statement.consequent, frame, depth);
                if let Some(alternate) = &statement.alternate {
                    self.visit_statement(alternate, frame, depth);
                }
                frame.conditional -= 1;
            }
            Node::Expression(Expression::ConditionalExpression(expression)) => {
                self.visit_expression(&expression.test, frame, depth);
                frame.conditional += 1;
                self.visit_expression(&expression.consequent, frame, depth);
                self.visit_expression(&expression.alternate, frame, depth);
                frame.conditional -= 1;
            }
            Node::Expression(Expression::LogicalExpression(expression)) => {
                self.visit_expression(&expression.left, frame, depth);
                frame.conditional += 1;
                self.visit_expression(&expression.right, frame, depth);
                frame.conditional -= 1;
            }
            Node::Statement(Statement::SwitchStatement(statement)) => {
                self.visit_expression(&statement.discriminant, frame, depth);
                frame.conditional += 1;
                for case in &statement.cases {
                    self.visit(Node::Case(case), frame, depth);
                }
                frame.conditional -= 1;
            }
            Node::Declarator(declarator) => {
                if let BindingPattern::BindingIdentifier(id) = &declarator.id
                    && let Some(Expression::Identifier(init)) = &declarator.init
                    && frame.wrappers.contains(init.name.as_str())
                {
                    frame.wrappers.insert(id.name.as_str());
                    return;
                }
                self.visit_all(node, frame, depth);
            }
            Node::Expression(Expression::AssignmentExpression(assignment)) => {
                self.visit_expression(&assignment.right, frame, depth);
                match this_field(&assignment.left) {
                    Some(field) => self.add_field(field),
                    None => self.visit(Node::from_target(&assignment.left), frame, depth),
                }
            }
            Node::New(construct) => {
                for argument in &construct.arguments {
                    if let Some(expression) = argument_expression(argument) {
                        self.visit_expression(expression, frame, depth);
                    }
                }
                if let Some(class) = self.program.class_of(&construct.callee) {
                    frame.constructed.push(class);
                    if let Some(index) = Self::wrapper_argument(&construct.arguments, frame)
                        && let Some((constructor, owner)) = self.find_constructor(class)
                    {
                        self.walk_with(Callable::Function(constructor), Some(owner), depth, index, frame.conditional > 0);
                    }
                }
            }
            Node::Call(call) => self.visit_call(call, frame, depth),
            other => {
                if let Some(literal) = other.string_literal() {
                    self.literals.push(literal.value.to_string());
                    return;
                }
                self.visit_all(other, frame, depth);
            }
        }
    }

    fn visit_call(&mut self, call: &'a oxc_ast::ast::CallExpression<'a>, frame: &mut Frame<'a>, depth: usize) {
        match call.callee.as_member_expression() {
            Some(member) => self.visit_expression(member.object(), frame, depth),
            None => self.visit_expression(&call.callee, frame, depth),
        }
        for argument in &call.arguments {
            if let Some(expression) = argument_expression(argument) {
                self.visit_expression(expression, frame, depth);
            }
        }
        if let Expression::StaticMemberExpression(member) = &call.callee {
            let method = member.property.name.as_str();
            if call.arguments.is_empty()
                && let Some(letter) = self.reads.get(method)
            {
                if frame.conditional > 0 {
                    self.tokens.push('?');
                }
                self.tokens.push(*letter);
                return;
            }
            let Some(index) = Self::wrapper_argument(&call.arguments, frame) else {
                return;
            };
            let mut target: Option<(&'a Function<'a>, u32)> = None;
            match &member.object {
                Expression::ThisExpression(_) => {
                    if let Some(owner) = frame.owner {
                        target = self.find_method(owner, method, false).or_else(|| self.find_method(owner, method, true));
                    }
                }
                Expression::Super(_) => {
                    if let Some(base) = frame.owner.and_then(|owner| self.program.base_of(owner)) {
                        target = self.find_method(base, method, false);
                    }
                }
                Expression::Identifier(_) => {
                    if let Some(class) = self.program.class_of(&member.object) {
                        target = self.find_method(class, method, true);
                    }
                }
                _ => {}
            }
            if target.is_none() {
                target = frame.constructed.iter().rev().find_map(|class| self.find_method(*class, method, false));
            }
            if target.is_none()
                && let Some(owner) = frame.owner
            {
                target = self.find_method(owner, method, false);
            }
            match target {
                Some((function, owner)) => {
                    self.walk_with(Callable::Function(function), Some(owner), depth, index, frame.conditional > 0);
                }
                None => self.unresolved += 1,
            }
        } else if let Expression::Identifier(identifier) = &call.callee {
            let Some(index) = Self::wrapper_argument(&call.arguments, frame) else {
                return;
            };
            match self.program.function_of(identifier) {
                Some(callable) => self.walk_with(callable, None, depth, index, frame.conditional > 0),
                None => self.unresolved += 1,
            }
        }
    }

    pub fn walk_composer(&mut self, function: &'a Function<'a>) {
        if let Some(body) = &function.body {
            self.composer_visit(Node::Body(body));
        }
    }

    fn composer_visit(&mut self, node: Node<'a>) {
        match node {
            Node::Function(_) | Node::Arrow(_) => return,
            Node::Statement(
                Statement::ForStatement(_)
                | Statement::WhileStatement(_)
                | Statement::DoWhileStatement(_)
                | Statement::ForOfStatement(_)
                | Statement::ForInStatement(_),
            ) => self.loops += 1,
            Node::Expression(Expression::ArrayExpression(array)) => self.elements += array.elements.len() as u32,
            Node::Call(call) => {
                let push = match &call.callee {
                    Expression::StaticMemberExpression(member) => member.property.name == "push",
                    Expression::ComputedMemberExpression(member) => {
                        matches!(&member.expression, Expression::Identifier(id) if id.name == "push")
                    }
                    _ => false,
                };
                if push {
                    self.elements += call.arguments.len() as u32;
                }
            }
            Node::Expression(Expression::AssignmentExpression(assignment)) => {
                if let Some(field) = this_field(&assignment.left) {
                    self.add_field(field);
                }
            }
            other => {
                if let Some(literal) = other.string_literal() {
                    self.literals.push(literal.value.to_string());
                }
            }
        }
        let mut children = Vec::new();
        node.children(&mut children);
        for child in children {
            self.composer_visit(child);
        }
    }
}

fn this_field<'a>(target: &'a AssignmentTarget<'a>) -> Option<&'a str> {
    match target {
        AssignmentTarget::StaticMemberExpression(member) if matches!(member.object, Expression::ThisExpression(_)) => {
            Some(member.property.name.as_str())
        }
        _ => None,
    }
}
