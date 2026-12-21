use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentOperator, AssignmentTarget, BindingPattern, Class, ClassElement, Expression,
    Function, FunctionType, MethodDefinition, MethodDefinitionKind, Program as Module, SimpleAssignmentTarget,
    Statement,
};

use super::tree::{
    Node, address, element_key, element_static, for_left, import_locals, key_name, pattern_names, target_references,
};

#[derive(Default)]
pub struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(*byte)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
    }

    fn write_usize(&mut self, value: usize) {
        self.0 = (value as u64 ^ (value as u64 >> 29)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

pub type AddressMap<V> = HashMap<usize, V, BuildHasherDefault<AddressHasher>>;

const MAXIMUM_ALIAS_DEPTH: usize = 16;
const MAXIMUM_CHAIN: usize = 64;

#[derive(Clone, Copy)]
pub enum Value<'a> {
    Expression(&'a Expression<'a>),
    Class(&'a Class<'a>),
    Function(&'a Function<'a>),
}

#[derive(Clone, Copy)]
pub enum Callable<'a> {
    Function(&'a Function<'a>),
    Arrow(&'a ArrowFunctionExpression<'a>),
}

pub struct Binding<'a> {
    pub owner: usize,
    pub opaque: bool,
    pub values: Vec<Value<'a>>,
}

struct Scope<'a> {
    parent: Option<u32>,
    function: bool,
    owner: usize,
    names: HashMap<&'a str, u32>,
}

pub struct ClassInfo<'a> {
    pub node: &'a Class<'a>,
    pub label: Option<String>,
    pub display: String,
}

pub struct ChainError;

pub struct Program<'a> {
    pub module: &'a Module<'a>,
    pub classes: Vec<ClassInfo<'a>>,
    class_index: AddressMap<u32>,
    bindings: Vec<Binding<'a>>,
    references: AddressMap<u32>,
}

struct Builder<'a> {
    scopes: Vec<Scope<'a>>,
    bindings: Vec<Binding<'a>>,
    scope_of: AddressMap<u32>,
    name_scope_of: AddressMap<u32>,
}

impl<'a> Builder<'a> {
    fn scope(&mut self, parent: Option<u32>, function: bool, owner: usize) -> u32 {
        let index = self.scopes.len() as u32;
        self.scopes.push(Scope { parent, function, owner, names: HashMap::new() });
        index
    }

    fn declare(&mut self, scope: u32, name: &'a str, opaque: bool) {
        let owner = self.scopes[scope as usize].owner;
        let next = self.bindings.len() as u32;
        let slot = *self.scopes[scope as usize].names.entry(name).or_insert(next);
        if slot == next {
            self.bindings.push(Binding { owner, opaque: false, values: Vec::new() });
        }
        if opaque {
            self.bindings[slot as usize].opaque = true;
        }
    }

    fn function_scope(&self, mut scope: u32) -> u32 {
        loop {
            let current = &self.scopes[scope as usize];
            if current.function {
                return scope;
            }
            match current.parent {
                Some(parent) => scope = parent,
                None => return scope,
            }
        }
    }

    fn resolve(&self, name: &str, scope: u32) -> Option<u32> {
        let mut current = Some(scope);
        while let Some(index) = current {
            let entry = &self.scopes[index as usize];
            if let Some(binding) = entry.names.get(name) {
                return Some(*binding);
            }
            current = entry.parent;
        }
        None
    }

    fn declare_pattern(&mut self, scope: u32, pattern: &'a BindingPattern<'a>, opaque: bool) {
        let mut names = Vec::new();
        pattern_names(pattern, &mut names);
        for name in names {
            self.declare(scope, name, opaque);
        }
    }

    fn enter(&mut self, node: Node<'a>, scope: u32) -> u32 {
        match node {
            Node::Function(function) => {
                let mut outer = scope;
                if let Some(id) = &function.id {
                    if function.r#type == FunctionType::FunctionExpression {
                        let names = self.scope(Some(scope), false, address(function));
                        self.declare(names, id.name.as_str(), false);
                        self.name_scope_of.insert(address(function), names);
                        outer = names;
                    } else {
                        self.declare(scope, id.name.as_str(), false);
                    }
                }
                let inner = self.scope(Some(outer), true, address(function));
                for item in &function.params.items {
                    self.declare_pattern(inner, &item.pattern, true);
                }
                if let Some(rest) = &function.params.rest {
                    self.declare_pattern(inner, &rest.rest.argument, true);
                }
                self.scope_of.insert(address(function), inner);
                inner
            }
            Node::Arrow(arrow) => {
                let inner = self.scope(Some(scope), true, address(arrow));
                for item in &arrow.params.items {
                    self.declare_pattern(inner, &item.pattern, true);
                }
                if let Some(rest) = &arrow.params.rest {
                    self.declare_pattern(inner, &rest.rest.argument, true);
                }
                self.scope_of.insert(address(arrow), inner);
                inner
            }
            Node::Class(class) => {
                if class.is_declaration()
                    && let Some(id) = &class.id
                {
                    self.declare(scope, id.name.as_str(), false);
                }
                let inner = self.scope(Some(scope), false, address(class));
                if class.is_expression()
                    && let Some(id) = &class.id
                {
                    self.declare(inner, id.name.as_str(), false);
                }
                self.scope_of.insert(address(class), inner);
                inner
            }
            Node::Block(block) => self.block(scope, address(block)),
            Node::Catch(catch) => {
                let inner = self.block(scope, address(catch));
                if let Some(param) = &catch.param {
                    self.declare_pattern(inner, &param.pattern, true);
                }
                inner
            }
            Node::Element(element @ ClassElement::StaticBlock(_)) => self.block(scope, address(element)),
            Node::Statement(
                statement @ (Statement::ForStatement(_)
                | Statement::ForInStatement(_)
                | Statement::ForOfStatement(_)
                | Statement::SwitchStatement(_)),
            ) => self.block(scope, address(statement)),
            Node::Statement(statement) => {
                if let Some(module) = statement.as_module_declaration() {
                    for name in import_locals(module) {
                        self.declare(scope, name, true);
                    }
                }
                scope
            }
            Node::Declaration(declaration) => {
                let target = if declaration.kind.is_var() { self.function_scope(scope) } else { scope };
                for declarator in &declaration.declarations {
                    self.declare_pattern(target, &declarator.id, false);
                }
                scope
            }
            _ => scope,
        }
    }

    fn block(&mut self, scope: u32, owner: usize) -> u32 {
        let inner = self.scope(Some(scope), false, owner);
        self.scope_of.insert(owner, inner);
        inner
    }

    fn inner_scope(&self, node: Node<'a>, scope: u32) -> u32 {
        let key = match node {
            Node::Function(value) => address(value),
            Node::Arrow(value) => address(value),
            Node::Class(value) => address(value),
            Node::Block(value) => address(value),
            Node::Catch(value) => address(value),
            Node::Element(value) => address(value),
            Node::Statement(value) => address(value),
            _ => return scope,
        };
        self.scope_of.get(&key).copied().unwrap_or(scope)
    }
}

impl<'a> Program<'a> {
    pub fn build(module: &'a Module<'a>, source: &'a str) -> Self {
        let mut builder = Builder {
            scopes: Vec::new(),
            bindings: Vec::new(),
            scope_of: AddressMap::default(),
            name_scope_of: AddressMap::default(),
        };
        let root = builder.scope(None, true, address(module));
        let mut stack: Vec<(Node<'a>, u32)> = Vec::new();
        let mut children = Vec::new();
        for statement in &module.body {
            stack.push((Node::from_statement(statement), root));
        }
        while let Some((node, scope)) = stack.pop() {
            let inner = builder.enter(node, scope);
            children.clear();
            node.children(&mut children);
            stack.extend(children.iter().map(|child| (*child, inner)));
        }

        let mut references = AddressMap::default();
        let mut classes = Vec::new();
        let mut class_index = AddressMap::default();
        let mut writes: Vec<(u32, Value<'a>)> = Vec::new();
        let mut opaque: Vec<u32> = Vec::new();
        stack.extend(module.body.iter().map(|statement| (Node::from_statement(statement), root)));
        while let Some((node, scope)) = stack.pop() {
            let inner = builder.inner_scope(node, scope);
            match node {
                Node::Expression(Expression::Identifier(reference)) => {
                    if let Some(binding) = builder.resolve(reference.name.as_str(), scope) {
                        references.insert(address(reference.as_ref()), binding);
                    }
                }
                Node::Reference(reference) => {
                    if let Some(binding) = builder.resolve(reference.name.as_str(), scope) {
                        references.insert(address(reference), binding);
                    }
                }
                Node::Function(function) => {
                    if let Some(id) = &function.id {
                        let lookup = if function.r#type == FunctionType::FunctionExpression {
                            builder.name_scope_of.get(&address(function)).copied().unwrap_or(scope)
                        } else {
                            scope
                        };
                        if let Some(binding) = builder.resolve(id.name.as_str(), lookup) {
                            writes.push((binding, Value::Function(function)));
                        }
                    }
                }
                Node::Class(class) => {
                    class_index.insert(address(class), classes.len() as u32);
                    classes.push(ClassInfo { node: class, label: None, display: String::new() });
                    if let Some(id) = &class.id {
                        let lookup = if class.is_expression() { inner } else { scope };
                        if let Some(binding) = builder.resolve(id.name.as_str(), lookup) {
                            writes.push((binding, Value::Class(class)));
                        }
                    }
                }
                Node::Declarator(declarator) => match &declarator.id {
                    BindingPattern::BindingIdentifier(id) => {
                        if let Some(init) = &declarator.init
                            && let Some(binding) = builder.resolve(id.name.as_str(), scope)
                        {
                            writes.push((binding, Value::Expression(init)));
                        }
                    }
                    pattern => {
                        let mut names = Vec::new();
                        pattern_names(pattern, &mut names);
                        opaque.extend(names.into_iter().filter_map(|name| builder.resolve(name, scope)));
                    }
                },
                Node::Expression(Expression::AssignmentExpression(assignment)) => match &assignment.left {
                    AssignmentTarget::AssignmentTargetIdentifier(target) => {
                        if let Some(binding) = builder.resolve(target.name.as_str(), scope) {
                            if assignment.operator == AssignmentOperator::Assign {
                                writes.push((binding, Value::Expression(&assignment.right)));
                            } else {
                                opaque.push(binding);
                            }
                        }
                    }
                    target if target.as_assignment_target_pattern().is_some() => {
                        let mut found = Vec::new();
                        target_references(target, &mut found);
                        opaque.extend(found.into_iter().filter_map(|item| builder.resolve(item.name.as_str(), scope)));
                    }
                    _ => {}
                },
                Node::Expression(Expression::UpdateExpression(update)) => {
                    if let SimpleAssignmentTarget::AssignmentTargetIdentifier(target) = &update.argument
                        && let Some(binding) = builder.resolve(target.name.as_str(), scope)
                    {
                        opaque.push(binding);
                    }
                }
                Node::Statement(Statement::ForInStatement(_) | Statement::ForOfStatement(_)) => {
                    let left = match node {
                        Node::Statement(Statement::ForInStatement(value)) => for_left(&value.left),
                        Node::Statement(Statement::ForOfStatement(value)) => for_left(&value.left),
                        _ => None,
                    };
                    match left {
                        Some(Node::Declaration(declaration)) => {
                            for declarator in &declaration.declarations {
                                let mut names = Vec::new();
                                pattern_names(&declarator.id, &mut names);
                                opaque.extend(names.into_iter().filter_map(|name| builder.resolve(name, inner)));
                            }
                        }
                        Some(Node::Reference(reference)) => {
                            opaque.extend(builder.resolve(reference.name.as_str(), inner));
                        }
                        Some(Node::Target(target)) => {
                            let mut found = Vec::new();
                            target_references(target, &mut found);
                            opaque.extend(found.into_iter().filter_map(|item| builder.resolve(item.name.as_str(), inner)));
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            children.clear();
            node.children(&mut children);
            stack.extend(children.iter().map(|child| (*child, inner)));
        }

        let mut bindings = builder.bindings;
        for (binding, value) in writes {
            bindings[binding as usize].values.push(value);
        }
        for binding in opaque {
            bindings[binding as usize].opaque = true;
        }

        let offsets = Utf16Offsets::new(source);
        for class in &mut classes {
            class.label = read_label(class.node);
            class.display = match (&class.label, &class.node.id) {
                (Some(label), _) => label.clone(),
                (None, Some(id)) => id.name.to_string(),
                (None, None) => format!("class@{}", offsets.at(class.node.span.start)),
            };
        }
        Program { module, classes, class_index, bindings, references }
    }

    pub fn class_index(&self, class: &Class<'a>) -> Option<u32> {
        self.class_index.get(&address(class)).copied()
    }

    pub fn class(&self, index: u32) -> &ClassInfo<'a> {
        &self.classes[index as usize]
    }

    pub fn binding_of(&self, reference: &oxc_ast::ast::IdentifierReference<'a>) -> Option<&Binding<'a>> {
        self.references.get(&address(reference)).map(|slot| &self.bindings[*slot as usize])
    }

    pub fn class_of(&self, expression: &'a Expression<'a>) -> Option<u32> {
        self.class_of_depth(expression, 0)
    }

    fn class_of_depth(&self, expression: &'a Expression<'a>, depth: usize) -> Option<u32> {
        if depth > MAXIMUM_ALIAS_DEPTH {
            return None;
        }
        match expression {
            Expression::ClassExpression(class) => self.class_index(class),
            Expression::ParenthesizedExpression(value) => self.class_of_depth(&value.expression, depth + 1),
            Expression::SequenceExpression(value) => {
                value.expressions.last().and_then(|last| self.class_of_depth(last, depth + 1))
            }
            Expression::Identifier(reference) => {
                let binding = self.binding_of(reference)?;
                self.class_of_binding(binding, depth + 1)
            }
            _ => None,
        }
    }

    fn class_of_binding(&self, binding: &Binding<'a>, depth: usize) -> Option<u32> {
        if depth > MAXIMUM_ALIAS_DEPTH || binding.opaque || binding.values.len() != 1 {
            return None;
        }
        match binding.values[0] {
            Value::Class(class) => self.class_index(class),
            Value::Expression(expression) => self.class_of_depth(expression, depth + 1),
            Value::Function(_) => None,
        }
    }

    pub fn function_of(&self, reference: &oxc_ast::ast::IdentifierReference<'a>) -> Option<Callable<'a>> {
        let binding = self.binding_of(reference)?;
        if binding.opaque || binding.values.len() != 1 {
            return None;
        }
        match binding.values[0] {
            Value::Function(function) => Some(Callable::Function(function)),
            Value::Expression(Expression::FunctionExpression(function)) => Some(Callable::Function(function)),
            Value::Expression(Expression::ArrowFunctionExpression(arrow)) => Some(Callable::Arrow(arrow)),
            _ => None,
        }
    }

    pub fn base_of(&self, index: u32) -> Option<u32> {
        self.class(index).node.super_class.as_ref().and_then(|expression| self.class_of(expression))
    }

    pub fn chain(&self, start: u32) -> Result<Vec<u32>, ChainError> {
        let mut seen = Vec::new();
        let mut current = Some(start);
        while let Some(index) = current {
            if seen.contains(&index) || seen.len() >= MAXIMUM_CHAIN {
                return Err(ChainError);
            }
            seen.push(index);
            current = if self.class(index).node.super_class.is_some() { self.base_of(index) } else { None };
        }
        Ok(seen)
    }

    pub fn chain_resolves(&self, start: u32) -> Result<bool, ChainError> {
        for index in self.chain(start)? {
            if self.class(index).node.super_class.is_some() && self.base_of(index).is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn constructor(&self, index: u32) -> Option<&'a MethodDefinition<'a>> {
        self.class(index).node.body.body.iter().find_map(|element| match element {
            ClassElement::MethodDefinition(method) if method.kind == MethodDefinitionKind::Constructor => Some(&**method),
            _ => None,
        })
    }

    pub fn method(&self, index: u32, name: &str, kind: MethodDefinitionKind) -> Option<&'a MethodDefinition<'a>> {
        let mut found = None;
        let mut count = 0usize;
        for element in &self.class(index).node.body.body {
            if element_static(element) || element_key(element).as_deref() != Some(name) {
                continue;
            }
            if let ClassElement::MethodDefinition(method) = element
                && method.kind == kind
            {
                count += 1;
                found = Some(&**method);
            }
        }
        if count == 1 { found } else { None }
    }

    pub fn member_names(&self, index: u32, kind: MethodDefinitionKind) -> Vec<String> {
        self.class(index)
            .node
            .body
            .body
            .iter()
            .filter_map(|element| match element {
                ClassElement::MethodDefinition(method) if !method.r#static && method.kind == kind => {
                    key_name(&method.key, method.computed).map(Cow::into_owned)
                }
                _ => None,
            })
            .collect()
    }

    pub fn first_method(&self, index: u32, name: &str, is_static: bool) -> Option<&'a MethodDefinition<'a>> {
        self.class(index).node.body.body.iter().find_map(|element| match element {
            ClassElement::MethodDefinition(method)
                if method.r#static == is_static
                    && method.kind == MethodDefinitionKind::Method
                    && key_name(&method.key, method.computed).as_deref() == Some(name) =>
            {
                Some(&**method)
            }
            _ => None,
        })
    }

    pub fn declares(&self, index: u32, name: &str) -> bool {
        self.class(index)
            .node
            .body
            .body
            .iter()
            .any(|element| !element_static(element) && element_key(element).as_deref() == Some(name))
    }

    pub fn contains(&self, index: u32, start: u32, end: u32) -> bool {
        let span = self.class(index).node.span;
        start >= span.start && end <= span.end
    }
}

fn read_label(class: &Class<'_>) -> Option<String> {
    let mut label = None;
    for element in &class.body.body {
        let ClassElement::StaticBlock(block) = element else {
            continue;
        };
        if block.body.is_empty() {
            continue;
        }
        let mut name = None;
        let mut valid = true;
        for statement in &block.body {
            match name_call(statement) {
                Some(value) => name = Some(value),
                None => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && let Some(value) = name {
            label = Some(value.into_owned());
        }
    }
    label
}

fn name_call<'a>(statement: &'a Statement<'a>) -> Option<Cow<'a, str>> {
    let Statement::ExpressionStatement(expression) = statement else {
        return None;
    };
    let Expression::CallExpression(call) = &expression.expression else {
        return None;
    };
    if !matches!(call.callee, Expression::Identifier(_)) || call.arguments.len() != 2 {
        return None;
    }
    let this = call.arguments[0].as_expression()?;
    let literal = call.arguments[1].as_expression()?;
    match (this, literal) {
        (Expression::ThisExpression(_), Expression::StringLiteral(text)) => Some(Cow::Borrowed(text.value.as_str())),
        _ => None,
    }
}

struct Utf16Offsets {
    marks: Vec<(u32, u32)>,
}

impl Utf16Offsets {
    fn new(source: &str) -> Self {
        let mut marks = Vec::new();
        let mut extra = 0u32;
        for (position, character) in source.char_indices() {
            let wide = character.len_utf8() as u32;
            if wide > 1 {
                extra += wide - character.len_utf16() as u32;
                marks.push((position as u32, extra));
            }
        }
        Self { marks }
    }

    fn at(&self, byte: u32) -> u32 {
        let index = self.marks.partition_point(|(position, _)| *position < byte);
        let extra = if index == 0 { 0 } else { self.marks[index - 1].1 };
        byte - extra
    }
}
