use std::collections::HashMap;

use oxc_ast::ast::{
    Argument, ArrowFunctionExpression, BindingPattern, CallExpression, Expression, FormalParameters, Function, MemberExpression,
    NewExpression, SimpleAssignmentTarget,
};

use super::program::Program;
use super::tree::{Node, arrow_body};
use crate::extract::flow::{Value, fact, literal_part};
use crate::extract::number_text;

const MAXIMUM_DEPTH: usize = 300;
const FACT_LIMIT: usize = 400;

#[derive(Default)]
struct Frame<'a> {
    params: HashMap<&'a str, u32>,
    locals: HashMap<&'a str, Value>,
}

#[derive(Default)]
pub struct Tables {
    pub constants: HashMap<(u32, String), String>,
    pub casts: HashMap<(u32, String), bool>,
}

pub fn casts(program: &Program<'_>) -> HashMap<(u32, String), bool> {
    let mut found = HashMap::new();
    for (slot, class) in program.classes.iter().enumerate() {
        for element in &class.node.body.body {
            let oxc_ast::ast::ClassElement::MethodDefinition(method) = element else {
                continue;
            };
            if !method.r#static || method.value.params.items.len() != 2 {
                continue;
            }
            let Some(body) = &method.value.body else {
                continue;
            };
            if body.statements.len() > 4 {
                continue;
            }
            let mut marks = (false, false);
            scan_cast(Node::Body(body), &mut marks, 0);
            if marks.0
                && let Some(name) = super::tree::element_key(element)
            {
                found.insert((slot as u32, name.into_owned()), marks.1);
            }
        }
    }
    let delegates: Vec<(u32, String)> = found.keys().cloned().collect();
    for (slot, class) in program.classes.iter().enumerate() {
        for element in &class.node.body.body {
            let oxc_ast::ast::ClassElement::MethodDefinition(method) = element else {
                continue;
            };
            let Some(name) = super::tree::element_key(element) else {
                continue;
            };
            if found.contains_key(&(slot as u32, name.to_string())) || !method.r#static || method.value.params.items.len() != 2 {
                continue;
            }
            let Some(body) = &method.value.body else {
                continue;
            };
            let mut marks = (false, false);
            scan_cast(Node::Body(body), &mut marks, 0);
            let calls_delegate = delegates.iter().any(|(owner, delegate)| *owner == slot as u32 && body_mentions(Node::Body(body), delegate, 0));
            if marks.1 && calls_delegate && body.statements.len() <= 4 {
                found.insert((slot as u32, name.into_owned()), true);
            }
        }
    }
    found
}

fn scan_cast(node: Node<'_>, marks: &mut (bool, bool), depth: usize) {
    if depth > 40 {
        return;
    }
    match node {
        Node::Expression(Expression::BinaryExpression(binary)) if binary.operator.as_str() == "instanceof" => marks.0 = true,
        Node::Member(MemberExpression::StaticMemberExpression(member)) if member.property.name == "getParser" => marks.1 = true,
        _ => {}
    }
    let mut children = Vec::new();
    node.children(&mut children);
    for child in children {
        scan_cast(child, marks, depth + 1);
    }
}

fn body_mentions(node: Node<'_>, name: &str, depth: usize) -> bool {
    if depth > 40 {
        return false;
    }
    if let Node::Member(MemberExpression::StaticMemberExpression(member)) = node
        && member.property.name == name
    {
        return true;
    }
    let mut children = Vec::new();
    node.children(&mut children);
    children.into_iter().any(|child| body_mentions(child, name, depth + 1))
}

pub struct Tracer<'p, 'a> {
    program: &'p Program<'a>,
    names: &'p [String],
    constants: &'p HashMap<(u32, String), String>,
    casts: &'p HashMap<(u32, String), bool>,
    frames: Vec<Frame<'a>>,
    facts: Vec<String>,
}

pub fn name_helper<'a>(expression: &'a Expression<'a>) -> Option<&'a Expression<'a>> {
    match expression {
        Expression::CallExpression(call) => name_helper_call(call),
        _ => None,
    }
}

impl<'p, 'a> Tracer<'p, 'a> {
    pub fn new(program: &'p Program<'a>, names: &'p [String], tables: &'p Tables) -> Self {
        Self { program, names, constants: &tables.constants, casts: &tables.casts, frames: Vec::new(), facts: Vec::new() }
    }

    pub fn function(mut self, function: &'a Function<'a>) -> Vec<String> {
        self.enter_function(function, 0);
        self.facts
    }

    pub fn arrow(mut self, arrow: &'a ArrowFunctionExpression<'a>) -> Vec<String> {
        self.enter_arrow(arrow, 0);
        self.facts
    }

    pub fn field(mut self, name: &str, value: &'a Expression<'a>) -> Vec<String> {
        self.frames.push(Frame::default());
        let found = self.eval(value, 0);
        if found.is_construct() {
            self.record(fact(&format!("w:{name}"), &[Value::root("t:"), found]));
        }
        self.facts
    }

    pub fn statement(mut self, statement: &'a oxc_ast::ast::Statement<'a>) -> Vec<String> {
        self.frames.push(Frame::default());
        self.visit(Node::from_statement(statement), 0);
        self.facts
    }

    fn record(&mut self, text: String) {
        if self.facts.len() < FACT_LIMIT {
            self.facts.push(text);
        }
    }

    fn open(&mut self, params: &'a FormalParameters<'a>) {
        let mut frame = Frame::default();
        for (slot, item) in params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(identifier) = &item.pattern {
                frame.params.insert(identifier.name.as_str(), slot as u32);
            }
        }
        self.frames.push(frame);
    }

    fn enter_function(&mut self, function: &'a Function<'a>, depth: usize) {
        self.open(&function.params);
        if let Some(body) = &function.body {
            self.visit(Node::Body(body), depth + 1);
        }
        self.frames.pop();
    }

    fn enter_arrow(&mut self, arrow: &'a ArrowFunctionExpression<'a>, depth: usize) {
        self.open(&arrow.params);
        if arrow.expression {
            if let Some(oxc_ast::ast::Statement::ExpressionStatement(statement)) = arrow.body.statements.first() {
                self.eval(&statement.expression, depth + 1);
            }
        } else {
            self.visit(arrow_body(arrow), depth + 1);
        }
        self.frames.pop();
    }

    fn visit(&mut self, node: Node<'a>, depth: usize) {
        if depth > MAXIMUM_DEPTH {
            return;
        }
        match node {
            Node::Class(_) => {}
            Node::Function(function) => self.enter_function(function, depth),
            Node::Arrow(arrow) => self.enter_arrow(arrow, depth),
            Node::Call(call) => {
                self.call(call, depth);
            }
            Node::New(construct) => {
                self.construct(construct, depth);
            }
            Node::Member(member) => {
                self.member(member, depth);
            }
            Node::Expression(expression) => {
                self.eval(expression, depth);
            }
            Node::Declarator(declarator) => {
                let value = declarator.init.as_ref().map_or_else(|| Value::root("z:"), |init| self.eval(init, depth + 1));
                if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
                    && let Some(frame) = self.frames.last_mut()
                {
                    frame.locals.insert(identifier.name.as_str(), value);
                }
            }
            other => {
                let mut children = Vec::new();
                other.children(&mut children);
                for child in children {
                    self.visit(child, depth + 1);
                }
            }
        }
    }

    fn lookup(&self, name: &str) -> Option<Value> {
        let frame = self.frames.last()?;
        if let Some(value) = frame.locals.get(name) {
            return Some(value.clone());
        }
        if let Some(&slot) = frame.params.get(name) {
            return Some(Value::root(&format!("p:{slot}")));
        }
        let outer = self.frames.iter().rev().skip(1).any(|frame| frame.locals.contains_key(name) || frame.params.contains_key(name));
        outer.then(Value::unknown)
    }

    fn class_part(&self, expression: &'a Expression<'a>) -> Option<String> {
        self.program.class_of(expression).map(|index| self.names[index as usize].clone())
    }

    fn arguments(&mut self, items: &'a [Argument<'a>], depth: usize) -> Vec<Value> {
        items
            .iter()
            .map(|item| match item.as_expression() {
                Some(expression) => self.eval(expression, depth + 1),
                None => {
                    if let Argument::SpreadElement(spread) = item {
                        self.eval(&spread.argument, depth + 1);
                    }
                    Value::unknown()
                }
            })
            .collect()
    }

    fn member(&mut self, member: &'a MemberExpression<'a>, depth: usize) -> Value {
        match member {
            MemberExpression::StaticMemberExpression(value) => {
                if let Some(index) = self.program.class_of(&value.object)
                    && let Some(literal) = self.constants.get(&(index, value.property.name.to_string()))
                {
                    let (tag, text) = literal.split_once(':').unwrap_or(("x", ""));
                    return Value::root(&literal_part(tag, text));
                }
                let object = self.eval(&value.object, depth + 1);
                object.then(&format!("k:{}", value.property.name))
            }
            MemberExpression::ComputedMemberExpression(value) => {
                let object = self.eval(&value.object, depth + 1);
                self.eval(&value.expression, depth + 1);
                object.then("k:[]")
            }
            MemberExpression::PrivateFieldExpression(value) => {
                let object = self.eval(&value.object, depth + 1);
                object.then(&format!("k:{}", value.field.name))
            }
        }
    }

    fn call(&mut self, call: &'a CallExpression<'a>, depth: usize) -> Value {
        if let Some(inner) = name_helper_call(call) {
            self.eval(inner, depth + 1);
            return Value::root("f:");
        }
        match call.callee.as_member_expression() {
            Some(MemberExpression::StaticMemberExpression(member)) => {
                let cast = self
                    .program
                    .class_of(&member.object)
                    .and_then(|index| self.casts.get(&(index, member.property.name.to_string())).copied());
                let receiver = self.eval(&member.object, depth + 1);
                let arguments = self.arguments(&call.arguments, depth);
                let name = member.property.name.as_str();
                if let Some(parser) = cast
                    && let Some(subject) = arguments.first()
                {
                    if !parser {
                        return subject.clone();
                    }
                    if subject.rooted_in_param() {
                        self.record(fact("u:getParser", std::slice::from_ref(subject)));
                    }
                    return subject.then("m:getParser");
                }
                if name == "bind" && arguments.len() == 1 && arguments[0].is_scope() {
                    return receiver;
                }
                if receiver.is_scope() && arguments.len() == 1 && arguments[0].is_method_reference() {
                    return arguments[0].clone();
                }
                if receiver.rooted_in_param() || arguments.iter().any(Value::rooted_in_param) {
                    let mut parts = vec![receiver.clone()];
                    parts.extend(arguments);
                    self.record(fact(&format!("u:{name}"), &parts));
                }
                receiver.then(&format!("m:{name}"))
            }
            Some(_) => {
                self.visit(Node::from_expression(&call.callee), depth + 1);
                self.arguments(&call.arguments, depth);
                Value::unknown()
            }
            None => {
                let callee = match &call.callee {
                    Expression::Identifier(reference) if self.program.binding_of(reference).is_none() => Some(reference.name.as_str()),
                    Expression::Super(_) => None,
                    other => {
                        self.eval(other, depth + 1);
                        None
                    }
                };
                let arguments = self.arguments(&call.arguments, depth);
                if let Some(name) = callee
                    && arguments.iter().any(Value::rooted_in_param)
                {
                    let mut parts = vec![Value::root("t:")];
                    parts.extend(arguments);
                    self.record(fact(&format!("u:{name}"), &parts));
                }
                Value::unknown()
            }
        }
    }

    fn construct(&mut self, construct: &'a NewExpression<'a>, depth: usize) -> Value {
        let head = match self.class_part(&construct.callee) {
            Some(name) => Some(format!("n:{name}")),
            None => match &construct.callee {
                Expression::Identifier(reference) if self.program.binding_of(reference).is_none() => Some(format!("n:{}", reference.name)),
                other => {
                    self.eval(other, depth + 1);
                    None
                }
            },
        };
        let arguments = self.arguments(&construct.arguments, depth);
        match head {
            Some(head) => {
                self.record(fact(&head, &arguments));
                Value::root(&head)
            }
            None => Value::unknown(),
        }
    }

    fn eval(&mut self, expression: &'a Expression<'a>, depth: usize) -> Value {
        if depth > MAXIMUM_DEPTH {
            return Value::unknown();
        }
        match expression {
            Expression::StringLiteral(literal) => Value::root(&literal_part("s", literal.value.as_str())),
            Expression::NumericLiteral(literal) => Value::root(&format!("d:{}", number_text(literal.value))),
            Expression::BooleanLiteral(literal) => Value::root(if literal.value { "b:1" } else { "b:0" }),
            Expression::NullLiteral(_) => Value::root("z:"),
            Expression::ThisExpression(_) | Expression::Super(_) => Value::root("t:"),
            Expression::Identifier(reference) => {
                let name = reference.name.as_str();
                if name == "undefined" {
                    return Value::root("z:");
                }
                if name == "NaN" {
                    return Value::root("d:NaN");
                }
                if let Some(value) = self.lookup(name) {
                    return value;
                }
                if let Some(class) = self.class_part(expression) {
                    return Value::root(&format!("c:{class}"));
                }
                if self.program.binding_of(reference).is_none() {
                    return Value::root("t:").then(&format!("k:{name}"));
                }
                Value::unknown()
            }
            Expression::CallExpression(call) => self.call(call, depth),
            Expression::NewExpression(construct) => self.construct(construct, depth),
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(name) = forwarded(arrow) {
                    return Value::root("t:").then(&format!("k:{name}"));
                }
                self.enter_arrow(arrow, depth);
                Value::root("f:")
            }
            Expression::FunctionExpression(function) => {
                self.enter_function(function, depth);
                Value::root("f:")
            }
            Expression::ClassExpression(_) => Value::unknown(),
            Expression::ParenthesizedExpression(inner) => self.eval(&inner.expression, depth + 1),
            Expression::SequenceExpression(sequence) => {
                let mut last = Value::unknown();
                for item in &sequence.expressions {
                    last = self.eval(item, depth + 1);
                }
                last
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                oxc_ast::ast::ChainElement::CallExpression(call) => self.call(call, depth),
                other => match other.as_member_expression() {
                    Some(member) => self.member(member, depth),
                    None => Value::unknown(),
                },
            },
            Expression::AssignmentExpression(assignment) => {
                let mut value = self.eval(&assignment.right, depth + 1);
                if assignment.operator.as_str() != "=" {
                    value = Value::unknown();
                }
                match assignment.left.as_simple_assignment_target() {
                    Some(SimpleAssignmentTarget::AssignmentTargetIdentifier(reference)) => {
                        let name = reference.name.as_str();
                        if let Some(frame) = self.frames.last_mut()
                            && (frame.locals.contains_key(name) || frame.params.contains_key(name))
                        {
                            frame.params.remove(name);
                            frame.locals.insert(name, value.clone());
                        }
                    }
                    Some(simple) => match simple.as_member_expression() {
                        Some(MemberExpression::StaticMemberExpression(member)) => {
                            let object = self.eval(&member.object, depth + 1);
                            if value.rooted_in_param() || value.is_construct() {
                                self.record(fact(&format!("w:{}", member.property.name), &[object, value.clone()]));
                            }
                        }
                        Some(other) => {
                            self.member(other, depth);
                        }
                        None => {}
                    },
                    None => self.visit(Node::from_target(&assignment.left), depth + 1),
                }
                value
            }
            Expression::BinaryExpression(binary) => {
                let left = self.eval(&binary.left, depth + 1);
                self.eval(&binary.right, depth + 1);
                let zero = matches!(&binary.right, Expression::NumericLiteral(literal) if literal.value == 0.0);
                if zero && binary.operator.as_str() == "|" { left } else { Value::unknown() }
            }
            Expression::LogicalExpression(logical) => {
                let left = self.eval(&logical.left, depth + 1);
                let right = self.eval(&logical.right, depth + 1);
                if logical.operator.as_str() != "&&" && right.is_literal() { left } else { right }
            }
            Expression::ConditionalExpression(conditional) => {
                self.eval(&conditional.test, depth + 1);
                self.eval(&conditional.consequent, depth + 1);
                self.eval(&conditional.alternate, depth + 1)
            }
            Expression::UnaryExpression(unary) => {
                let operator = unary.operator.as_str();
                if operator == "!"
                    && let Expression::NumericLiteral(literal) = &unary.argument
                {
                    return Value::root(if literal.value == 0.0 { "b:1" } else { "b:0" });
                }
                if operator == "-"
                    && let Expression::NumericLiteral(literal) = &unary.argument
                {
                    return Value::root(&format!("d:{}", number_text(-literal.value)));
                }
                let inner = self.eval(&unary.argument, depth + 1);
                match operator {
                    "+" => inner,
                    "void" => Value::root("z:"),
                    _ => Value::unknown(),
                }
            }
            Expression::ArrayExpression(array) => {
                let mut items = Vec::new();
                for element in &array.elements {
                    match element.as_expression() {
                        Some(item) => items.push(self.eval(item, depth + 1)),
                        None => items.push(Value::unknown()),
                    }
                }
                Value::array(&items)
            }
            other => {
                if let Some(member) = other.as_member_expression() {
                    return self.member(member, depth);
                }
                let mut children = Vec::new();
                Node::Expression(other).children(&mut children);
                for child in children {
                    self.visit(child, depth + 1);
                }
                Value::unknown()
            }
        }
    }
}

fn name_helper_call<'a>(call: &'a CallExpression<'a>) -> Option<&'a Expression<'a>> {
    if call.arguments.len() != 2 || !matches!(call.callee, Expression::Identifier(_)) {
        return None;
    }
    let first = call.arguments[0].as_expression()?;
    let named = matches!(call.arguments[1].as_expression(), Some(Expression::StringLiteral(_)));
    (named && matches!(first, Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_))).then_some(first)
}

fn forwarded<'a>(arrow: &'a ArrowFunctionExpression<'a>) -> Option<&'a str> {
    let expression = match arrow.body.statements.as_slice() {
        [oxc_ast::ast::Statement::ExpressionStatement(statement)] => &statement.expression,
        _ => return None,
    };
    let Expression::CallExpression(call) = expression else {
        return None;
    };
    let Some(MemberExpression::StaticMemberExpression(member)) = call.callee.as_member_expression() else {
        return None;
    };
    if !matches!(member.object, Expression::ThisExpression(_)) || call.arguments.len() != arrow.params.items.len() {
        return None;
    }
    let forwards = call.arguments.iter().zip(&arrow.params.items).all(|(argument, param)| {
        matches!((argument.as_expression(), &param.pattern), (Some(Expression::Identifier(reference)), BindingPattern::BindingIdentifier(identifier)) if reference.name == identifier.name)
    });
    forwards.then(|| member.property.name.as_str())
}
