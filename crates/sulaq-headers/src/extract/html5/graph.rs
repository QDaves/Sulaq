use std::collections::HashMap;

use oxc_ast::ast::{ClassElement, Expression, MethodDefinitionKind};

use super::flow::{Tables, Tracer, casts, name_helper};
use super::program::Program;
use super::tree::{Node, element_key, parameter_count};
use crate::extract::{ClassNode, FieldNode, MethodNode, number_text};

const MAXIMUM_DEPTH: usize = 400;

pub fn classes(program: &Program<'_>) -> Vec<ClassNode> {
    let constants = constants(program);
    let tables = Tables { constants: constants.clone(), casts: casts(program) };
    let scan = &Scan { program, constants, names: names(program), tables };
    let mut nodes = Vec::with_capacity(program.classes.len());
    for (slot, class) in program.classes.iter().enumerate() {
        let super_class = match &class.node.super_class {
            None => String::new(),
            Some(expression) => match program.class_of(expression) {
                Some(index) => scan.names[index as usize].clone(),
                None => match expression {
                    Expression::Identifier(identifier) => identifier.name.to_string(),
                    Expression::StaticMemberExpression(member) => member.property.name.to_string(),
                    _ => String::new(),
                },
            },
        };
        let mut fields = Vec::new();
        let mut methods: Vec<MethodNode> = Vec::new();
        let mut instance_setup = Vec::new();
        let mut static_setup = Vec::new();
        let mut instance_flows = Vec::new();
        let mut static_flows = Vec::new();
        for element in &class.node.body.body {
            match element {
                ClassElement::MethodDefinition(method) => {
                    let (name, kind) = match method.kind {
                        MethodDefinitionKind::Constructor => ("<init>".to_owned(), "init"),
                        MethodDefinitionKind::Get => (key(element), "get"),
                        MethodDefinitionKind::Set => (key(element), "set"),
                        MethodDefinitionKind::Method => (key(element), "method"),
                    };
                    let mut ops = Vec::new();
                    walk(scan, Node::Function(&method.value), &mut ops, true, 0);
                    methods.push(MethodNode {
                        name,
                        kind: kind.to_owned(),
                        is_static: method.r#static,
                        params: parameter_count(&method.value.params) as u32,
                        ops,
                        flows: Tracer::new(program, &scan.names, &scan.tables).function(&method.value),
                    });
                }
                ClassElement::PropertyDefinition(property) => {
                    let name = key(element);
                    match property.value.as_ref().map(|value| name_helper(value).unwrap_or(value)) {
                        Some(Expression::FunctionExpression(function)) => {
                            let mut ops = Vec::new();
                            walk(scan, Node::Function(function), &mut ops, true, 0);
                            methods.push(MethodNode {
                                name,
                                kind: "method".to_owned(),
                                is_static: property.r#static,
                                params: parameter_count(&function.params) as u32,
                                ops,
                                flows: Tracer::new(program, &scan.names, &scan.tables).function(function),
                            });
                        }
                        Some(Expression::ArrowFunctionExpression(arrow)) => {
                            let mut ops = Vec::new();
                            walk(scan, Node::Arrow(arrow), &mut ops, true, 0);
                            methods.push(MethodNode {
                                name,
                                kind: "method".to_owned(),
                                is_static: property.r#static,
                                params: parameter_count(&arrow.params) as u32,
                                ops,
                                flows: Tracer::new(program, &scan.names, &scan.tables).arrow(arrow),
                            });
                        }
                        value => {
                            let kind = value.as_ref().map_or("none", |item| initial_kind(item));
                            if let Some(item) = value.as_ref().filter(|_| !matches!(kind, "int" | "num" | "bool" | "str" | "null" | "none")) {
                                let (setup, flows) = if property.r#static {
                                    (&mut static_setup, &mut static_flows)
                                } else {
                                    (&mut instance_setup, &mut instance_flows)
                                };
                                walk(scan, Node::from_expression(item), setup, false, 0);
                                setup.push(format!("k:{name}"));
                                flows.extend(Tracer::new(program, &scan.names, &scan.tables).field(&name, item));
                            }
                            fields.push(FieldNode { name, is_static: property.r#static, kind: kind.to_owned() });
                        }
                    }
                }
                ClassElement::StaticBlock(_) => {
                    let mut ops = Vec::new();
                    walk(scan, Node::Element(element), &mut ops, true, 0);
                    let label = class.label.as_deref().unwrap_or_default();
                    ops.retain(|op| op.strip_prefix("s:") != Some(label) && op != "k:name" && op != "k:defineProperty");
                    if !ops.is_empty() {
                        let mut flows = Vec::new();
                        if let ClassElement::StaticBlock(block) = element {
                            for statement in &block.body {
                                flows.extend(Tracer::new(program, &scan.names, &scan.tables).statement(statement));
                            }
                        }
                        methods.push(MethodNode {
                            name: "<cinit>".to_owned(),
                            kind: "cinit".to_owned(),
                            is_static: true,
                            params: 0,
                            ops,
                            flows,
                        });
                    }
                }
                ClassElement::AccessorProperty(_) | ClassElement::TSIndexSignature(_) => {}
            }
        }
        for (setup, mut flows, kind) in [(instance_setup, instance_flows, "init"), (static_setup, static_flows, "cinit")] {
            if setup.is_empty() {
                continue;
            }
            match methods.iter_mut().find(|method| method.kind == kind) {
                Some(method) => {
                    let mut ops = setup;
                    ops.append(&mut method.ops);
                    method.ops = ops;
                    flows.append(&mut method.flows);
                    method.flows = flows;
                }
                None => methods.push(MethodNode {
                    name: if kind == "init" { "<init>" } else { "<cinit>" }.to_owned(),
                    kind: kind.to_owned(),
                    is_static: kind == "cinit",
                    params: 0,
                    ops: setup,
                    flows,
                }),
            }
        }
        let name = scan.names[slot].clone();
        nodes.push(ClassNode { name, super_class, interfaces: Vec::new(), fields, methods });
    }
    nodes
}

fn key(element: &ClassElement<'_>) -> String {
    element_key(element).map_or_else(|| "?".to_owned(), |name| name.into_owned())
}

fn initial_kind(value: &Expression<'_>) -> &'static str {
    match value {
        Expression::NumericLiteral(literal) => {
            if literal.value.fract() == 0.0 { "int" } else { "num" }
        }
        Expression::UnaryExpression(unary) => match &unary.argument {
            Expression::NumericLiteral(literal) if literal.value <= 1.0 && unary.operator.as_str() == "!" => "bool",
            Expression::NumericLiteral(_) => "int",
            _ => "other",
        },
        Expression::BooleanLiteral(_) => "bool",
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => "str",
        Expression::NullLiteral(_) => "null",
        Expression::Identifier(identifier) if identifier.name == "NaN" => "num",
        Expression::Identifier(identifier) if identifier.name == "undefined" => "none",
        Expression::ArrayExpression(_) => "array",
        Expression::NewExpression(_) => "new",
        Expression::ObjectExpression(_) => "object",
        _ => "other",
    }
}

struct Scan<'p, 'a> {
    program: &'p Program<'a>,
    constants: HashMap<(u32, String), String>,
    names: Vec<String>,
    tables: Tables,
}

fn constants(program: &Program<'_>) -> HashMap<(u32, String), String> {
    let mut found = HashMap::new();
    for (slot, class) in program.classes.iter().enumerate() {
        for element in &class.node.body.body {
            let ClassElement::PropertyDefinition(property) = element else {
                continue;
            };
            if !property.r#static {
                continue;
            }
            let literal = match &property.value {
                Some(Expression::StringLiteral(text)) => format!("s:{}", text.value),
                Some(Expression::NumericLiteral(number)) => {
                    format!("d:{}", number_text(number.value))
                }
                Some(Expression::UnaryExpression(unary)) if unary.operator.as_str() == "-" => match &unary.argument {
                    Expression::NumericLiteral(number) => {
                        format!("d:{}", number_text(-number.value))
                    }
                    _ => continue,
                },
                _ => continue,
            };
            found.insert((slot as u32, key(element)), literal);
        }
    }
    found
}

fn walk<'a>(scan: &Scan<'_, 'a>, node: Node<'a>, ops: &mut Vec<String>, root: bool, depth: usize) {
    let program = scan.program;
    if depth > MAXIMUM_DEPTH || (!root && matches!(node, Node::Class(_))) {
        return;
    }
    if let Some(literal) = node.string_literal() {
        ops.push(format!("s:{}", literal.value));
        return;
    }
    match node {
        Node::Expression(Expression::NumericLiteral(literal)) => {
            ops.push(format!("d:{}", number_text(literal.value)));
            return;
        }
        Node::Expression(Expression::BooleanLiteral(literal)) => {
            ops.push(if literal.value { "b:1" } else { "b:0" }.to_owned());
            return;
        }
        Node::Expression(Expression::UnaryExpression(unary))
            if unary.operator.as_str() == "!"
                && matches!(&unary.argument, Expression::NumericLiteral(literal) if literal.value == 0.0 || literal.value == 1.0) =>
        {
            let truthy = matches!(&unary.argument, Expression::NumericLiteral(literal) if literal.value == 0.0);
            ops.push(if truthy { "b:1" } else { "b:0" }.to_owned());
            return;
        }
        Node::Expression(Expression::AssignmentExpression(assignment)) => {
            walk(scan, Node::from_expression(&assignment.right), ops, false, depth + 1);
            walk(scan, Node::from_target(&assignment.left), ops, false, depth + 1);
            return;
        }
        Node::Expression(expression @ Expression::Identifier(reference)) => {
            if let Some(index) = program.class_of(expression) {
                ops.push(format!("c:{}", scan.names[index as usize]));
            } else if program.binding_of(reference).is_none() {
                ops.push(format!("k:{}", reference.name));
            }
            return;
        }
        Node::Reference(reference) => {
            if program.binding_of(reference).is_none() {
                ops.push(format!("k:{}", reference.name));
            }
            return;
        }
        Node::Call(call) => {
            if let Some(member) = call.callee.as_member_expression().and_then(|member| match member {
                oxc_ast::ast::MemberExpression::StaticMemberExpression(value) => Some(value),
                _ => None,
            }) {
                walk(scan, Node::from_expression(&member.object), ops, false, depth + 1);
                let mut children = Vec::new();
                Node::Call(call).children(&mut children);
                for child in children.into_iter().skip(1) {
                    walk(scan, child, ops, false, depth + 1);
                }
                ops.push(format!("k:{}", member.property.name));
                return;
            }
        }
        Node::New(construct) => {
            let mut children = Vec::new();
            Node::New(construct).children(&mut children);
            for child in children.into_iter().skip(1) {
                walk(scan, child, ops, false, depth + 1);
            }
            match program.class_of(&construct.callee) {
                Some(index) => ops.push(format!("n:{}", scan.names[index as usize])),
                None => match &construct.callee {
                    Expression::Identifier(reference) if program.binding_of(reference).is_none() => {
                        ops.push(format!("n:{}", reference.name));
                    }
                    other => walk(scan, Node::from_expression(other), ops, false, depth + 1),
                },
            }
            return;
        }
        _ => {}
    }
    if let Some(member) = node.static_member() {
        if let Some(index) = program.class_of(&member.object)
            && let Some(literal) = scan.constants.get(&(index, member.property.name.to_string()))
        {
            ops.push(literal.clone());
            return;
        }
        walk(scan, Node::from_expression(&member.object), ops, false, depth + 1);
        ops.push(format!("k:{}", member.property.name));
        return;
    }
    let mut children = Vec::new();
    node.children(&mut children);
    for child in children {
        walk(scan, child, ops, false, depth + 1);
    }
}

fn names(program: &Program<'_>) -> Vec<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for info in &program.classes {
        if let Some(label) = &info.label {
            *counts.entry(label.as_str()).or_default() += 1;
        }
    }
    let mut seen: HashMap<&str, usize> = HashMap::new();
    program
        .classes
        .iter()
        .enumerate()
        .map(|(index, info)| match &info.label {
            Some(label) if counts[label.as_str()] > 1 => {
                let ordinal = seen.entry(label.as_str()).or_default();
                *ordinal += 1;
                format!("{label}@{ordinal}")
            }
            Some(label) => label.clone(),
            None => format!("{}#{index}", info.display),
        })
        .collect()
}
