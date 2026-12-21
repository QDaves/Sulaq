use std::collections::{BTreeSet, HashMap};

use oxc_ast::ast::{Argument, ClassElement, Expression, MethodDefinitionKind};

use super::program::Program;
use super::tree::{Node, element_key, parameter_count};
use crate::extract::{Construction, MethodContext, Side};

#[derive(Default)]
struct Record {
    seq: Vec<Construction>,
    literals: Vec<String>,
    props: BTreeSet<String>,
}

pub fn collect(program: &Program<'_>, directions: &HashMap<String, Side>) -> Vec<MethodContext> {
    let mut contexts = Vec::new();
    for class in &program.classes {
        let owner = class.display.clone();
        let super_class = match &class.node.super_class {
            None => String::new(),
            Some(expression) => match program.class_of(expression) {
                Some(index) => program.class(index).display.clone(),
                None => match expression {
                    Expression::Identifier(identifier) => identifier.name.to_string(),
                    _ => String::new(),
                },
            },
        };
        for element in &class.node.body.body {
            let (name, is_static, params, body) = match element {
                ClassElement::MethodDefinition(method) => {
                    let base = if method.kind == MethodDefinitionKind::Constructor {
                        "<init>".to_owned()
                    } else {
                        element_key(element).map_or_else(|| "?".to_owned(), |key| key.into_owned())
                    };
                    let name = match method.kind {
                        MethodDefinitionKind::Get => format!("get {base}"),
                        MethodDefinitionKind::Set => format!("set {base}"),
                        _ => base,
                    };
                    (name, method.r#static, parameter_count(&method.value.params), Some(Node::Function(&method.value)))
                }
                ClassElement::PropertyDefinition(_) | ClassElement::AccessorProperty(_) => {
                    let (value, is_static) = match element {
                        ClassElement::PropertyDefinition(property) => (property.value.as_ref(), property.r#static),
                        ClassElement::AccessorProperty(property) => (property.value.as_ref(), property.r#static),
                        _ => (None, false),
                    };
                    let params = match value {
                        Some(Expression::FunctionExpression(function)) => parameter_count(&function.params),
                        Some(Expression::ArrowFunctionExpression(arrow)) => parameter_count(&arrow.params),
                        _ => 0,
                    };
                    let name = element_key(element).map_or_else(|| "?".to_owned(), |key| key.into_owned());
                    (name, is_static, params, value.map(Node::from_expression))
                }
                ClassElement::StaticBlock(_) => ("<cinit>".to_owned(), true, 0, Some(Node::Element(element))),
                ClassElement::TSIndexSignature(_) => continue,
            };
            let Some(body) = body else {
                continue;
            };
            let mut record = Record::default();
            scan(program, directions, body, &mut record, true);
            if record.seq.is_empty() && record.literals.is_empty() {
                continue;
            }
            let mut literals: Vec<String> = Vec::new();
            for literal in record.literals {
                if !literals.contains(&literal) {
                    literals.push(literal);
                }
            }
            contexts.push(MethodContext {
                owner: owner.clone(),
                super_class: super_class.clone(),
                method: name,
                is_static,
                params: params as u32,
                seq: record.seq,
                literals,
                props: record.props.into_iter().collect(),
            });
        }
    }
    contexts
}

fn scan<'a>(program: &Program<'a>, directions: &HashMap<String, Side>, node: Node<'a>, record: &mut Record, root: bool) {
    if !root && matches!(node, Node::Class(_)) {
        return;
    }
    if let Some(literal) = node.string_literal() {
        record.literals.push(literal.value.to_string());
        return;
    }
    if let Node::New(construct) = node {
        for argument in &construct.arguments {
            if let Some(expression) = argument_node(argument) {
                scan(program, directions, expression, record, false);
            }
        }
        scan(program, directions, Node::from_expression(&construct.callee), record, false);
        let Some(target) = program.class_of(&construct.callee) else {
            return;
        };
        let info = program.class(target);
        if let Some(label) = &info.label
            && let Some(side) = directions.get(label)
        {
            let mut args = Vec::new();
            for argument in &construct.arguments {
                if let Some(expression) = argument_node(argument) {
                    member_names(expression, &mut args, 0);
                }
            }
            record.seq.push(Construction { side: *side, class: label.clone(), argc: construct.arguments.len() as u32, args });
        } else {
            record.props.insert(info.display.clone());
        }
        return;
    }
    if let Some(member) = node.static_member() {
        record.props.insert(member.property.name.to_string());
    }
    let mut children = Vec::new();
    node.children(&mut children);
    for child in children {
        scan(program, directions, child, record, false);
    }
}

fn argument_node<'a>(argument: &'a Argument<'a>) -> Option<Node<'a>> {
    match argument {
        Argument::SpreadElement(spread) => Some(Node::from_expression(&spread.argument)),
        other => other.as_expression().map(Node::from_expression),
    }
}

fn member_names(node: Node<'_>, names: &mut Vec<String>, depth: usize) {
    if depth > 8 {
        return;
    }
    if let Some(member) = node.static_member() {
        member_names(Node::from_expression(&member.object), names, depth + 1);
        names.push(member.property.name.to_string());
        return;
    }
    let mut children = Vec::new();
    node.children(&mut children);
    for child in children {
        member_names(child, names, depth + 1);
    }
}
