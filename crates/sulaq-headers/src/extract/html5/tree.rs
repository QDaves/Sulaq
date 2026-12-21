use oxc_ast::ast::{
    Argument, ArrayExpressionElement, ArrowFunctionExpression, AssignmentTarget, AssignmentTargetMaybeDefault,
    AssignmentTargetProperty, BindingPattern, BlockStatement, CallExpression, CatchClause, Class, ClassElement,
    Declaration, ExportDefaultDeclarationKind, Expression, ForStatementInit, ForStatementLeft, FormalParameters,
    Function, FunctionBody, IdentifierReference, ImportDeclarationSpecifier, MemberExpression, ModuleDeclaration,
    ModuleExportName, NewExpression, ObjectProperty, ObjectPropertyKind, PropertyKey, SimpleAssignmentTarget,
    StaticMemberExpression, Statement, StringLiteral, SwitchCase, VariableDeclaration, VariableDeclarator,
};

#[derive(Clone, Copy)]
pub enum Node<'a> {
    Statement(&'a Statement<'a>),
    Expression(&'a Expression<'a>),
    Member(&'a MemberExpression<'a>),
    Call(&'a CallExpression<'a>),
    New(&'a NewExpression<'a>),
    Function(&'a Function<'a>),
    Arrow(&'a ArrowFunctionExpression<'a>),
    Class(&'a Class<'a>),
    Element(&'a ClassElement<'a>),
    Body(&'a FunctionBody<'a>),
    Block(&'a BlockStatement<'a>),
    Pattern(&'a BindingPattern<'a>),
    Declaration(&'a VariableDeclaration<'a>),
    Declarator(&'a VariableDeclarator<'a>),
    Case(&'a SwitchCase<'a>),
    Catch(&'a CatchClause<'a>),
    Property(&'a ObjectProperty<'a>),
    Target(&'a AssignmentTarget<'a>),
    Opaque,
    MaybeDefault(&'a AssignmentTargetMaybeDefault<'a>),
    Reference(&'a IdentifierReference<'a>),
    Text(&'a StringLiteral<'a>),
}

pub fn address<T>(value: &T) -> usize {
    std::ptr::from_ref(value) as usize
}

impl<'a> Node<'a> {
    pub fn from_expression(expression: &'a Expression<'a>) -> Self {
        match expression {
            Expression::CallExpression(call) => Node::Call(call),
            Expression::NewExpression(construct) => Node::New(construct),
            Expression::ArrowFunctionExpression(arrow) => Node::Arrow(arrow),
            Expression::FunctionExpression(function) => Node::Function(function),
            Expression::ClassExpression(class) => Node::Class(class),
            other => match other.as_member_expression() {
                Some(member) => Node::Member(member),
                None => Node::Expression(other),
            },
        }
    }

    pub fn from_statement(statement: &'a Statement<'a>) -> Self {
        match statement {
            Statement::FunctionDeclaration(function) => Node::Function(function),
            Statement::ClassDeclaration(class) => Node::Class(class),
            Statement::VariableDeclaration(declaration) => Node::Declaration(declaration),
            Statement::BlockStatement(block) => Node::Block(block),
            other => Node::Statement(other),
        }
    }

    pub fn from_target(target: &'a AssignmentTarget<'a>) -> Self {
        if let Some(simple) = target.as_simple_assignment_target() {
            return Node::from_simple(simple);
        }
        Node::Target(target)
    }

    pub fn from_simple(simple: &'a SimpleAssignmentTarget<'a>) -> Self {
        match simple {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(reference) => Node::Reference(reference),
            other => match other.as_member_expression() {
                Some(member) => Node::Member(member),
                None => Node::Opaque,
            },
        }
    }

    pub fn string_literal(self) -> Option<&'a StringLiteral<'a>> {
        match self {
            Node::Expression(Expression::StringLiteral(literal)) => Some(literal),
            Node::Text(literal) => Some(literal),
            _ => None,
        }
    }

    pub fn static_member(self) -> Option<&'a StaticMemberExpression<'a>> {
        match self {
            Node::Member(MemberExpression::StaticMemberExpression(member)) => Some(member),
            _ => None,
        }
    }

    pub fn children(self, out: &mut Vec<Node<'a>>) {
        match self {
            Node::Statement(statement) => statement_children(statement, out),
            Node::Expression(expression) => expression_children(expression, out),
            Node::Member(member) => match member {
                MemberExpression::StaticMemberExpression(value) => out.push(Node::from_expression(&value.object)),
                MemberExpression::ComputedMemberExpression(value) => {
                    out.push(Node::from_expression(&value.object));
                    out.push(Node::from_expression(&value.expression));
                }
                MemberExpression::PrivateFieldExpression(value) => out.push(Node::from_expression(&value.object)),
            },
            Node::Call(call) => {
                out.push(Node::from_expression(&call.callee));
                arguments(&call.arguments, out);
            }
            Node::New(construct) => {
                out.push(Node::from_expression(&construct.callee));
                arguments(&construct.arguments, out);
            }
            Node::Function(function) => {
                parameters(&function.params, out);
                if let Some(body) = &function.body {
                    out.push(Node::Body(body));
                }
            }
            Node::Arrow(arrow) => {
                parameters(&arrow.params, out);
                out.push(arrow_body(arrow));
            }
            Node::Class(class) => {
                if let Some(super_class) = &class.super_class {
                    out.push(Node::from_expression(super_class));
                }
                out.extend(class.body.body.iter().map(Node::Element));
            }
            Node::Element(element) => match element {
                ClassElement::StaticBlock(block) => out.extend(block.body.iter().map(Node::from_statement)),
                ClassElement::MethodDefinition(method) => {
                    key(&method.key, out);
                    out.push(Node::Function(&method.value));
                }
                ClassElement::PropertyDefinition(property) => {
                    key(&property.key, out);
                    if let Some(value) = &property.value {
                        out.push(Node::from_expression(value));
                    }
                }
                ClassElement::AccessorProperty(property) => {
                    key(&property.key, out);
                    if let Some(value) = &property.value {
                        out.push(Node::from_expression(value));
                    }
                }
                ClassElement::TSIndexSignature(_) => {}
            },
            Node::Body(body) => {
                out.extend(body.directives.iter().map(|directive| Node::Text(&directive.expression)));
                out.extend(body.statements.iter().map(Node::from_statement));
            }
            Node::Block(block) => out.extend(block.body.iter().map(Node::from_statement)),
            Node::Pattern(pattern) => pattern_children(pattern, out),
            Node::Declaration(declaration) => out.extend(declaration.declarations.iter().map(Node::Declarator)),
            Node::Declarator(declarator) => {
                out.push(Node::Pattern(&declarator.id));
                if let Some(init) = &declarator.init {
                    out.push(Node::from_expression(init));
                }
            }
            Node::Case(case) => {
                if let Some(test) = &case.test {
                    out.push(Node::from_expression(test));
                }
                out.extend(case.consequent.iter().map(Node::from_statement));
            }
            Node::Catch(catch) => {
                if let Some(param) = &catch.param {
                    out.push(Node::Pattern(&param.pattern));
                }
                out.push(Node::Block(&catch.body));
            }
            Node::Property(property) => {
                if property.computed || !matches!(property.key, PropertyKey::StaticIdentifier(_) | PropertyKey::PrivateIdentifier(_)) {
                    key(&property.key, out);
                }
                out.push(Node::from_expression(&property.value));
            }
            Node::Target(target) => target_children(target, out),
            Node::Opaque | Node::Reference(_) | Node::Text(_) => {}
            Node::MaybeDefault(value) => match value {
                AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(with_default) => {
                    out.push(Node::from_target(&with_default.binding));
                    out.push(Node::from_expression(&with_default.init));
                }
                other => {
                    if let Some(target) = other.as_assignment_target() {
                        out.push(Node::from_target(target));
                    }
                }
            },
        }
    }
}

pub fn arrow_body<'a>(arrow: &'a ArrowFunctionExpression<'a>) -> Node<'a> {
    if arrow.expression
        && let Some(Statement::ExpressionStatement(statement)) = arrow.body.statements.first()
    {
        return Node::from_expression(&statement.expression);
    }
    Node::Body(&arrow.body)
}

fn key<'a>(key: &'a PropertyKey<'a>, out: &mut Vec<Node<'a>>) {
    if let Some(expression) = key.as_expression() {
        out.push(Node::from_expression(expression));
    }
}

fn arguments<'a>(list: &'a [Argument<'a>], out: &mut Vec<Node<'a>>) {
    for argument in list {
        match argument {
            Argument::SpreadElement(spread) => out.push(Node::from_expression(&spread.argument)),
            other => {
                if let Some(expression) = other.as_expression() {
                    out.push(Node::from_expression(expression));
                }
            }
        }
    }
}

fn parameters<'a>(params: &'a FormalParameters<'a>, out: &mut Vec<Node<'a>>) {
    for item in &params.items {
        out.push(Node::Pattern(&item.pattern));
        if let Some(init) = &item.initializer {
            out.push(Node::from_expression(init));
        }
    }
    if let Some(rest) = &params.rest {
        out.push(Node::Pattern(&rest.rest.argument));
    }
}

fn pattern_children<'a>(pattern: &'a BindingPattern<'a>, out: &mut Vec<Node<'a>>) {
    match pattern {
        BindingPattern::BindingIdentifier(_) => {}
        BindingPattern::ObjectPattern(object) => {
            for property in &object.properties {
                if property.computed {
                    key(&property.key, out);
                }
                out.push(Node::Pattern(&property.value));
            }
            if let Some(rest) = &object.rest {
                out.push(Node::Pattern(&rest.argument));
            }
        }
        BindingPattern::ArrayPattern(array) => {
            out.extend(array.elements.iter().flatten().map(Node::Pattern));
            if let Some(rest) = &array.rest {
                out.push(Node::Pattern(&rest.argument));
            }
        }
        BindingPattern::AssignmentPattern(assignment) => {
            out.push(Node::Pattern(&assignment.left));
            out.push(Node::from_expression(&assignment.right));
        }
    }
}

fn target_children<'a>(target: &'a AssignmentTarget<'a>, out: &mut Vec<Node<'a>>) {
    match target {
        AssignmentTarget::ArrayAssignmentTarget(array) => {
            out.extend(array.elements.iter().flatten().map(Node::MaybeDefault));
            if let Some(rest) = &array.rest {
                out.push(Node::from_target(&rest.target));
            }
        }
        AssignmentTarget::ObjectAssignmentTarget(object) => {
            for property in &object.properties {
                match property {
                    AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(value) => {
                        out.push(Node::Reference(&value.binding));
                        if let Some(init) = &value.init {
                            out.push(Node::from_expression(init));
                        }
                    }
                    AssignmentTargetProperty::AssignmentTargetPropertyProperty(value) => {
                        if value.computed {
                            key(&value.name, out);
                        }
                        out.push(Node::MaybeDefault(&value.binding));
                    }
                }
            }
            if let Some(rest) = &object.rest {
                out.push(Node::from_target(&rest.target));
            }
        }
        _ => {}
    }
}

fn expression_children<'a>(expression: &'a Expression<'a>, out: &mut Vec<Node<'a>>) {
    match expression {
        Expression::TemplateLiteral(template) => out.extend(template.expressions.iter().map(Node::from_expression)),
        Expression::ArrayExpression(array) => {
            for element in &array.elements {
                match element {
                    ArrayExpressionElement::SpreadElement(spread) => out.push(Node::from_expression(&spread.argument)),
                    ArrayExpressionElement::Elision(_) => {}
                    other => {
                        if let Some(value) = other.as_expression() {
                            out.push(Node::from_expression(value));
                        }
                    }
                }
            }
        }
        Expression::AssignmentExpression(assignment) => {
            out.push(Node::from_target(&assignment.left));
            out.push(Node::from_expression(&assignment.right));
        }
        Expression::AwaitExpression(value) => out.push(Node::from_expression(&value.argument)),
        Expression::UnaryExpression(value) => out.push(Node::from_expression(&value.argument)),
        Expression::BinaryExpression(value) => {
            out.push(Node::from_expression(&value.left));
            out.push(Node::from_expression(&value.right));
        }
        Expression::LogicalExpression(value) => {
            out.push(Node::from_expression(&value.left));
            out.push(Node::from_expression(&value.right));
        }
        Expression::ConditionalExpression(value) => {
            out.push(Node::from_expression(&value.test));
            out.push(Node::from_expression(&value.consequent));
            out.push(Node::from_expression(&value.alternate));
        }
        Expression::ChainExpression(chain) => match &chain.expression {
            oxc_ast::ast::ChainElement::CallExpression(call) => out.push(Node::Call(call)),
            other => {
                if let Some(member) = other.as_member_expression() {
                    out.push(Node::Member(member));
                }
            }
        },
        Expression::ImportExpression(value) => {
            out.push(Node::from_expression(&value.source));
            if let Some(options) = &value.options {
                out.push(Node::from_expression(options));
            }
        }
        Expression::ObjectExpression(object) => {
            for property in &object.properties {
                match property {
                    ObjectPropertyKind::ObjectProperty(value) => out.push(Node::Property(value)),
                    ObjectPropertyKind::SpreadProperty(spread) => out.push(Node::from_expression(&spread.argument)),
                }
            }
        }
        Expression::ParenthesizedExpression(value) => out.push(Node::from_expression(&value.expression)),
        Expression::SequenceExpression(value) => out.extend(value.expressions.iter().map(Node::from_expression)),
        Expression::TaggedTemplateExpression(value) => {
            out.push(Node::from_expression(&value.tag));
            out.extend(value.quasi.expressions.iter().map(Node::from_expression));
        }
        Expression::UpdateExpression(value) => out.push(Node::from_simple(&value.argument)),
        Expression::YieldExpression(value) => {
            if let Some(argument) = &value.argument {
                out.push(Node::from_expression(argument));
            }
        }
        Expression::PrivateInExpression(value) => out.push(Node::from_expression(&value.right)),
        Expression::CallExpression(call) => out.push(Node::Call(call)),
        Expression::NewExpression(construct) => out.push(Node::New(construct)),
        _ => {}
    }
}

fn for_init<'a>(init: &'a ForStatementInit<'a>) -> Option<Node<'a>> {
    match init {
        ForStatementInit::VariableDeclaration(declaration) => Some(Node::Declaration(declaration)),
        other => other.as_expression().map(Node::from_expression),
    }
}

pub fn for_left<'a>(left: &'a ForStatementLeft<'a>) -> Option<Node<'a>> {
    match left {
        ForStatementLeft::VariableDeclaration(declaration) => Some(Node::Declaration(declaration)),
        other => other.as_assignment_target().map(Node::from_target),
    }
}

pub fn for_init_node<'a>(init: &'a Option<ForStatementInit<'a>>) -> Option<Node<'a>> {
    init.as_ref().and_then(for_init)
}

fn declaration_node<'a>(declaration: &'a Declaration<'a>) -> Option<Node<'a>> {
    match declaration {
        Declaration::VariableDeclaration(value) => Some(Node::Declaration(value)),
        Declaration::FunctionDeclaration(value) => Some(Node::Function(value)),
        Declaration::ClassDeclaration(value) => Some(Node::Class(value)),
        _ => None,
    }
}

fn statement_children<'a>(statement: &'a Statement<'a>, out: &mut Vec<Node<'a>>) {
    match statement {
        Statement::BlockStatement(block) => out.extend(block.body.iter().map(Node::from_statement)),
        Statement::DoWhileStatement(value) => {
            out.push(Node::from_statement(&value.body));
            out.push(Node::from_expression(&value.test));
        }
        Statement::ExpressionStatement(value) => out.push(Node::from_expression(&value.expression)),
        Statement::ForInStatement(value) => {
            out.extend(for_left(&value.left));
            out.push(Node::from_expression(&value.right));
            out.push(Node::from_statement(&value.body));
        }
        Statement::ForOfStatement(value) => {
            out.extend(for_left(&value.left));
            out.push(Node::from_expression(&value.right));
            out.push(Node::from_statement(&value.body));
        }
        Statement::ForStatement(value) => {
            out.extend(for_init_node(&value.init));
            if let Some(test) = &value.test {
                out.push(Node::from_expression(test));
            }
            if let Some(update) = &value.update {
                out.push(Node::from_expression(update));
            }
            out.push(Node::from_statement(&value.body));
        }
        Statement::IfStatement(value) => {
            out.push(Node::from_expression(&value.test));
            out.push(Node::from_statement(&value.consequent));
            if let Some(alternate) = &value.alternate {
                out.push(Node::from_statement(alternate));
            }
        }
        Statement::LabeledStatement(value) => out.push(Node::from_statement(&value.body)),
        Statement::ReturnStatement(value) => {
            if let Some(argument) = &value.argument {
                out.push(Node::from_expression(argument));
            }
        }
        Statement::SwitchStatement(value) => {
            out.push(Node::from_expression(&value.discriminant));
            out.extend(value.cases.iter().map(Node::Case));
        }
        Statement::ThrowStatement(value) => out.push(Node::from_expression(&value.argument)),
        Statement::TryStatement(value) => {
            out.push(Node::Block(&value.block));
            if let Some(handler) = &value.handler {
                out.push(Node::Catch(handler));
            }
            if let Some(finalizer) = &value.finalizer {
                out.push(Node::Block(finalizer));
            }
        }
        Statement::WhileStatement(value) => {
            out.push(Node::from_expression(&value.test));
            out.push(Node::from_statement(&value.body));
        }
        Statement::WithStatement(value) => {
            out.push(Node::from_expression(&value.object));
            out.push(Node::from_statement(&value.body));
        }
        Statement::FunctionDeclaration(value) => out.push(Node::Function(value)),
        Statement::ClassDeclaration(value) => out.push(Node::Class(value)),
        Statement::VariableDeclaration(value) => out.push(Node::Declaration(value)),
        other => {
            if let Some(module) = other.as_module_declaration() {
                module_children(module, out);
            }
        }
    }
}

fn module_children<'a>(module: &'a ModuleDeclaration<'a>, out: &mut Vec<Node<'a>>) {
    match module {
        ModuleDeclaration::ImportDeclaration(value) => out.push(Node::Text(&value.source)),
        ModuleDeclaration::ExportAllDeclaration(value) => out.push(Node::Text(&value.source)),
        ModuleDeclaration::ExportDefaultDeclaration(value) => match &value.declaration {
            ExportDefaultDeclarationKind::FunctionDeclaration(function) => out.push(Node::Function(function)),
            ExportDefaultDeclarationKind::ClassDeclaration(class) => out.push(Node::Class(class)),
            other => {
                if let Some(expression) = other.as_expression() {
                    out.push(Node::from_expression(expression));
                }
            }
        },
        ModuleDeclaration::ExportNamedDeclaration(value) => {
            if let Some(declaration) = &value.declaration {
                out.extend(declaration_node(declaration));
            }
            for specifier in &value.specifiers {
                if let ModuleExportName::IdentifierReference(reference) = &specifier.local {
                    out.push(Node::Reference(reference));
                }
            }
            if let Some(source) = &value.source {
                out.push(Node::Text(source));
            }
        }
        _ => {}
    }
}

pub fn import_locals<'a>(module: &'a ModuleDeclaration<'a>) -> Vec<&'a str> {
    let ModuleDeclaration::ImportDeclaration(value) = module else {
        return Vec::new();
    };
    value
        .specifiers
        .iter()
        .flatten()
        .map(|specifier| match specifier {
            ImportDeclarationSpecifier::ImportSpecifier(item) => item.local.name.as_str(),
            ImportDeclarationSpecifier::ImportDefaultSpecifier(item) => item.local.name.as_str(),
            ImportDeclarationSpecifier::ImportNamespaceSpecifier(item) => item.local.name.as_str(),
        })
        .collect()
}

pub fn pattern_names<'a>(pattern: &'a BindingPattern<'a>, out: &mut Vec<&'a str>) {
    let mut stack = vec![pattern];
    while let Some(current) = stack.pop() {
        match current {
            BindingPattern::BindingIdentifier(id) => out.push(id.name.as_str()),
            BindingPattern::ObjectPattern(object) => {
                stack.extend(object.properties.iter().map(|property| &property.value));
                if let Some(rest) = &object.rest {
                    stack.push(&rest.argument);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                stack.extend(array.elements.iter().flatten());
                if let Some(rest) = &array.rest {
                    stack.push(&rest.argument);
                }
            }
            BindingPattern::AssignmentPattern(assignment) => stack.push(&assignment.left),
        }
    }
}

pub fn target_references<'a>(target: &'a AssignmentTarget<'a>, out: &mut Vec<&'a IdentifierReference<'a>>) {
    let mut stack = vec![Node::from_target(target)];
    let mut children = Vec::new();
    while let Some(node) = stack.pop() {
        match node {
            Node::Reference(reference) => out.push(reference),
            Node::Target(_) | Node::MaybeDefault(_) => {
                children.clear();
                node.children(&mut children);
                stack.extend(children.iter().copied().filter(|child| {
                    matches!(child, Node::Reference(_) | Node::Target(_) | Node::MaybeDefault(_))
                }));
            }
            _ => {}
        }
    }
}

pub fn key_name<'a>(key: &'a PropertyKey<'a>, computed: bool) -> Option<std::borrow::Cow<'a, str>> {
    if computed {
        return None;
    }
    match key {
        PropertyKey::StaticIdentifier(id) => Some(std::borrow::Cow::Borrowed(id.name.as_str())),
        PropertyKey::StringLiteral(literal) => Some(std::borrow::Cow::Borrowed(literal.value.as_str())),
        PropertyKey::PrivateIdentifier(id) => Some(std::borrow::Cow::Owned(format!("#{}", id.name))),
        _ => None,
    }
}

pub fn element_key<'a>(element: &'a ClassElement<'a>) -> Option<std::borrow::Cow<'a, str>> {
    match element {
        ClassElement::MethodDefinition(method) => key_name(&method.key, method.computed),
        ClassElement::PropertyDefinition(property) => key_name(&property.key, property.computed),
        ClassElement::AccessorProperty(property) => key_name(&property.key, property.computed),
        _ => None,
    }
}

pub fn element_static(element: &ClassElement<'_>) -> bool {
    match element {
        ClassElement::MethodDefinition(method) => method.r#static,
        ClassElement::PropertyDefinition(property) => property.r#static,
        ClassElement::AccessorProperty(property) => property.r#static,
        ClassElement::StaticBlock(_) => true,
        ClassElement::TSIndexSignature(_) => false,
    }
}

pub fn parameter_count(params: &FormalParameters<'_>) -> usize {
    params.items.len() + usize::from(params.rest.is_some())
}

pub fn parameter_name<'a>(params: &'a FormalParameters<'a>, index: usize, allow_default: bool) -> Option<&'a str> {
    if let Some(item) = params.items.get(index) {
        if item.initializer.is_some() && !allow_default {
            return None;
        }
        return match &item.pattern {
            BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
            _ => None,
        };
    }
    None
}

pub fn flatten<'a>(expression: &'a Expression<'a>, out: &mut Vec<&'a Expression<'a>>) {
    let mut stack = vec![expression];
    while let Some(current) = stack.pop() {
        match current {
            Expression::ParenthesizedExpression(value) => stack.push(&value.expression),
            Expression::SequenceExpression(value) => stack.extend(value.expressions.iter().rev()),
            other => out.push(other),
        }
    }
}

pub fn top_level_expressions<'a>(body: &'a FunctionBody<'a>) -> Vec<&'a Expression<'a>> {
    let mut out = Vec::new();
    for statement in &body.statements {
        if let Statement::ExpressionStatement(value) = statement {
            flatten(&value.expression, &mut out);
        }
    }
    out
}
