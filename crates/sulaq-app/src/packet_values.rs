use slint::StyledText;

const DIM: &str = "#858585";
const BREAK: char = '\u{200b}';
const MAX_STRING: usize = 1200;
const MAX_VALUES: usize = 400;

#[derive(Debug, PartialEq)]
enum Value {
    Text(String),
    Plain(String),
    Typed(&'static str, String),
}

pub(crate) fn expression_body(expression: &str) -> &str {
    if !expression.starts_with('{') {
        return expression;
    }
    expression.find('}').map_or("", |end| &expression[end + 1..])
}

pub(crate) fn values_text(expression: &str, preview: &str) -> StyledText {
    StyledText::from_markdown(&values_markup(expression, preview))
        .unwrap_or_else(|_| StyledText::from_plain_text(&values_plain(expression, preview)))
}

pub(crate) fn values_markup(expression: &str, preview: &str) -> String {
    let Some(values) = parse(expression) else {
        let mut out = String::new();
        escape_into(&mut out, preview);
        return out;
    };
    let mut out = String::new();
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push_str("  ");
        }
        if index == MAX_VALUES {
            dim_into(&mut out, &format!("+{} …", values.len() - MAX_VALUES));
            break;
        }
        match value {
            Value::Plain(text) => escape_into(&mut out, text),
            Value::Typed(kind, text) => {
                dim_into(&mut out, kind);
                out.push(' ');
                escape_into(&mut out, text);
            }
            Value::Text(text) => {
                dim_into(&mut out, "\"");
                let shown: String = text.chars().take(MAX_STRING).collect();
                escape_into(&mut out, &shown);
                let hidden = text.chars().count().saturating_sub(MAX_STRING);
                if hidden > 0 {
                    dim_into(&mut out, &format!(" … +{hidden}"));
                }
                dim_into(&mut out, "\"");
            }
        }
    }
    out
}

fn values_plain(expression: &str, preview: &str) -> String {
    let Some(values) = parse(expression) else {
        return preview.to_owned();
    };
    values
        .iter()
        .take(MAX_VALUES)
        .map(|value| match value {
            Value::Plain(text) => text.clone(),
            Value::Typed(kind, text) => format!("{kind} {text}"),
            Value::Text(text) => format!("\"{}\"", text.chars().take(MAX_STRING).collect::<String>()),
        })
        .collect::<Vec<_>>()
        .join("  ")
}

fn parse(expression: &str) -> Option<Vec<Value>> {
    if !expression.starts_with('{') {
        return None;
    }
    let header_end = expression.find('}')?;
    let body = &expression[header_end + 1..];
    let mut values = Vec::new();
    let mut position = 0;
    while let Some(open) = body[position..].find('{') {
        let start = position + open + 1;
        let colon = start + body[start..].find(':')?;
        let tag = &body[start..colon];
        let value_start = colon + 1;
        if tag == "s" && body[value_start..].starts_with('"') {
            let (text, next) = read_string(body, value_start + 1)?;
            values.push(Value::Text(text));
            position = next;
            continue;
        }
        let end = value_start + body[value_start..].find('}')?;
        let raw = &body[value_start..end];
        values.push(match tag {
            "i" => Value::Plain(raw.to_owned()),
            "b" if raw.eq_ignore_ascii_case("true") || raw.eq_ignore_ascii_case("false") => Value::Plain(raw.to_ascii_lowercase()),
            "b" => Value::Typed("byte", raw.to_owned()),
            "l" => Value::Typed("long", raw.to_owned()),
            "u" => Value::Typed("short", raw.to_owned()),
            "d" => Value::Typed("double", raw.to_owned()),
            "f" => Value::Typed("float", raw.to_owned()),
            "h" => Value::Typed("header", raw.to_owned()),
            _ => Value::Typed("?", raw.to_owned()),
        });
        position = end + 1;
    }
    Some(values)
}

fn read_string(body: &str, start: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut chars = body[start..].char_indices();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '\\' => match chars.next()?.1 {
                'r' => text.push('\r'),
                other => text.push(other),
            },
            '"' if body[start + offset + 1..].starts_with('}') => return Some((text, start + offset + 2)),
            other => text.push(other),
        }
    }
    None
}

fn dim_into(out: &mut String, text: &str) {
    out.push_str("<font color=\"");
    out.push_str(DIM);
    out.push_str("\">");
    escape_into(out, text);
    out.push_str("</font>");
}

pub(crate) fn breakable(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 2);
    let mut previous = ' ';
    for ch in text.chars() {
        if joins(previous, ch) {
            out.push(BREAK);
        }
        out.push(ch);
        previous = ch;
    }
    out
}

fn joins(previous: char, next: char) -> bool {
    previous.is_ascii_graphic() && next.is_ascii_graphic()
}

fn escape_into(out: &mut String, text: &str) {
    let mut previous = ' ';
    for ch in text.chars() {
        if joins(previous, ch) {
            out.push(BREAK);
        }
        previous = ch;
        match ch {
            '\n' => dim_into(out, "\\n"),
            '\r' => dim_into(out, "\\r"),
            '\t' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}' => out.push(' '),
            other if other.is_ascii_punctuation() => {
                out.push('\\');
                out.push(other);
            }
            other if other.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
}
