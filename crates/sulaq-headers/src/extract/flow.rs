const PATH_LIMIT: usize = 5;
const TEXT_LIMIT: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value(Vec<String>);

impl Value {
    pub fn root(part: &str) -> Self {
        Self(vec![part.to_owned()])
    }

    pub fn unknown() -> Self {
        Self::root("x:")
    }

    pub fn array(items: &[Value]) -> Self {
        match items.iter().find(|item| item.rooted_in_param()) {
            Some(item) => item.then("k:[]"),
            None => Self::root("a:"),
        }
    }

    pub fn then(&self, part: &str) -> Self {
        if self.0.len() >= PATH_LIMIT || self.0.first().is_some_and(|root| root == "x:") {
            return Self::unknown();
        }
        let mut parts = self.0.clone();
        parts.push(part.to_owned());
        Self(parts)
    }

    pub fn rooted_in_param(&self) -> bool {
        self.0.first().is_some_and(|root| root.starts_with("p:"))
    }

    pub fn is_construct(&self) -> bool {
        self.0.len() == 1 && self.0[0].starts_with("n:")
    }

    pub fn is_literal(&self) -> bool {
        self.0.len() == 1 && ["s:", "d:", "b:", "z:", "a:"].iter().any(|tag| self.0[0].starts_with(tag))
    }

    pub fn is_method_reference(&self) -> bool {
        self.0.len() == 2 && self.0[0] == "t:" && self.0[1].starts_with("k:")
    }

    pub fn is_scope(&self) -> bool {
        self.0.len() == 1 && self.0[0] == "t:"
    }

    pub fn text(&self) -> String {
        self.0.join("/")
    }
}

pub fn literal_part(tag: &str, text: &str) -> String {
    let clean: String = text
        .chars()
        .take(TEXT_LIMIT)
        .map(|letter| if letter.is_whitespace() || letter == '/' { '_' } else { letter })
        .collect();
    format!("{tag}:{clean}")
}

pub fn fact(head: &str, arguments: &[Value]) -> String {
    let mut text = head.to_owned();
    for argument in arguments {
        text.push(' ');
        text.push_str(&argument.text());
    }
    text
}
