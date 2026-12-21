use serde::{Deserialize, Serialize};
use sulaq_packet::Direction;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    In,
    Out,
}

impl Side {
    pub fn direction(self) -> Direction {
        match self {
            Side::In => Direction::ToClient,
            Side::Out => Direction::ToServer,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Side::In => "in",
            Side::Out => "out",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    #[serde(rename = "dir")]
    pub side: Side,
    pub id: u16,
    pub ordinal: i32,
    pub class: String,
    pub parser: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub name_source: Option<String>,
    pub tokens: String,
    pub fields: Vec<String>,
    pub usage: Vec<String>,
    pub members: Vec<String>,
    pub literals: Vec<String>,
    pub arity: i32,
    pub elements: u32,
    pub loops: u32,
    pub unresolved: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Construction {
    #[serde(rename = "dir")]
    pub side: Side,
    #[serde(rename = "cls")]
    pub class: String,
    pub argc: u32,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodContext {
    pub owner: String,
    #[serde(rename = "super")]
    pub super_class: String,
    pub method: String,
    #[serde(rename = "static")]
    pub is_static: bool,
    pub params: u32,
    pub seq: Vec<Construction>,
    pub literals: Vec<String>,
    pub props: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Air,
    Html5,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub platform: Platform,
    pub build: Option<String>,
    pub protocol: Option<String>,
    pub source_sha256: String,
    pub messages: Vec<Message>,
    pub contexts: Vec<MethodContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<ClassNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClassNode {
    pub name: String,
    #[serde(rename = "super")]
    pub super_class: String,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub fields: Vec<FieldNode>,
    #[serde(default)]
    pub methods: Vec<MethodNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldNode {
    pub name: String,
    #[serde(rename = "static")]
    pub is_static: bool,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodNode {
    pub name: String,
    pub kind: String,
    #[serde(rename = "static")]
    pub is_static: bool,
    pub params: u32,
    pub ops: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<String>,
}

pub fn number_text(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

impl Profile {
    pub fn count(&self, side: Side) -> usize {
        self.messages.iter().filter(|message| message.side == side).count()
    }
}
