use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Direction {
    ToClient = 0,
    ToServer = 1,
}

impl Direction {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::ToClient => "TOCLIENT",
            Self::ToServer => "TOSERVER",
        }
    }

    pub fn from_wire_str(raw: &str) -> Self {
        if raw == "TOCLIENT" {
            Self::ToClient
        } else {
            Self::ToServer
        }
    }

    pub fn as_prefix(self) -> &'static str {
        match self {
            Self::ToClient => "in",
            Self::ToServer => "out",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Html5,
}

impl ClientKind {
    pub fn extension_wire_name(self) -> &'static str {
        match self {
            Self::Html5 => "FLASH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderMeta {
    pub id: u16,
    pub direction: Direction,
    pub name: Option<String>,
    pub hash: Option<String>,
    pub structure: Option<String>,
}

impl HeaderMeta {
    pub fn display_identifier(&self) -> Option<&str> {
        self.name.as_deref().or(self.hash.as_deref())
    }
}
