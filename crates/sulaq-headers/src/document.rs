use std::collections::HashMap;
use std::fmt::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use sulaq_packet::{ClientKind, Direction};
use thiserror::Error;

use crate::catalog::{Catalog, Entry, Trust};

pub const CATALOG_SCHEMA: &str = "sulaq.catalog/1";
pub const SIGNATURE_CONTEXT: &str = "sulaq.catalog/1\n";
pub const RELEASE_CONFIDENCE: f64 = 0.96;
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_MESSAGES: usize = 8192;
const NAME_SOURCE: &str = "Sulek";
const LOCKED_NAMES: &[&str] = &["ObjectAdd", "ObjectRemove", "ObjectUpdate"];
const PROVEN_SOURCES: &[&str] = &["live", "aligned", "constructor", "class", "parser_ns", "private_ns", "sulek"];
const GEARTH_SPELLING: &[(Side, &str, &str)] = &[
    (Side::In, "EmailStatus", "EmailStatusResult"),
    (Side::In, "MySanctionStatus", "SanctionStatus"),
    (Side::In, "WiredLinkConfigurationInvalidated", "WiredLinkInvalidated"),
    (Side::In, "NftMarketplaceBuyOfferResult", "NftMarketplaceBuyResult"),
    (Side::In, "Room", "RoomEvent"),
    (Side::In, "ModerationCaution", "ModeratorCaution"),
    (Side::Out, "RecolorFurniture", "FurniRecolor"),
    (Side::Out, "Cancel", "CancelEvent"),
    (Side::Out, "Edit", "EditEvent"),
    (Side::Out, "WiredLinkGetConfiguration", "WiredLinkOpen"),
    (Side::Out, "VariableLeaderboardReplaceSubscription", "VariableLeaderboardSubscribe"),
    (Side::Out, "NftMarketplaceBuyOffer", "BuyNftMarketplaceOffer"),
    (Side::Out, "NftMarketplaceGetItemStats", "GetNftMarketplaceItemStats"),
    (Side::Out, "NftMarketplaceMakeOffer", "MakeNftMarketplaceOffer"),
    (Side::Out, "SetFurnitureLabelData", "SetFurnitureLabel"),
    (Side::Out, "SynchronizeSharedAddons", "SynchronizeVariableAddon"),
];
const SHARED_NAME_PERCENT: u8 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "html-win")]
    HtmlWin,
    #[serde(rename = "html-osx")]
    HtmlOsx,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HtmlWin => "html-win",
            Self::HtmlOsx => "html-osx",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::HtmlWin, Self::HtmlOsx].into_iter().find(|kind| kind.as_str() == name)
    }

    pub fn for_client(client: ClientKind) -> Option<Self> {
        match client {
            ClientKind::Html5 => Some(if cfg!(target_os = "macos") { Self::HtmlOsx } else { Self::HtmlWin }),
        }
    }

    pub fn client(self) -> ClientKind {
        ClientKind::Html5
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    In,
    Out,
}

impl Side {
    pub fn direction(self) -> Direction {
        match self {
            Self::In => Direction::ToClient,
            Self::Out => Direction::ToServer,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub direction: Side,
    pub id: u16,
    pub name: String,
    pub hash: Option<String>,
    pub structure: Option<String>,
    #[serde(rename = "class")]
    pub class_name: Option<String>,
    pub parser: Option<String>,
    pub name_source: String,
    pub confidence: f64,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_confidence: Option<f64>,
}

impl Message {
    pub fn tentative(&self) -> Option<(&str, f64)> {
        if self.released_name().is_some() {
            return None;
        }
        let own = (self.name_source != "synthetic" && !self.locked() && self.confidence > 0.0)
            .then_some((self.name.as_str(), self.confidence));
        let paired = self
            .aliases
            .first()
            .filter(|name| !LOCKED_NAMES.contains(&name.as_str()))
            .map(|name| (name.as_str(), self.paired_confidence.unwrap_or(self.confidence)));
        match (own, paired) {
            (Some(own), Some(paired)) => Some(if own.1 > paired.1 { own } else { paired }),
            (own, paired) => own.or(paired),
        }
    }

    pub fn released_name(&self) -> Option<&str> {
        let released = self.name_source != "synthetic" && self.confidence >= RELEASE_CONFIDENCE && !self.locked();
        released.then_some(self.name.as_str())
    }

    fn locked(&self) -> bool {
        LOCKED_NAMES.contains(&self.name.as_str()) && !PROVEN_SOURCES.contains(&self.name_source.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Document {
    pub schema: String,
    pub client_kind: Kind,
    pub revision: String,
    pub versions: Vec<String>,
    pub protocol: Option<String>,
    pub catalog_revision: u32,
    pub generated_at: String,
    pub extractor: Value,
    pub source: Value,
    pub messages: Vec<Message>,
    pub content_sha256: String,
    pub signature: Option<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key: [u8; 32],
}

impl TrustedKey {
    pub fn from_base64(key_id: &str, encoded: &str) -> Option<Self> {
        let raw = STANDARD.decode(encoded.trim()).ok()?;
        Some(Self { key_id: key_id.to_owned(), public_key: raw.try_into().ok()? })
    }
}

#[derive(Debug, Error)]
pub enum DocumentError {
    #[error("document exceeds size limits")]
    TooLarge,
    #[error("unsupported schema {0}")]
    Schema(String),
    #[error("malformed document: {0}")]
    Malformed(String),
    #[error("content hash mismatch")]
    Tampered,
    #[error("signature missing or untrusted")]
    Unsigned,
    #[error("number {0} has no canonical form")]
    Number(String),
}

impl Document {
    pub fn parse(raw: &[u8]) -> Result<Self, DocumentError> {
        if raw.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLarge);
        }
        let document: Self = serde_json::from_slice(raw).map_err(|err| DocumentError::Malformed(err.to_string()))?;
        if document.schema != CATALOG_SCHEMA {
            return Err(DocumentError::Schema(document.schema));
        }
        if document.messages.len() > MAX_MESSAGES {
            return Err(DocumentError::TooLarge);
        }
        Ok(document)
    }

    pub fn computed_sha256(&self) -> Result<String, DocumentError> {
        let mut value = serde_json::to_value(self).map_err(|err| DocumentError::Malformed(err.to_string()))?;
        if let Value::Object(map) = &mut value {
            map.remove("content_sha256");
            map.remove("signature");
        }
        let canonical = canonical(&value)?;
        Ok(hex(&Sha256::digest(canonical.as_bytes())))
    }

    pub fn check_content(&self) -> Result<(), DocumentError> {
        if self.computed_sha256()? == self.content_sha256 {
            Ok(())
        } else {
            Err(DocumentError::Tampered)
        }
    }

    pub fn check_signature(&self, keys: &[TrustedKey]) -> Result<(), DocumentError> {
        self.check_content()?;
        let signature = self.signature.as_ref().ok_or(DocumentError::Unsigned)?;
        if signature.alg != "ed25519" {
            return Err(DocumentError::Unsigned);
        }
        let key = keys.iter().find(|key| key.key_id == signature.key_id).ok_or(DocumentError::Unsigned)?;
        let verifying = VerifyingKey::from_bytes(&key.public_key).map_err(|_| DocumentError::Unsigned)?;
        let raw = STANDARD.decode(&signature.sig).map_err(|_| DocumentError::Unsigned)?;
        let parsed = EdSignature::from_slice(&raw).map_err(|_| DocumentError::Unsigned)?;
        let message = format!("{SIGNATURE_CONTEXT}{}", self.content_sha256);
        verifying.verify(message.as_bytes(), &parsed).map_err(|_| DocumentError::Unsigned)
    }

    pub fn catalog(&self, trust: Trust) -> Catalog {
        let hotel_version = self.versions.first().cloned().unwrap_or_else(|| self.revision.clone());
        let released = extension_names(&self.messages);
        let entries = self
            .messages
            .iter()
            .zip(&released)
            .map(|(message, name)| Entry {
                id: message.id,
                direction: message.direction.direction(),
                structure: name.as_ref().and(message.structure.clone()),
                hash: message.hash.clone(),
                name: name.clone(),
                source: NAME_SOURCE.to_owned(),
            })
            .collect();
        let paired = self
            .messages
            .iter()
            .filter(|message| message.released_name().is_none())
            .flat_map(|message| {
                message.aliases.iter().map(move |name| (message.direction.direction(), message.id, name.clone()))
            })
            .collect();
        let tentative = self
            .messages
            .iter()
            .zip(&released)
            .filter_map(|(message, name)| {
                let direction = message.direction.direction();
                if name.is_none()
                    && let Some(shared) = message.released_name()
                {
                    return Some((direction, message.id, shared.to_owned(), SHARED_NAME_PERCENT));
                }
                let (name, confidence) = message.tentative()?;
                let percent = (confidence.clamp(0.0, 1.0) * 100.0).floor() as u8;
                Some((direction, message.id, name.to_owned(), percent))
            })
            .collect();
        Catalog::new(self.client_kind.client(), hotel_version, trust, entries).with_paired(paired).with_tentative(tentative)
    }
}

fn extension_names(messages: &[Message]) -> Vec<Option<String>> {
    let released: Vec<Option<&str>> = messages.iter().map(Message::released_name).collect();
    let mut uses: HashMap<(Side, &str), usize> = HashMap::new();
    for (message, name) in messages.iter().zip(&released) {
        if let Some(name) = name {
            *uses.entry((message.direction, *name)).or_default() += 1;
        }
    }
    messages
        .iter()
        .zip(&released)
        .map(|(message, name)| {
            let name = (*name)?;
            if uses[&(message.direction, name)] > 1 {
                return None;
            }
            let spelled = GEARTH_SPELLING
                .iter()
                .find(|(side, ours, _)| *side == message.direction && *ours == name)
                .map(|(_, _, theirs)| *theirs)
                .filter(|theirs| !uses.contains_key(&(message.direction, *theirs)));
            Some(spelled.unwrap_or(name).to_owned())
        })
        .collect()
}

pub fn canonical(value: &Value) -> Result<String, DocumentError> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out)
}

fn write_value(out: &mut String, value: &Value) -> Result<(), DocumentError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => write_number(out, number)?,
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, item)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

const SAFE_INTEGER: f64 = 9_007_199_254_740_992.0;

fn write_number(out: &mut String, number: &Number) -> Result<(), DocumentError> {
    if let Some(value) = number.as_u64() {
        let _ = write!(out, "{value}");
        return Ok(());
    }
    if let Some(value) = number.as_i64() {
        let _ = write!(out, "{value}");
        return Ok(());
    }
    let value = number
        .as_f64()
        .filter(|value| value.is_finite())
        .ok_or_else(|| DocumentError::Number(number.to_string()))?;
    if value.fract() == 0.0 && value.abs() < SAFE_INTEGER {
        let _ = write!(out, "{}", value as i64);
    } else {
        let _ = write!(out, "{value}");
    }
    Ok(())
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}
