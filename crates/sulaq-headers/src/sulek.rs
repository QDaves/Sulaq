use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::catalog::Trust;
use crate::document::{CATALOG_SCHEMA, Document, Kind, MAX_DOCUMENT_BYTES, MAX_MESSAGES, Message, Side};
use crate::resolve::{Origin, ResolveError, Resolved};

pub const SULEK_API: &str = "https://api.sulek.dev";
const SULEK_TIMEOUT: Duration = Duration::from_secs(6);
const EXTRACTOR_REVISION: &str = env!("SULAQ_EXTRACTOR_REVISION");

#[derive(Debug, Deserialize)]
struct ApiResponse {
    messages: ApiMessages,
}

#[derive(Debug, Deserialize)]
struct ApiMessages {
    #[serde(default)]
    incoming: Vec<ApiEntry>,
    #[serde(default)]
    outgoing: Vec<ApiEntry>,
}

#[derive(Debug, Deserialize)]
struct ApiEntry {
    id: u16,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "asClass")]
    as_class: Option<String>,
    #[serde(default)]
    structure: Option<String>,
    #[serde(default)]
    confident: bool,
}

pub fn variant_path(kind: Kind) -> &'static str {
    match kind {
        Kind::HtmlWin => "classic-windows",
        Kind::HtmlOsx => "classic-osx",
    }
}

pub fn messages_url(kind: Kind, version: &str) -> Option<String> {
    if !valid_version(version) {
        return None;
    }
    Some(format!("{SULEK_API}/releases/{}/{version}/messages", variant_path(kind)))
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && !version.contains("..")
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub fn normalize_name(side: Side, raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = match side {
        Side::In => trimmed
            .strip_suffix("MessageEvent")
            .or_else(|| trimmed.strip_suffix("Event")),
        Side::Out => trimmed
            .strip_suffix("MessageComposer")
            .or_else(|| trimmed.strip_suffix("Composer")),
    };
    match stripped {
        Some(base) if !base.is_empty() => base.to_owned(),
        _ => trimmed.to_owned(),
    }
}

fn synthetic_name(side: Side, id: u16) -> String {
    match side {
        Side::In => format!("SulekIn_{id}"),
        Side::Out => format!("SulekOut_{id}"),
    }
}

fn revision_hex(kind: Kind, version: &str) -> String {
    let input = format!("sulek:{}:{version}", variant_path(kind));
    let digest = Sha256::digest(input.as_bytes());
    digest.iter().fold(String::with_capacity(64), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn convert_entries(side: Side, items: Vec<ApiEntry>, out: &mut Vec<Message>) {
    for entry in items {
        let cleaned = entry
            .name
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty());
        let (name, name_source, confidence) = match cleaned {
            Some(raw) => (
                normalize_name(side, raw),
                "sulek".to_owned(),
                if entry.confident { 1.0 } else { 0.85 },
            ),
            None => (synthetic_name(side, entry.id), "synthetic".to_owned(), 0.0),
        };
        let structure = entry
            .structure
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        let class_name = entry
            .as_class
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        out.push(Message {
            direction: side,
            id: entry.id,
            name,
            hash: None,
            structure,
            class_name,
            parser: None,
            name_source,
            confidence,
            aliases: Vec::new(),
            paired_confidence: None,
        });
    }
}

pub fn parse_document(kind: Kind, version: &str, raw: &[u8]) -> Result<Document, ResolveError> {
    if raw.len() > MAX_DOCUMENT_BYTES {
        return Err(ResolveError::Download("sulek response too large".into()));
    }
    let parsed: ApiResponse =
        serde_json::from_slice(raw).map_err(|error| ResolveError::Download(error.to_string()))?;
    let total = parsed.messages.incoming.len().saturating_add(parsed.messages.outgoing.len());
    if total == 0 {
        return Err(ResolveError::Unavailable {
            kind: kind.as_str(),
            locator: version.to_owned(),
        });
    }
    if total > MAX_MESSAGES {
        return Err(ResolveError::Download("sulek response exceeds message limit".into()));
    }
    let mut messages = Vec::with_capacity(total);
    convert_entries(Side::In, parsed.messages.incoming, &mut messages);
    convert_entries(Side::Out, parsed.messages.outgoing, &mut messages);
    let mut document = Document {
        schema: CATALOG_SCHEMA.to_owned(),
        client_kind: kind,
        revision: revision_hex(kind, version),
        versions: vec![version.to_owned()],
        protocol: None,
        catalog_revision: 0,
        generated_at: String::new(),
        extractor: json!({"name": "sulek", "revision": EXTRACTOR_REVISION}),
        source: json!({"api": SULEK_API, "variant": variant_path(kind), "version": version}),
        messages,
        content_sha256: String::new(),
        signature: None,
    };
    document.content_sha256 = document
        .computed_sha256()
        .map_err(|error| ResolveError::Download(error.to_string()))?;
    Ok(document)
}

pub async fn fetch(client: &reqwest::Client, kind: Kind, version: &str) -> Result<Resolved, ResolveError> {
    let url = messages_url(kind, version).ok_or_else(|| ResolveError::Unavailable {
        kind: kind.as_str(),
        locator: version.to_owned(),
    })?;
    let response = client
        .get(&url)
        .timeout(SULEK_TIMEOUT)
        .send()
        .await
        .map_err(|error| ResolveError::Download(error.to_string()))?;
    if response.status() != StatusCode::OK {
        return Err(ResolveError::Download(format!("sulek returned {}", response.status())));
    }
    let raw = response
        .bytes()
        .await
        .map_err(|error| ResolveError::Download(error.to_string()))?;
    let document = parse_document(kind, version, &raw)?;
    Ok(Resolved {
        catalog: Arc::new(document.catalog(Trust::Provisional)),
        document,
        origin: Origin::Server,
    })
}

#[cfg(test)]
mod tests {
    use sulaq_packet::Direction;

    use super::*;

    #[test]
    fn normalizes_sulek_names() {
        assert_eq!(normalize_name(Side::In, "ChatMessageEvent"), "Chat");
        assert_eq!(normalize_name(Side::In, "RoomChatlogEvent"), "RoomChatlog");
        assert_eq!(normalize_name(Side::In, "MarketplaceCanMakeOfferResult"), "MarketplaceCanMakeOfferResult");
        assert_eq!(normalize_name(Side::In, "Event"), "Event");
        assert_eq!(normalize_name(Side::Out, "ChatMessageComposer"), "Chat");
        assert_eq!(normalize_name(Side::Out, "SetChatStylePreferenceComposer"), "SetChatStylePreference");
        assert_eq!(normalize_name(Side::Out, "GetMySanctionStatus"), "GetMySanctionStatus");
        assert_eq!(normalize_name(Side::Out, "Composer"), "Composer");
    }

    #[test]
    fn parses_sulek_messages_into_catalog() {
        let payload = br#"{
            "messages": {
                "incoming": [
                    {"id": 642, "name": "ObjectAddMessageEvent", "asClass": "OA", "confident": true},
                    {"id": 3406, "name": "ChatMessageEvent", "asClass": "CH", "confident": true},
                    {"id": 100, "name": "RoomMessageEvent", "confident": true},
                    {"id": 200, "name": "MaybeSomethingEvent", "confident": false},
                    {"id": 300, "name": null, "confident": false}
                ],
                "outgoing": [
                    {"id": 216, "name": "ChatMessageComposer", "asClass": "CC", "confident": true}
                ]
            }
        }"#;
        let doc = parse_document(Kind::HtmlWin, "140_classic-js-017c98ab5911", payload).unwrap();
        assert_eq!(doc.revision.len(), 64);
        assert!(doc.check_content().is_ok());

        let catalog = doc.catalog(Trust::Provisional);
        assert_eq!(catalog.by_id(Direction::ToClient, 642).and_then(|e| e.name.as_deref()), Some("ObjectAdd"));
        assert_eq!(catalog.by_id(Direction::ToClient, 3406).and_then(|e| e.name.as_deref()), Some("Chat"));
        assert_eq!(catalog.by_id(Direction::ToClient, 100).and_then(|e| e.name.as_deref()), Some("RoomEvent"));
        assert_eq!(catalog.by_id(Direction::ToClient, 200).and_then(|e| e.name.as_deref()), None);
        assert_eq!(catalog.tentative(Direction::ToClient, 200), Some(("MaybeSomething", 85)));
        assert_eq!(catalog.by_id(Direction::ToClient, 300).and_then(|e| e.name.as_deref()), None);
        assert_eq!(catalog.by_id(Direction::ToServer, 216).and_then(|e| e.name.as_deref()), Some("Chat"));
    }

    #[test]
    fn rejects_invalid_versions_in_url() {
        assert!(messages_url(Kind::HtmlWin, "140_classic-js-017c98ab5911").is_some());
        assert!(messages_url(Kind::HtmlWin, "").is_none());
        assert!(messages_url(Kind::HtmlWin, "../etc/passwd").is_none());
        assert!(messages_url(Kind::HtmlWin, "140?foo=bar").is_none());
    }
}
