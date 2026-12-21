use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sulaq_headers::extract::live::{CAPTURE_VERSION, SessionTag};
use sulaq_packet::{Direction, HeaderMeta, Packet, expr};

use crate::CoreError;
use crate::store::{LogFilter, PacketDetail, PacketLog, RecordEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFormat {
    Jsonl,
    ExpressionText,
}

impl CaptureFormat {
    pub fn from_path(path: &Path) -> Self {
        match path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase())
            .as_deref()
        {
            Some("txt" | "log") => Self::ExpressionText,
            _ => Self::Jsonl,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CaptureHeader {
    pub sulaq_capture: u32,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub exported_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionTag>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CaptureRecord {
    pub seq: u64,
    #[serde(default)]
    pub session_id: u64,
    pub timestamp_ms: u64,
    pub direction: String,
    #[serde(default, skip_serializing)]
    pub format: Option<String>,
    pub header_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure: Option<String>,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub edited: bool,
    pub hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expression: String,
}

pub(crate) fn direction_label(direction: Direction) -> &'static str {
    match direction {
        Direction::ToClient => "in",
        Direction::ToServer => "out",
    }
}

pub fn export_capture(
    log: &PacketLog,
    filter: &LogFilter,
    path: &Path,
    format: CaptureFormat,
) -> Result<usize, CoreError> {
    let items = log.snapshot_filtered(filter);
    let file = File::create(path).map_err(|error| CoreError::Capture(error.to_string()))?;
    let mut writer = BufWriter::new(file);

    match format {
        CaptureFormat::Jsonl => {
            let present: BTreeSet<u64> = items.iter().map(|item| item.session_id).collect();
            let header = CaptureHeader {
                sulaq_capture: CAPTURE_VERSION,
                count: items.len(),
                exported_ms: now_ms(),
                sessions: log
                    .session_tags()
                    .into_iter()
                    .filter(|tag| present.contains(&tag.id))
                    .collect(),
            };
            serde_json::to_writer(&mut writer, &header)
                .map_err(|error| CoreError::Capture(error.to_string()))?;
            writer
                .write_all(b"\n")
                .map_err(|error| CoreError::Capture(error.to_string()))?;
            for item in &items {
                let record = detail_to_record(item);
                serde_json::to_writer(&mut writer, &record)
                    .map_err(|error| CoreError::Capture(error.to_string()))?;
                writer
                    .write_all(b"\n")
                    .map_err(|error| CoreError::Capture(error.to_string()))?;
            }
        }
        CaptureFormat::ExpressionText => {
            for item in &items {
                let dir_tag = if item.direction == Direction::ToClient {
                    "IN"
                } else {
                    "OUT"
                };
                let name = item.name.as_deref().unwrap_or("-");
                let body = if !item.expression.is_empty() {
                    item.expression.as_str()
                } else {
                    item.hex.as_str()
                };
                let time_str = format_clock_ms(item.timestamp_ms);
                writeln!(
                    writer,
                    "[{dir_tag}] {time_str} #{} {name} | {body}",
                    item.header_id
                )
                .map_err(|error| CoreError::Capture(error.to_string()))?;
            }
        }
    }

    writer
        .flush()
        .map_err(|error| CoreError::Capture(error.to_string()))?;
    Ok(items.len())
}

type ParsedCapture = (Vec<SessionTag>, Vec<(RecordEntry, u64)>);

fn read_capture(path: &Path) -> Result<ParsedCapture, CoreError> {
    let file = File::open(path).map_err(|error| CoreError::Capture(error.to_string()))?;
    let reader = BufReader::new(file);
    let mut parsed_entries: Vec<(RecordEntry, u64)> = Vec::new();
    let mut sessions: Vec<SessionTag> = Vec::new();

    for line_result in reader.lines() {
        let line = line_result.map_err(|error| CoreError::Capture(error.to_string()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') && trimmed.contains("\"sulaq_capture\"") {
            if let Ok(header) = serde_json::from_str::<CaptureHeader>(trimmed) {
                sessions.extend(header.sessions);
            }
            continue;
        }
        if trimmed.starts_with('{') && trimmed.contains("\"hex\"") {
            if let Ok(record) = serde_json::from_str::<CaptureRecord>(trimmed)
                && let Some(entry) = record_to_entry(record)
            {
                parsed_entries.push(entry);
            }
            continue;
        }
        if let Some(entry) = parse_expression_line(trimmed) {
            parsed_entries.push((entry, now_ms()));
        }
    }
    Ok((sessions, parsed_entries))
}

pub fn import_capture(
    log: &PacketLog,
    path: &Path,
    clear_existing: bool,
) -> Result<usize, CoreError> {
    let (sessions, parsed_entries) = read_capture(path)?;
    let _hold = log.hold_sessions();
    if clear_existing {
        log.clear();
    }
    for tag in sessions {
        log.tag_session(tag);
    }
    let count = parsed_entries.len();
    for (entry, timestamp_ms) in parsed_entries {
        log.record_with_timestamp(entry, timestamp_ms);
    }
    Ok(count)
}

pub fn import_capture_into_slot(log: &PacketLog, path: &Path, slot: usize) -> Result<usize, CoreError> {
    let (sessions, parsed_entries) = read_capture(path)?;
    let _hold = log.hold_sessions();
    let base = log.next_import_base();
    log.clear_slot(slot);
    let imported: BTreeSet<u64> = parsed_entries.iter().map(|(entry, _)| base + entry.session_id).collect();
    for session in &imported {
        log.assign_slot(*session, slot);
    }
    for mut tag in sessions {
        tag.id += base;
        log.tag_session(tag);
    }
    let count = parsed_entries.len();
    for (mut entry, timestamp_ms) in parsed_entries {
        entry.session_id += base;
        log.record_with_timestamp(entry, timestamp_ms);
    }
    Ok(count)
}

fn detail_to_record(detail: &PacketDetail) -> CaptureRecord {
    let direction = direction_label(detail.direction);
    CaptureRecord {
        seq: detail.seq,
        session_id: detail.session_id,
        timestamp_ms: detail.timestamp_ms,
        direction: direction.to_owned(),
        format: None,
        header_id: detail.header_id,
        name: detail.name.clone(),
        hash: detail.hash.clone(),
        structure: detail.structure.clone(),
        blocked: detail.blocked,
        edited: detail.edited,
        hex: detail.hex.replace(' ', ""),
        expression: detail.expression.clone(),
    }
}

fn record_to_entry(record: CaptureRecord) -> Option<(RecordEntry, u64)> {
    if record.format.as_deref().is_some_and(|format| format != "EvaWire") {
        return None;
    }
    let bytes = decode_hex(&record.hex)?;
    let direction = match record.direction.to_ascii_lowercase().as_str() {
        "in" | "toclient" | "to_client" => Direction::ToClient,
        _ => Direction::ToServer,
    };
    let packet = Packet::from_bytes(bytes);
    let meta = if record.name.is_some() || record.hash.is_some() || record.structure.is_some() {
        Some(HeaderMeta {
            id: record.header_id,
            direction,
            name: record.name,
            hash: record.hash,
            structure: record.structure,
        })
    } else {
        None
    };
    Some((
        RecordEntry {
            session_id: record.session_id,
            direction,
            packet,
            meta,
            blocked: record.blocked,
            edited: record.edited,
        },
        record.timestamp_ms,
    ))
}

fn parse_expression_line(line: &str) -> Option<RecordEntry> {
    let mut direction = Direction::ToServer;
    let mut meta_name: Option<String> = None;
    let mut header_hint: Option<u16> = None;
    let mut body = line;

    if let Some((prefix, rest)) = line.split_once(" | ") {
        body = rest.trim();
        if prefix.starts_with("[IN]") {
            direction = Direction::ToClient;
        } else if prefix.starts_with("[OUT]") {
            direction = Direction::ToServer;
        }
        let tokens: Vec<&str> = prefix.split_whitespace().collect();
        for (index, token) in tokens.iter().enumerate() {
            if let Some(id_str) = token.strip_prefix('#')
                && let Ok(parsed_id) = id_str.parse::<u16>()
            {
                header_hint = Some(parsed_id);
                if let Some(&name_token) = tokens.get(index + 1)
                    && name_token != "-"
                {
                    meta_name = Some(name_token.to_owned());
                }
            }
        }
    } else if body.starts_with("{in:") {
        direction = Direction::ToClient;
    } else if body.starts_with("{out:") {
        direction = Direction::ToServer;
    }

    let packet = if body.starts_with('{') {
        let mut parsed = expr::parse_expr(body).ok()?;
        if parsed.identifier().is_some() {
            let resolved_id = header_hint
                .or_else(|| parsed.identifier().and_then(|id| id.parse::<u16>().ok()))
                .unwrap_or(0);
            parsed.complete(resolved_id).ok()?;
        }
        parsed
    } else {
        let bytes = decode_hex(body)?;
        Packet::from_bytes(bytes)
    };

    let header_id = packet.header_id().ok().or(header_hint).unwrap_or(0);
    let meta = meta_name.map(|name| HeaderMeta {
        id: header_id,
        direction,
        name: Some(name),
        hash: None,
        structure: None,
    });

    Some(RecordEntry {
        session_id: 0,
        direction,
        packet,
        meta,
        blocked: false,
        edited: false,
    })
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn format_clock_ms(timestamp_ms: u64) -> String {
    let day_ms = timestamp_ms % 86_400_000;
    let hours = day_ms / 3_600_000;
    let minutes = (day_ms % 3_600_000) / 60_000;
    let seconds = (day_ms % 60_000) / 1_000;
    let millis = day_ms % 1_000;
    format!("{hours:02}:{minutes:02}:{seconds:02}.{millis:03}")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
