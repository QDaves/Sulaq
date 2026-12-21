use std::sync::Arc;

use slint::{ComponentHandle, SharedString};
use sulaq_headers::Catalog;
use sulaq_packet::{Direction, HeaderMeta, Packet, expr};

use crate::MainWindow;
use crate::runtime::AppRuntime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Int,
    IntBytes,
    Short,
    ShortBytes,
    Packet,
    Expression,
}

impl Field {
    fn from_index(index: i32) -> Option<Self> {
        Some(match index {
            0 => Self::Int,
            1 => Self::IntBytes,
            2 => Self::Short,
            3 => Self::ShortBytes,
            4 => Self::Packet,
            5 => Self::Expression,
            _ => return None,
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Converted {
    int: Option<String>,
    int_bytes: Option<String>,
    short: Option<String>,
    short_bytes: Option<String>,
    packet: Option<String>,
    expression: Option<String>,
}

fn readable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        if (32..=126).contains(&byte) && !matches!(byte, b'[' | b']' | b'{' | b'}') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("[{byte}]"));
        }
    }
    out
}

fn raw_bytes(text: &str) -> Option<Vec<u8>> {
    expr::parse_expr(text)
        .ok()
        .map(|packet| packet.into_bytes())
}

fn resolve_packet_meta(catalog: &Catalog, header_id: u16) -> Option<HeaderMeta> {
    let out_entry = catalog.by_id(Direction::ToServer, header_id);
    let in_entry = catalog.by_id(Direction::ToClient, header_id);
    let picked = match (out_entry, in_entry) {
        (Some(entry), None) => Some(entry),
        (None, Some(entry)) => Some(entry),
        (Some(entry), Some(_)) => Some(entry),
        (None, None) => None,
    }?;
    Some(HeaderMeta {
        id: picked.id,
        direction: picked.direction,
        name: picked.name.clone(),
        hash: picked.hash.clone(),
        structure: picked.structure.clone(),
    })
}

fn complete_identifier(packet: &mut Packet, catalog: Option<&Catalog>) {
    let Some(identifier) = packet.identifier().map(str::to_owned) else {
        return;
    };
    if let Ok(numeric_id) = identifier.parse::<u16>() {
        let _ = packet.complete(numeric_id);
        return;
    }
    let Some(catalog) = catalog else {
        return;
    };
    let preferred = packet.identifier_direction();
    let entry = match preferred {
        Some(direction) => catalog.by_label(direction, &identifier),
        None => catalog
            .by_label(Direction::ToServer, &identifier)
            .or_else(|| catalog.by_label(Direction::ToClient, &identifier)),
    };
    if let Some(found) = entry {
        let _ = packet.complete(found.id);
    }
}

fn convert(field: Field, text: &str, catalog: Option<&Catalog>) -> Converted {
    let trimmed = text.trim();
    let mut out = Converted::default();
    match field {
        Field::Int => {
            if let Ok(value) = trimmed.parse::<i32>() {
                out.int_bytes = Some(readable(&value.to_be_bytes()));
            }
        }
        Field::IntBytes => {
            if let Some(bytes) = raw_bytes(text).filter(|bytes| bytes.len() == 4) {
                out.int =
                    Some(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string());
            }
        }
        Field::Short => {
            if let Ok(value) = trimmed.parse::<u16>() {
                out.short_bytes = Some(readable(&value.to_be_bytes()));
            }
        }
        Field::ShortBytes => {
            if let Some(bytes) = raw_bytes(text).filter(|bytes| bytes.len() == 2) {
                out.short = Some(u16::from_be_bytes([bytes[0], bytes[1]]).to_string());
            }
        }
        Field::Packet => {
            if let Some(bytes) = raw_bytes(text) {
                let packet = Packet::from_bytes(bytes);
                if !packet.is_corrupted() {
                    let meta = catalog.and_then(|active_catalog| {
                        packet
                            .header_id()
                            .ok()
                            .and_then(|id| resolve_packet_meta(active_catalog, id))
                    });
                    out.expression = Some(expr::to_expression(&packet, meta.as_ref()));
                }
            }
        }
        Field::Expression => {
            if let Ok(mut packet) = expr::parse_expr(trimmed) {
                complete_identifier(&mut packet, catalog);
                if !packet.is_corrupted() && packet.identifier().is_none() {
                    out.packet = Some(readable(packet.bytes()));
                }
            }
        }
    }
    out
}

fn apply(window: &MainWindow, converted: &Converted) {
    let set = |value: &Option<String>, setter: &dyn Fn(SharedString)| {
        if let Some(value) = value {
            setter(SharedString::from(value.as_str()));
        }
    };
    set(&converted.int, &|value| window.set_tool_int(value));
    set(&converted.int_bytes, &|value| window.set_tool_int_bytes(value));
    set(&converted.short, &|value| window.set_tool_short(value));
    set(&converted.short_bytes, &|value| {
        window.set_tool_short_bytes(value)
    });
    set(&converted.packet, &|value| window.set_tool_packet(value));
    set(&converted.expression, &|value| {
        window.set_tool_expression(value)
    });
}

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    let weak = window.as_weak();
    let runtime_ref = Arc::clone(runtime);
    window.on_tool_edited(move |index, text| {
        let (Some(current_window), Some(field)) = (weak.upgrade(), Field::from_index(index)) else {
            return;
        };
        let catalog = runtime_ref.catalog.current();
        let catalog_ref = (!catalog.entries().is_empty()).then_some(catalog.as_ref());
        apply(&current_window, &convert(field, &text, catalog_ref));
    });
}
