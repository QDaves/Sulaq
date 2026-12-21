use std::fmt::Write;

use crate::Packet;

pub fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let _ = write!(out, "{:04x}: ", row * 16);
        for (i, b) in chunk.iter().enumerate() {
            let _ = write!(out, "{b:02x}");
            if i + 1 < chunk.len() {
                out.push(' ');
            }
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str("  ");
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) {
                char::from(b)
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push('\n');
    }
    out
}

pub fn inspect_packet(packet: &Packet) -> String {
    let id = packet
        .header_id()
        .map(|h| h.to_string())
        .unwrap_or_else(|_| "corrupted".to_owned());
    format!(
        "id={} len={} edited={} corrupted={}\n{}",
        id,
        packet.len(),
        packet.is_edited(),
        packet.is_corrupted(),
        hex_dump(packet.bytes())
    )
}
