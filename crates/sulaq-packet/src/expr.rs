use std::fmt::Write;

use crate::packet::{bytes_to_latin1, latin1_to_bytes};
use crate::{Direction, HeaderMeta, Packet, PacketError, predict};

pub fn to_display(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    let last = bytes.len().saturating_sub(1);
    for (idx, &b) in bytes.iter().enumerate() {
        let edge_space = b == b' ' && (idx == 0 || idx == last);
        if edge_space || b < 32 || (127..=160).contains(&b) || b == 173 || matches!(b, b'[' | b']' | b'{' | b'}') {
            let _ = write!(out, "[{b}]");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

pub fn parse_expr(input: &str) -> Result<Packet, PacketError> {
    let bytes = input.as_bytes();
    let mut pos = 0;
    let mut out = Vec::with_capacity(bytes.len() + 4);
    let mut fix_length = input.starts_with("{h:");
    let mut identifier: Option<(String, Direction)> = None;

    if !fix_length
        && input.starts_with('{')
        && let Some((dir, name, consumed)) = parse_leading_identifier(input)
    {
        out.push(0xff);
        out.push(0xff);
        identifier = Some((name, dir));
        fix_length = true;
        pos = consumed;
    }

    while pos < bytes.len() {
        match bytes[pos] {
            b'{' => {
                if input[pos..].starts_with("{s:\"") {
                    let (raw_str, end_pos) = parse_quoted_string(input, pos + 4)?;
                    let mut tmp = Packet::new(0);
                    let before = tmp.len();
                    tmp.push_string(&raw_str);
                    out.extend_from_slice(&tmp.bytes()[before..]);
                    pos = end_pos;
                } else {
                    let rel_end = input[pos..]
                        .find('}')
                        .ok_or(PacketError::InvalidExpression)?;
                    let inner = &input[pos + 1..pos + rel_end];
                    encode_token(inner, &mut out)?;
                    pos += rel_end + 1;
                }
            }
            b'}' => return Err(PacketError::InvalidExpression),
            b'[' => {
                let rel_end = input[pos..]
                    .find(']')
                    .ok_or(PacketError::InvalidExpression)?;
                let num_str = &input[pos + 1..pos + rel_end];
                if num_str.is_empty() || num_str.len() > 3 || !num_str.bytes().all(|b| b.is_ascii_digit()) {
                    out.push(b'[');
                    pos += 1;
                    continue;
                }
                let val: u16 = num_str.parse().map_err(|_| PacketError::InvalidExpression)?;
                if val >= 256 {
                    return Err(PacketError::InvalidExpression);
                }
                out.push(val as u8);
                pos += rel_end + 1;
            }
            _ => {
                let ch = input[pos..]
                    .chars()
                    .next()
                    .ok_or(PacketError::InvalidExpression)?;
                let code = ch as u32;
                if code <= 0xff {
                    out.push(code as u8);
                } else {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                pos += ch.len_utf8();
            }
        }
    }

    let raw = if fix_length {
        let mut framed = Vec::with_capacity(out.len() + 4);
        framed.extend_from_slice(&(out.len() as u32).to_be_bytes());
        framed.extend_from_slice(&out);
        framed
    } else {
        out
    };

    let mut pkt = Packet::from_bytes(raw);
    if fix_length {
        pkt.fix_length();
    }
    if let Some((name, dir)) = identifier {
        pkt.set_identifier(name, dir);
    }
    Ok(pkt)
}

fn parse_leading_identifier(input: &str) -> Option<(Direction, String, usize)> {
    let close = input.find('}')?;
    let inner = &input[1..close];
    let (prefix, name) = inner.split_once(':')?;
    if name.contains(':') || name.contains('{') || name.contains('}') {
        return None;
    }
    let dir = match prefix {
        "in" => Direction::ToClient,
        "out" => Direction::ToServer,
        _ => return None,
    };
    Some((dir, name.to_owned(), close + 1))
}

fn parse_quoted_string(input: &str, start: usize) -> Result<(String, usize), PacketError> {
    let bytes = input.as_bytes();
    let mut search = start;
    let end = loop {
        let rel = input[search..]
            .find("\"}")
            .ok_or(PacketError::InvalidExpression)?;
        let candidate = search + rel;
        let mut backslashes = 0usize;
        let mut idx = candidate;
        while idx > start && bytes[idx - 1] == b'\\' {
            backslashes += 1;
            idx -= 1;
        }
        if backslashes.is_multiple_of(2) {
            break candidate;
        }
        search = candidate + 1;
    };

    let raw = &input[start..end];
    let mut unescaped = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => unescaped.push('"'),
                Some('r') => unescaped.push('\r'),
                Some('\\') => unescaped.push('\\'),
                _ => return Err(PacketError::InvalidExpression),
            }
        } else {
            unescaped.push(ch);
        }
    }
    Ok((unescaped, end + 2))
}

fn encode_token(inner: &str, out: &mut Vec<u8>) -> Result<(), PacketError> {
    let (tag, val) = inner.split_once(':').ok_or(PacketError::InvalidExpression)?;
    match tag {
        "i" => {
            let parsed: i32 = val.parse().map_err(|_| PacketError::InvalidExpression)?;
            out.extend_from_slice(&parsed.to_be_bytes());
        }
        "l" => {
            let parsed: i64 = val.parse().map_err(|_| PacketError::InvalidExpression)?;
            out.extend_from_slice(&parsed.to_be_bytes());
        }
        "d" => {
            if !is_decimal_token(val) {
                return Err(PacketError::InvalidExpression);
            }
            let parsed: f64 = val.parse().map_err(|_| PacketError::InvalidExpression)?;
            if !parsed.is_finite() {
                return Err(PacketError::InvalidExpression);
            }
            out.extend_from_slice(&parsed.to_be_bytes());
        }
        "f" => {
            if !is_decimal_token(val) {
                return Err(PacketError::InvalidExpression);
            }
            let parsed: f32 = val.parse().map_err(|_| PacketError::InvalidExpression)?;
            if !parsed.is_finite() {
                return Err(PacketError::InvalidExpression);
            }
            out.extend_from_slice(&parsed.to_be_bytes());
        }
        "u" => {
            let bytes = val
                .parse::<u16>()
                .map(u16::to_be_bytes)
                .or_else(|_| val.parse::<i16>().map(i16::to_be_bytes))
                .map_err(|_| PacketError::InvalidExpression)?;
            out.extend_from_slice(&bytes);
        }
        "h" => {
            let bytes = val
                .parse::<u16>()
                .map(u16::to_be_bytes)
                .or_else(|_| val.parse::<i16>().map(i16::to_be_bytes))
                .map_err(|_| PacketError::InvalidExpression)?;
            out.extend_from_slice(&bytes);
        }
        "b" => {
            if val.eq_ignore_ascii_case("true") {
                out.push(1);
            } else if val.eq_ignore_ascii_case("false") {
                out.push(0);
            } else {
                let parsed = parse_u8_token(val)?;
                out.push(parsed);
            }
        }
        _ => return Err(PacketError::InvalidExpression),
    }
    Ok(())
}

fn is_decimal_token(val: &str) -> bool {
    val.contains('.')
        && val
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'+' | b'e' | b'E'))
}

fn parse_u8_token(val: &str) -> Result<u8, PacketError> {
    if val.is_empty() || val.len() > 3 || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PacketError::InvalidExpression);
    }
    let parsed: u16 = val.parse().map_err(|_| PacketError::InvalidExpression)?;
    u8::try_from(parsed).map_err(|_| PacketError::InvalidExpression)
}

pub fn format_structure(
    packet: &Packet,
    structure: &str,
    meta: Option<&HeaderMeta>,
) -> Result<String, PacketError> {
    let mut reader = packet.clone();
    reader.reset();
    let mut out = String::new();
    match meta {
        Some(info) => {
            if let Some(ident) = info.display_identifier() {
                let _ = write!(out, "{{{}:{}}}", info.direction.as_prefix(), ident);
            } else {
                let _ = write!(out, "{{h:{}}}", reader.header_id()?);
            }
        }
        None => {
            let _ = write!(out, "{{h:{}}}", reader.header_id()?);
        }
    }
    write_structure_segment(&mut reader, structure.as_bytes(), 0, 0, &mut out)?;
    if !reader.is_eof() {
        return Err(PacketError::InvalidExpression);
    }
    Ok(out)
}

pub fn format_structure_fields(packet: &Packet, structure: &str) -> Result<String, PacketError> {
    if packet.is_corrupted() {
        return Err(PacketError::Corrupted);
    }
    let mut reader = packet.clone();
    reader.reset();
    let mut out = String::new();
    let mut field_index = 0usize;
    write_structure_fields(
        &mut reader,
        structure.as_bytes(),
        0,
        0,
        &mut field_index,
        &mut out,
    )?;
    Ok(out)
}

pub fn matches_structure(packet: &Packet, structure: &str) -> bool {
    if packet.is_corrupted() {
        return false;
    }
    let mut reader = packet.clone();
    reader.reset();
    let mut scratch = String::new();
    match write_structure_segment(&mut reader, structure.as_bytes(), 0, 0, &mut scratch) {
        Ok(_) => reader.is_eof(),
        Err(_) => false,
    }
}

pub fn to_expression(packet: &Packet, meta: Option<&HeaderMeta>) -> String {
    if packet.is_corrupted() {
        return String::new();
    }
    if let Some(info) = meta
        && let Some(structure) = info.structure.as_deref()
        && let Ok(expr) = format_structure(packet, structure, Some(info))
    {
        return expr;
    }
    let Some(predicted) = predict::predict_structure(packet) else {
        return String::new();
    };
    format_structure(packet, &predicted, meta).unwrap_or_default()
}

const MAX_STRUCTURE_DEPTH: usize = 32;

fn write_structure_segment(
    packet: &mut Packet,
    spec: &[u8],
    mut idx: usize,
    depth: usize,
    out: &mut String,
) -> Result<usize, PacketError> {
    if depth > MAX_STRUCTURE_DEPTH {
        return Err(PacketError::InvalidExpression);
    }
    let mut prev_int: i32 = 0;
    while idx < spec.len() {
        let ch = spec[idx];
        idx += 1;
        match ch {
            b'(' => {
                if prev_int < 0 {
                    return Err(PacketError::InvalidExpression);
                }
                for _ in 0..prev_int {
                    let cursor_before = packet.cursor();
                    write_structure_segment(packet, spec, idx, depth + 1, out)?;
                    if packet.cursor() == cursor_before {
                        return Err(PacketError::InvalidExpression);
                    }
                }
                let mut nesting = 1usize;
                while nesting > 0 {
                    if idx >= spec.len() {
                        return Err(PacketError::InvalidExpression);
                    }
                    match spec[idx] {
                        b'(' => nesting += 1,
                        b')' => nesting -= 1,
                        _ => {}
                    }
                    idx += 1;
                }
            }
            b')' => return Ok(idx),
            b'i' => {
                prev_int = packet.read_int()?;
                let _ = write!(out, "{{i:{prev_int}}}");
            }
            b's' => {
                let text = packet.read_string()?;
                out.push_str("{s:\"");
                for c in text.chars() {
                    match c {
                        '\\' => out.push_str("\\\\"),
                        '"' => out.push_str("\\\""),
                        '\r' => out.push_str("\\r"),
                        other => out.push(other),
                    }
                }
                out.push_str("\"}");
            }
            b'd' => {
                let val = packet.read_double()?;
                let _ = write!(out, "{{d:{}}}", format_java_f64(val));
            }
            b'f' => {
                let val = packet.read_float()?;
                let _ = write!(out, "{{f:{}}}", format_java_f32(val));
            }
            b'b' => {
                let val = packet.read_byte()?;
                let _ = write!(out, "{{b:{val}}}");
            }
            b'B' => {
                let val = packet.read_bool()?;
                let _ = write!(out, "{{b:{val}}}");
            }
            b'l' => {
                let val = packet.read_long()?;
                let _ = write!(out, "{{l:{val}}}");
            }
            b'u' => {
                let val = packet.read_short()?;
                let _ = write!(out, "{{u:{val}}}");
            }
            _ => return Ok(idx),
        }
    }
    Ok(idx)
}

fn write_structure_fields(
    packet: &mut Packet,
    spec: &[u8],
    mut idx: usize,
    depth: usize,
    field_index: &mut usize,
    out: &mut String,
) -> Result<usize, PacketError> {
    if depth > MAX_STRUCTURE_DEPTH {
        return Err(PacketError::InvalidExpression);
    }
    let mut prev_int: i32 = 0;
    while idx < spec.len() {
        let ch = spec[idx];
        idx += 1;
        match ch {
            b'(' => {
                if prev_int < 0 {
                    return Err(PacketError::InvalidExpression);
                }
                for _ in 0..prev_int {
                    let cursor_before = packet.cursor();
                    write_structure_fields(packet, spec, idx, depth + 1, field_index, out)?;
                    if packet.cursor() == cursor_before {
                        return Err(PacketError::InvalidExpression);
                    }
                }
                let mut nesting = 1usize;
                while nesting > 0 {
                    if idx >= spec.len() {
                        return Err(PacketError::InvalidExpression);
                    }
                    match spec[idx] {
                        b'(' => nesting += 1,
                        b')' => nesting -= 1,
                        _ => {}
                    }
                    idx += 1;
                }
            }
            b')' => return Ok(idx),
            b'i' => {
                prev_int = packet.read_int()?;
                push_field_line(out, depth, *field_index, "int", &prev_int.to_string());
                *field_index += 1;
            }
            b's' => {
                let text = packet.read_string()?;
                let mut quoted = String::with_capacity(text.len() + 2);
                quoted.push('"');
                for c in text.chars() {
                    match c {
                        '\\' => quoted.push_str("\\\\"),
                        '"' => quoted.push_str("\\\""),
                        '\r' => quoted.push_str("\\r"),
                        '\n' => quoted.push_str("\\n"),
                        other => quoted.push(other),
                    }
                }
                quoted.push('"');
                push_field_line(out, depth, *field_index, "string", &quoted);
                *field_index += 1;
            }
            b'd' => {
                let val = packet.read_double()?;
                push_field_line(out, depth, *field_index, "double", &format_java_f64(val));
                *field_index += 1;
            }
            b'f' => {
                let val = packet.read_float()?;
                push_field_line(out, depth, *field_index, "float", &format_java_f32(val));
                *field_index += 1;
            }
            b'b' => {
                let val = packet.read_byte()?;
                push_field_line(out, depth, *field_index, "byte", &val.to_string());
                *field_index += 1;
            }
            b'B' => {
                let val = packet.read_bool()?;
                push_field_line(out, depth, *field_index, "bool", &val.to_string());
                *field_index += 1;
            }
            b'l' => {
                let val = packet.read_long()?;
                push_field_line(out, depth, *field_index, "long", &val.to_string());
                *field_index += 1;
            }
            b'u' => {
                let val = packet.read_short()?;
                push_field_line(out, depth, *field_index, "short", &val.to_string());
                *field_index += 1;
            }
            _ => return Ok(idx),
        }
    }
    Ok(idx)
}

fn push_field_line(out: &mut String, depth: usize, index: usize, kind: &str, value: &str) {
    if !out.is_empty() {
        out.push('\n');
    }
    for _ in 0..depth {
        out.push_str("  ");
    }
    let _ = write!(out, "#{index:<2} {kind:<6} {value}");
}

pub fn format_java_f64(val: f64) -> String {
    if val.is_nan() {
        return "NaN".to_owned();
    }
    if val.is_infinite() {
        return if val.is_sign_positive() {
            "Infinity".to_owned()
        } else {
            "-Infinity".to_owned()
        };
    }
    if val == 0.0 {
        return if val.is_sign_negative() {
            "-0.0".to_owned()
        } else {
            "0.0".to_owned()
        };
    }
    let abs = val.abs();
    let shortest = abs.to_string();
    format_java_magnitude(&shortest, val.is_sign_negative(), !(1e-3..1e7).contains(&abs))
}

pub fn format_java_f32(val: f32) -> String {
    if val.is_nan() {
        return "NaN".to_owned();
    }
    if val.is_infinite() {
        return if val.is_sign_positive() {
            "Infinity".to_owned()
        } else {
            "-Infinity".to_owned()
        };
    }
    if val == 0.0 {
        return if val.is_sign_negative() {
            "-0.0".to_owned()
        } else {
            "0.0".to_owned()
        };
    }
    let abs = val.abs();
    let shortest = abs.to_string();
    format_java_magnitude(
        &shortest,
        val.is_sign_negative(),
        !(1e-3f32..1e7f32).contains(&abs),
    )
}

fn format_java_magnitude(shortest: &str, negative: bool, scientific: bool) -> String {
    let (digits, exp) = split_decimal_digits(shortest);
    let trimmed = digits.trim_end_matches('0');
    let sig = if trimmed.is_empty() { "0" } else { trimmed };
    let sign = if negative { "-" } else { "" };

    if scientific {
        let first = &sig[..1];
        let rest = &sig[1..];
        if rest.is_empty() {
            format!("{sign}{first}.0E{exp}")
        } else {
            format!("{sign}{first}.{rest}E{exp}")
        }
    } else if exp < 0 {
        let zeros = (-exp - 1) as usize;
        format!("{sign}0.{}{sig}", "0".repeat(zeros))
    } else {
        let int_digits = (exp + 1) as usize;
        if int_digits >= sig.len() {
            let pad = int_digits - sig.len();
            format!("{sign}{sig}{}.0", "0".repeat(pad))
        } else {
            format!("{sign}{}.{}", &sig[..int_digits], &sig[int_digits..])
        }
    }
}

fn split_decimal_digits(s: &str) -> (String, i32) {
    let (mantissa, base_exp) = match s.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().unwrap_or(0)),
        None => (s, 0),
    };
    let mut digits = String::with_capacity(mantissa.len());
    let mut dot_pos: Option<usize> = None;
    for ch in mantissa.chars() {
        if ch == '.' {
            dot_pos = Some(digits.len());
        } else if ch.is_ascii_digit() {
            digits.push(ch);
        }
    }
    let lead_zeros = digits.bytes().take_while(|&b| b == b'0').count();
    let sig = digits[lead_zeros..].to_owned();
    let int_len = dot_pos.unwrap_or(digits.len());
    let exp = base_exp + (int_len as i32) - (lead_zeros as i32) - 1;
    (sig, exp)
}

pub fn packet_to_latin1(bytes: &[u8]) -> String {
    bytes_to_latin1(bytes)
}

pub fn latin1_to_packet(text: &str) -> Vec<u8> {
    latin1_to_bytes(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_typed_tokens_into_framed_packet() {
        let mut pkt = parse_expr("{h:4000}{s:\"hi\"}{i:-5}{b:1}").unwrap();
        assert_eq!(pkt.header_id(), Ok(4000));
        pkt.reset();
        assert_eq!(pkt.read_string().as_deref(), Ok("hi"));
        assert_eq!(pkt.read_int(), Ok(-5));
        assert_eq!(pkt.read_bool(), Ok(true));
        assert!(pkt.is_eof());
    }

    #[test]
    fn roundtrips_utf8_strings_and_emojis() {
        let mut pkt = parse_expr("{h:4000}{s:\"für € 🔥\"}").unwrap();
        assert_eq!(pkt.header_id(), Ok(4000));
        pkt.reset();
        assert_eq!(pkt.read_string().as_deref(), Ok("für € 🔥"));
        assert_eq!(format_structure(&pkt, "s", None).as_deref(), Ok("{h:4000}{s:\"für € 🔥\"}"));
    }

    #[test]
    fn roundtrips_large_binary_raw_packet_without_corruption() {
        let mut payload = Vec::with_capacity(65_536);
        for i in 0..65_535usize {
            payload.push((i & 0xff) as u8);
        }
        payload.push(b' ');
        let mut raw = Vec::with_capacity(6 + payload.len());
        raw.extend_from_slice(&((2 + payload.len()) as u32).to_be_bytes());
        raw.extend_from_slice(&3122u16.to_be_bytes());
        raw.extend_from_slice(&payload);

        let displayed = to_display(&raw);
        assert_eq!(displayed, displayed.trim());
        let parsed = parse_expr(&displayed).unwrap();
        assert!(!parsed.is_corrupted());
        assert_eq!(parsed.header_id(), Ok(3122));
        assert_eq!(parsed.bytes(), raw.as_slice());
    }

    #[test]
    fn marks_named_expression_incomplete_and_rejects_broken_syntax() {
        let mut pkt = parse_expr("{out:Chat}{s:\"yo\"}{i:0}").unwrap();
        assert_eq!(pkt.identifier(), Some("Chat"));
        assert_eq!(pkt.identifier_direction(), Some(Direction::ToServer));
        pkt.complete(1234).unwrap();
        assert_eq!(pkt.header_id(), Ok(1234));
        assert!(!pkt.is_incomplete());

        assert_eq!(parse_expr("{h:10}{s:\"unterminated"), Err(PacketError::InvalidExpression));
        assert_eq!(parse_expr("{h:10}[999]"), Err(PacketError::InvalidExpression));
    }
}
