use crate::Packet;

#[derive(Clone, Copy)]
struct Step {
    prev: isize,
    code: u8,
    log_score: f64,
}

pub fn predict_structure(packet: &Packet) -> Option<String> {
    if packet.is_corrupted() {
        return None;
    }
    let total = packet.len();
    let payload_len = total - 6;
    let mut dp: Vec<Option<Step>> = vec![None; payload_len + 1];
    dp[0] = Some(Step {
        prev: -1,
        code: 0,
        log_score: 0.0,
    });

    for index in 6..total {
        let Some(cur) = dp[index - 6] else {
            continue;
        };
        let base_score = cur.log_score;

        consider(
            &mut dp,
            index,
            index + 1,
            b'B',
            can_read_bool(packet, index).then(|| score_bool(packet, index)),
            base_score,
        );
        consider(
            &mut dp,
            index,
            index + 1,
            b'b',
            Some(0.4),
            base_score,
        );
        if can_read_int(packet, index) {
            consider(
                &mut dp,
                index,
                index + 4,
                b'i',
                Some(score_int(packet, index)),
                base_score,
            );
        }
        if let Some(next_str) = next_string_index(packet, index) {
            consider(
                &mut dp,
                index,
                next_str,
                b's',
                Some(score_string_at(packet, index)),
                base_score,
            );
        }
    }

    let mut cur = dp[payload_len]?;
    let mut rev = Vec::new();
    while cur.prev != -1 {
        rev.push(cur.code);
        cur = dp[cur.prev as usize]?;
    }
    rev.reverse();
    String::from_utf8(rev).ok()
}

fn consider(
    dp: &mut [Option<Step>],
    index: usize,
    next_index: usize,
    code: u8,
    score: Option<f64>,
    base_score: f64,
) {
    let Some(s) = score else {
        return;
    };
    if !s.is_finite() || s <= 0.0 {
        return;
    }
    let next_slot = next_index - 6;
    if next_slot >= dp.len() {
        return;
    }
    let candidate = base_score + s.ln();
    let replace = match dp[next_slot] {
        None => true,
        Some(existing) => candidate > existing.log_score,
    };
    if replace {
        dp[next_slot] = Some(Step {
            prev: (index - 6) as isize,
            code,
            log_score: candidate,
        });
    }
}

fn can_read_bool(packet: &Packet, index: usize) -> bool {
    matches!(packet.bytes().get(index), Some(0 | 1))
}

fn score_bool(packet: &Packet, index: usize) -> f64 {
    if packet.bytes()[index] == 1 { 0.6 } else { 0.5 }
}

fn can_read_int(packet: &Packet, index: usize) -> bool {
    index >= 6 && index + 4 <= packet.len()
}

fn can_read_string(packet: &Packet, index: usize) -> bool {
    if index < 6 || index + 2 > packet.len() {
        return false;
    }
    let len = packet.peek_ushort(index).unwrap_or(0) as usize;
    index + 2 + len <= packet.len()
}

fn next_string_index(packet: &Packet, index: usize) -> Option<usize> {
    if !can_read_string(packet, index) {
        return None;
    }
    let len = packet.peek_ushort(index).ok()? as usize;
    Some(index + 2 + len)
}

fn is_common(byte: u8) -> usize {
    if matches!(byte, b'\n' | b'\r' | b'\t') {
        return 1;
    }
    if (32..=126).contains(&byte) {
        return 2;
    }
    0
}

fn score_string_bytes(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.8;
    }
    let len = bytes.len() as f64;
    let penalties = [
        -1.0 / (len * 0.3 + 2.0) + 0.5,
        -1.0 / (len + 2.0) + 1.0,
        if bytes.len() == 1 {
            0.9
        } else if bytes.len() == 2 {
            0.98
        } else {
            1.0
        },
    ];
    let mut score = 1.0;
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if (b0 & 0b1110_0000) == 0b1100_0000
            && i + 1 < bytes.len()
            && (bytes[i + 1] & 0b1100_0000) == 0b1000_0000
        {
            score *= penalties[2] * penalties[2];
            i += 2;
        } else if (b0 & 0b1111_0000) == 0b1110_0000
            && i + 2 < bytes.len()
            && (bytes[i + 1] & 0b1100_0000) == 0b1000_0000
            && (bytes[i + 2] & 0b1100_0000) == 0b1000_0000
        {
            score *= penalties[2].powi(3);
            i += 3;
        } else if (b0 & 0b1111_1000) == 0b1111_0000
            && i + 3 < bytes.len()
            && (bytes[i + 1] & 0b1100_0000) == 0b1000_0000
            && (bytes[i + 2] & 0b1100_0000) == 0b1000_0000
            && (bytes[i + 3] & 0b1100_0000) == 0b1000_0000
        {
            score *= penalties[2].powi(4);
            i += 4;
        } else {
            score *= penalties[is_common(b0)];
            if score < 0.001 {
                return 0.0;
            }
            i += 1;
        }
    }
    score
}

fn read_str_slice(packet: &Packet, index: usize) -> Option<&[u8]> {
    if !can_read_string(packet, index) {
        return None;
    }
    let len = packet.peek_ushort(index).ok()? as usize;
    packet.peek_slice(index + 2, len).ok()
}

fn score_string_at(packet: &Packet, index: usize) -> f64 {
    let Some(slice) = read_str_slice(packet, index) else {
        return 0.0;
    };
    (score_string_bytes(slice) - (index as f64) / 1_000_000_000_000.0).max(0.0)
}

fn score_int(packet: &Packet, index: usize) -> f64 {
    let value = packet.peek_int(index).unwrap_or(0);
    let u1 = packet.peek_ushort(index).unwrap_or(0);
    let u2 = packet.peek_ushort(index + 2).unwrap_or(0);

    if u1 != 0 && matches!(u2, 0 | 256 | 1 | 257) {
        return 0.05;
    }
    if value == 256 {
        return 0.04;
    }
    if u1 == 2
        && let Some(slice) = read_str_slice(packet, index)
    {
        return 1.0 - score_string_bytes(slice);
    }
    let raw = &packet.bytes()[index..index + 4];
    if raw.iter().all(|&b| is_common(b) == 2) {
        return 0.2;
    }
    if index > 6
        && let Some(slice) = read_str_slice(packet, index - 1)
        && slice.len() > 2
        && slice.len() < 10
    {
        let s = score_string_bytes(slice);
        if s > 0.5 {
            return 1.0 - s;
        }
    }

    let offset = (index as f64) / 1_000_000_000.0;
    if value == -1 {
        return 1.0 - offset;
    }
    if value == 0 {
        return 0.99 - offset;
    }
    if value % 256 == 0 {
        return 0.06 - offset;
    }
    if value != 1 && value % 256 == 1 {
        return 0.06 - offset;
    }
    if value >= -1 {
        return 0.92 - offset;
    }
    0.8 - offset
}
