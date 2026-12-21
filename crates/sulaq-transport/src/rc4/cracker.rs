use rayon::prelude::*;
use sulaq_packet::{Packet, predict};

use crate::protocol::evawire::EvaFrameBuf;
use crate::rc4::Rc4;

struct Match {
    rc4: Rc4,
    score: f64,
}

pub fn crack_fresh(tables: &[[u8; 256]], encrypted: &[u8]) -> Option<Rc4> {
    if tables.is_empty() || encrypted.len() < 6 {
        return None;
    }
    let mut best: Option<Match> = None;
    for table in tables {
        if let Some(hit) = verify_candidate(table, 0, 0, encrypted, false)
            && best.as_ref().is_none_or(|cur| hit.score > cur.score)
        {
            best = Some(hit);
        }
    }
    best.map(|hit| hit.rc4)
}

pub fn crack_stream(tables: &[[u8; 256]], encrypted: &[u8], to_server: bool) -> Option<Rc4> {
    crack_candidates(tables, encrypted, to_server)
        .into_iter()
        .next()
}

pub fn crack_stream_fast(tables: &[[u8; 256]], encrypted: &[u8], to_server: bool) -> Option<Rc4> {
    if tables.is_empty() || encrypted.len() < 6 {
        return None;
    }
    if !to_server {
        let mut best: Option<Match> = None;
        for table in tables {
            if let Some(hit) = verify_candidate(table, 0, 0, encrypted, false)
                && best.as_ref().is_none_or(|cur| hit.score > cur.score)
            {
                best = Some(hit);
            }
        }
        return best.map(|hit| hit.rc4);
    }

    let estimated_i = (encrypted.len() & 0xff) as u8;
    let mut best: Option<Match> = None;
    for table in tables {
        for j in 0u8..=255 {
            if let Some(hit) = verify_candidate(table, estimated_i, j, encrypted, true)
                && best.as_ref().is_none_or(|cur| hit.score > cur.score)
            {
                best = Some(hit);
            }
        }
    }
    best.map(|hit| hit.rc4)
}

pub fn crack_candidates(tables: &[[u8; 256]], encrypted: &[u8], to_server: bool) -> Vec<Rc4> {
    if tables.is_empty() || encrypted.len() < 6 {
        return Vec::new();
    }

    if !to_server {
        let mut hits: Vec<Match> = tables
            .par_iter()
            .filter_map(|table| verify_candidate(table, 0, 0, encrypted, false))
            .collect();
        hits.sort_by(|left, right| right.score.total_cmp(&left.score));
        return hits.into_iter().map(|matched| matched.rc4).collect();
    }

    let estimated_i = (encrypted.len() & 0xff) as u8;

    let mut fast: Vec<Match> = tables
        .par_iter()
        .flat_map_iter(|table| candidates_for_i(table, estimated_i, encrypted, true))
        .collect();
    if !fast.is_empty() {
        fast.sort_by(|left, right| right.score.total_cmp(&left.score));
        return fast.into_iter().map(|matched| matched.rc4).collect();
    }

    let mut full: Vec<Match> = tables
        .par_iter()
        .flat_map_iter(|table| {
            let mut hits = Vec::new();
            for index_i in 0u8..=255 {
                if index_i == estimated_i {
                    continue;
                }
                hits.extend(candidates_for_i(table, index_i, encrypted, true));
            }
            hits
        })
        .collect();
    full.sort_by(|left, right| right.score.total_cmp(&left.score));
    full.into_iter().map(|matched| matched.rc4).collect()
}

fn candidates_for_i(table: &[u8; 256], i: u8, encrypted: &[u8], to_server: bool) -> Vec<Match> {
    let mut hits = Vec::new();
    for j in 0u8..=255 {
        if let Some(m) = verify_candidate(table, i, j, encrypted, to_server) {
            hits.push(m);
        }
    }
    hits
}

fn verify_candidate(
    table: &[u8; 256],
    i: u8,
    j: u8,
    encrypted: &[u8],
    to_server: bool,
) -> Option<Match> {
    let mut rc4 = Rc4::from_state(*table, i, j);
    if to_server {
        rc4.undo(encrypted.len());
    }
    if !rc4.could_be_fresh() {
        return None;
    }

    let mut check = rc4.clone();
    let decrypted = check.apply(encrypted);
    if to_server && check.state().0 != table {
        return None;
    }

    let mut frames = EvaFrameBuf::new();
    frames.push(&decrypted);
    let packets = frames.drain_packets();
    if packets.is_empty() || !plausible_remainder(&frames.take_remaining()) {
        return None;
    }

    let mut score = if to_server && i == j { 0.0 } else { 10.0 };
    for pkt in &packets {
        let Ok(id) = pkt.header_id() else {
            return None;
        };
        if id > 10_000 || pkt.len() > 1_048_576 {
            return None;
        }
        score += score_packet_plausibility(pkt);
    }

    Some(Match { rc4, score })
}

fn plausible_remainder(rest: &[u8]) -> bool {
    if rest.len() < 4 {
        return rest.first().is_none_or(|&b| b == 0);
    }
    let declared = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    (2..=1_048_576).contains(&declared) && rest.len() < declared + 4
}

fn score_packet_plausibility(pkt: &Packet) -> f64 {
    let Some(structure) = predict::predict_structure(pkt) else {
        return -5.0;
    };
    let mut score = 5.0;
    let mut reader = pkt.clone();
    reader.reset();
    for code in structure.bytes() {
        match code {
            b's' => {
                if let Ok(raw) = reader.read_string_bytes() {
                    if raw.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                        score += 4.0;
                    } else if std::str::from_utf8(&raw).is_ok() {
                        score += 2.0;
                    } else {
                        score -= 4.0;
                    }
                }
            }
            b'i' => {
                if let Ok(v) = reader.read_int()
                    && (-1..=10_000).contains(&v)
                {
                    score += 2.0;
                }
            }
            b'B' => {
                let _ = reader.read_bool();
                score += 0.5;
            }
            b'b' => {
                let _ = reader.read_byte();
                score -= 2.0;
            }
            _ => {}
        }
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cracks_fresh_outgoing_table_among_decoys() {
        let mut pkt = Packet::new(2419);
        pkt.push_string("hhus-c900c1318af591295e9cb999f8c5975e.V2");
        pkt.push_int(0);
        let plain = pkt.bytes().to_vec();

        let real = Rc4::from_key(b"shared-diffie-secret-key-bytes");
        let fresh_table = *real.state().0;
        let encrypted = real.clone().apply(&plain);

        let mut tables = Vec::new();
        for idx in 0u8..8 {
            let decoy = Rc4::from_key(&[idx, idx.wrapping_add(17), idx.wrapping_mul(31)]);
            tables.push(*decoy.state().0);
        }
        tables.push(fresh_table);

        let mut cracked = crack_fresh(&tables, &encrypted).expect("fresh rc4 match");
        assert_eq!(cracked.apply(&encrypted), plain);
    }
}
