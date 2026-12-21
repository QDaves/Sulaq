use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};

use super::matcher::blocks;

const KEYWORDS: [&str; 52] = [
    "if", "do", "in", "of", "for", "let", "new", "try", "var", "case", "else", "enum", "eval", "null", "this", "true", "void",
    "with", "break", "catch", "class", "const", "false", "super", "throw", "while", "yield", "async", "await", "delete",
    "export", "import", "return", "static", "switch", "typeof", "default", "extends", "finally", "package", "private",
    "continue", "debugger", "function", "arguments", "interface", "protected", "implements", "instanceof", "get", "set",
    "Math",
];
const GAP_LIMIT: usize = 4_000_000;
const MAJORITY: f64 = 0.8;

struct Chunk {
    key: u64,
    labels: Vec<(usize, usize)>,
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

fn label_at(bytes: &[u8], start: usize) -> bool {
    start + 16 <= bytes.len()
        && bytes[start] == b'_'
        && matches!(bytes[start + 1], b'r' | b'i')
        && bytes[start + 2..start + 16].iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && bytes.get(start + 16).is_none_or(|&next| !is_word(next))
        && (start == 0 || !is_word(bytes[start - 1]))
}

fn chunks(source: &str) -> Vec<Chunk> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && !matches!(bytes[end], b';' | b'{' | b'}') {
            end += 1;
        }
        end = (end + 1).min(bytes.len());
        out.push(chunk(bytes, start, end));
        start = end;
    }
    out
}

fn chunk(bytes: &[u8], start: usize, end: usize) -> Chunk {
    let mut hasher = DefaultHasher::new();
    let mut labels = Vec::new();
    let mut cursor = start;
    while cursor < end {
        let byte = bytes[cursor];
        if label_at(bytes, cursor) && cursor + 16 <= end {
            labels.push((cursor, cursor + 16));
            (1u8, bytes[cursor + 1]).hash(&mut hasher);
            cursor += 16;
            continue;
        }
        if is_word(byte) && !byte.is_ascii_digit() && (cursor == start || !is_word(bytes[cursor - 1])) {
            let mut stop = cursor;
            while stop < end && is_word(bytes[stop]) {
                stop += 1;
            }
            let word = &bytes[cursor..stop];
            let after_dot = cursor > 0 && bytes[cursor - 1] == b'.';
            let short = word.len() <= 4 && !KEYWORDS.iter().any(|keyword| keyword.as_bytes() == word);
            if short && !after_dot {
                2u8.hash(&mut hasher);
            } else {
                word.hash(&mut hasher);
            }
            cursor = stop;
            continue;
        }
        byte.hash(&mut hasher);
        cursor += 1;
    }
    Chunk { key: hasher.finish(), labels }
}

fn increasing(pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut tails: Vec<usize> = Vec::new();
    let mut slots: Vec<usize> = Vec::new();
    let mut previous = vec![usize::MAX; pairs.len()];
    for (index, &(_, value)) in pairs.iter().enumerate() {
        let position = tails.partition_point(|&tail| pairs[tail].1 < value);
        if position > 0 {
            previous[index] = slots[position - 1];
        }
        if position == tails.len() {
            tails.push(index);
            slots.push(index);
        } else {
            tails[position] = index;
            slots[position] = index;
        }
    }
    let mut out = Vec::new();
    let mut cursor = slots.last().copied().unwrap_or(usize::MAX);
    while cursor != usize::MAX {
        out.push(pairs[cursor]);
        cursor = previous[cursor];
    }
    out.reverse();
    out
}

pub fn label_map(old: &str, new: &str) -> HashMap<String, String> {
    let left = chunks(old);
    let right = chunks(new);
    let mut left_counts: HashMap<u64, (usize, usize)> = HashMap::new();
    for (slot, item) in left.iter().enumerate() {
        let entry = left_counts.entry(item.key).or_insert((0, slot));
        entry.0 += 1;
    }
    let mut right_counts: HashMap<u64, (usize, usize)> = HashMap::new();
    for (slot, item) in right.iter().enumerate() {
        let entry = right_counts.entry(item.key).or_insert((0, slot));
        entry.0 += 1;
    }
    let mut anchors: Vec<(usize, usize)> = left_counts
        .iter()
        .filter(|(_, (count, _))| *count == 1)
        .filter_map(|(key, &(_, slot))| right_counts.get(key).filter(|(count, _)| *count == 1).map(|&(_, other)| (slot, other)))
        .collect();
    anchors.sort_unstable();
    let anchors = increasing(&anchors);
    let mut votes: HashMap<&str, HashMap<&str, u32>> = HashMap::new();
    let mut zip = |a: usize, b: usize| {
        let (x, y) = (&left[a], &right[b]);
        if x.labels.len() != y.labels.len() {
            return;
        }
        for (&(p, q), &(r, s)) in x.labels.iter().zip(&y.labels) {
            *votes.entry(&old[p..q]).or_default().entry(&new[r..s]).or_default() += 1;
        }
    };
    let mut previous = (0usize, 0usize);
    let mut bounds = anchors.clone();
    bounds.push((left.len(), right.len()));
    for (index, &(a, b)) in bounds.iter().enumerate() {
        let (start_a, start_b) = previous;
        if a > start_a && b > start_b && (a - start_a) * (b - start_b) < GAP_LIMIT {
            let keys_a: Vec<u64> = left[start_a..a].iter().map(|item| item.key).collect();
            let keys_b: Vec<u64> = right[start_b..b].iter().map(|item| item.key).collect();
            for block in blocks(&keys_a, &keys_b) {
                for offset in 0..block.size {
                    zip(start_a + block.left + offset, start_b + block.right + offset);
                }
            }
        }
        if index < anchors.len() {
            zip(a, b);
        }
        previous = (a + 1, b + 1);
    }
    let mut chosen: BTreeMap<&str, &str> = BTreeMap::new();
    for (from, counts) in &votes {
        let total: u32 = counts.values().sum();
        if let Some((to, count)) = counts.iter().max_by(|x, y| x.1.cmp(y.1).then(y.0.cmp(x.0)))
            && f64::from(*count) >= MAJORITY * f64::from(total)
            && from.as_bytes().get(1) == to.as_bytes().get(1)
        {
            chosen.insert(from, to);
        }
    }
    let mut targets: HashMap<&str, usize> = HashMap::new();
    for to in chosen.values() {
        *targets.entry(to).or_default() += 1;
    }
    chosen
        .into_iter()
        .filter(|(_, to)| targets[to] == 1)
        .map(|(from, to)| (from.to_owned(), to.to_owned()))
        .collect()
}

pub fn relabel<'a>(labels: &'a HashMap<String, String>, class: &str) -> Option<&'a str> {
    labels.get(class).map(String::as_str)
}
