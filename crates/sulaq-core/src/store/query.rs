use std::fmt::Write;

use sulaq_packet::{Direction, HeaderMeta, Packet, expr};

use super::filter::CompiledFilter;
use super::{LogFilter, PacketDetail, PacketLog, PacketRow, ROW_EXPRESSION_MAX_CHARS, StoredPacket, ViewportPage};

impl PacketLog {
    pub fn query_viewport(&self, filter: &LogFilter, offset: usize, limit: usize) -> ViewportPage {
        let Ok(guard) = self.entries.read() else {
            return ViewportPage {
                total_stored: 0,
                total_in_scope: 0,
                total_matched: 0,
                offset,
                rows: Vec::new(),
            };
        };

        let scope = self.scope(filter.slot);
        let total_stored = guard.len();

        if scope.is_all() && filter.is_unfiltered() {
            let end = offset.saturating_add(limit).min(total_stored);
            let mut rows = Vec::with_capacity(end.saturating_sub(offset));
            for index in offset..end {
                if let Some(entry) = guard.get(index) {
                    rows.push(PacketRow {
                        seq: entry.seq,
                        session_id: entry.session_id,
                        timestamp_ms: entry.timestamp_ms,
                        direction: entry.direction,
                        header_id: entry.header_id,
                        name: entry.meta.as_ref().and_then(|m| m.name.clone()),
                        size: entry.bytes.len(),
                        blocked: entry.blocked,
                        edited: entry.edited,
                        preview: entry.preview(),
                    });
                }
            }
            return ViewportPage {
                total_stored,
                total_in_scope: total_stored,
                total_matched: total_stored,
                offset,
                rows,
            };
        }

        let compiled = CompiledFilter::new(filter);

        let mut total_in_scope = 0usize;
        let mut total_matched = 0usize;
        let mut rows = Vec::with_capacity(limit.min(512));

        for entry in guard.iter() {
            if !scope.admits(entry.session_id) {
                continue;
            }
            total_in_scope += 1;
            if !compiled.matches(entry) {
                continue;
            }
            if total_matched >= offset && rows.len() < limit {
                rows.push(PacketRow {
                    seq: entry.seq,
                    session_id: entry.session_id,
                    timestamp_ms: entry.timestamp_ms,
                    direction: entry.direction,
                    header_id: entry.header_id,
                    name: entry.meta.as_ref().and_then(|m| m.name.clone()),
                    size: entry.bytes.len(),
                    blocked: entry.blocked,
                    edited: entry.edited,
                    preview: entry.preview(),
                });
            }
            total_matched += 1;
        }

        ViewportPage {
            total_stored,
            total_in_scope,
            total_matched,
            offset,
            rows,
        }
    }

    pub fn first_seq(&self) -> Option<u64> {
        self.entries
            .read()
            .ok()
            .and_then(|guard| guard.front().map(|entry| entry.seq))
    }

    pub fn query_counts(&self, filter: &LogFilter) -> (usize, Option<u64>, u64, usize, usize) {
        let Ok(guard) = self.entries.read() else {
            return (0, None, self.latest_seq(), 0, 0);
        };
        let total_stored = guard.len();
        let first_seq = guard.front().map(|entry| entry.seq);
        let next_seq = self.latest_seq();
        let scope = self.scope(filter.slot);
        if scope.is_all() && filter.is_unfiltered() {
            return (total_stored, first_seq, next_seq, total_stored, total_stored);
        }
        let compiled = CompiledFilter::new(filter);
        let mut total_in_scope = 0usize;
        let mut total_matched = 0usize;
        for entry in guard.iter() {
            if !scope.admits(entry.session_id) {
                continue;
            }
            total_in_scope += 1;
            if compiled.matches(entry) {
                total_matched += 1;
            }
        }
        (total_stored, first_seq, next_seq, total_in_scope, total_matched)
    }

    pub fn count_since(
        &self,
        filter: &LogFilter,
        expected_len: usize,
        expected_first: Option<u64>,
        prev_next_seq: u64,
    ) -> Option<(usize, Option<u64>, u64, usize, usize, usize)> {
        let expected = expected_first?;
        let guard = self.entries.read().ok()?;
        let first_seq = guard.front().map(|entry| entry.seq)?;
        let next_seq = self.latest_seq();
        if next_seq < prev_next_seq {
            return None;
        }
        let total_stored = guard.len();
        let scope = self.scope(filter.slot);
        if scope.is_all() && filter.is_unfiltered() {
            if first_seq < expected {
                return None;
            }
            let dropped = usize::try_from(first_seq - expected).ok()?;
            if dropped >= expected_len {
                return None;
            }
            let kept = expected_len - dropped;
            let added = total_stored.checked_sub(kept)?;
            return Some((total_stored, Some(first_seq), next_seq, dropped, added, added));
        }
        if first_seq != expected {
            return None;
        }
        let start = guard.partition_point(|entry| entry.seq < prev_next_seq);
        if start != expected_len {
            return None;
        }
        let compiled = CompiledFilter::new(filter);
        let mut delta_in_scope = 0usize;
        let mut delta_matched = 0usize;
        for index in start..total_stored {
            if let Some(entry) = guard.get(index) {
                if !scope.admits(entry.session_id) {
                    continue;
                }
                delta_in_scope += 1;
                if compiled.matches(entry) {
                    delta_matched += 1;
                }
            }
        }
        Some((total_stored, Some(first_seq), next_seq, 0, delta_in_scope, delta_matched))
    }

    pub fn holds(&self, slot: Option<usize>, seq: u64) -> bool {
        let Ok(guard) = self.entries.read() else {
            return false;
        };
        guard
            .binary_search_by_key(&seq, |entry| entry.seq)
            .ok()
            .and_then(|index| guard.get(index))
            .is_some_and(|entry| self.scope(slot).admits(entry.session_id))
    }

    pub fn position(&self, filter: &LogFilter, seq: u64) -> Option<usize> {
        let guard = self.entries.read().ok()?;
        let index = guard.binary_search_by_key(&seq, |entry| entry.seq).ok()?;
        let scope = self.scope(filter.slot);
        if scope.is_all() && filter.is_unfiltered() {
            return Some(index);
        }
        let compiled = CompiledFilter::new(filter);
        let listed = |entry: &StoredPacket| scope.admits(entry.session_id) && compiled.matches(entry);
        listed(guard.get(index)?).then(|| guard.iter().take(index).filter(|entry| listed(entry)).count())
    }

    pub fn detail(&self, seq: u64) -> Option<PacketDetail> {
        self.detail_with_lookup(seq, |_, _| None)
    }

    pub fn detail_with_lookup<F>(&self, seq: u64, lookup: F) -> Option<PacketDetail>
    where
        F: FnOnce(Direction, u16) -> Option<HeaderMeta>,
    {
        let guard = self.entries.read().ok()?;
        let entry = guard
            .binary_search_by_key(&seq, |e| e.seq)
            .ok()
            .and_then(|idx| guard.get(idx))?;

        let fallback = if entry
            .meta
            .as_ref()
            .is_some_and(|meta| meta.name.is_some() || meta.hash.is_some())
        {
            None
        } else {
            lookup(entry.direction, entry.header_id)
        };
        let effective = entry.effective_meta(fallback.as_ref());
        Some(PacketDetail {
            seq: entry.seq,
            session_id: entry.session_id,
            timestamp_ms: entry.timestamp_ms,
            direction: entry.direction,
            header_id: entry.header_id,
            name: effective.and_then(|m| m.name.clone()),
            hash: effective.and_then(|m| m.hash.clone()),
            structure: effective.and_then(|m| m.structure.clone()),
            size: entry.bytes.len(),
            blocked: entry.blocked,
            edited: entry.edited,
            display: expr::to_display(&entry.bytes),
            expression: entry.expression(effective),
            hex: format_hex(&entry.bytes),
        })
    }

    pub fn packet_by_seq(&self, seq: u64) -> Option<(u64, Direction, Packet)> {
        let guard = self.entries.read().ok()?;
        let entry = guard
            .binary_search_by_key(&seq, |entry| entry.seq)
            .ok()
            .and_then(|index| guard.get(index))?;
        Some((entry.session_id, entry.direction, entry.packet()))
    }

    pub fn row_expressions(&self, requests: &[(u64, Option<HeaderMeta>)]) -> Vec<String> {
        let Ok(guard) = self.entries.read() else {
            return vec![String::new(); requests.len()];
        };
        requests
            .iter()
            .map(|(seq, fallback)| {
                let Some(entry) = guard
                    .binary_search_by_key(seq, |item| item.seq)
                    .ok()
                    .and_then(|index| guard.get(index))
                else {
                    return String::new();
                };
                let formatted = entry.expression(entry.effective_meta(fallback.as_ref()));
                if formatted.is_empty() {
                    formatted
                } else {
                    truncate_chars(&formatted, ROW_EXPRESSION_MAX_CHARS)
                }
            })
            .collect()
    }

    pub fn snapshot_filtered(&self, filter: &LogFilter) -> Vec<PacketDetail> {
        let Ok(guard) = self.entries.read() else {
            return Vec::new();
        };
        let compiled = CompiledFilter::new(filter);
        let scope = self.scope(filter.slot);
        let mut out = Vec::new();
        for entry in guard.iter() {
            if !scope.admits(entry.session_id) || !compiled.matches(entry) {
                continue;
            }
            let meta = entry.meta.as_deref();
            out.push(PacketDetail {
                seq: entry.seq,
                session_id: entry.session_id,
                timestamp_ms: entry.timestamp_ms,
                direction: entry.direction,
                header_id: entry.header_id,
                name: meta.and_then(|meta| meta.name.clone()),
                hash: meta.and_then(|meta| meta.hash.clone()),
                structure: meta.and_then(|meta| meta.structure.clone()),
                size: entry.bytes.len(),
                blocked: entry.blocked,
                edited: entry.edited,
                display: expr::to_display(&entry.bytes),
                expression: entry.expression(meta),
                hex: format_hex(&entry.bytes),
            });
        }
        out
    }

    #[cfg(feature = "debug-tools")]
    pub fn approx_bytes(&self) -> usize {
        self.entries
            .read()
            .map(|ring| ring.bytes + ring.len() * std::mem::size_of::<StoredPacket>())
            .unwrap_or(0)
    }
}

pub(super) fn truncate_chars(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}
