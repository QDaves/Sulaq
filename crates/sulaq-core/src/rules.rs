use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sulaq_packet::{Direction, Packet, expr};

use crate::CoreError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    Block,
    ReplaceString { find: String, replace: String },
    ReplaceSubstring { find: String, replace: String },
    ReplaceInt { find: i32, replace: i32 },
    ReplaceBytes { find: Vec<u8>, replace: Vec<u8> },
    ReplaceExpression { expression: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptRule {
    pub id: u64,
    pub label: String,
    pub enabled: bool,
    pub direction: Option<Direction>,
    pub header_id: Option<u16>,
    pub packet_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    pub action: RuleAction,
    pub hits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOutcome {
    Pass,
    Block { rule_id: u64 },
    Replace { rule_id: u64, packet: Packet },
}

struct RuleSlot {
    rule: InterceptRule,
    hits: AtomicU64,
}

pub struct RuleBook {
    seq: AtomicU64,
    has_enabled: AtomicBool,
    rules: RwLock<Vec<RuleSlot>>,
}

impl RuleBook {
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
            has_enabled: AtomicBool::new(false),
            rules: RwLock::new(Vec::new()),
        }
    }

    pub fn add(&self, mut rule: InterceptRule) -> InterceptRule {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        rule.id = id;
        rule.hits = 0;
        if let Ok(mut guard) = self.rules.write() {
            if rule.enabled {
                self.has_enabled.store(true, Ordering::Release);
            }
            guard.push(RuleSlot {
                rule: rule.clone(),
                hits: AtomicU64::new(0),
            });
        }
        rule
    }

    pub fn update(&self, id: u64, mut updated: InterceptRule) -> Result<(), CoreError> {
        let mut guard = self
            .rules
            .write()
            .map_err(|_| CoreError::RuleNotFound(id))?;
        let slot = guard
            .iter_mut()
            .find(|s| s.rule.id == id)
            .ok_or(CoreError::RuleNotFound(id))?;
        updated.id = id;
        updated.hits = slot.hits.load(Ordering::Relaxed);
        slot.rule = updated;
        self.has_enabled.store(
            guard.iter().any(|s| s.rule.enabled),
            Ordering::Release,
        );
        Ok(())
    }

    pub fn set_enabled(&self, id: u64, enabled: bool) -> Result<(), CoreError> {
        let mut guard = self
            .rules
            .write()
            .map_err(|_| CoreError::RuleNotFound(id))?;
        let slot = guard
            .iter_mut()
            .find(|s| s.rule.id == id)
            .ok_or(CoreError::RuleNotFound(id))?;
        slot.rule.enabled = enabled;
        self.has_enabled.store(
            guard.iter().any(|s| s.rule.enabled),
            Ordering::Release,
        );
        Ok(())
    }

    pub fn set_all_enabled(&self, enabled: bool) {
        if let Ok(mut guard) = self.rules.write() {
            for slot in guard.iter_mut() {
                slot.rule.enabled = enabled;
            }
            self.has_enabled
                .store(enabled && !guard.is_empty(), Ordering::Release);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.rules.write() {
            guard.clear();
            self.has_enabled.store(false, Ordering::Release);
        }
    }

    pub fn get(&self, id: u64) -> Option<InterceptRule> {
        self.rules.read().ok().and_then(|guard| {
            guard.iter().find(|s| s.rule.id == id).map(|slot| {
                let mut rule = slot.rule.clone();
                rule.hits = slot.hits.load(Ordering::Relaxed);
                rule
            })
        })
    }

    pub fn reconcile_catalog<F>(&self, version: &str, resolve_id: F) -> bool
    where
        F: Fn(Option<Direction>, &str) -> Option<u16>,
    {
        if version.is_empty() || version == "pending" {
            return false;
        }
        let Ok(mut guard) = self.rules.write() else {
            return false;
        };
        let mut changed = false;
        guard.retain_mut(|slot| {
            let rule = &mut slot.rule;
            if let Some(name) = rule.packet_name.as_deref() {
                if let Some(new_id) = resolve_id(rule.direction, name)
                    && (rule.header_id != Some(new_id) || rule.client_version.as_deref() != Some(version))
                {
                    rule.header_id = Some(new_id);
                    rule.client_version = Some(version.to_owned());
                    changed = true;
                }
                return true;
            }
            if rule.header_id.is_some() {
                if let Some(prev) = rule.client_version.as_deref() {
                    if prev != version {
                        changed = true;
                        return false;
                    }
                } else {
                    rule.client_version = Some(version.to_owned());
                    changed = true;
                }
            }
            true
        });
        if changed {
            self.has_enabled
                .store(guard.iter().any(|s| s.rule.enabled), Ordering::Release);
        }
        changed
    }

    pub fn remove(&self, id: u64) -> Result<(), CoreError> {
        let mut guard = self
            .rules
            .write()
            .map_err(|_| CoreError::RuleNotFound(id))?;
        let before = guard.len();
        guard.retain(|s| s.rule.id != id);
        if guard.len() == before {
            return Err(CoreError::RuleNotFound(id));
        }
        self.has_enabled.store(
            guard.iter().any(|s| s.rule.enabled),
            Ordering::Release,
        );
        Ok(())
    }

    pub fn list(&self) -> Vec<InterceptRule> {
        self.rules
            .read()
            .map(|guard| {
                guard
                    .iter()
                    .map(|slot| {
                        let mut rule = slot.rule.clone();
                        rule.hits = slot.hits.load(Ordering::Relaxed);
                        rule
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn evaluate<F>(
        &self,
        direction: Direction,
        header_id: u16,
        packet_name: Option<&str>,
        packet: &Packet,
        resolve_header: F,
    ) -> RuleOutcome
    where
        F: Fn(Direction, &str) -> Option<u16>,
    {
        if !self.has_enabled.load(Ordering::Acquire) {
            return RuleOutcome::Pass;
        }
        let Ok(guard) = self.rules.read() else {
            return RuleOutcome::Pass;
        };

        let mut owned: Option<Packet> = None;
        let mut modified_by: Option<u64> = None;

        for slot in guard.iter() {
            let rule = &slot.rule;
            if !rule.enabled {
                continue;
            }
            if let Some(dir) = rule.direction
                && dir != direction
            {
                continue;
            }
            let header_matches = match (rule.header_id, rule.packet_name.as_deref()) {
                (_, Some(target_name)) if packet_name.is_some() => {
                    packet_name.is_some_and(|n| n.eq_ignore_ascii_case(target_name))
                }
                (Some(hid), _) => hid == header_id,
                (None, Some(_)) => false,
                (None, None) => true,
            };
            if !header_matches {
                continue;
            }

            let active = owned.as_ref().unwrap_or(packet);
            match &rule.action {
                RuleAction::Block => {
                    slot.hits.fetch_add(1, Ordering::Relaxed);
                    return RuleOutcome::Block { rule_id: rule.id };
                }
                RuleAction::ReplaceString { find, replace } => {
                    if let Some(updated) = replace_framed_string(active, find, replace) {
                        slot.hits.fetch_add(1, Ordering::Relaxed);
                        owned = Some(updated);
                        modified_by = Some(rule.id);
                    }
                }
                RuleAction::ReplaceSubstring { find, replace } => {
                    if let Some(updated) = replace_framed_substring(active, find, replace) {
                        slot.hits.fetch_add(1, Ordering::Relaxed);
                        owned = Some(updated);
                        modified_by = Some(rule.id);
                    }
                }
                RuleAction::ReplaceInt { find, replace } => {
                    if let Some(updated) = replace_framed_int(active, *find, *replace) {
                        slot.hits.fetch_add(1, Ordering::Relaxed);
                        owned = Some(updated);
                        modified_by = Some(rule.id);
                    }
                }
                RuleAction::ReplaceBytes { find, replace } => {
                    if !find.is_empty()
                        && let Some(updated) = replace_bytes_in_payload(active, find, replace)
                    {
                        slot.hits.fetch_add(1, Ordering::Relaxed);
                        owned = Some(updated);
                        modified_by = Some(rule.id);
                    }
                }
                RuleAction::ReplaceExpression { expression } => {
                    if let Ok(mut parsed) = expr::parse_expr(expression) {
                        if parsed.is_incomplete()
                            && let Some(ident) = parsed.identifier()
                        {
                            let target_dir = parsed.identifier_direction().unwrap_or(direction);
                            if let Some(resolved_id) = resolve_header(target_dir, ident) {
                                let _ = parsed.complete(resolved_id);
                            }
                        }
                        if !parsed.is_incomplete() && !parsed.is_corrupted() {
                            parsed.set_edited(true);
                            parsed.fix_length();
                            slot.hits.fetch_add(1, Ordering::Relaxed);
                            owned = Some(parsed);
                            modified_by = Some(rule.id);
                        }
                    }
                }
            }
        }

        match (modified_by, owned) {
            (Some(rule_id), Some(packet)) => RuleOutcome::Replace { rule_id, packet },
            _ => RuleOutcome::Pass,
        }
    }
}

impl Default for RuleBook {
    fn default() -> Self {
        Self::new()
    }
}

fn replace_framed_string(packet: &Packet, find: &str, replace: &str) -> Option<Packet> {
    if find.is_empty() || find == replace {
        return None;
    }
    let find_bytes = find.as_bytes();
    let replace_bytes = replace.as_bytes();
    let find_len = u16::try_from(find_bytes.len()).ok()?;
    let replace_len = u16::try_from(replace_bytes.len()).ok()?;
    let mut needle = Vec::with_capacity(2 + find_bytes.len());
    needle.extend_from_slice(&find_len.to_be_bytes());
    needle.extend_from_slice(find_bytes);

    let mut sub = Vec::with_capacity(2 + replace_bytes.len());
    sub.extend_from_slice(&replace_len.to_be_bytes());
    sub.extend_from_slice(replace_bytes);

    replace_bytes_in_payload(packet, &needle, &sub)
}

fn replace_framed_substring(packet: &Packet, find: &str, replace: &str) -> Option<Packet> {
    if find.is_empty() || find == replace {
        return None;
    }
    let start = Packet::HEADER_OFFSET;
    let raw = packet.bytes();
    if raw.len() < start + 2 {
        return None;
    }
    let payload = &raw[start..];
    let min_len = find.len();
    let allow_ctrl = find
        .bytes()
        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'));

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..start]);
    let mut pos = 0;
    let mut changed = false;

    while pos < payload.len() {
        if pos + 2 <= payload.len() {
            let slen = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            if slen >= min_len
                && pos + 2 + slen <= payload.len()
                && let Ok(text) = std::str::from_utf8(&payload[pos + 2..pos + 2 + slen])
                && (allow_ctrl
                    || !text
                        .bytes()
                        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
                && text.contains(find)
            {
                let updated = text.replace(find, replace);
                if let Ok(new_len) = u16::try_from(updated.len()) {
                    out.extend_from_slice(&new_len.to_be_bytes());
                    out.extend_from_slice(updated.as_bytes());
                    pos += 2 + slen;
                    changed = true;
                    continue;
                }
            }
        }
        out.push(payload[pos]);
        pos += 1;
    }

    if !changed {
        return None;
    }
    let mut next = Packet::from_bytes(out);
    next.set_edited(true);
    next.fix_length();
    Some(next)
}

fn replace_framed_int(packet: &Packet, find: i32, replace: i32) -> Option<Packet> {
    if find == replace {
        return None;
    }
    replace_bytes_in_payload(packet, &find.to_be_bytes(), &replace.to_be_bytes())
}

fn replace_bytes_in_payload(packet: &Packet, find: &[u8], replace: &[u8]) -> Option<Packet> {
    let start = Packet::HEADER_OFFSET;
    let raw = packet.bytes();
    if raw.len() < start || find.is_empty() {
        return None;
    }
    let payload = &raw[start..];
    let first = payload.windows(find.len()).position(|window| window == find)?;

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..start + first]);
    out.extend_from_slice(replace);

    let mut pos = first + find.len();
    while pos < payload.len() {
        if pos + find.len() <= payload.len() && &payload[pos..pos + find.len()] == find {
            out.extend_from_slice(replace);
            pos += find.len();
        } else {
            out.push(payload[pos]);
            pos += 1;
        }
    }

    let mut next = Packet::from_bytes(out);
    next.set_edited(true);
    next.fix_length();
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packet(header: u16, body: &str) -> Packet {
        let mut p = Packet::new(header);
        p.push_string(body);
        p
    }

    #[test]
    fn fast_path_passes_and_atomic_hits_track_matches() {
        let book = RuleBook::new();
        let pkt = sample_packet(42, "hello");
        let no_resolve = |_, _: &str| None;
        assert_eq!(book.evaluate(Direction::ToServer, 42, Some("Chat"), &pkt, no_resolve), RuleOutcome::Pass);

        let added = book.add(InterceptRule {
            id: 0,
            label: "swap".to_owned(),
            enabled: true,
            direction: Some(Direction::ToServer),
            header_id: Some(42),
            packet_name: None,
            client_version: None,
            action: RuleAction::ReplaceString {
                find: "hello".to_owned(),
                replace: "world".to_owned(),
            },
            hits: 0,
        });

        match book.evaluate(Direction::ToServer, 42, Some("Chat"), &pkt, no_resolve) {
            RuleOutcome::Replace { rule_id, packet } => {
                assert_eq!(rule_id, added.id);
                assert!(packet.bytes().windows(5).any(|w| w == b"world"));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(book.list()[0].hits, 1);

        book.set_enabled(added.id, false).unwrap();
        assert_eq!(book.evaluate(Direction::ToServer, 42, Some("Chat"), &pkt, no_resolve), RuleOutcome::Pass);
    }

    #[test]
    fn replaces_substring_inside_framed_strings_and_updates_lengths() {
        let book = RuleBook::new();
        let mut pkt = Packet::new(216);
        pkt.push_int(99);
        pkt.push_string("hello habbo world");
        pkt.push_int(-1);

        book.add(InterceptRule {
            id: 0,
            label: String::new(),
            enabled: true,
            direction: Some(Direction::ToServer),
            header_id: None,
            packet_name: None,
            client_version: None,
            action: RuleAction::ReplaceSubstring {
                find: "habbo".to_owned(),
                replace: "sulaq!".to_owned(),
            },
            hits: 0,
        });

        match book.evaluate(Direction::ToServer, 216, Some("Chat"), &pkt, |_, _| None) {
            RuleOutcome::Replace { mut packet, .. } => {
                assert_eq!(packet.header_id(), Ok(216));
                assert_eq!(packet.read_int().unwrap(), 99);
                assert_eq!(packet.read_string().unwrap(), "hello sulaq! world");
                assert_eq!(packet.read_int().unwrap(), -1);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn replaces_packet_resolving_named_header() {
        let book = RuleBook::new();
        let pkt = sample_packet(216, "old");

        book.add(InterceptRule {
            id: 0,
            label: String::new(),
            enabled: true,
            direction: Some(Direction::ToServer),
            header_id: Some(216),
            packet_name: None,
            client_version: None,
            action: RuleAction::ReplaceExpression {
                expression: "{out:Shout}{s:\"boom\"}{i:0}".to_owned(),
            },
            hits: 0,
        });

        let resolver = |dir: Direction, name: &str| {
            (dir == Direction::ToServer && name == "Shout").then_some(2052)
        };
        match book.evaluate(Direction::ToServer, 216, Some("Chat"), &pkt, resolver) {
            RuleOutcome::Replace { mut packet, .. } => {
                assert_eq!(packet.header_id(), Ok(2052));
                assert_eq!(packet.read_string().unwrap(), "boom");
                assert_eq!(packet.read_int().unwrap(), 0);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn reconciles_named_rules_and_drops_raw_id_rules_on_new_client() {
        let book = RuleBook::new();
        book.add(InterceptRule {
            id: 0,
            label: "named".to_owned(),
            enabled: true,
            direction: Some(Direction::ToServer),
            header_id: Some(216),
            packet_name: Some("Chat".to_owned()),
            client_version: Some("140_classic".to_owned()),
            action: RuleAction::Block,
            hits: 0,
        });
        book.add(InterceptRule {
            id: 0,
            label: "raw".to_owned(),
            enabled: true,
            direction: Some(Direction::ToServer),
            header_id: Some(1234),
            packet_name: None,
            client_version: Some("140_classic".to_owned()),
            action: RuleAction::Block,
            hits: 0,
        });
        book.add(InterceptRule {
            id: 0,
            label: "global".to_owned(),
            enabled: true,
            direction: None,
            header_id: None,
            packet_name: None,
            client_version: None,
            action: RuleAction::ReplaceSubstring {
                find: "a".to_owned(),
                replace: "b".to_owned(),
            },
            hits: 0,
        });

        let changed = book.reconcile_catalog("141_classic", |dir, name| {
            (dir == Some(Direction::ToServer) && name == "Chat").then_some(999)
        });
        assert!(changed);

        let list = book.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].packet_name.as_deref(), Some("Chat"));
        assert_eq!(list[0].header_id, Some(999));
        assert_eq!(list[0].client_version.as_deref(), Some("141_classic"));
        assert_eq!(list[1].label, "global");
    }
}
