use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Deref;
use std::sync::{Arc, RwLock};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sulaq_headers::extract::live::SessionTag;
use sulaq_packet::{Direction, HeaderMeta, Packet, expr};

mod filter;
mod query;

use query::truncate_chars;

pub const DEFAULT_CAPACITY: usize = 25_000;
const BYTE_BUDGET: usize = 32 * 1024 * 1024;
const SHRINK_FLOOR: usize = 4096;
const PREVIEW_MAX_CHARS: usize = 140;
const ROW_EXPRESSION_MAX_CHARS: usize = 512;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogFilter {
    #[serde(default)]
    pub slot: Option<usize>,
    pub direction: Option<Direction>,
    pub header_ids: Vec<u16>,
    pub hidden_headers: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_terms: Vec<String>,
    pub query: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tentative_matches: Vec<(Direction, u16)>,
    pub blocked_only: bool,
    pub edited_only: bool,
}

impl LogFilter {
    pub fn is_unfiltered(&self) -> bool {
        self.direction.is_none()
            && self.header_ids.is_empty()
            && self.hidden_headers.is_empty()
            && self.excluded_headers.is_empty()
            && self.excluded_terms.is_empty()
            && self.query.trim().is_empty()
            && !self.blocked_only
            && !self.edited_only
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketRow {
    pub seq: u64,
    pub session_id: u64,
    pub timestamp_ms: u64,
    pub direction: Direction,
    pub header_id: u16,
    pub name: Option<String>,
    pub size: usize,
    pub blocked: bool,
    pub edited: bool,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewportPage {
    pub total_stored: usize,
    pub total_in_scope: usize,
    pub total_matched: usize,
    pub offset: usize,
    pub rows: Vec<PacketRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketDetail {
    pub seq: u64,
    pub session_id: u64,
    pub timestamp_ms: u64,
    pub direction: Direction,
    pub header_id: u16,
    pub name: Option<String>,
    pub hash: Option<String>,
    pub structure: Option<String>,
    pub size: usize,
    pub blocked: bool,
    pub edited: bool,
    pub display: String,
    pub expression: String,
    pub hex: String,
}

struct StoredPacket {
    seq: u64,
    session_id: u64,
    timestamp_ms: u64,
    bytes: Box<[u8]>,
    meta: Option<Arc<HeaderMeta>>,
    header_id: u16,
    direction: Direction,
    blocked: bool,
    edited: bool,
}

impl StoredPacket {
    fn packet(&self) -> Packet {
        Packet::from_bytes(self.bytes.to_vec())
    }

    fn preview(&self) -> String {
        truncate_chars(&expr::to_display(&self.bytes), PREVIEW_MAX_CHARS)
    }

    fn effective_meta<'a>(&'a self, fallback: Option<&'a HeaderMeta>) -> Option<&'a HeaderMeta> {
        match (self.meta.as_deref(), fallback) {
            (Some(meta), _) if meta.name.is_some() || meta.hash.is_some() => Some(meta),
            (_, Some(meta)) => Some(meta),
            (stored, None) => stored,
        }
    }

    fn expression(&self, meta: Option<&HeaderMeta>) -> String {
        if self.bytes.len() >= 3000 {
            return String::new();
        }
        expr::to_expression(&self.packet(), meta)
    }
}

const IMPORTED_SESSIONS: u64 = 1 << 48;
const IMPORT_STRIDE: u64 = 1 << 32;

#[derive(Default)]
struct Ring {
    packets: VecDeque<StoredPacket>,
    bytes: usize,
}

impl Ring {
    fn push(&mut self, packet: StoredPacket, capacity: usize) {
        let incoming = packet.bytes.len();
        while !self.packets.is_empty() && (self.packets.len() >= capacity || self.bytes + incoming > BYTE_BUDGET) {
            self.drop_oldest();
        }
        self.bytes += incoming;
        self.packets.push_back(packet);
    }

    fn drop_oldest(&mut self) {
        if let Some(dropped) = self.packets.pop_front() {
            self.bytes -= dropped.bytes.len();
        }
    }

    fn retain(&mut self, keep: impl FnMut(&StoredPacket) -> bool) {
        self.packets.retain(keep);
        self.bytes = self.packets.iter().map(|packet| packet.bytes.len()).sum();
        if self.packets.capacity() > SHRINK_FLOOR && self.packets.len() < self.packets.capacity() / 4 {
            self.packets.shrink_to((self.packets.len() * 2).max(SHRINK_FLOOR));
        }
    }
}

impl Deref for Ring {
    type Target = VecDeque<StoredPacket>;

    fn deref(&self) -> &Self::Target {
        &self.packets
    }
}

pub struct PacketLog {
    capacity: usize,
    seq: AtomicU64,
    meta_revision: AtomicU64,
    entries: RwLock<Ring>,
    metas: RwLock<HashMap<(Direction, u16), Arc<HeaderMeta>>>,
    sessions: RwLock<BTreeMap<u64, SessionTag>>,
    slots: RwLock<HashMap<u64, usize>>,
    import_base: AtomicU64,
    imports: AtomicUsize,
    #[cfg(feature = "debug-tools")]
    recorder: RwLock<Option<std::sync::Arc<crate::recorder::Recorder>>>,
}

pub struct ImportHold<'a>(&'a AtomicUsize);

impl Drop for ImportHold<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum Scope {
    All,
    Only(Vec<u64>),
    Except(Vec<u64>),
}

impl Scope {
    fn is_all(&self) -> bool {
        match self {
            Self::All => true,
            Self::Except(sessions) => sessions.is_empty(),
            Self::Only(_) => false,
        }
    }

    fn admits(&self, session_id: u64) -> bool {
        match self {
            Self::All => true,
            Self::Only(sessions) => sessions.binary_search(&session_id).is_ok(),
            Self::Except(sessions) => sessions.binary_search(&session_id).is_err(),
        }
    }
}

pub struct RecordEntry {
    pub session_id: u64,
    pub direction: Direction,
    pub packet: Packet,
    pub meta: Option<HeaderMeta>,
    pub blocked: bool,
    pub edited: bool,
}

impl PacketLog {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1024);
        Self {
            capacity: cap,
            seq: AtomicU64::new(1),
            meta_revision: AtomicU64::new(0),
            entries: RwLock::new(Ring { packets: VecDeque::with_capacity(cap.min(512)), bytes: 0 }),
            metas: RwLock::new(HashMap::new()),
            sessions: RwLock::new(BTreeMap::new()),
            slots: RwLock::new(HashMap::new()),
            import_base: AtomicU64::new(IMPORTED_SESSIONS),
            imports: AtomicUsize::new(0),
            #[cfg(feature = "debug-tools")]
            recorder: RwLock::new(None),
        }
    }

    pub fn next_import_base(&self) -> u64 {
        self.import_base.fetch_add(IMPORT_STRIDE, Ordering::Relaxed)
    }

    pub fn hold_sessions(&self) -> ImportHold<'_> {
        self.imports.fetch_add(1, Ordering::AcqRel);
        ImportHold(&self.imports)
    }

    #[cfg(feature = "debug-tools")]
    pub fn set_recorder(&self, recorder: Option<std::sync::Arc<crate::recorder::Recorder>>) {
        if let Ok(mut guard) = self.recorder.write() {
            *guard = recorder;
        }
    }

    #[cfg(feature = "debug-tools")]
    fn recorder(&self) -> Option<std::sync::Arc<crate::recorder::Recorder>> {
        self.recorder.read().ok().and_then(|guard| guard.clone())
    }

    #[cfg(feature = "debug-tools")]
    pub fn end_session(&self, session_id: u64) {
        if let Some(recorder) = self.recorder() {
            recorder.close(session_id);
        }
    }

    pub fn tag_session(&self, tag: SessionTag) {
        #[cfg(feature = "debug-tools")]
        if let Some(recorder) = self.recorder() {
            recorder.open(tag.clone());
        }
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(tag.id, tag);
        }
    }

    pub fn assign_slot(&self, session_id: u64, slot: usize) {
        if let Ok(mut guard) = self.slots.write() {
            guard.insert(session_id, slot);
        }
    }

    pub fn retire_slot(&self, slot: usize, to: usize) {
        let scope = self.scope(Some(slot));
        if let Ok(mut guard) = self.entries.write() {
            guard.retain(|entry| !scope.admits(entry.session_id));
        }
        if let Ok(mut guard) = self.slots.write() {
            for owner in guard.values_mut().filter(|owner| **owner == slot) {
                *owner = to;
            }
        }
    }

    pub fn forget_sessions(&self, live: impl Fn(u64) -> bool) {
        let mut stored = HashSet::new();
        let Ok(guard) = self.entries.read() else {
            return;
        };
        let mut previous = None;
        for entry in guard.iter() {
            if previous != Some(entry.session_id) {
                stored.insert(entry.session_id);
                previous = Some(entry.session_id);
            }
        }
        drop(guard);
        if let Ok(mut guard) = self.slots.write()
            && self.imports.load(Ordering::Acquire) == 0
        {
            guard.retain(|id, _| stored.contains(id) || live(*id));
        }
        if let Ok(mut guard) = self.sessions.write()
            && self.imports.load(Ordering::Acquire) == 0
        {
            guard.retain(|id, _| stored.contains(id) || live(*id));
        }
    }

    fn scope(&self, slot: Option<usize>) -> Scope {
        let Some(slot) = slot else {
            return Scope::All;
        };
        let Ok(guard) = self.slots.read() else {
            return Scope::All;
        };
        let mut sessions: Vec<u64> = if slot == 0 {
            guard.iter().filter(|(_, owner)| **owner != 0).map(|(id, _)| *id).collect()
        } else {
            guard.iter().filter(|(_, owner)| **owner == slot).map(|(id, _)| *id).collect()
        };
        sessions.sort_unstable();
        if slot == 0 { Scope::Except(sessions) } else { Scope::Only(sessions) }
    }

    pub fn session_tags(&self) -> Vec<SessionTag> {
        self.sessions.read().map(|guard| guard.values().cloned().collect()).unwrap_or_default()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn latest_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    pub fn meta_revision(&self) -> u64 {
        self.meta_revision.load(Ordering::Acquire)
    }

    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear_slot(&self, slot: usize) {
        let scope = self.scope(Some(slot));
        if let Ok(mut guard) = self.entries.write() {
            guard.retain(|entry| !scope.admits(entry.session_id));
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.write() {
            *guard = Ring::default();
        }
        if let Ok(mut guard) = self.metas.write() {
            guard.clear();
        }
    }

    fn intern(&self, meta: Option<HeaderMeta>) -> Option<Arc<HeaderMeta>> {
        let meta = meta?;
        let key = (meta.direction, meta.id);
        if let Ok(guard) = self.metas.read()
            && let Some(shared) = guard.get(&key)
            && **shared == meta
        {
            return Some(Arc::clone(shared));
        }
        let shared = Arc::new(meta);
        if let Ok(mut guard) = self.metas.write() {
            guard.insert(key, Arc::clone(&shared));
        }
        Some(shared)
    }

    pub fn record(&self, item: RecordEntry) -> u64 {
        let timestamp_ms = now_ms();
        #[cfg(feature = "debug-tools")]
        if let Some(recorder) = self.recorder() {
            let (session_id, direction, blocked, edited) = (item.session_id, item.direction, item.blocked, item.edited);
            let (packet, meta) = (item.packet.clone(), item.meta.clone());
            let seq = self.record_with_timestamp(item, timestamp_ms);
            recorder.packet(crate::recorder::Captured {
                seq,
                session_id,
                timestamp_ms,
                direction,
                packet,
                meta,
                blocked,
                edited,
            });
            return seq;
        }
        self.record_with_timestamp(item, timestamp_ms)
    }

    pub fn record_with_timestamp(&self, item: RecordEntry, timestamp_ms: u64) -> u64 {
        let header_id = item.packet.header_id().unwrap_or(0);
        let meta = self.intern(item.meta);
        let bytes = item.packet.into_bytes().into_boxed_slice();
        let Ok(mut guard) = self.entries.write() else {
            return self.seq.fetch_add(1, Ordering::Relaxed);
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        guard.push(
            StoredPacket {
                seq,
                session_id: item.session_id,
                timestamp_ms,
                bytes,
                meta,
                header_id,
                direction: item.direction,
                blocked: item.blocked,
                edited: item.edited,
            },
            self.capacity,
        );
        seq
    }

    pub fn backfill_session_meta<F>(&self, session_id: u64, mut lookup: F) -> usize
    where
        F: FnMut(Direction, u16) -> Option<HeaderMeta>,
    {
        let Ok(mut guard) = self.entries.write() else {
            return 0;
        };
        let mut updated = 0usize;
        for entry in guard.packets.iter_mut() {
            if entry.session_id != session_id {
                continue;
            }
            if let Some(meta) = lookup(entry.direction, entry.header_id) {
                entry.meta = self.intern(Some(meta));
                updated += 1;
            }
        }
        drop(guard);
        if updated > 0 {
            self.meta_revision.fetch_add(1, Ordering::AcqRel);
        }
        updated
    }
}

impl Default for PacketLog {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
