use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sulaq_headers::extract::live::{CAPTURE_VERSION, SessionTag};
use sulaq_packet::{ClientKind, Direction, HeaderMeta, Packet, expr};
use tracing::warn;

use crate::capture::{CaptureHeader, CaptureRecord, direction_label};

const QUEUE: usize = 8192;
const IDLE_FLUSH: Duration = Duration::from_secs(1);
const IDLE_CLOSE: Duration = Duration::from_secs(300);
const ROTATE_EVERY: u64 = 64 * 1024 * 1024;
const ROTATE_FILES: u32 = 64;
const EARLY_OUTGOING: u32 = 16;
pub const DEFAULT_MAX_BYTES: u64 = 500 * 1024 * 1024;
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

#[derive(Debug, Clone, Copy)]
pub struct Retention {
    pub max_bytes: u64,
    pub max_age: Duration,
}

impl Default for Retention {
    fn default() -> Self {
        Self { max_bytes: DEFAULT_MAX_BYTES, max_age: DEFAULT_MAX_AGE }
    }
}

pub(crate) struct Captured {
    pub seq: u64,
    pub session_id: u64,
    pub timestamp_ms: u64,
    pub direction: Direction,
    pub packet: Packet,
    pub meta: Option<HeaderMeta>,
    pub blocked: bool,
    pub edited: bool,
}

enum Note {
    Open(SessionTag),
    Packet(Box<Captured>),
    Close(u64),
    Sync(SyncSender<()>),
}

pub struct Recorder {
    tx: Option<SyncSender<Note>>,
    dropped: AtomicU64,
    worker: Option<JoinHandle<()>>,
}

impl Recorder {
    pub fn start(dir: PathBuf, retention: Retention) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let (tx, rx) = sync_channel(QUEUE);
        let worker = std::thread::Builder::new()
            .name("sulaq-recorder".to_owned())
            .spawn(move || Writer::new(dir, retention).run(&rx))?;
        Ok(Self { tx: Some(tx), dropped: AtomicU64::new(0), worker: Some(worker) })
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn sync(&self) {
        let (done_tx, done_rx) = sync_channel(1);
        if let Some(tx) = &self.tx
            && tx.send(Note::Sync(done_tx)).is_ok()
        {
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
        }
    }

    pub(crate) fn open(&self, tag: SessionTag) {
        self.signal(Note::Open(tag));
    }

    pub(crate) fn packet(&self, captured: Captured) {
        self.push(Note::Packet(Box::new(captured)));
    }

    pub(crate) fn close(&self, session_id: u64) {
        self.signal(Note::Close(session_id));
    }

    fn signal(&self, note: Note) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(note);
        }
    }

    fn push(&self, note: Note) {
        let Some(tx) = &self.tx else {
            return;
        };
        if let Err(TrySendError::Full(_)) = tx.try_send(note) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Open {
    path: PathBuf,
    out: BufWriter<File>,
    outgoing: u32,
    used: Instant,
}

struct Writer {
    dir: PathBuf,
    retention: Retention,
    tags: HashMap<u64, SessionTag>,
    files: HashMap<u64, Open>,
    since_rotation: u64,
    created: u32,
    dirty: bool,
    swept: Instant,
}

impl Writer {
    fn new(dir: PathBuf, retention: Retention) -> Self {
        Self { dir, retention, tags: HashMap::new(), files: HashMap::new(), since_rotation: 0, created: 0, dirty: false, swept: Instant::now() }
    }

    fn run(mut self, rx: &Receiver<Note>) {
        self.rotate();
        loop {
            let note = if self.files.is_empty() {
                match rx.recv() {
                    Ok(note) => note,
                    Err(_) => break,
                }
            } else {
                match rx.recv_timeout(IDLE_FLUSH) {
                    Ok(note) => note,
                    Err(RecvTimeoutError::Timeout) => {
                        if self.dirty {
                            self.flush();
                        }
                        self.sweep();
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            };
            if self.swept.elapsed() >= IDLE_FLUSH {
                self.sweep();
            }
            match note {
                Note::Open(tag) => {
                    self.finish(tag.id);
                    self.tags.insert(tag.id, tag);
                }
                Note::Packet(captured) => self.write(*captured),
                Note::Close(id) => {
                    self.finish(id);
                    self.tags.remove(&id);
                }
                Note::Sync(done) => {
                    self.flush();
                    let _ = done.send(());
                }
            }
        }
        let ids: Vec<u64> = self.files.keys().copied().collect();
        for id in ids {
            self.finish(id);
        }
    }

    fn write(&mut self, mut captured: Captured) {
        if !self.files.contains_key(&captured.session_id) {
            let Some(open) = self.create(captured.session_id) else {
                return;
            };
            self.files.insert(captured.session_id, open);
            self.created = self.created.wrapping_add(1);
            if self.created.is_multiple_of(ROTATE_FILES) {
                self.rotate();
            }
        }
        let Some(open) = self.files.get_mut(&captured.session_id) else {
            return;
        };
        open.used = Instant::now();
        if captured.direction == Direction::ToServer {
            open.outgoing = open.outgoing.saturating_add(1);
            if let Some(masked) = mask_ticket(&captured.packet, captured.meta.as_ref(), open.outgoing) {
                captured.packet = masked;
            }
        }
        let mut line = match serde_json::to_vec(&to_record(&captured)) {
            Ok(line) => line,
            Err(error) => {
                warn!(%error, "capture record encode failed");
                return;
            }
        };
        line.push(b'\n');
        if let Err(error) = open.out.write_all(&line) {
            warn!(%error, path = %open.path.display(), "capture write failed");
            self.files.remove(&captured.session_id);
            return;
        }
        self.dirty = true;
        self.since_rotation += line.len() as u64;
        if self.since_rotation >= ROTATE_EVERY {
            self.flush();
            self.rotate();
        }
    }

    fn create(&self, session_id: u64) -> Option<Open> {
        let tag = self.tags.get(&session_id).cloned().unwrap_or(SessionTag { id: session_id, ..SessionTag::default() });
        let path = unique_path(&self.dir, &file_name(SystemTime::now(), &tag));
        let file = match File::create(&path) {
            Ok(file) => file,
            Err(error) => {
                warn!(%error, path = %path.display(), "capture file create failed");
                return None;
            }
        };
        let mut out = BufWriter::with_capacity(256 * 1024, file);
        let header = CaptureHeader { sulaq_capture: CAPTURE_VERSION, count: 0, exported_ms: now_ms(), sessions: vec![tag] };
        let written = serde_json::to_writer(&mut out, &header).map_err(std::io::Error::other).and_then(|()| out.write_all(b"\n"));
        if let Err(error) = written {
            warn!(%error, path = %path.display(), "capture header write failed");
            return None;
        }
        Some(Open { path, out, outgoing: 0, used: Instant::now() })
    }

    fn finish(&mut self, session_id: u64) {
        if let Some(mut open) = self.files.remove(&session_id)
            && let Err(error) = open.out.flush()
        {
            warn!(%error, path = %open.path.display(), "capture flush failed");
        }
    }

    fn flush(&mut self) {
        for open in self.files.values_mut() {
            let _ = open.out.flush();
        }
        self.dirty = false;
    }

    fn sweep(&mut self) {
        self.swept = Instant::now();
        let idle: Vec<u64> = self.files.iter().filter(|(_, open)| open.used.elapsed() >= IDLE_CLOSE).map(|(id, _)| *id).collect();
        for id in idle {
            self.finish(id);
        }
    }

    fn rotate(&mut self) {
        self.since_rotation = 0;
        let active: HashSet<PathBuf> = self.files.values().map(|open| open.path.clone()).collect();
        rotate(&self.dir, &active, self.retention, SystemTime::now());
    }
}

pub fn rotate(dir: &Path, active: &HashSet<PathBuf>, retention: Retention, now: SystemTime) -> usize {
    let Ok(listing) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut files: Vec<(SystemTime, u64, PathBuf)> = listing
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl")))
        .filter_map(|entry| {
            let meta = entry.metadata().ok()?;
            meta.is_file().then(|| (meta.modified().unwrap_or(UNIX_EPOCH), meta.len(), entry.path()))
        })
        .collect();
    files.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.2.cmp(&right.2)));
    let mut total: u64 = files.iter().map(|(_, size, _)| size).sum();
    let mut removed = 0;
    for (modified, size, path) in files {
        if active.contains(&path) {
            continue;
        }
        let expired = now.duration_since(modified).is_ok_and(|age| age > retention.max_age);
        if !expired && total <= retention.max_bytes {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(size);
            removed += 1;
        }
    }
    removed
}

fn to_record(captured: &Captured) -> CaptureRecord {
    let expression = if captured.packet.len() < 3000 {
        expr::to_expression(&captured.packet, captured.meta.as_ref())
    } else {
        String::new()
    };
    let mut hex = String::with_capacity(captured.packet.len() * 2);
    for byte in captured.packet.bytes() {
        let _ = write!(hex, "{byte:02x}");
    }
    CaptureRecord {
        seq: captured.seq,
        session_id: captured.session_id,
        timestamp_ms: captured.timestamp_ms,
        direction: direction_label(captured.direction).to_owned(),
        format: None,
        header_id: captured.packet.header_id().unwrap_or(0),
        name: captured.meta.as_ref().and_then(|meta| meta.name.clone()),
        hash: captured.meta.as_ref().and_then(|meta| meta.hash.clone()),
        structure: captured.meta.as_ref().and_then(|meta| meta.structure.clone()),
        blocked: captured.blocked,
        edited: captured.edited,
        hex,
        expression,
    }
}

fn mask_ticket(packet: &Packet, meta: Option<&HeaderMeta>, outgoing: u32) -> Option<Packet> {
    let bytes = packet.bytes();
    let length = usize::from(u16::from_be_bytes([*bytes.get(6)?, *bytes.get(7)?]));
    let ticket = bytes.get(8..8 + length)?;
    let named = meta.and_then(|meta| meta.name.as_deref()).is_some_and(|name| name.eq_ignore_ascii_case("SSOTicket"));
    let shaped = outgoing <= EARLY_OUTGOING && packet.header_id().ok()? != 4000 && looks_like_ticket(ticket);
    if !named && !shaped {
        return None;
    }
    let mut masked = Vec::with_capacity(bytes.len() - length + 3);
    masked.extend_from_slice(&[0, 0, 0, 0]);
    masked.extend_from_slice(&bytes[4..6]);
    masked.extend_from_slice(&3u16.to_be_bytes());
    masked.extend_from_slice(b"***");
    masked.extend_from_slice(&bytes[8 + length..]);
    let frame = u32::try_from(masked.len() - 4).ok()?;
    masked[..4].copy_from_slice(&frame.to_be_bytes());
    Some(Packet::from_bytes(masked))
}

fn looks_like_ticket(value: &[u8]) -> bool {
    (20..=256).contains(&value.len())
        && value.contains(&b'-')
        && value.iter().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !value.windows(12).any(|window| window == b"_classic-js-")
}

fn file_name(at: SystemTime, tag: &SessionTag) -> String {
    let seconds = at.duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0);
    let (year, month, day) = civil(seconds / 86_400);
    let clock = seconds % 86_400;
    let client = match tag.client {
        Some(ClientKind::Html5) => "html5",
        None => "unknown",
    };
    let build: String = tag
        .build
        .as_deref()
        .unwrap_or("unknown")
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.') { ch } else { '-' })
        .take(64)
        .collect();
    format!(
        "{year:04}{month:02}{day:02}_{:02}{:02}{:02}_{client}_{build}.jsonl",
        clock / 3600,
        clock % 3600 / 60,
        clock % 60
    )
}

fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let stem = name.trim_end_matches(".jsonl");
    (2..).map(|n| dir.join(format!("{stem}_{n}.jsonl"))).find(|path| !path.exists()).unwrap_or(first)
}

fn civil(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_millis() as u64).unwrap_or(0)
}
