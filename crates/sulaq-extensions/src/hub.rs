use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use sulaq_headers::Catalog;
use sulaq_packet::{Direction, Packet, PacketMessage, expr};
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::protocol::{ExtensionInfo, HostInfo, Inbound, Outbound, SessionInfo};

pub type ExtensionId = u64;

const EXPRESSION_LIMIT: usize = 3000;
const START_HOLD: Duration = Duration::from_secs(1);
const INTERCEPT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum HubEvent {
    Joined { id: ExtensionId, info: ExtensionInfo },
    Left { id: ExtensionId },
    Console { id: ExtensionId, text: String },
    Refused { id: ExtensionId, direction: Direction, header: u16 },
}

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("not connected to a hotel")]
    Offline,
    #[error("packet is corrupted or incomplete")]
    Malformed,
    #[error("header {0} is not known to be safe")]
    Unsafe(u16),
    #[error("header {0} failed live verification")]
    Revoked(u16),
    #[error("transport rejected the packet: {0}")]
    Transport(String),
}

pub trait PacketSink: Send + Sync {
    fn send(&self, direction: Direction, packet: Packet) -> Result<(), String>;
}

pub(crate) const OUTBOX_CAP: usize = 2048;

struct Link {
    info: ExtensionInfo,
    outbox: mpsc::Sender<Vec<u8>>,
    closer: Arc<Notify>,
}

impl Link {
    fn push(&self, frame: Vec<u8>) {
        if self.outbox.try_send(frame).is_err() {
            self.closer.notify_one();
        }
    }
}

struct Pending {
    original: PacketMessage,
    waiting: HashSet<ExtensionId>,
    result: Option<PacketMessage>,
    done: oneshot::Sender<PacketMessage>,
}

struct Session {
    id: u64,
    info: SessionInfo,
    catalog: Arc<Catalog>,
    sink: Arc<dyn PacketSink>,
    revoked: HashSet<(Direction, u16)>,
}

struct State {
    links: HashMap<ExtensionId, Link>,
    pending: HashMap<(Direction, i32), Pending>,
    session: Option<Session>,
    host: HostInfo,
    flags: Vec<String>,
    developer_mode: bool,
    safe: HashMap<String, HashSet<(Direction, u16)>>,
    starting: Option<(u64, Instant)>,
}

pub struct ExtensionHub {
    state: Mutex<State>,
    events: broadcast::Sender<HubEvent>,
    ids: Arc<AtomicU64>,
    changes: watch::Sender<u64>,
}

impl ExtensionHub {
    pub fn new(host: HostInfo, flags: Vec<String>) -> Arc<Self> {
        let (events, _) = broadcast::channel(1024);
        Self::shared(host, flags, false, Arc::new(AtomicU64::new(1)), events)
    }

    pub(crate) fn shared(
        host: HostInfo,
        flags: Vec<String>,
        developer_mode: bool,
        ids: Arc<AtomicU64>,
        events: broadcast::Sender<HubEvent>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                links: HashMap::new(),
                pending: HashMap::new(),
                session: None,
                host,
                flags,
                developer_mode,
                safe: HashMap::new(),
                starting: None,
            }),
            events,
            ids,
            changes: watch::Sender::new(0),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<HubEvent> {
        self.events.subscribe()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn changed(&self) {
        self.changes.send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    fn emit(&self, event: HubEvent) {
        let _ = self.events.send(event);
    }

    pub fn extensions(&self) -> Vec<(ExtensionId, ExtensionInfo)> {
        let state = self.state();
        let mut list: Vec<_> = state.links.iter().map(|(id, link)| (*id, link.info.clone())).collect();
        list.sort_by_key(|(id, _)| *id);
        list
    }

    pub fn set_developer_mode(&self, enabled: bool) {
        self.state().developer_mode = enabled;
    }

    pub fn set_host_info(&self, host: HostInfo) {
        let mut state = self.state();
        if state.host == host {
            return;
        }
        state.host = host;
        let frame = Outbound::HostInfoUpdate(&state.host).encode();
        broadcast_frame(&state, &frame);
    }

    pub(crate) fn attach(&self, info: ExtensionInfo, outbox: mpsc::Sender<Vec<u8>>, closer: Arc<Notify>) -> ExtensionId {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state();
        let connected = state.session.is_some();
        let link = Link { info: info.clone(), outbox, closer };
        link.push(Outbound::Init { delay: connected, host: &state.host }.encode());
        if let Some(session) = &state.session {
            link.push(
                Outbound::ConnectionStart { session: &session.info, catalog: &session.catalog }.encode(),
            );
        }
        state.links.insert(id, link);
        drop(state);
        self.emit(HubEvent::Joined { id, info });
        id
    }

    pub(crate) fn detach(&self, id: ExtensionId) {
        let finished = {
            let mut state = self.state();
            if state.links.remove(&id).is_none() {
                return;
            }
            let keys: Vec<_> = state.pending.keys().copied().collect();
            let mut finished = Vec::new();
            for key in keys {
                if let Some(pending) = state.pending.get_mut(&key) {
                    pending.waiting.remove(&id);
                    if pending.waiting.is_empty()
                        && let Some(done) = state.pending.remove(&key)
                    {
                        finished.push(done);
                    }
                }
            }
            finished
        };
        for pending in finished {
            complete(pending);
        }
        self.changed();
        self.emit(HubEvent::Left { id });
    }

    pub fn leave(&self, id: ExtensionId) -> bool {
        let state = self.state();
        match state.links.get(&id) {
            Some(link) if link.info.can_leave => {
                link.closer.notify_one();
                true
            }
            _ => false,
        }
    }

    pub fn drop_links(&self) {
        for link in self.state().links.values() {
            link.closer.notify_one();
        }
    }

    pub fn click(&self, id: ExtensionId) {
        if let Some(link) = self.state().links.get(&id) {
            link.push(Outbound::DoubleClick.encode());
        }
    }

    pub fn session_id(&self) -> Option<u64> {
        self.state().session.as_ref().map(|session| session.id)
    }

    pub fn has_links(&self) -> bool {
        !self.state().links.is_empty()
    }

    pub fn connection_pending(&self, id: u64) {
        self.state().starting = Some((id, Instant::now() + START_HOLD));
    }

    pub fn connection_started(&self, id: u64, info: SessionInfo, catalog: Arc<Catalog>, sink: Arc<dyn PacketSink>) {
        let mut state = self.state();
        state.starting = None;
        let previous = end_session(&mut state);
        let known = state.safe.entry(info.hotel_version.clone()).or_default();
        known.extend(
            catalog
                .entries()
                .iter()
                .filter(|entry| entry.name.is_some() || entry.hash.is_some())
                .map(|entry| (entry.direction, entry.id)),
        );
        let frame = Outbound::ConnectionStart { session: &info, catalog: &catalog }.encode();
        state.session = Some(Session { id, info, catalog, sink, revoked: HashSet::new() });
        broadcast_frame(&state, &frame);
        drop(state);
        self.changed();
        for pending in previous {
            complete(pending);
        }
    }

    pub fn revoke(&self, version: &str, direction: Direction, header: u16, catalog: Arc<Catalog>) {
        let mut state = self.state();
        if let Some(session) = state.session.as_mut()
            && session.info.hotel_version == version
        {
            session.revoked.insert((direction, header));
            session.catalog = catalog;
        }
    }

    pub fn connection_ended(&self, id: u64) {
        let finished = {
            let mut state = self.state();
            if state.starting.is_some_and(|(pending, _)| pending == id) {
                state.starting = None;
            }
            if state.session.as_ref().is_none_or(|session| session.id != id) {
                drop(state);
                self.changed();
                return;
            }
            end_session(&mut state)
        };
        self.changed();
        for pending in finished {
            complete(pending);
        }
    }

    async fn await_start(&self) {
        let mut changes = self.changes.subscribe();
        loop {
            let deadline = {
                let state = self.state();
                match state.starting {
                    Some((_, deadline)) if state.session.is_none() && !state.links.is_empty() => deadline,
                    _ => return,
                }
            };
            if tokio::time::timeout_at(deadline, changes.changed()).await.is_err() {
                return;
            }
        }
    }

    pub async fn intercept(&self, message: PacketMessage) -> PacketMessage {
        self.await_start().await;
        let receiver = {
            let mut state = self.state();
            let Some(session) = &state.session else {
                return message;
            };
            if let Ok(header) = message.packet.header_id() {
                let hotel = session.info.hotel_version.clone();
                state.safe.entry(hotel).or_default().insert((message.direction, header));
            }
            if state.links.is_empty() {
                return message;
            }
            let frame = Outbound::Intercept { message: &message.stringify_bytes() }.encode();
            broadcast_frame(&state, &frame);
            let (done, receiver) = oneshot::channel();
            let waiting = state.links.keys().copied().collect();
            state.pending.insert(
                (message.direction, message.index),
                Pending { original: message.clone(), waiting, result: None, done },
            );
            receiver
        };
        let key = (message.direction, message.index);
        match tokio::time::timeout(INTERCEPT_TIMEOUT, receiver).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => message,
            Err(_) => {
                let mut state = self.state();
                let stalled: Vec<String> = state
                    .pending
                    .remove(&key)
                    .map(|pending| {
                        pending
                            .waiting
                            .into_iter()
                            .filter_map(|id| state.links.get(&id).map(|link| link.info.title.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                tracing::warn!(
                    direction = ?message.direction,
                    index = message.index,
                    extensions = ?stalled,
                    "extension intercept timed out"
                );
                message
            }
        }
    }

    pub(crate) fn receive(&self, id: ExtensionId, inbound: Inbound) {
        match inbound {
            Inbound::Info(_) => {}
            Inbound::Manipulated { message } => self.manipulated(id, &message),
            Inbound::RequestFlags => {
                let state = self.state();
                if let Some(link) = state.links.get(&id) {
                    link.push(Outbound::Flags(&state.flags).encode());
                }
            }
            Inbound::Send { direction, raw } => {
                let packet = Packet::from_bytes(raw);
                if let Err(SendError::Unsafe(header)) = self.send(direction, packet) {
                    let title = self.title(id);
                    self.emit(HubEvent::Console {
                        id,
                        text: format!("Extension {title} attempted to send an unsafe packet, but had no permission"),
                    });
                    self.emit(HubEvent::Refused { id, direction, header });
                }
            }
            Inbound::PacketToString { packet } => self.describe(id, packet),
            Inbound::StringToPacket { expression } => self.build(id, &expression),
            Inbound::ConsoleLog(text) => self.emit(HubEvent::Console { id, text }),
        }
    }

    fn title(&self, id: ExtensionId) -> String {
        self.state()
            .links
            .get(&id)
            .map(|link| link.info.title.clone())
            .unwrap_or_default()
    }

    fn manipulated(&self, id: ExtensionId, raw: &[u8]) {
        let Ok(edited) = PacketMessage::from_stringify_bytes(raw) else {
            return;
        };
        let finished = {
            let mut state = self.state();
            let key = (edited.direction, edited.index);
            let Some(pending) = state.pending.get_mut(&key) else {
                return;
            };
            if !pending.waiting.remove(&id) {
                return;
            }
            merge(pending, edited);
            if pending.waiting.is_empty() { state.pending.remove(&key) } else { None }
        };
        if let Some(pending) = finished {
            complete(pending);
        }
    }

    pub fn send(&self, direction: Direction, mut packet: Packet) -> Result<(), SendError> {
        let sink = {
            let state = self.state();
            let session = state.session.as_ref().ok_or(SendError::Offline)?;
            if packet.is_corrupted() {
                return Err(SendError::Malformed);
            }
            if packet.is_incomplete() {
                let name = packet.identifier().map(str::to_owned).ok_or(SendError::Malformed)?;
                if packet.identifier_direction() != Some(direction) {
                    return Err(SendError::Malformed);
                }
                let resolved_id = session
                    .catalog
                    .by_label(direction, &name)
                    .map(|entry| entry.id)
                    .or_else(|| name.parse::<u16>().ok())
                    .ok_or(SendError::Malformed)?;
                packet.complete(resolved_id).map_err(|_| SendError::Malformed)?;
            }
            let header = packet.header_id().map_err(|_| SendError::Malformed)?;
            if session.revoked.contains(&(direction, header)) {
                return Err(SendError::Revoked(header));
            }
            let safe = state
                .safe
                .get(&session.info.hotel_version)
                .is_some_and(|known| known.contains(&(direction, header)));
            if !state.developer_mode && !safe {
                return Err(SendError::Unsafe(header));
            }
            Arc::clone(&session.sink)
        };
        sink.send(direction, packet).map_err(SendError::Transport)
    }

    fn describe(&self, id: ExtensionId, raw: Vec<u8>) {
        let state = self.state();
        let Some(link) = state.links.get(&id) else {
            return;
        };
        let Ok(packet) = Packet::from_stringify_bytes(&raw) else {
            link.push(Outbound::PacketToString { text: &[], expression: "" }.encode());
            return;
        };
        let text = packet.bytes();
        let shown = expr::to_display(text);
        let expression = if packet.len().saturating_sub(4) < EXPRESSION_LIMIT {
            let catalog = state.session.as_ref().map(|session| session.catalog.as_ref());
            let meta = catalog.and_then(|catalog| unique_meta(catalog, &packet));
            expr::to_expression(&packet, meta.as_ref())
        } else {
            String::new()
        };
        let shown = sulaq_packet::packet::latin1_to_bytes(&shown);
        link.push(Outbound::PacketToString { text: &shown, expression: &expression }.encode());
    }

    fn build(&self, id: ExtensionId, expression: &str) {
        let state = self.state();
        let Some(link) = state.links.get(&id) else {
            return;
        };
        let reply = match expr::parse_expr(expression) {
            Ok(mut packet) => {
                if packet.is_incomplete()
                    && let (Some(name), Some(direction)) =
                        (packet.identifier().map(str::to_owned), packet.identifier_direction())
                {
                    let resolved_id = state
                        .session
                        .as_ref()
                        .and_then(|session| session.catalog.by_label(direction, &name))
                        .map(|entry| entry.id)
                        .or_else(|| name.parse::<u16>().ok());
                    if let Some(header_id) = resolved_id {
                        let _ = packet.complete(header_id);
                    }
                }
                packet.stringify_bytes()
            }
            Err(_) => b"0".to_vec(),
        };
        link.push(Outbound::StringToPacket { packet: &reply }.encode());
    }
}

fn unique_meta(catalog: &Catalog, packet: &Packet) -> Option<sulaq_packet::HeaderMeta> {
    let header = packet.header_id().ok()?;
    let incoming = catalog.describe(Direction::ToClient, header);
    let outgoing = catalog.describe(Direction::ToServer, header);
    match (incoming, outgoing) {
        (Some(meta), None) | (None, Some(meta)) => Some(meta),
        _ => None,
    }
}

fn end_session(state: &mut State) -> Vec<Pending> {
    if state.session.take().is_none() {
        return Vec::new();
    }
    broadcast_frame(state, &Outbound::ConnectionEnd.encode());
    state.pending.drain().map(|(_, pending)| pending).collect()
}

fn broadcast_frame(state: &State, frame: &[u8]) {
    for link in state.links.values() {
        link.push(frame.to_vec());
    }
}

fn merge(pending: &mut Pending, edited: PacketMessage) {
    let was_blocked = pending.original.blocked || pending.result.as_ref().is_some_and(|result| result.blocked);
    if !pending.original.same_content(&edited) {
        let mut edited = edited;
        if was_blocked {
            edited.blocked = true;
        }
        pending.result = Some(edited);
    } else if edited.blocked {
        pending.result.get_or_insert(edited).blocked = true;
    }
}

fn complete(pending: Pending) {
    let result = pending.result.unwrap_or(pending.original);
    let _ = pending.done.send(result);
}
