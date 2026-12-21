use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sulaq_headers::{Catalog, Finding};
use sulaq_packet::{Direction, HeaderMeta, Packet, PacketMessage, expr};
use sulaq_transport::{CloseReason, InterceptHook, SessionInfo};
use tokio::sync::broadcast;

use crate::CoreError;
use crate::rules::RuleBook;
use crate::store::{PacketLog, RecordEntry};

mod intercept;
mod sessions;

use intercept::RouteHook;
use sessions::{Identity, LiveSession};

pub type BridgeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait HeaderLookup: Send + Sync {
    fn meta_by_id(&self, version: &str, direction: Direction, header_id: u16) -> Option<HeaderMeta>;

    fn id_by_identifier(&self, version: &str, direction: Direction, identifier: &str) -> Option<u16>;

    fn observe(
        &self,
        _version: &str,
        _direction: Direction,
        _packet: &Packet,
    ) -> Option<(Finding, Option<Arc<Catalog>>)> {
        None
    }

    fn prepare(&self, _info: &SessionInfo) {}
}

pub trait ExtensionBridge: Send + Sync {
    fn on_connection_started(&self, slot: usize, info: &SessionInfo);

    fn on_connection_ended(&self, slot: usize, session_id: u64);

    fn on_session_moved(&self, from: usize, to: usize, info: &SessionInfo);

    fn on_header_revoked(&self, _version: &str, _direction: Direction, _header_id: u16, _catalog: Arc<Catalog>) {}

    fn has_listeners(&self, _slot: usize) -> bool {
        true
    }

    fn intercept(&self, slot: usize, message: PacketMessage) -> BridgeFuture<'_, PacketMessage>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficStats {
    pub incoming_packets: u64,
    pub outgoing_packets: u64,
    pub blocked_packets: u64,
    pub stored_packets: usize,
    pub active_sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoreEvent {
    SessionOpened { session: SessionInfo, slot: usize, route: u64 },
    AccountKnown { session_id: u64, account: String },
    SessionMoved { session_id: u64, slot: usize },
    SessionClosed { session_id: u64, reason: CloseReason },
    ConnectFailed { host: String, reason: CloseReason, route: u64 },
    HeaderConfirmed { direction: Direction, header_id: u16, name: String },
    HeaderRevoked { direction: Direction, header_id: u16, name: String, structure: String },
}

pub type SlotPolicy = Box<dyn Fn(u64, &SessionInfo, &HashSet<usize>) -> Option<usize> + Send + Sync>;
pub type HomePolicy = Box<dyn Fn(usize, usize) -> bool + Send + Sync>;
pub const DETACHED_SLOT: usize = usize::MAX;
const SEEN_BUILDS: usize = 8;

#[derive(Debug, Clone)]
pub struct SessionSlot {
    pub slot: usize,
    pub info: SessionInfo,
    pub account: Option<String>,
    pub incoming: u64,
    pub outgoing: u64,
}

pub struct CoreHub {
    log: Arc<PacketLog>,
    rules: Arc<RuleBook>,
    sessions: RwLock<HashMap<u64, LiveSession>>,
    slot_accounts: RwLock<HashMap<usize, Identity>>,
    slot_policy: RwLock<Option<SlotPolicy>>,
    home_policy: RwLock<Option<HomePolicy>>,
    primary_session: AtomicU64,
    headers: RwLock<Option<Arc<dyn HeaderLookup>>>,
    extensions: RwLock<Option<Arc<dyn ExtensionBridge>>>,
    events_tx: broadcast::Sender<CoreEvent>,
    in_count: AtomicU64,
    out_count: AtomicU64,
    blocked_count: AtomicU64,
    developer_mode: AtomicBool,
    always_admin: AtomicBool,
    admin_original: RwLock<Option<Packet>>,
    safe_headers: RwLock<HashMap<String, HashSet<(Direction, u16)>>>,
    opening: std::sync::Mutex<()>,
}

impl CoreHub {
    pub fn new(log_capacity: usize) -> Self {
        let (events_tx, _) = broadcast::channel(4096);
        Self {
            log: Arc::new(PacketLog::new(log_capacity)),
            rules: Arc::new(RuleBook::new()),
            sessions: RwLock::new(HashMap::new()),
            slot_accounts: RwLock::new(HashMap::new()),
            slot_policy: RwLock::new(None),
            home_policy: RwLock::new(None),
            primary_session: AtomicU64::new(0),
            headers: RwLock::new(None),
            extensions: RwLock::new(None),
            events_tx,
            in_count: AtomicU64::new(0),
            out_count: AtomicU64::new(0),
            blocked_count: AtomicU64::new(0),
            developer_mode: AtomicBool::new(true),
            always_admin: AtomicBool::new(false),
            admin_original: RwLock::new(None),
            safe_headers: RwLock::new(HashMap::new()),
            opening: std::sync::Mutex::new(()),
        }
    }

    pub fn set_developer_mode(&self, enabled: bool) {
        self.developer_mode.store(enabled, Ordering::Relaxed);
    }

    pub fn developer_mode(&self) -> bool {
        self.developer_mode.load(Ordering::Relaxed)
    }

    pub fn always_admin(&self) -> bool {
        self.always_admin.load(Ordering::Relaxed)
    }

    pub fn set_always_admin(&self, enabled: bool) {
        let previous = self.always_admin.swap(enabled, Ordering::Relaxed);
        if previous == enabled {
            return;
        }
        let original = self
            .admin_original
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        let Some(orig_packet) = original else {
            return;
        };
        let Ok((_, injector, _)) = self.resolve_session_target(None) else {
            return;
        };
        let packet_to_send = if enabled {
            let Ok(header_id) = orig_packet.header_id() else {
                return;
            };
            let mut admin = Packet::new(header_id);
            admin.push_int(7).push_int(7).push_bool(true);
            admin
        } else {
            orig_packet
        };
        let _ = injector.send(Direction::ToClient, packet_to_send);
    }

    pub fn is_header_safe(&self, direction: Direction, header_id: u16) -> bool {
        let Some(version) = self.active_hotel_version(None) else {
            return false;
        };
        self.is_header_safe_for_version(&version, direction, header_id)
    }

    fn is_header_safe_for_version(
        &self,
        hotel_version: &str,
        direction: Direction,
        header_id: u16,
    ) -> bool {
        if self.lookup_meta(hotel_version, direction, header_id).is_some() {
            return true;
        }
        self.safe_headers
            .read()
            .ok()
            .and_then(|guard| {
                guard
                    .get(hotel_version)
                    .map(|set| set.contains(&(direction, header_id)))
            })
            .unwrap_or(false)
    }

    fn active_hotel_version(&self, requested: Option<u64>) -> Option<String> {
        let guard = self.sessions.read().ok()?;
        let sid = match requested {
            Some(id) => id,
            None => {
                let primary = self.primary_session.load(Ordering::Relaxed);
                if primary != 0 && guard.contains_key(&primary) {
                    primary
                } else {
                    *guard.keys().next()?
                }
            }
        };
        guard.get(&sid).map(|session| session.info.hotel_version.clone())
    }

    pub fn log(&self) -> &Arc<PacketLog> {
        &self.log
    }

    pub fn rules(&self) -> &Arc<RuleBook> {
        &self.rules
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events_tx.subscribe()
    }

    pub fn set_header_lookup(&self, lookup: Option<Arc<dyn HeaderLookup>>) {
        if let Ok(mut guard) = self.headers.write() {
            *guard = lookup;
        }
    }

    pub fn set_extension_bridge(&self, bridge: Option<Arc<dyn ExtensionBridge>>) {
        if let Ok(mut guard) = self.extensions.write() {
            *guard = bridge;
        }
    }

    pub fn route_hook(self: &Arc<Self>, route: u64) -> Arc<dyn InterceptHook> {
        Arc::new(RouteHook { core: Arc::clone(self), route })
    }

    pub fn stats(&self) -> TrafficStats {
        let active_sessions = self.sessions.read().map(|guard| guard.len()).unwrap_or(0);
        TrafficStats {
            incoming_packets: self.in_count.load(Ordering::Relaxed),
            outgoing_packets: self.out_count.load(Ordering::Relaxed),
            blocked_packets: self.blocked_count.load(Ordering::Relaxed),
            stored_packets: self.log.len(),
            active_sessions,
        }
    }

    pub fn inject_packet(
        &self,
        session_id: Option<u64>,
        direction: Direction,
        packet: Packet,
    ) -> Result<(), CoreError> {
        let (sid, injector, hotel_version) = self.resolve_session_target(session_id)?;
        if packet.is_corrupted() {
            return Err(sulaq_packet::PacketError::Corrupted.into());
        }
        let header_id = packet.header_id()?;
        if !self.developer_mode()
            && !self.is_header_safe_for_version(&hotel_version, direction, header_id)
        {
            return Err(CoreError::UnsafePacket(header_id));
        }
        injector.send(direction, packet.clone())?;
        let meta = self.lookup_meta(&hotel_version, direction, header_id);
        self.log.record(RecordEntry {
            session_id: sid,
            direction,
            packet,
            meta,
            blocked: false,
            edited: true,
        });
        self.bump_direction(direction);
        Ok(())
    }

    pub fn inject_expression(
        &self,
        session_id: Option<u64>,
        direction: Direction,
        expression: &str,
    ) -> Result<(), CoreError> {
        let (sid, injector, hotel_version) = self.resolve_session_target(session_id)?;
        let mut packet = expr::parse_expr(expression)?;
        if let Some(ident) = packet.identifier().map(str::to_owned) {
            let dir = packet.identifier_direction().unwrap_or(direction);
            let resolved = self
                .lookup_id(&hotel_version, dir, &ident)
                .or_else(|| ident.parse::<u16>().ok())
                .ok_or(CoreError::UnresolvedIdentifier(ident))?;
            packet.complete(resolved)?;
        }
        if packet.is_corrupted() {
            return Err(sulaq_packet::PacketError::Corrupted.into());
        }
        let header_id = packet.header_id()?;
        if !self.developer_mode()
            && !self.is_header_safe_for_version(&hotel_version, direction, header_id)
        {
            return Err(CoreError::UnsafePacket(header_id));
        }
        injector.send(direction, packet.clone())?;
        let meta = self.lookup_meta(&hotel_version, direction, header_id);
        self.log.record(RecordEntry {
            session_id: sid,
            direction,
            packet,
            meta,
            blocked: false,
            edited: true,
        });
        self.bump_direction(direction);
        Ok(())
    }

    fn mark_seen(&self, hotel_version: &str, direction: Direction, header_id: u16) {
        let key = (direction, header_id);
        let known = self
            .safe_headers
            .read()
            .is_ok_and(|guard| guard.get(hotel_version).is_some_and(|seen| seen.contains(&key)));
        if known {
            return;
        }
        let crowded = match self.safe_headers.write() {
            Ok(mut guard) => {
                guard.entry(hotel_version.to_owned()).or_default().insert(key);
                guard.len() > SEEN_BUILDS
            }
            Err(_) => false,
        };
        if crowded {
            let live: HashSet<String> = self
                .active_sessions()
                .into_iter()
                .map(|session| session.hotel_version)
                .collect();
            if let Ok(mut guard) = self.safe_headers.write() {
                guard.retain(|version, _| live.contains(version));
            }
        }
    }

    fn lookup_meta(&self, version: &str, direction: Direction, header_id: u16) -> Option<HeaderMeta> {
        let guard = self.headers.read().ok()?;
        guard.as_ref()?.meta_by_id(version, direction, header_id)
    }

    fn lookup_id(&self, version: &str, direction: Direction, identifier: &str) -> Option<u16> {
        let guard = self.headers.read().ok()?;
        guard.as_ref()?.id_by_identifier(version, direction, identifier)
    }

    fn observe_packet(&self, version: &str, direction: Direction, packet: &Packet) {
        let outcome = {
            let Ok(guard) = self.headers.read() else {
                return;
            };
            let Some(headers) = guard.as_ref() else {
                return;
            };
            headers.observe(version, direction, packet)
        };
        let Some((finding, redacted)) = outcome else {
            return;
        };
        match finding {
            Finding::Confirmed { direction, id, name } => {
                let _ = self.events_tx.send(CoreEvent::HeaderConfirmed {
                    direction,
                    header_id: id,
                    name,
                });
            }
            Finding::Revoked { direction, id, name, structure } => {
                if let Some(catalog) = redacted
                    && let Some(ext) = self.extensions.read().ok().and_then(|g| g.clone())
                {
                    ext.on_header_revoked(version, direction, id, catalog);
                }
                let _ = self.events_tx.send(CoreEvent::HeaderRevoked {
                    direction,
                    header_id: id,
                    name,
                    structure,
                });
            }
        }
    }

    fn bump_direction(&self, direction: Direction) {
        match direction {
            Direction::ToClient => {
                self.in_count.fetch_add(1, Ordering::Relaxed);
            }
            Direction::ToServer => {
                self.out_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl Default for CoreHub {
    fn default() -> Self {
        Self::new(crate::store::DEFAULT_CAPACITY)
    }
}
