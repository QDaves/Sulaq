use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};

use sulaq_extensions::{ExtensionSlots, PacketSink, SessionInfo as ExtSessionInfo};
use sulaq_headers::{Catalog, Finding, Verifier};
use sulaq_packet::{Direction, HeaderMeta, Packet, PacketMessage};
use sulaq_transport::SessionInfo;

use crate::{BridgeFuture, CoreHub, ExtensionBridge, HeaderLookup};

pub type CatalogPrimer = Box<dyn Fn(&SessionInfo) -> Option<Arc<Catalog>> + Send + Sync>;

const KEPT_BUILDS: usize = 16;

struct Build {
    catalog: Arc<Catalog>,
    verifier: Arc<Mutex<Verifier>>,
    used: AtomicU64,
}

pub struct CatalogLookup {
    builds: RwLock<HashMap<String, Build>>,
    focus: RwLock<String>,
    primer: RwLock<Option<CatalogPrimer>>,
    clock: AtomicU64,
}

impl CatalogLookup {
    pub fn new(catalog: Arc<Catalog>) -> Self {
        let version = catalog.hotel_version().to_owned();
        let lookup = Self {
            builds: RwLock::new(HashMap::new()),
            focus: RwLock::new(version.clone()),
            primer: RwLock::new(None),
            clock: AtomicU64::new(0),
        };
        lookup.install_for(&version, catalog);
        lookup
    }

    pub fn set_primer(&self, primer: Option<CatalogPrimer>) {
        if let Ok(mut guard) = self.primer.write() {
            *guard = primer;
        }
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    pub fn install_for(&self, version: &str, catalog: Arc<Catalog>) {
        let verifier = Arc::new(Mutex::new(Verifier::new(&catalog)));
        let used = AtomicU64::new(self.tick());
        let should_focus = if let Ok(mut builds) = self.builds.write() {
            builds.insert(version.to_owned(), Build { catalog, verifier, used });
            let focused = self.focus.read().map(|focus| focus.clone()).unwrap_or_default();
            while builds.len() > KEPT_BUILDS {
                let stale = builds
                    .iter()
                    .filter(|(name, _)| name.as_str() != version && **name != focused)
                    .min_by_key(|(_, build)| build.used.load(Ordering::Relaxed))
                    .map(|(name, _)| name.clone());
                match stale {
                    Some(name) => builds.remove(&name),
                    None => break,
                };
            }
            version != "pending"
                && (focused.is_empty()
                    || focused == "pending"
                    || builds.get(focused.as_str()).is_none_or(|b| b.catalog.entries().is_empty()))
        } else {
            false
        };
        if should_focus {
            self.set_focus(version);
        }
    }

    pub fn swap(&self, catalog: Arc<Catalog>) {
        let version = catalog.hotel_version().to_owned();
        self.install_for(&version, catalog);
        self.set_focus(&version);
    }

    pub fn set_focus(&self, version: &str) {
        if let Ok(mut focus) = self.focus.write()
            && *focus != version
        {
            *focus = version.to_owned();
        }
    }

    pub fn focus(&self) -> String {
        self.focus.read().map(|guard| guard.clone()).unwrap_or_default()
    }

    pub fn has_build(&self, version: &str) -> bool {
        self.builds.read().is_ok_and(|builds| builds.contains_key(version))
    }

    pub fn current(&self) -> Arc<Catalog> {
        let focus = self.focus();
        let builds = self.builds.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        builds
            .get(&focus)
            .or_else(|| builds.values().next())
            .map(|build| Arc::clone(&build.catalog))
            .unwrap_or_else(|| Arc::new(Catalog::empty(sulaq_packet::ClientKind::Html5, "pending")))
    }

    pub fn for_version(&self, version: &str) -> Arc<Catalog> {
        let builds = self.builds.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        builds
            .get(version)
            .map(|build| {
                build.used.store(self.tick(), Ordering::Relaxed);
                Arc::clone(&build.catalog)
            })
            .unwrap_or_else(|| Arc::new(Catalog::empty(sulaq_packet::ClientKind::Html5, version)))
    }

    fn verifier(&self, version: &str) -> Option<Arc<Mutex<Verifier>>> {
        self.builds.read().ok()?.get(version).map(|build| Arc::clone(&build.verifier))
    }

    fn replace_catalog(&self, version: &str, catalog: Arc<Catalog>) {
        if let Ok(mut builds) = self.builds.write()
            && let Some(build) = builds.get_mut(version)
        {
            build.catalog = catalog;
        }
    }
}

impl HeaderLookup for CatalogLookup {
    fn meta_by_id(&self, version: &str, direction: Direction, header_id: u16) -> Option<HeaderMeta> {
        self.for_version(version).describe(direction, header_id)
    }

    fn id_by_identifier(&self, version: &str, direction: Direction, identifier: &str) -> Option<u16> {
        self.for_version(version)
            .by_label(direction, identifier)
            .map(|entry| entry.id)
    }

    fn observe(
        &self,
        version: &str,
        direction: Direction,
        packet: &Packet,
    ) -> Option<(Finding, Option<Arc<Catalog>>)> {
        let verifier = self.verifier(version)?;
        let mut verifier = verifier.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let finding = verifier.observe(direction, packet)?;
        if matches!(finding, Finding::Revoked { .. }) {
            let redacted = Arc::new(verifier.redact(&self.for_version(version)));
            drop(verifier);
            self.replace_catalog(version, Arc::clone(&redacted));
            return Some((finding, Some(redacted)));
        }
        Some((finding, None))
    }

    fn prepare(&self, info: &SessionInfo) {
        let primed = self.primer.read().ok().and_then(|guard| guard.as_ref().and_then(|primer| primer(info)));
        if let Some(catalog) = primed {
            self.install_for(&info.hotel_version, catalog);
        }
    }
}

struct CorePacketSink {
    hub: Weak<CoreHub>,
    session_id: u64,
}

impl PacketSink for CorePacketSink {
    fn send(&self, direction: Direction, packet: Packet) -> Result<(), String> {
        let Some(hub) = self.hub.upgrade() else {
            return Err("core hub dropped".to_owned());
        };
        hub.inject_packet(Some(self.session_id), direction, packet)
            .map_err(|err| err.to_string())
    }
}

pub struct ExtensionHubBridge {
    slots: Arc<ExtensionSlots>,
    catalog: Arc<CatalogLookup>,
    core: Weak<CoreHub>,
    bound: Mutex<Vec<Option<u64>>>,
}

impl ExtensionHubBridge {
    pub fn attach(core: &Arc<CoreHub>, slots: Arc<ExtensionSlots>, catalog: Arc<CatalogLookup>) -> Arc<Self> {
        let bridge = Arc::new(Self {
            slots,
            catalog: Arc::clone(&catalog),
            core: Arc::downgrade(core),
            bound: Mutex::new(Vec::new()),
        });
        core.set_header_lookup(Some(catalog));
        core.set_extension_bridge(Some(Arc::clone(&bridge) as Arc<dyn ExtensionBridge>));
        bridge
    }

    fn bound(&self) -> MutexGuard<'_, Vec<Option<u64>>> {
        self.bound.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn publish_connection_started(&self, info: &SessionInfo) {
        let bound = self.bound();
        let Some(slot) = bound.iter().position(|session| *session == Some(info.id)) else {
            return;
        };
        let Some(hub) = self.slots.hub(slot) else {
            return;
        };
        let ext_info = ExtSessionInfo {
            host: info.host.clone(),
            port: i32::from(info.port),
            hotel_version: info.hotel_version.clone(),
            client_identifier: info.client_identifier.clone(),
            client: info.client_kind,
        };
        let sink = Arc::new(CorePacketSink { hub: Weak::clone(&self.core), session_id: info.id });
        hub.connection_started(info.id, ext_info, self.catalog.for_version(&info.hotel_version), sink);
        drop(bound);
    }

    pub fn slots(&self) -> &Arc<ExtensionSlots> {
        &self.slots
    }
}

impl ExtensionBridge for ExtensionHubBridge {
    fn on_connection_started(&self, slot: usize, info: &SessionInfo) {
        let previous = {
            let mut bound = self.bound();
            if bound.len() <= slot {
                bound.resize(slot + 1, None);
            }
            bound[slot].replace(info.id)
        };
        let Some(hub) = self.slots.hub(slot) else {
            return;
        };
        if let Some(stale) = previous {
            hub.connection_ended(stale);
        }
        hub.connection_pending(info.id);
    }

    fn on_connection_ended(&self, slot: usize, session_id: u64) {
        {
            let mut bound = self.bound();
            if let Some(entry) = bound.get_mut(slot)
                && *entry == Some(session_id)
            {
                *entry = None;
            }
        }
        if let Some(hub) = self.slots.hub(slot) {
            hub.connection_ended(session_id);
        }
    }

    fn on_session_moved(&self, from: usize, to: usize, info: &SessionInfo) {
        let published = self.slots.hub(from).is_some_and(|hub| hub.session_id() == Some(info.id));
        self.on_connection_ended(from, info.id);
        self.on_connection_started(to, info);
        if published {
            self.publish_connection_started(info);
        }
    }

    fn on_header_revoked(&self, version: &str, direction: Direction, header_id: u16, catalog: Arc<Catalog>) {
        for hub in self.slots.hubs() {
            hub.revoke(version, direction, header_id, Arc::clone(&catalog));
        }
    }

    fn has_listeners(&self, slot: usize) -> bool {
        self.slots.hub(slot).is_some_and(|hub| hub.has_links())
    }

    fn intercept(&self, slot: usize, message: PacketMessage) -> BridgeFuture<'_, PacketMessage> {
        let hub = self.slots.hub(slot);
        Box::pin(async move {
            match hub {
                Some(hub) => hub.intercept(message).await,
                None => message,
            }
        })
    }
}
