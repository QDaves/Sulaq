use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::broadcast;

use crate::cookies::CookieJar;
use crate::hub::{ExtensionHub, ExtensionId, HubEvent};
use crate::protocol::{ExtensionInfo, HostInfo};
use crate::server::{ExtensionServer, UnverifiedPolicy};

struct Slot {
    hub: Arc<ExtensionHub>,
    server: ExtensionServer,
}

struct Settings {
    host: HostInfo,
    flags: Vec<String>,
    developer_mode: bool,
}

pub struct ExtensionSlots {
    cookies: Arc<CookieJar>,
    policy: UnverifiedPolicy,
    ids: Arc<AtomicU64>,
    events: broadcast::Sender<HubEvent>,
    settings: Mutex<Settings>,
    slots: Mutex<BTreeMap<usize, Slot>>,
}

impl ExtensionSlots {
    pub async fn start(
        host: HostInfo,
        flags: Vec<String>,
        cookies: Arc<CookieJar>,
        policy: UnverifiedPolicy,
    ) -> io::Result<Arc<Self>> {
        let (events, _) = broadcast::channel(1024);
        let slots = Arc::new(Self {
            cookies,
            policy,
            ids: Arc::new(AtomicU64::new(1)),
            events,
            settings: Mutex::new(Settings { host, flags, developer_mode: true }),
            slots: Mutex::new(BTreeMap::new()),
        });
        slots.ensure(0).await?;
        Ok(slots)
    }

    fn slots(&self) -> MutexGuard<'_, BTreeMap<usize, Slot>> {
        self.slots.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn settings(&self) -> MutexGuard<'_, Settings> {
        self.settings.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub async fn ensure(&self, slot: usize) -> io::Result<Arc<ExtensionHub>> {
        if let Some(hub) = self.hub(slot) {
            return Ok(hub);
        }
        let hub = {
            let settings = self.settings();
            ExtensionHub::shared(
                settings.host.clone(),
                settings.flags.clone(),
                settings.developer_mode,
                Arc::clone(&self.ids),
                self.events.clone(),
            )
        };
        let server = ExtensionServer::start(Arc::clone(&hub), Arc::clone(&self.cookies), self.policy, None).await?;
        let mut slots = self.slots();
        if let Some(existing) = slots.get(&slot) {
            return Ok(Arc::clone(&existing.hub));
        }
        let settings = self.settings();
        hub.set_host_info(settings.host.clone());
        hub.set_developer_mode(settings.developer_mode);
        drop(settings);
        slots.insert(slot, Slot { hub: Arc::clone(&hub), server });
        Ok(hub)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<HubEvent> {
        self.events.subscribe()
    }

    pub fn hub(&self, slot: usize) -> Option<Arc<ExtensionHub>> {
        self.slots().get(&slot).map(|entry| Arc::clone(&entry.hub))
    }

    pub fn hubs(&self) -> Vec<Arc<ExtensionHub>> {
        self.slots().values().map(|entry| Arc::clone(&entry.hub)).collect()
    }

    pub fn busy_slots(&self) -> Vec<usize> {
        self.slots().iter().filter(|(_, entry)| entry.hub.has_links()).map(|(slot, _)| *slot).collect()
    }

    pub fn port(&self, slot: usize) -> Option<u16> {
        self.slots().get(&slot).map(|entry| entry.server.port())
    }

    pub fn ports(&self) -> Vec<(usize, u16)> {
        self.slots().iter().map(|(slot, entry)| (*slot, entry.server.port())).collect()
    }

    pub fn extensions(&self) -> Vec<(usize, ExtensionId, ExtensionInfo)> {
        let hubs: Vec<(usize, Arc<ExtensionHub>)> =
            self.slots().iter().map(|(slot, entry)| (*slot, Arc::clone(&entry.hub))).collect();
        hubs.into_iter()
            .flat_map(|(slot, hub)| hub.extensions().into_iter().map(move |(id, info)| (slot, id, info)))
            .collect()
    }

    fn owner(&self, id: ExtensionId) -> Option<Arc<ExtensionHub>> {
        self.hubs().into_iter().find(|hub| hub.extensions().iter().any(|(known, _)| *known == id))
    }

    pub fn click(&self, id: ExtensionId) {
        if let Some(hub) = self.owner(id) {
            hub.click(id);
        }
    }

    pub fn release(&self, slot: usize) {
        let removed = if slot == 0 { None } else { self.slots().remove(&slot) };
        if let Some(hub) = removed.as_ref().map(|entry| Arc::clone(&entry.hub)).or_else(|| self.hub(slot)) {
            hub.drop_links();
        }
        drop(removed);
    }

    pub fn leave(&self, id: ExtensionId) -> bool {
        self.owner(id).is_some_and(|hub| hub.leave(id))
    }

    pub fn set_host_info(&self, host: HostInfo) {
        self.settings().host = host.clone();
        for hub in self.hubs() {
            hub.set_host_info(host.clone());
        }
    }

    pub fn set_developer_mode(&self, enabled: bool) {
        self.settings().developer_mode = enabled;
        for hub in self.hubs() {
            hub.set_developer_mode(enabled);
        }
    }
}
