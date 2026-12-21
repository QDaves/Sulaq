use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sulaq_headers::extract::live::SessionTag;
use sulaq_packet::Packet;
use sulaq_transport::session::BoxFuture;
use sulaq_transport::{CloseReason, PacketInjector, SessionInfo};
use tokio::sync::Mutex;

use super::{CoreEvent, CoreHub, DETACHED_SLOT, HomePolicy, SessionSlot, SlotPolicy};
use crate::CoreError;

#[derive(Default)]
pub(super) struct SessionTraffic {
    pub(super) incoming: AtomicU64,
    pub(super) outgoing: AtomicU64,
}

#[derive(Default)]
pub(super) struct InterceptGates {
    pub(super) incoming: Mutex<()>,
    pub(super) outgoing: Mutex<()>,
}

pub(super) struct LiveSession {
    pub(super) info: SessionInfo,
    pub(super) injector: PacketInjector,
    pub(super) slot: usize,
    pub(super) gates: Arc<InterceptGates>,
    pub(super) traffic: Arc<SessionTraffic>,
    pub(super) user_id: Option<i32>,
    pub(super) account: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Identity {
    host: String,
    account: String,
}

impl Identity {
    pub(super) fn of(info: &SessionInfo, account: Option<&String>) -> Option<Self> {
        Some(Self { host: info.host.to_ascii_lowercase(), account: account?.clone() })
    }
}

fn home_slot(
    remembered: &HashMap<usize, Identity>,
    occupied: &HashSet<usize>,
    current: usize,
    identity: &Identity,
) -> Option<usize> {
    remembered
        .iter()
        .filter(|(slot, known)| **slot != current && !occupied.contains(*slot) && *known == identity)
        .map(|(slot, _)| *slot)
        .min()
}

impl CoreHub {
    pub fn session_slots(&self) -> Vec<SessionSlot> {
        let mut slots: Vec<SessionSlot> = self
            .sessions
            .read()
            .map(|guard| {
                guard
                    .values()
                    .filter(|session| session.slot != DETACHED_SLOT)
                    .map(|session| SessionSlot {
                        slot: session.slot,
                        info: session.info.clone(),
                        account: session.account.clone(),
                        incoming: session.traffic.incoming.load(Ordering::Relaxed),
                        outgoing: session.traffic.outgoing.load(Ordering::Relaxed),
                    })
                    .collect()
            })
            .unwrap_or_default();
        slots.sort_by_key(|entry| entry.slot);
        slots
    }

    pub fn set_slot_policy(&self, policy: Option<SlotPolicy>) {
        if let Ok(mut guard) = self.slot_policy.write() {
            *guard = policy;
        }
    }

    pub fn set_home_policy(&self, policy: Option<HomePolicy>) {
        if let Ok(mut guard) = self.home_policy.write() {
            *guard = policy;
        }
    }

    pub(super) fn may_move(&self, from: usize, to: usize) -> bool {
        if from == DETACHED_SLOT || to == DETACHED_SLOT {
            return false;
        }
        self.home_policy
            .read()
            .is_ok_and(|guard| guard.as_ref().is_none_or(|policy| policy(from, to)))
    }

    pub fn retire_slot(&self, slot: usize) {
        let detached = match self.sessions.write() {
            Ok(mut guard) => guard.iter_mut().find(|(_, session)| session.slot == slot).map(|(id, session)| {
                session.slot = DETACHED_SLOT;
                (*id, session.injector.clone())
            }),
            Err(_) => None,
        };
        self.let_go(slot, detached);
    }

    pub fn retire_idle_slot(&self, slot: usize, release: impl FnOnce() -> bool) -> bool {
        {
            let Ok(guard) = self.sessions.write() else {
                return false;
            };
            if guard.values().any(|session| session.slot == slot) || !release() {
                return false;
            }
        }
        self.let_go(slot, None);
        true
    }

    fn let_go(&self, slot: usize, detached: Option<(u64, PacketInjector)>) {
        if let Ok(mut remembered) = self.slot_accounts.write() {
            remembered.remove(&slot);
        }
        self.log.retire_slot(slot, DETACHED_SLOT);
        if let Some((session_id, injector)) = detached {
            let bridge = self.extensions.read().ok().and_then(|guard| guard.clone());
            if let Some(ext) = bridge {
                ext.on_connection_ended(slot, session_id);
            }
            injector.close();
        }
    }

    pub fn close_session(&self, session_id: u64) -> bool {
        let injector = self
            .sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(&session_id).map(|session| session.injector.clone()));
        injector.map(|injector| injector.close()).is_some()
    }

    pub fn session_in_slot(&self, slot: usize) -> Option<u64> {
        self.sessions
            .read()
            .ok()?
            .iter()
            .find(|(_, session)| session.slot == slot)
            .map(|(id, _)| *id)
    }

    pub(super) fn name_session(&self, session_id: u64, user_id: Option<i32>, account: String) {
        let named = match self.sessions.write() {
            Ok(mut guard) => {
                let occupied: HashSet<usize> = guard.values().map(|session| session.slot).collect();
                match guard.get_mut(&session_id) {
                    Some(session) => {
                        if let Some(id) = user_id {
                            session.user_id = Some(id);
                        }
                        if session.account.as_deref() != Some(account.as_str()) {
                            session.account = Some(account.clone());
                            let from = session.slot;
                            let identity =
                                Identity::of(&session.info, Some(&account)).filter(|_| from != DETACHED_SLOT);
                            let mut remembered =
                                self.slot_accounts.write().unwrap_or_else(|poisoned| poisoned.into_inner());
                            let home = identity.and_then(|identity| {
                                let home = home_slot(&remembered, &occupied, from, &identity);
                                remembered.insert(from, identity);
                                home
                            });
                            Some((from, home))
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            }
            Err(_) => None,
        };
        let Some((from, home)) = named else {
            return;
        };
        let _ = self.events_tx.send(CoreEvent::AccountKnown { session_id, account });
        if let Some(slot) = home
            && self.may_move(from, slot)
        {
            self.relocate(session_id, slot);
        }
    }

    pub(super) fn rename_if_self(&self, session_id: u64, web_id: i32, account: String) {
        let matches = self
            .sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(&session_id).map(|session| session.user_id == Some(web_id)))
            .unwrap_or(false);
        if matches {
            self.name_session(session_id, Some(web_id), account);
        }
    }

    pub(super) fn relocate(&self, session_id: u64, to: usize) {
        let moved = match self.sessions.write() {
            Ok(mut guard) => {
                if guard.values().any(|session| session.slot == to) {
                    None
                } else {
                    guard.get_mut(&session_id).map(|session| {
                        let from = session.slot;
                        session.slot = to;
                        (from, session.info.clone(), session.account.clone())
                    })
                }
            }
            Err(_) => None,
        };
        let Some((from, info, account)) = moved else {
            return;
        };
        if let Some(identity) = Identity::of(&info, account.as_ref())
            && let Ok(mut remembered) = self.slot_accounts.write()
            && remembered.get(&from) == Some(&identity)
        {
            remembered.remove(&from);
        }
        self.log.assign_slot(session_id, to);
        let bridge = self.extensions.read().ok().and_then(|guard| guard.clone());
        if let Some(ext) = bridge {
            ext.on_session_moved(from, to, &info);
        }
        let _ = self.events_tx.send(CoreEvent::SessionMoved { session_id, slot: to });
    }

    pub fn session_slot(&self, session_id: u64) -> Option<usize> {
        self.sessions.read().ok()?.get(&session_id).map(|session| session.slot)
    }

    pub fn active_sessions(&self) -> Vec<SessionInfo> {
        self.sessions
            .read()
            .map(|guard| guard.values().map(|session| session.info.clone()).collect())
            .unwrap_or_default()
    }

    pub(super) fn resolve_session_target(
        &self,
        requested: Option<u64>,
    ) -> Result<(u64, PacketInjector, String), CoreError> {
        let guard = self.sessions.read().map_err(|_| CoreError::NoActiveSession)?;
        let sid = match requested {
            Some(id) => id,
            None => {
                let primary = self.primary_session.load(Ordering::Relaxed);
                if primary != 0 && guard.contains_key(&primary) {
                    primary
                } else {
                    *guard.keys().next().ok_or(CoreError::NoActiveSession)?
                }
            }
        };
        let session = guard.get(&sid).ok_or(CoreError::SessionNotFound(sid))?;
        Ok((sid, session.injector.clone(), session.info.hotel_version.clone()))
    }

    pub fn open_session(&self, route: u64, info: SessionInfo, injector: PacketInjector) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let sid = info.id;
            let lookup = self.headers.read().ok().and_then(|guard| guard.clone());
            if let Some(lookup) = lookup {
                lookup.prepare(&info);
            }
            let slot = {
                let _opening = self.opening.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let slot = match self.sessions.write() {
                    Ok(mut guard) => {
                        let occupied: HashSet<usize> = guard.values().map(|session| session.slot).collect();
                        let chosen = self
                            .slot_policy
                            .read()
                            .ok()
                            .and_then(|policy| policy.as_ref().and_then(|policy| policy(route, &info, &occupied)));
                        let slot = chosen
                            .filter(|slot| !occupied.contains(slot))
                            .unwrap_or_else(|| (0..).find(|slot| !occupied.contains(slot)).unwrap_or(0));
                        guard.insert(
                            sid,
                            LiveSession {
                                info: info.clone(),
                                injector,
                                slot,
                                gates: Arc::default(),
                                traffic: Arc::default(),
                                user_id: None,
                                account: None,
                            },
                        );
                        slot
                    }
                    Err(_) => 0,
                };
                self.log.tag_session(SessionTag {
                    id: sid,
                    client: Some(info.client_kind),
                    build: Some(info.hotel_version.clone()).filter(|version| !version.is_empty()),
                    hotel: Some(info.host.clone()).filter(|host| !host.is_empty()),
                });
                self.log.assign_slot(sid, slot);
                let live: HashSet<u64> = self
                    .sessions
                    .read()
                    .map(|guard| guard.keys().copied().collect())
                    .unwrap_or_default();
                self.log.forget_sessions(|id| live.contains(&id));
                slot
            };
            self.primary_session.store(sid, Ordering::Relaxed);
            if let Ok(mut orig) = self.admin_original.write() {
                *orig = None;
            }

            let bridge = self.extensions.read().ok().and_then(|g| g.clone());
            if let Some(ext) = bridge {
                ext.on_connection_started(slot, &info);
            }
            let _ = self.events_tx.send(CoreEvent::SessionOpened { session: info, slot, route });
        })
    }

    pub fn connect_failed(&self, route: u64, host: String, reason: CloseReason) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.events_tx.send(CoreEvent::ConnectFailed { host, reason, route });
        })
    }
}

fn clean_account(raw: &str) -> Option<String> {
    let name = raw.trim();
    (!name.is_empty() && name.len() <= 64 && !name.chars().any(char::is_control)).then(|| name.to_owned())
}

pub(super) fn parse_user_object(packet: &Packet) -> Option<(i32, String)> {
    let mut reader = packet.clone();
    reader.reset();
    let user_id = reader.read_int().ok()?;
    let raw = reader.read_string().ok()?;
    Some((user_id, clean_account(&raw)?))
}

pub(super) fn parse_name_change_result(packet: &Packet) -> Option<String> {
    let mut reader = packet.clone();
    reader.reset();
    let code = reader.read_int().ok()?;
    if code != 0 {
        return None;
    }
    let raw = reader.read_string().ok()?;
    clean_account(&raw)
}

pub(super) fn parse_name_changed(packet: &Packet) -> Option<(i32, String)> {
    let mut reader = packet.clone();
    reader.reset();
    let web_id = reader.read_int().ok()?;
    let _room_index = reader.read_int().ok()?;
    let raw = reader.read_string().ok()?;
    Some((web_id, clean_account(&raw)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_object_id_and_name() {
        let mut pkt = Packet::new(2870);
        pkt.push_int(4242);
        pkt.push_string("visitor-3j7-12");
        assert_eq!(parse_user_object(&pkt), Some((4242, "visitor-3j7-12".to_owned())));
    }

    #[test]
    fn parses_change_user_name_result_only_on_success() {
        let mut ok = Packet::new(791);
        ok.push_int(0);
        ok.push_string("FreshName");
        ok.push_int(0);
        assert_eq!(parse_name_change_result(&ok), Some("FreshName".to_owned()));

        let mut failed = Packet::new(791);
        failed.push_int(4);
        failed.push_string("TakenName");
        failed.push_int(0);
        assert_eq!(parse_name_change_result(&failed), None);
    }

    #[test]
    fn parses_user_name_changed_packet() {
        let mut pkt = Packet::new(2629);
        pkt.push_int(4242);
        pkt.push_int(7);
        pkt.push_string("RenamedUser");
        assert_eq!(parse_name_changed(&pkt), Some((4242, "RenamedUser".to_owned())));
    }
}
