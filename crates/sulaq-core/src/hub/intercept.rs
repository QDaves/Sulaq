use std::sync::Arc;
use std::sync::atomic::Ordering;

use sulaq_packet::{Direction, Packet, PacketMessage};
use sulaq_transport::session::BoxFuture;
use sulaq_transport::{CloseReason, InterceptHook, PacketInjector, SessionInfo, Verdict};

use super::sessions::{Identity, parse_name_change_result, parse_name_changed, parse_user_object};
use super::{CoreEvent, CoreHub, DETACHED_SLOT};
use crate::rules::RuleOutcome;
use crate::store::RecordEntry;

pub(super) struct RouteHook {
    pub(super) core: Arc<CoreHub>,
    pub(super) route: u64,
}

impl InterceptHook for RouteHook {
    fn on_open(&self, info: SessionInfo, injector: PacketInjector) -> BoxFuture<'_, ()> {
        self.core.open_session(self.route, info, injector)
    }

    fn on_packet(&self, session_id: u64, direction: Direction, index: i32, packet: Packet) -> BoxFuture<'_, Verdict> {
        self.core.on_packet(session_id, direction, index, packet)
    }

    fn on_close(&self, session_id: u64, reason: CloseReason) -> BoxFuture<'_, ()> {
        self.core.on_close(session_id, reason)
    }

    fn on_connect_failed(&self, host: String, reason: CloseReason) -> BoxFuture<'_, ()> {
        self.core.connect_failed(self.route, host, reason)
    }
}

impl InterceptHook for CoreHub {
    fn on_open(&self, info: SessionInfo, injector: PacketInjector) -> BoxFuture<'_, ()> {
        self.open_session(0, info, injector)
    }

    fn on_packet(
        &self,
        session_id: u64,
        direction: Direction,
        index: i32,
        packet: Packet,
    ) -> BoxFuture<'_, Verdict> {
        Box::pin(async move {
            let (hotel_version, route) = self
                .sessions
                .read()
                .ok()
                .and_then(|guard| {
                    guard.get(&session_id).map(|session| {
                        (
                            session.info.hotel_version.clone(),
                            Some((session.slot, Arc::clone(&session.gates), Arc::clone(&session.traffic))),
                        )
                    })
                })
                .unwrap_or_default();
            let traffic = route.as_ref().map(|(_, _, traffic)| Arc::clone(traffic));

            self.observe_packet(&hotel_version, direction, &packet);

            let header_id = packet.header_id().unwrap_or(0);
            if !hotel_version.is_empty() {
                self.mark_seen(&hotel_version, direction, header_id);
            }
            let meta = self.lookup_meta(&hotel_version, direction, header_id);
            let name_ref = meta.as_ref().and_then(|m| m.name.as_deref());
            if direction == Direction::ToClient {
                match name_ref {
                    Some("UserObject") => {
                        if let Some((user_id, account)) = parse_user_object(&packet) {
                            self.name_session(session_id, Some(user_id), account);
                        }
                    }
                    Some("ChangeUserNameResult") => {
                        if let Some(account) = parse_name_change_result(&packet) {
                            self.name_session(session_id, None, account);
                        }
                    }
                    Some("UserNameChanged") => {
                        if let Some((web_id, account)) = parse_name_changed(&packet) {
                            self.rename_if_self(session_id, web_id, account);
                        }
                    }
                    _ => {}
                }
            }

            let mut current = packet;
            let mut blocked = false;
            let mut edited = false;

            let is_admin_candidate = direction == Direction::ToClient
                && current.bytes().len() == 15
                && matches!(current.bytes()[14], 0 | 1);

            if is_admin_candidate {
                let is_named_rights = name_ref == Some("UserRights");
                let allowed_by_name = is_named_rights || name_ref.is_none();
                let matches_tracked = self
                    .admin_original
                    .read()
                    .ok()
                    .and_then(|guard| guard.as_ref().and_then(|pkt| pkt.header_id().ok()))
                    .is_none_or(|tracked_id| tracked_id == header_id);

                if self.always_admin() && allowed_by_name && (is_named_rights || matches_tracked) {
                    if let Ok(mut orig) = self.admin_original.write() {
                        *orig = Some(current.clone());
                    }
                    let mut raw = current.bytes().to_vec();
                    raw[6..10].copy_from_slice(&7i32.to_be_bytes());
                    raw[10..14].copy_from_slice(&7i32.to_be_bytes());
                    raw[14] = 1;
                    current = Packet::from_bytes(raw);
                    edited = true;
                } else if is_named_rights && let Ok(mut orig) = self.admin_original.write() {
                    *orig = Some(current.clone());
                }
            }

            match self.rules.evaluate(direction, header_id, name_ref, &current, |dir, ident| {
                self.lookup_id(&hotel_version, dir, ident)
            }) {
                RuleOutcome::Pass => {}
                RuleOutcome::Block { .. } => blocked = true,
                RuleOutcome::Replace { packet: next, .. } => {
                    current = next;
                    edited = true;
                }
            }

            if !blocked
                && let Some((slot, gates, _)) = &route
            {
                let bridge = self.extensions.read().ok().and_then(|g| g.clone());
                if let Some(ext) = bridge
                    && ext.has_listeners(*slot)
                {
                    let _serial = match direction {
                        Direction::ToClient => gates.incoming.lock().await,
                        Direction::ToServer => gates.outgoing.lock().await,
                    };
                    let msg = PacketMessage::new(current.clone(), direction, index);
                    let returned = ext.intercept(*slot, msg).await;
                    if returned.blocked {
                        blocked = true;
                    }
                    if returned.packet != current {
                        current = returned.packet;
                        edited = true;
                    }
                }
            }

            let final_id = current.header_id().unwrap_or(header_id);
            let final_meta = if final_id == header_id {
                meta
            } else {
                self.lookup_meta(&hotel_version, direction, final_id)
            };

            let verdict = if blocked {
                Verdict::Block
            } else if edited {
                Verdict::Replace(current.clone())
            } else {
                Verdict::Forward
            };

            self.log.record(RecordEntry {
                session_id,
                direction,
                packet: current,
                meta: final_meta,
                blocked,
                edited,
            });
            self.bump_direction(direction);
            if let Some(traffic) = &traffic {
                match direction {
                    Direction::ToClient => traffic.incoming.fetch_add(1, Ordering::Relaxed),
                    Direction::ToServer => traffic.outgoing.fetch_add(1, Ordering::Relaxed),
                };
            }
            if blocked {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
            }

            verdict
        })
    }

    fn on_close(&self, session_id: u64, reason: CloseReason) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            #[cfg(feature = "debug-tools")]
            self.log.end_session(session_id);
            let (ended, successor, no_remaining_sessions) = if let Ok(mut guard) = self.sessions.write() {
                let ended = guard
                    .remove(&session_id)
                    .map(|session| (session.slot, Identity::of(&session.info, session.account.as_ref())));
                if self.primary_session.load(Ordering::Relaxed) == session_id {
                    let next = guard.keys().next().copied().unwrap_or(0);
                    self.primary_session.store(next, Ordering::Relaxed);
                }
                let successor = ended.as_ref().and_then(|(_, identity)| identity.as_ref()).and_then(|identity| {
                    guard
                        .iter()
                        .filter(|(_, session)| {
                            Identity::of(&session.info, session.account.as_ref()).as_ref() == Some(identity)
                        })
                        .map(|(id, _)| *id)
                        .min()
                });
                (ended.map(|(slot, _)| slot), successor, guard.is_empty())
            } else {
                (None, None, true)
            };
            if no_remaining_sessions && let Ok(mut orig) = self.admin_original.write() {
                *orig = None;
            }
            if let Some(slot) = ended.filter(|slot| *slot != DETACHED_SLOT) {
                let bridge = self.extensions.read().ok().and_then(|guard| guard.clone());
                if let Some(ext) = bridge {
                    ext.on_connection_ended(slot, session_id);
                }
                if let Some(next) = successor
                    && let Some(from) = self.session_slot(next)
                    && self.may_move(from, slot)
                {
                    self.relocate(next, slot);
                }
            }
            let _ = self
                .events_tx
                .send(CoreEvent::SessionClosed { session_id, reason });
        })
    }

    fn on_connect_failed(&self, host: String, reason: CloseReason) -> BoxFuture<'_, ()> {
        self.connect_failed(0, host, reason)
    }
}
