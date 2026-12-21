use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sulaq_packet::Direction;
use tokio::sync::watch;

use crate::{CoreError, CoreHub};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleItem {
    pub id: u64,
    pub label: String,
    pub direction: Direction,
    pub expression: String,
    pub interval_ms: u64,
    #[serde(default)]
    pub offset_ms: u64,
    pub enabled: bool,
    pub max_runs: Option<u64>,
    pub sent_count: u64,
    #[serde(skip)]
    pub slot: usize,
}

struct ActiveTask {
    item: ScheduleItem,
    sent: Arc<AtomicU64>,
    stop_tx: Option<watch::Sender<bool>>,
}

pub struct PacketScheduler {
    seq: AtomicU64,
    tasks: RwLock<HashMap<u64, ActiveTask>>,
}

impl PacketScheduler {
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
            tasks: RwLock::new(HashMap::new()),
        }
    }

    pub fn add(&self, mut item: ScheduleItem, hub: Arc<CoreHub>) -> Result<ScheduleItem, CoreError> {
        if item.interval_ms < 1 {
            return Err(CoreError::InvalidInterval(item.interval_ms));
        }
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        item.id = id;
        item.sent_count = 0;

        let sent = Arc::new(AtomicU64::new(0));
        let stop_tx = if item.enabled {
            Some(spawn_runner(item.clone(), Arc::clone(&sent), hub))
        } else {
            None
        };

        if let Ok(mut guard) = self.tasks.write() {
            guard.insert(
                id,
                ActiveTask {
                    item: item.clone(),
                    sent,
                    stop_tx,
                },
            );
        }
        Ok(item)
    }

    pub fn set_enabled(&self, id: u64, enabled: bool, hub: Arc<CoreHub>) -> Result<(), CoreError> {
        let mut guard = self
            .tasks
            .write()
            .map_err(|_| CoreError::ScheduleNotFound(id))?;
        let task = guard.get_mut(&id).ok_or(CoreError::ScheduleNotFound(id))?;
        if task.item.enabled == enabled {
            return Ok(());
        }
        task.item.enabled = enabled;
        if let Some(tx) = task.stop_tx.take() {
            let _ = tx.send(true);
        }
        if enabled {
            task.stop_tx = Some(spawn_runner(
                task.item.clone(),
                Arc::clone(&task.sent),
                hub,
            ));
        }
        Ok(())
    }

    pub fn remove(&self, id: u64) -> Result<(), CoreError> {
        let mut guard = self
            .tasks
            .write()
            .map_err(|_| CoreError::ScheduleNotFound(id))?;
        let removed = guard.remove(&id).ok_or(CoreError::ScheduleNotFound(id))?;
        if let Some(tx) = removed.stop_tx {
            let _ = tx.send(true);
        }
        Ok(())
    }

    pub fn list(&self) -> Vec<ScheduleItem> {
        let Ok(guard) = self.tasks.read() else {
            return Vec::new();
        };
        let mut items: Vec<ScheduleItem> = guard
            .values()
            .map(|t| {
                let mut item = t.item.clone();
                item.sent_count = t.sent.load(Ordering::Relaxed);
                item
            })
            .collect();
        items.sort_by_key(|i| i.id);
        items
    }

    pub fn stop_all(&self) {
        if let Ok(mut guard) = self.tasks.write() {
            for task in guard.values_mut() {
                task.item.enabled = false;
                if let Some(tx) = task.stop_tx.take() {
                    let _ = tx.send(true);
                }
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.tasks.write() {
            for (_, task) in guard.drain() {
                if let Some(tx) = task.stop_tx {
                    let _ = tx.send(true);
                }
            }
        }
    }

    pub fn save_sched_file(&self, path: &Path) -> Result<usize, CoreError> {
        let items = self.list();
        let text = format_sched_text(&items);
        crate::write_atomic(path, text.as_bytes())
            .map_err(|error| CoreError::Capture(error.to_string()))?;
        Ok(items.len())
    }

    pub fn load_sched_file(
        &self,
        path: &Path,
        hub: Arc<CoreHub>,
        clear_existing: bool,
    ) -> Result<usize, CoreError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| CoreError::Capture(error.to_string()))?;
        let parsed = parse_sched_text(&raw);
        if clear_existing {
            self.clear();
        }
        let mut loaded = 0usize;
        for item in parsed {
            if self.add(item, Arc::clone(&hub)).is_ok() {
                loaded += 1;
            }
        }
        Ok(loaded)
    }
}

pub fn format_sched_text(items: &[ScheduleItem]) -> String {
    let mut lines = Vec::with_capacity(items.len());
    let mut row_index = 0usize;
    for item in items {
        let paused = if item.enabled { "false" } else { "true" };
        let direction = match item.direction {
            Direction::ToServer => "TOSERVER",
            Direction::ToClient => "TOCLIENT",
        };
        let expressions = crate::split_packet_expressions(&item.expression);
        for expression in expressions {
            let flat = expression.replace(['\r', '\n', '\t'], " ");
            lines.push(format!(
                "{row_index}\t{paused}\t{}+{}\t{direction}\t{flat}",
                item.interval_ms, item.offset_ms
            ));
            row_index += 1;
        }
    }
    lines.join("\n")
}

pub fn parse_sched_text(raw: &str) -> Vec<ScheduleItem> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(5, '\t').collect();
        if parts.len() != 5 {
            continue;
        }
        let paused = parts[1].trim().eq_ignore_ascii_case("true");
        let mut interval_parts = parts[2].split('+');
        let interval_ms = interval_parts
            .next()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(1000)
            .max(1);
        let offset_ms = interval_parts
            .next()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let direction = if parts[3].trim().eq_ignore_ascii_case("TOSERVER") {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        let expression = parts[4].to_owned();
        if expression.trim().is_empty() {
            continue;
        }
        out.push(ScheduleItem {
            slot: 0,
            id: 0,
            label: format!("#{}", out.len() + 1),
            direction,
            expression,
            interval_ms,
            offset_ms,
            enabled: !paused,
            max_runs: None,
            sent_count: 0,
        });
    }
    out
}

impl Default for PacketScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PacketScheduler {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn spawn_runner(
    item: ScheduleItem,
    sent: Arc<AtomicU64>,
    hub: Arc<CoreHub>,
) -> watch::Sender<bool> {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        if item.offset_ms > 0 {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(item.offset_ms)) => {}
            }
        }
        let expressions = crate::split_packet_expressions(&item.expression);
        let mut ticker = tokio::time::interval(Duration::from_millis(item.interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let target = hub.session_in_slot(item.slot);
                    let mut all_sent = target.is_some() && !expressions.is_empty();
                    if all_sent {
                        for expression in &expressions {
                            if hub.inject_expression(target, item.direction, expression).is_err() {
                                all_sent = false;
                                break;
                            }
                        }
                    }
                    if all_sent {
                        let count = sent.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Some(limit) = item.max_runs
                            && count >= limit
                        {
                            break;
                        }
                    }
                }
            }
        }
    });
    stop_tx
}
