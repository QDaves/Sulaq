use std::any::Any;
use std::cell::RefCell;
use std::sync::Arc;

use slint::{Model, ModelNotify, ModelTracker, SharedString};
use sulaq_core::{CatalogLookup, LogFilter, PacketLog, PacketRow};
use sulaq_headers::Catalog;
use sulaq_packet::{Direction, HeaderMeta};

use crate::PacketRowData;

const WINDOW_SIZE: usize = 96;

struct CachedWindow {
    offset: usize,
    rows: Vec<PacketRowData>,
}

struct Inner {
    filter: LogFilter,
    total_matched: usize,
    in_scope: usize,
    last_stored: usize,
    last_first_seq: Option<u64>,
    last_seq: u64,
    last_meta_revision: u64,
    last_catalog: Option<Arc<Catalog>>,
    window: Option<CachedWindow>,
}

pub struct PacketTableModel {
    log: Arc<PacketLog>,
    catalog: Option<Arc<CatalogLookup>>,
    inner: RefCell<Inner>,
    notify: ModelNotify,
}

impl PacketTableModel {
    pub fn new(log: Arc<PacketLog>, catalog: Option<Arc<CatalogLookup>>) -> Self {
        let initial_catalog = catalog.as_ref().map(|lookup| lookup.current());
        let initial_meta_revision = log.meta_revision();
        Self {
            log,
            catalog,
            inner: RefCell::new(Inner {
                filter: LogFilter::default(),
                total_matched: 0,
                in_scope: 0,
                last_stored: 0,
                last_first_seq: None,
                last_seq: 0,
                last_meta_revision: initial_meta_revision,
                last_catalog: initial_catalog,
                window: None,
            }),
            notify: ModelNotify::default(),
        }
    }

    pub fn set_filter(&self, mut filter: LogFilter) {
        {
            let mut inner = self.inner.borrow_mut();
            filter.tentative_matches = self
                .current_catalog()
                .map(|catalog| catalog.tentative_matching(&filter.query))
                .unwrap_or_default();
            inner.filter = filter;
            inner.window = None;
            let page = self.log.query_viewport(&inner.filter, 0, WINDOW_SIZE);
            inner.total_matched = page.total_matched;
            inner.in_scope = page.total_in_scope;
            inner.last_stored = page.total_stored;
            inner.last_first_seq = self.log.first_seq();
            inner.last_seq = self.log.latest_seq();
            inner.last_meta_revision = self.log.meta_revision();
            inner.last_catalog = self.current_catalog();
            inner.window = Some(CachedWindow {
                offset: page.offset,
                rows: self.convert_page(page.rows),
            });
        }
        self.notify.reset();
    }

    pub fn sync_from_log(&self) -> bool {
        let stored = self.log.len();
        let seq = self.log.latest_seq();
        let meta_revision = self.log.meta_revision();
        let catalog = self.current_catalog();
        let (old_len, dropped, new_len, reset) = {
            let mut inner = self.inner.borrow_mut();
            let catalog_changed = match (&catalog, &inner.last_catalog) {
                (Some(now), Some(before)) => !Arc::ptr_eq(now, before),
                (None, None) => false,
                _ => true,
            };
            let relabelled = meta_revision != inner.last_meta_revision;
            if stored == inner.last_stored
                && seq == inner.last_seq
                && !catalog_changed
                && !relabelled
            {
                return false;
            }
            if catalog_changed {
                inner.filter.tentative_matches = catalog
                    .as_ref()
                    .map(|catalog| catalog.tentative_matching(&inner.filter.query))
                    .unwrap_or_default();
            }
            let old = inner.total_matched;
            let mut reset = catalog_changed || relabelled;
            let mut dropped = 0usize;
            let new = if !reset
                && let Some((actual_stored, first_seq, last_seq, drop_count, delta_in_scope, delta_matched)) =
                    self.log.count_since(&inner.filter, inner.last_stored, inner.last_first_seq, inner.last_seq)
            {
                dropped = drop_count;
                inner.in_scope = inner.in_scope.saturating_sub(drop_count) + delta_in_scope;
                inner.total_matched = inner.total_matched.saturating_sub(drop_count) + delta_matched;
                inner.last_stored = actual_stored;
                inner.last_first_seq = first_seq;
                inner.last_seq = last_seq;
                inner.total_matched
            } else {
                reset = true;
                let (actual_stored, first_seq, last_seq, in_scope, matched) =
                    self.log.query_counts(&inner.filter);
                inner.total_matched = matched;
                inner.in_scope = in_scope;
                inner.last_stored = actual_stored;
                inner.last_first_seq = first_seq;
                inner.last_seq = last_seq;
                matched
            };
            inner.last_meta_revision = meta_revision;
            inner.last_catalog = catalog;
            if reset
                || dropped > 0
                || inner
                    .window
                    .as_ref()
                    .is_some_and(|win| win.offset + win.rows.len() >= old)
            {
                inner.window = None;
            }
            (old, dropped, new, reset)
        };
        if reset {
            self.notify.reset();
        } else {
            if dropped > 0 {
                self.notify.row_removed(0, dropped);
            }
            let kept = old_len.saturating_sub(dropped);
            if new_len > kept {
                self.notify.row_added(kept, new_len - kept);
            }
        }
        true
    }

    pub fn in_scope(&self) -> usize {
        self.inner.borrow().in_scope
    }

    pub fn holds(&self, seq: u64) -> bool {
        self.log.holds(self.inner.borrow().filter.slot, seq)
    }

    pub fn position(&self, seq: u64) -> Option<usize> {
        self.log.position(&self.inner.borrow().filter, seq)
    }

    fn current_catalog(&self) -> Option<Arc<Catalog>> {
        self.catalog.as_ref().map(|lookup| lookup.current())
    }

    fn convert_page(&self, rows: Vec<PacketRow>) -> Vec<PacketRowData> {
        let current_catalog = self.catalog.as_ref().map(|lookup| lookup.current());
        let requests: Vec<(u64, Option<HeaderMeta>)> = rows
            .iter()
            .map(|row| {
                let fallback = if row.name.is_none() {
                    current_catalog
                        .as_ref()
                        .and_then(|cat| cat.describe(row.direction, row.header_id))
                } else {
                    None
                };
                (row.seq, fallback)
            })
            .collect();
        let expressions = self.log.row_expressions(&requests);
        rows.into_iter()
            .zip(requests)
            .zip(expressions)
            .map(|((mut row, (_, fallback)), expression)| {
                let released = row.name.take().or_else(|| fallback.and_then(|meta| meta.name));
                let tentative = match &released {
                    Some(_) => None,
                    None => current_catalog
                        .as_ref()
                        .and_then(|cat| cat.tentative(row.direction, row.header_id))
                        .map(|(name, percent)| (name.to_owned(), percent)),
                };
                let label = Label {
                    confidence: tentative.as_ref().map_or(0, |(_, percent)| i32::from(*percent)),
                    tentative: tentative.is_some(),
                    name: released.or(tentative.map(|(name, _)| name)).unwrap_or_default(),
                };
                convert_row(row, label, expression)
            })
            .collect()
    }
}

impl Model for PacketTableModel {
    type Data = PacketRowData;

    fn row_count(&self) -> usize {
        self.inner.borrow().total_matched
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let mut inner = self.inner.borrow_mut();
        if row >= inner.total_matched {
            return None;
        }
        if let Some(win) = &inner.window
            && row >= win.offset
            && row < win.offset + win.rows.len()
        {
            return Some(win.rows[row - win.offset].clone());
        }
        let start = row.saturating_sub(16);
        let page = self.log.query_viewport(&inner.filter, start, WINDOW_SIZE);
        inner.total_matched = page.total_matched;
        inner.last_stored = page.total_stored;
        let converted = self.convert_page(page.rows);
        let out = if row >= page.offset && row < page.offset + converted.len() {
            Some(converted[row - page.offset].clone())
        } else {
            None
        };
        inner.window = Some(CachedWindow {
            offset: page.offset,
            rows: converted,
        });
        out
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct Label {
    name: String,
    tentative: bool,
    confidence: i32,
}

fn convert_row(row: PacketRow, label: Label, expression: String) -> PacketRowData {
    PacketRowData {
        seq: row.seq as i32,
        time: SharedString::from(format_time_ms(row.timestamp_ms)),
        incoming: row.direction == Direction::ToClient,
        header_id: i32::from(row.header_id),
        name: SharedString::from(label.name),
        tentative: label.tentative,
        confidence: label.confidence,
        size: row.size as i32,
        blocked: row.blocked,
        edited: row.edited,
        values: crate::packet_values::values_text(&expression, &row.preview),
        body: SharedString::from(crate::packet_values::breakable(&one_line(crate::packet_values::expression_body(&expression).to_owned()))),
        preview: SharedString::from(crate::packet_values::breakable(&one_line(row.preview))),
        expression: SharedString::from(one_line(expression)),
    }
}

pub(crate) fn one_line(text: String) -> String {
    const BREAKS: [char; 7] = ['\n', '\r', '\u{0b}', '\u{0c}', '\u{85}', '\u{2028}', '\u{2029}'];
    if !text.contains(BREAKS) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other if BREAKS.contains(&other) => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn format_time_ms(ms: u64) -> String {
    let total_secs = ms / 1000;
    let millis = ms % 1000;
    let secs = total_secs % 60;
    let mins = (total_secs / 60) % 60;
    let hours = (total_secs / 3600) % 24;
    format!("{hours:02}:{mins:02}:{secs:02}.{millis:03}")
}
