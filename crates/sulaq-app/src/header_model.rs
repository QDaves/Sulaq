use std::any::Any;
use std::cell::RefCell;
use std::sync::Arc;

use slint::{Model, ModelNotify, ModelTracker, SharedString};
use sulaq_core::CatalogLookup;
use sulaq_headers::{Catalog, Entry};
use sulaq_packet::Direction;

use crate::HeaderRowData;

#[derive(Default, PartialEq, Eq)]
struct Shown {
    query: String,
    direction: Option<Direction>,
    unnamed: String,
}

struct Inner {
    catalog: Arc<Catalog>,
    shown: Shown,
    rows: Vec<u32>,
}

pub struct HeaderTableModel {
    lookup: Arc<CatalogLookup>,
    inner: RefCell<Inner>,
    notify: ModelNotify,
}

impl HeaderTableModel {
    pub fn new(lookup: Arc<CatalogLookup>) -> Self {
        let catalog = lookup.current();
        let rows = listed(&catalog, "", None);
        Self {
            lookup,
            inner: RefCell::new(Inner { catalog, shown: Shown::default(), rows }),
            notify: ModelNotify::default(),
        }
    }

    pub fn show(&self, query: &str, direction: Option<Direction>, unnamed: &str) {
        let catalog = self.lookup.current();
        let shown = Shown { query: query.trim().to_ascii_lowercase(), direction, unnamed: unnamed.to_owned() };
        {
            let mut inner = self.inner.borrow_mut();
            if Arc::ptr_eq(&inner.catalog, &catalog) && inner.shown == shown {
                return;
            }
            inner.rows = listed(&catalog, &shown.query, shown.direction);
            inner.catalog = catalog;
            inner.shown = shown;
        }
        self.notify.reset();
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn listed(catalog: &Catalog, query: &str, direction: Option<Direction>) -> Vec<u32> {
    let query_id = query.strip_prefix('#').unwrap_or(query).parse::<u16>().ok();
    let matches = |entry: &Entry| {
        if direction.is_some_and(|wanted| entry.direction != wanted) {
            return false;
        }
        query.is_empty()
            || query_id == Some(entry.id)
            || entry.name.as_deref().is_some_and(|name| contains_ascii_ci(name, query))
            || entry.structure.as_deref().is_some_and(|structure| contains_ascii_ci(structure, query))
    };
    let entries = catalog.entries();
    let mut rows: Vec<u32> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| matches(entry))
        .filter_map(|(index, _)| u32::try_from(index).ok())
        .collect();
    rows.sort_by_cached_key(|&index| {
        let entry = &entries[index as usize];
        (entry.name.is_none(), entry.name.as_deref().map(str::to_ascii_lowercase), entry.direction == Direction::ToServer, entry.id)
    });
    rows
}

impl Model for HeaderTableModel {
    type Data = HeaderRowData;

    fn row_count(&self) -> usize {
        self.inner.borrow().rows.len()
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let inner = self.inner.borrow();
        let entry = inner.catalog.entries().get(*inner.rows.get(row)? as usize)?;
        Some(HeaderRowData {
            incoming: entry.direction == Direction::ToClient,
            header_id: i32::from(entry.id),
            name: SharedString::from(entry.name.as_deref().unwrap_or(inner.shown.unnamed.as_str())),
            named: entry.name.is_some(),
            structure: SharedString::from(entry.structure.as_deref().unwrap_or_default()),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
