use std::collections::HashMap;

use sulaq_packet::{Direction, Packet, expr};

use crate::catalog::{Catalog, Entry};

const CONFIRMATIONS: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Unverified(u32),
    Confirmed,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Confirmed { direction: Direction, id: u16, name: String },
    Revoked { direction: Direction, id: u16, name: String, structure: String },
}

struct Watch {
    name: String,
    structure: String,
    standing: Standing,
}

pub struct Verifier {
    watched: HashMap<(Direction, u16), Watch>,
}

impl Verifier {
    pub fn new(catalog: &Catalog) -> Self {
        let watched = catalog
            .entries()
            .iter()
            .filter_map(|entry| {
                let name = entry.name.clone()?;
                let structure = entry.structure.clone().filter(|raw| checkable(raw))?;
                Some(((entry.direction, entry.id), Watch { name, structure, standing: Standing::Unverified(0) }))
            })
            .collect();
        Self { watched }
    }

    pub fn standing(&self, direction: Direction, id: u16) -> Option<Standing> {
        self.watched.get(&(direction, id)).map(|watch| watch.standing)
    }

    pub fn is_revoked(&self, direction: Direction, id: u16) -> bool {
        self.standing(direction, id) == Some(Standing::Revoked)
    }

    pub fn observe(&mut self, direction: Direction, packet: &Packet) -> Option<Finding> {
        let id = packet.header_id().ok()?;
        let watch = self.watched.get_mut(&(direction, id))?;
        let Standing::Unverified(seen) = watch.standing else {
            return None;
        };
        if !expr::matches_structure(packet, &watch.structure) {
            return None;
        }
        let seen = seen + 1;
        if seen < CONFIRMATIONS {
            watch.standing = Standing::Unverified(seen);
            return None;
        }
        watch.standing = Standing::Confirmed;
        Some(Finding::Confirmed { direction, id, name: watch.name.clone() })
    }

    pub fn redact(&self, catalog: &Catalog) -> Catalog {
        let entries = catalog
            .entries()
            .iter()
            .map(|entry| {
                if self.is_revoked(entry.direction, entry.id) {
                    Entry { name: None, hash: None, structure: None, ..entry.clone() }
                } else {
                    entry.clone()
                }
            })
            .collect();
        Catalog::new(catalog.client(), catalog.hotel_version(), catalog.trust(), entries).with_tentative(catalog.tentative_names())
    }
}

fn checkable(structure: &str) -> bool {
    let mut depth = 0usize;
    let mut previous = None;
    for symbol in structure.chars() {
        match symbol {
            'i' | 's' | 'd' | 'f' | 'b' | 'B' | 'l' | 'u' => {}
            '(' if previous == Some('i') => depth += 1,
            ')' if depth > 0 && previous != Some('(') => depth -= 1,
            _ => return false,
        }
        previous = Some(symbol);
    }
    depth == 0
}
