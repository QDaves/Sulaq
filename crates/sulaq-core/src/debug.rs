use serde::{Deserialize, Serialize};
use sulaq_packet::{Direction, HeaderMeta, Packet};

use crate::{PacketLog, RecordEntry};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingDiagnostics {
    pub stored: usize,
    pub capacity: usize,
    pub approx_bytes: usize,
}

pub fn ring_diagnostics(log: &PacketLog) -> RingDiagnostics {
    RingDiagnostics {
        stored: log.len(),
        capacity: log.capacity(),
        approx_bytes: log.approx_bytes(),
    }
}

pub fn seed_synthetic_packets(log: &PacketLog, count: usize) {
    for idx in 0..count {
        let dir = if idx.is_multiple_of(2) {
            Direction::ToClient
        } else {
            Direction::ToServer
        };
        let header = (1000 + (idx % 200)) as u16;
        let mut pkt = Packet::new(header);
        pkt.push_int(idx as i32)
            .push_string(&format!("synthetic-payload-{idx}"));
        let meta = HeaderMeta {
            id: header,
            direction: dir,
            name: Some(format!("SyntheticEvent{header}")),
            hash: None,
            structure: Some("is".to_owned()),
        };
        log.record(RecordEntry {
            session_id: 1,
            direction: dir,
            packet: pkt,
            meta: Some(meta),
            blocked: idx % 17 == 0,
            edited: idx % 13 == 0,
        });
    }
}
