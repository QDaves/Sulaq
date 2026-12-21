use sulaq_packet::{Packet, expr};

const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

#[derive(Default)]
pub struct EvaFrameBuf {
    buf: Vec<u8>,
}

impl EvaFrameBuf {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(8192),
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub fn take_remaining(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    pub fn has_invalid_frame(&self) -> bool {
        self.buf.len() >= 4
            && !(2..=MAX_FRAME_LEN).contains(
                &(u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                    as usize),
            )
    }

    pub fn drain_packets(&mut self) -> Vec<Packet> {
        let mut out = Vec::new();
        let mut offset = 0usize;

        while offset + 4 <= self.buf.len() {
            let body_len = u32::from_be_bytes([
                self.buf[offset],
                self.buf[offset + 1],
                self.buf[offset + 2],
                self.buf[offset + 3],
            ]) as usize;

            if !(2..=MAX_FRAME_LEN).contains(&body_len) {
                break;
            }
            let frame_len = 4 + body_len;
            if offset + frame_len > self.buf.len() {
                break;
            }

            let raw = self.buf[offset..offset + frame_len].to_vec();
            out.push(Packet::from_bytes(raw));
            offset += frame_len;
        }

        if offset > 0 {
            self.buf.drain(..offset);
        }

        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub hotel_version: String,
    pub client_identifier: String,
}

pub fn parse_client_hello(data: &[u8]) -> Option<ClientHello> {
    if data.len() < 10 {
        return None;
    }
    let declared = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if !(6..=4096).contains(&declared) || declared + 4 > data.len() {
        return None;
    }
    let mut pkt = Packet::from_bytes(data[..declared + 4].to_vec());
    let id = pkt.header_id().ok()?;
    if id != 4000 && declared >= 256 {
        return None;
    }
    let hotel_version = pkt.read_string().ok()?;
    let client_identifier = pkt.read_string().ok()?;
    if hotel_version.is_empty() || !hotel_version.is_ascii() {
        return None;
    }

    Some(ClientHello {
        hotel_version,
        client_identifier,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhActivation {
    pub c2s_encrypted: bool,
    pub s2c_encrypted: bool,
}

pub fn probe_server_dh_complete(packet: &Packet, incoming_index: i32) -> Option<DhActivation> {
    if incoming_index > 1 || packet.is_corrupted() {
        return None;
    }
    if expr::matches_structure(packet, "sb") && packet.len() > 500 {
        let mut copy = packet.clone();
        copy.reset();
        let _ = copy.read_string().ok()?;
        let s2c = copy.read_bool().ok()?;
        return Some(DhActivation {
            c2s_encrypted: true,
            s2c_encrypted: s2c,
        });
    }
    if expr::matches_structure(packet, "s") && packet.len() > 200 {
        return Some(DhActivation {
            c2s_encrypted: true,
            s2c_encrypted: false,
        });
    }
    None
}

pub fn probe_client_dh_complete(packet: &Packet) -> bool {
    !packet.is_corrupted() && expr::matches_structure(packet, "s") && packet.len() > 200
}
