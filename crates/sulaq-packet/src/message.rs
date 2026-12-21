use crate::{Direction, Packet, PacketError};

#[derive(Debug, Clone)]
pub struct PacketMessage {
    pub blocked: bool,
    pub index: i32,
    pub direction: Direction,
    pub packet: Packet,
}

impl PacketMessage {
    pub fn new(packet: Packet, direction: Direction, index: i32) -> Self {
        Self {
            blocked: false,
            index,
            direction,
            packet,
        }
    }

    pub fn same_content(&self, other: &Self) -> bool {
        self.index == other.index
            && self.direction == other.direction
            && self.packet == other.packet
    }

    pub fn stringify_bytes(&self) -> Vec<u8> {
        let pkt_bytes = self.packet.stringify_bytes();
        let header = format!(
            "{}\t{}\t{}\t",
            if self.blocked { '1' } else { '0' },
            self.index,
            self.direction.as_wire_str()
        );
        let mut out = Vec::with_capacity(header.len() + pkt_bytes.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&pkt_bytes);
        out
    }

    pub fn from_stringify_bytes(raw: &[u8]) -> Result<Self, PacketError> {
        let mut splits = [0usize; 3];
        let mut found = 0;
        for (idx, &byte) in raw.iter().enumerate() {
            if byte == b'\t' {
                splits[found] = idx;
                found += 1;
                if found == 3 {
                    break;
                }
            }
        }
        if found < 3 {
            return Err(PacketError::InvalidStringify);
        }
        let blocked = &raw[..splits[0]] == b"1";
        let idx_str = std::str::from_utf8(&raw[splits[0] + 1..splits[1]])
            .map_err(|_| PacketError::InvalidStringify)?;
        let index: i32 = idx_str
            .parse()
            .map_err(|_| PacketError::InvalidStringify)?;
        let dir_str = std::str::from_utf8(&raw[splits[1] + 1..splits[2]])
            .map_err(|_| PacketError::InvalidStringify)?;
        let direction = Direction::from_wire_str(dir_str);
        let packet = Packet::from_stringify_bytes(&raw[splits[2] + 1..])?;
        Ok(Self {
            blocked,
            index,
            direction,
            packet,
        })
    }
}
