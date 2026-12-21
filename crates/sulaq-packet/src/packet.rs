use crate::{Direction, PacketError};

#[derive(Debug, Clone)]
pub struct Packet {
    bytes: Vec<u8>,
    cursor: usize,
    edited: bool,
    identifier: Option<String>,
    identifier_direction: Option<Direction>,
}

impl Packet {
    pub const HEADER_OFFSET: usize = 6;

    pub fn new(header: u16) -> Self {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&header.to_be_bytes());
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            cursor: Self::HEADER_OFFSET,
            edited: false,
            identifier: None,
            identifier_direction: None,
        }
    }

    pub fn incomplete(identifier: String, direction: Direction) -> Self {
        let mut pkt = Self::new(u16::MAX);
        pkt.identifier = Some(identifier);
        pkt.identifier_direction = Some(direction);
        pkt
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn payload_len(&self) -> usize {
        self.bytes.len().saturating_sub(Self::HEADER_OFFSET)
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn set_cursor(&mut self, pos: usize) {
        self.cursor = pos;
    }

    pub fn reset(&mut self) {
        self.cursor = Self::HEADER_OFFSET;
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.cursor)
    }

    pub fn is_eof(&self) -> bool {
        self.cursor >= self.bytes.len()
    }

    pub fn is_edited(&self) -> bool {
        self.edited
    }

    pub fn set_edited(&mut self, edited: bool) {
        self.edited = edited;
    }

    pub fn identifier(&self) -> Option<&str> {
        self.identifier.as_deref()
    }

    pub fn identifier_direction(&self) -> Option<Direction> {
        self.identifier_direction
    }

    pub fn set_identifier(&mut self, name: String, direction: Direction) {
        self.identifier = Some(name);
        self.identifier_direction = Some(direction);
    }

    pub fn is_incomplete(&self) -> bool {
        self.identifier.is_some()
    }

    pub fn complete(&mut self, header: u16) -> Result<(), PacketError> {
        if self.bytes.len() < Self::HEADER_OFFSET {
            return Err(PacketError::Corrupted);
        }
        self.bytes[4..6].copy_from_slice(&header.to_be_bytes());
        self.identifier = None;
        self.identifier_direction = None;
        Ok(())
    }

    pub fn header_id(&self) -> Result<u16, PacketError> {
        if self.bytes.len() < Self::HEADER_OFFSET {
            return Err(PacketError::Corrupted);
        }
        Ok(u16::from_be_bytes([self.bytes[4], self.bytes[5]]))
    }

    pub fn is_corrupted(&self) -> bool {
        if self.bytes.len() < Self::HEADER_OFFSET {
            return true;
        }
        let declared = u32::from_be_bytes([
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
        ]) as usize;
        declared != self.bytes.len() - 4
    }

    pub fn fix_length(&mut self) {
        if self.bytes.len() >= 4 {
            let body_len = (self.bytes.len() - 4) as u32;
            let raw = body_len.to_be_bytes();
            self.bytes[0..4].copy_from_slice(&raw);
        }
    }

    pub fn read_byte(&mut self) -> Result<u8, PacketError> {
        let val = self.peek_byte(self.cursor)?;
        self.cursor += 1;
        Ok(val)
    }

    pub fn read_bool(&mut self) -> Result<bool, PacketError> {
        Ok(self.read_byte()? != 0)
    }

    pub fn read_short(&mut self) -> Result<i16, PacketError> {
        let val = self.peek_short(self.cursor)?;
        self.cursor += 2;
        Ok(val)
    }

    pub fn read_ushort(&mut self) -> Result<u16, PacketError> {
        Ok(self.read_short()? as u16)
    }

    pub fn read_int(&mut self) -> Result<i32, PacketError> {
        let val = self.peek_int(self.cursor)?;
        self.cursor += 4;
        Ok(val)
    }

    pub fn read_long(&mut self) -> Result<i64, PacketError> {
        let val = self.peek_long(self.cursor)?;
        self.cursor += 8;
        Ok(val)
    }

    pub fn read_float(&mut self) -> Result<f32, PacketError> {
        let raw = self.read_exact::<4>()?;
        Ok(f32::from_be_bytes(raw))
    }

    pub fn read_double(&mut self) -> Result<f64, PacketError> {
        let raw = self.read_exact::<8>()?;
        Ok(f64::from_be_bytes(raw))
    }

    pub fn read_string_bytes(&mut self) -> Result<Vec<u8>, PacketError> {
        let len = self.read_ushort()? as usize;
        self.read_bytes(len)
    }

    pub fn read_string(&mut self) -> Result<String, PacketError> {
        let raw = self.read_string_bytes()?;
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }

    pub fn read_string_latin1(&mut self) -> Result<String, PacketError> {
        let raw = self.read_string_bytes()?;
        Ok(bytes_to_latin1(&raw))
    }

    pub fn read_long_string_bytes(&mut self) -> Result<Vec<u8>, PacketError> {
        let len = self.read_int()?;
        if len < 0 {
            return Err(PacketError::NegativeLength(len));
        }
        self.read_bytes(len as usize)
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, PacketError> {
        if self.cursor.checked_add(len).is_none_or(|end| end > self.bytes.len()) {
            return Err(PacketError::UnexpectedEof);
        }
        let out = self.bytes[self.cursor..self.cursor + len].to_vec();
        self.cursor += len;
        Ok(out)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], PacketError> {
        let end = self
            .cursor
            .checked_add(N)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(PacketError::UnexpectedEof)?;
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.cursor..end]);
        self.cursor = end;
        Ok(out)
    }

    pub fn peek_byte(&self, pos: usize) -> Result<u8, PacketError> {
        self.bytes.get(pos).copied().ok_or(PacketError::UnexpectedEof)
    }

    pub fn peek_short(&self, pos: usize) -> Result<i16, PacketError> {
        let end = pos
            .checked_add(2)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(PacketError::UnexpectedEof)?;
        let slice = &self.bytes[pos..end];
        Ok(i16::from_be_bytes([slice[0], slice[1]]))
    }

    pub fn peek_ushort(&self, pos: usize) -> Result<u16, PacketError> {
        Ok(self.peek_short(pos)? as u16)
    }

    pub fn peek_int(&self, pos: usize) -> Result<i32, PacketError> {
        let end = pos
            .checked_add(4)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(PacketError::UnexpectedEof)?;
        let slice = &self.bytes[pos..end];
        Ok(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub fn peek_long(&self, pos: usize) -> Result<i64, PacketError> {
        let end = pos
            .checked_add(8)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(PacketError::UnexpectedEof)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&self.bytes[pos..end]);
        Ok(i64::from_be_bytes(raw))
    }

    pub fn peek_slice(&self, pos: usize, len: usize) -> Result<&[u8], PacketError> {
        if pos.checked_add(len).is_none_or(|end| end > self.bytes.len()) {
            return Err(PacketError::UnexpectedEof);
        }
        Ok(&self.bytes[pos..pos + len])
    }

    pub fn push_byte(&mut self, value: u8) -> &mut Self {
        self.bytes.push(value);
        self.mark_mutated();
        self
    }

    pub fn push_bool(&mut self, value: bool) -> &mut Self {
        self.bytes.push(u8::from(value));
        self.mark_mutated();
        self
    }

    pub fn push_short(&mut self, value: i16) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self.mark_mutated();
        self
    }

    pub fn push_ushort(&mut self, value: u16) -> &mut Self {
        self.push_short(value as i16)
    }

    pub fn push_int(&mut self, value: i32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self.mark_mutated();
        self
    }

    pub fn push_long(&mut self, value: i64) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self.mark_mutated();
        self
    }

    pub fn push_float(&mut self, value: f32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self.mark_mutated();
        self
    }

    pub fn push_double(&mut self, value: f64) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self.mark_mutated();
        self
    }

    pub fn push_string_bytes(&mut self, data: &[u8]) -> &mut Self {
        let len = data.len() as u16;
        self.bytes.extend_from_slice(&len.to_be_bytes());
        self.bytes.extend_from_slice(data);
        self.mark_mutated();
        self
    }

    pub fn push_string(&mut self, value: &str) -> &mut Self {
        self.push_string_bytes(value.as_bytes())
    }

    pub fn push_string_latin1(&mut self, value: &str) -> &mut Self {
        let raw = latin1_to_bytes(value);
        self.push_string_bytes(&raw)
    }

    pub fn push_long_string_bytes(&mut self, data: &[u8]) -> &mut Self {
        let len = data.len() as u32;
        self.bytes.extend_from_slice(&len.to_be_bytes());
        self.bytes.extend_from_slice(data);
        self.mark_mutated();
        self
    }

    pub fn push_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(data);
        self.mark_mutated();
        self
    }

    pub fn stringify_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes.len() + 1);
        out.push(if self.edited { b'1' } else { b'0' });
        out.extend_from_slice(&self.bytes);
        out
    }

    pub fn from_stringify_bytes(raw: &[u8]) -> Result<Self, PacketError> {
        if raw.is_empty() {
            return Err(PacketError::InvalidStringify);
        }
        let edited = raw[0] == b'1';
        let mut pkt = Self::from_bytes(raw[1..].to_vec());
        pkt.edited = edited;
        Ok(pkt)
    }

    fn mark_mutated(&mut self) {
        self.edited = true;
        self.fix_length();
    }
}

impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.edited == other.edited
    }
}

impl Eq for Packet {}

pub fn bytes_to_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

pub fn latin1_to_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|ch| {
            let code = ch as u32;
            if code <= 0xff { code as u8 } else { b'?' }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_primitives_with_updated_length() {
        let mut pkt = Packet::new(1337);
        pkt.push_int(42)
            .push_bool(true)
            .push_short(-7)
            .push_string("habbo");

        assert_eq!(pkt.header_id(), Ok(1337));
        let framed_len = u32::from_be_bytes(pkt.bytes()[0..4].try_into().unwrap()) as usize;
        assert_eq!(framed_len, pkt.len() - 4);

        pkt.reset();
        assert_eq!(pkt.read_int(), Ok(42));
        assert_eq!(pkt.read_bool(), Ok(true));
        assert_eq!(pkt.read_short(), Ok(-7));
        assert_eq!(pkt.read_string().as_deref(), Ok("habbo"));
        assert!(pkt.is_eof());
    }

    #[test]
    fn rejects_truncated_header_and_string_reads() {
        let short = Packet::from_bytes(vec![0, 0, 0, 1, 0]);
        assert_eq!(short.header_id(), Err(PacketError::Corrupted));

        let mut truncated = Packet::new(10);
        truncated.push_short(20);
        truncated.push_byte(b'a');
        truncated.reset();
        assert_eq!(truncated.read_string(), Err(PacketError::UnexpectedEof));
    }
}
