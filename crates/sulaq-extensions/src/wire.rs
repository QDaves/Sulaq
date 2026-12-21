use sulaq_packet::packet::{bytes_to_latin1, latin1_to_bytes};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("frame ended early")]
    Truncated,
    #[error("negative length {0}")]
    NegativeLength(i32),
    #[error("unknown packet format {0}")]
    UnknownFormat(i32),
    #[error("unknown message id {0}")]
    UnknownMessage(u16),
}

pub struct FrameWriter {
    buf: Vec<u8>,
}

impl FrameWriter {
    pub fn new(header: u16) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&[0, 0, 0, 0]);
        buf.extend_from_slice(&header.to_be_bytes());
        Self { buf }
    }

    pub fn int(&mut self, value: i32) -> &mut Self {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.buf.push(u8::from(value));
        self
    }

    pub fn string(&mut self, value: &str) -> &mut Self {
        let bytes = latin1_to_bytes(value);
        self.short_bytes(&bytes)
    }

    pub fn short_bytes(&mut self, data: &[u8]) -> &mut Self {
        let len = data.len().min(usize::from(u16::MAX));
        self.buf.extend_from_slice(&(len as u16).to_be_bytes());
        self.buf.extend_from_slice(&data[..len]);
        self
    }

    pub fn long_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        self.buf.extend_from_slice(data);
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
        let len = (self.buf.len() - 4) as u32;
        self.buf[..4].copy_from_slice(&len.to_be_bytes());
        self.buf
    }
}

pub struct FrameReader<'a> {
    body: &'a [u8],
    pos: usize,
}

impl<'a> FrameReader<'a> {
    pub fn new(body: &'a [u8]) -> Self {
        Self { body, pos: 0 }
    }

    pub fn is_eof(&self) -> bool {
        self.pos >= self.body.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let slice = self.body.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn byte(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool, WireError> {
        Ok(self.byte()? != 0)
    }

    pub fn int(&mut self) -> Result<i32, WireError> {
        let raw = self.take(4)?;
        Ok(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub fn raw(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        self.take(len)
    }

    pub fn short_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let raw = self.take(2)?;
        let len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        self.take(len)
    }

    pub fn long_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.int()?;
        let len = usize::try_from(len).map_err(|_| WireError::NegativeLength(len))?;
        self.take(len)
    }

    pub fn string(&mut self) -> Result<String, WireError> {
        self.short_bytes().map(bytes_to_latin1)
    }

    pub fn trailing_format(&mut self) -> Result<Option<i32>, WireError> {
        if self.is_eof() {
            Ok(None)
        } else {
            self.int().map(Some)
        }
    }
}
