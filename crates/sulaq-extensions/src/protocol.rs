use sulaq_headers::Catalog;
use sulaq_packet::{ClientKind, Direction};

use crate::wire::{FrameReader, FrameWriter, WireError};

const EVA_WIRE: i32 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionInfo {
    pub title: String,
    pub author: String,
    pub version: String,
    pub description: String,
    pub on_click_used: bool,
    pub file: Option<String>,
    pub cookie: Option<String>,
    pub can_leave: bool,
    pub can_delete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    Info(ExtensionInfo),
    Manipulated { message: Vec<u8> },
    RequestFlags,
    Send { direction: Direction, raw: Vec<u8> },
    PacketToString { packet: Vec<u8> },
    StringToPacket { expression: String },
    ConsoleLog(String),
}

impl Inbound {
    pub fn decode(header: u16, body: &[u8]) -> Result<Self, WireError> {
        let mut reader = FrameReader::new(body);
        match header {
            1 => {
                let title = reader.string()?;
                let author = reader.string()?;
                let version = reader.string()?;
                let description = reader.string()?;
                let on_click_used = reader.bool()?;
                let has_file = reader.bool()?;
                let file = reader.string()?;
                let cookie = reader.string()?;
                let can_leave = reader.bool()?;
                let can_delete = reader.bool()?;
                Ok(Self::Info(ExtensionInfo {
                    title,
                    author,
                    version,
                    description,
                    on_click_used,
                    file: has_file.then_some(file),
                    cookie: (!cookie.is_empty()).then_some(cookie),
                    can_leave,
                    can_delete,
                }))
            }
            2 => {
                let message = reader.long_bytes()?.to_vec();
                eva_wire_only(&mut reader)?;
                Ok(Self::Manipulated { message })
            }
            3 => Ok(Self::RequestFlags),
            4 => {
                let side = reader.byte()?;
                let len = reader.int()?;
                let len = usize::try_from(len).map_err(|_| WireError::NegativeLength(len))?;
                let raw = reader.raw(len)?.to_vec();
                eva_wire_only(&mut reader)?;
                let direction = if side == 0 { Direction::ToClient } else { Direction::ToServer };
                Ok(Self::Send { direction, raw })
            }
            20 => {
                let packet = reader.long_bytes()?.to_vec();
                eva_wire_only(&mut reader)?;
                Ok(Self::PacketToString { packet })
            }
            21 => {
                let expression = String::from_utf8_lossy(reader.long_bytes()?).into_owned();
                eva_wire_only(&mut reader)?;
                Ok(Self::StringToPacket { expression })
            }
            98 => Ok(Self::ConsoleLog(reader.string()?)),
            other => Err(WireError::UnknownMessage(other)),
        }
    }
}

fn eva_wire_only(reader: &mut FrameReader<'_>) -> Result<(), WireError> {
    match reader.trailing_format()? {
        None | Some(EVA_WIRE) => Ok(()),
        Some(id) => Err(WireError::UnknownFormat(id)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub version: String,
    pub theme: String,
    pub language: String,
}

impl HostInfo {
    pub const PACKET_LOGGER: &'static str = "G-Earth";
    pub const COMPAT_VERSION: &'static str = "1.5.4-beta-29";

    fn write(&self, frame: &mut FrameWriter) {
        frame.string(Self::PACKET_LOGGER).string(&self.version).int(2);
        frame.string("theme").string(&self.theme);
        frame.string("language").string(&self.language);
    }
}

impl Default for HostInfo {
    fn default() -> Self {
        Self {
            version: Self::COMPAT_VERSION.to_owned(),
            theme: "G-Earth Dark".to_owned(),
            language: "en".to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub host: String,
    pub port: i32,
    pub hotel_version: String,
    pub client_identifier: String,
    pub client: ClientKind,
}

pub enum Outbound<'a> {
    DoubleClick,
    InfoRequest,
    Intercept { message: &'a [u8] },
    Flags(&'a [String]),
    ConnectionStart { session: &'a SessionInfo, catalog: &'a Catalog },
    ConnectionEnd,
    Init { delay: bool, host: &'a HostInfo },
    HostInfoUpdate(&'a HostInfo),
    PacketToString { text: &'a [u8], expression: &'a str },
    StringToPacket { packet: &'a [u8] },
}

impl Outbound<'_> {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::DoubleClick => FrameWriter::new(1).finish(),
            Self::InfoRequest => FrameWriter::new(2).finish(),
            Self::Intercept { message } => {
                let mut frame = FrameWriter::new(3);
                frame.long_bytes(message).int(EVA_WIRE);
                frame.finish()
            }
            Self::Flags(flags) => {
                let mut frame = FrameWriter::new(4);
                frame.int(flags.len() as i32);
                for flag in *flags {
                    frame.string(flag);
                }
                frame.finish()
            }
            Self::ConnectionStart { session, catalog } => {
                let mut frame = FrameWriter::new(5);
                frame
                    .string(&session.host)
                    .int(session.port)
                    .string(&session.hotel_version)
                    .string(&session.client_identifier)
                    .string(session.client.extension_wire_name());
                write_catalog(&mut frame, catalog);
                frame.finish()
            }
            Self::ConnectionEnd => FrameWriter::new(6).finish(),
            Self::Init { delay, host } => {
                let mut frame = FrameWriter::new(7);
                frame.bool(*delay);
                host.write(&mut frame);
                frame.finish()
            }
            Self::HostInfoUpdate(host) => {
                let mut frame = FrameWriter::new(10);
                host.write(&mut frame);
                frame.finish()
            }
            Self::PacketToString { text, expression } => {
                let mut frame = FrameWriter::new(20);
                frame.long_bytes(text).long_bytes(expression.as_bytes());
                frame.finish()
            }
            Self::StringToPacket { packet } => {
                let mut frame = FrameWriter::new(21);
                frame.long_bytes(packet);
                frame.finish()
            }
        }
    }
}

const NULL_SENTINEL: &str = "NULL";

fn write_catalog(frame: &mut FrameWriter, catalog: &Catalog) {
    let entries = catalog.entries();
    frame.int(entries.len() as i32);
    for entry in entries {
        frame
            .int(i32::from(entry.id))
            .string(entry.hash.as_deref().unwrap_or(NULL_SENTINEL))
            .string(entry.name.as_deref().unwrap_or(NULL_SENTINEL))
            .string(entry.structure.as_deref().unwrap_or(NULL_SENTINEL))
            .bool(entry.direction == Direction::ToServer)
            .string(&entry.source);
    }
}
