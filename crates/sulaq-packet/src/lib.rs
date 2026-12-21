pub mod expr;
pub mod format;
pub mod message;
pub mod packet;
pub mod predict;

#[cfg(feature = "debug-tools")]
pub mod debug;

pub use format::{ClientKind, Direction, HeaderMeta};
pub use message::PacketMessage;
pub use packet::Packet;

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("unexpected end of packet")]
    UnexpectedEof,
    #[error("corrupted packet")]
    Corrupted,
    #[error("negative length {0}")]
    NegativeLength(i32),
    #[error("invalid stringify payload")]
    InvalidStringify,
    #[error("invalid packet expression")]
    InvalidExpression,
}
