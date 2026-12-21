use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("packet error: {0}")]
    Packet(#[from] sulaq_packet::PacketError),
    #[error("transport error: {0}")]
    Transport(#[from] sulaq_transport::TransportError),
    #[error("no active session")]
    NoActiveSession,
    #[error("session {0} not found")]
    SessionNotFound(u64),
    #[error("unresolved packet identifier: {0}")]
    UnresolvedIdentifier(String),
    #[error("rule {0} not found")]
    RuleNotFound(u64),
    #[error("schedule {0} not found")]
    ScheduleNotFound(u64),
    #[error("invalid interval {0}ms")]
    InvalidInterval(u64),
    #[error("packet header {0} is not known safe (enable developer mode to override)")]
    UnsafePacket(u16),
    #[error("capture error: {0}")]
    Capture(String),
}
