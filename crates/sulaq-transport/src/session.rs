use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use sulaq_packet::{ClientKind, Direction, Packet};
use tokio::sync::{Notify, mpsc};

use crate::TransportError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub hotel_version: String,
    pub client_identifier: String,
    pub client_kind: ClientKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Forward,
    Block,
    Replace(Packet),
}

#[derive(Debug, Clone)]
pub struct OutboundCommand {
    pub direction: Direction,
    pub packet: Packet,
}

const INJECT_BUDGET: usize = 64 * 1024 * 1024;
const COMMAND_OVERHEAD: usize = 64;

fn queue_cost(packet: &Packet) -> usize {
    packet.len() + COMMAND_OVERHEAD
}

pub struct InjectQueue {
    rx: mpsc::UnboundedReceiver<OutboundCommand>,
    queued: Arc<AtomicUsize>,
}

impl InjectQueue {
    pub async fn recv(&mut self) -> Option<OutboundCommand> {
        let command = self.rx.recv().await?;
        self.queued.fetch_sub(queue_cost(&command.packet), Ordering::Relaxed);
        Some(command)
    }
}

#[derive(Clone)]
pub struct PacketInjector {
    tx: mpsc::UnboundedSender<OutboundCommand>,
    queued: Arc<AtomicUsize>,
    closer: Arc<Notify>,
}

impl PacketInjector {
    pub fn channel() -> (Self, InjectQueue) {
        let (tx, rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        (Self { tx, queued: Arc::clone(&queued), closer: Arc::new(Notify::new()) }, InjectQueue { rx, queued })
    }

    pub fn closer(&self) -> Arc<Notify> {
        Arc::clone(&self.closer)
    }

    pub fn close(&self) {
        self.closer.notify_one();
    }

    pub fn send(&self, direction: Direction, packet: Packet) -> Result<(), TransportError> {
        let closed = || TransportError::Io(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "session closed"));
        if self.tx.is_closed() {
            return Err(closed());
        }
        let cost = queue_cost(&packet);
        if self.queued.fetch_add(cost, Ordering::Relaxed) + cost > INJECT_BUDGET {
            self.queued.fetch_sub(cost, Ordering::Relaxed);
            return Err(TransportError::Io(std::io::Error::new(std::io::ErrorKind::WouldBlock, "session is busy")));
        }
        self.tx.send(OutboundCommand { direction, packet }).map_err(|_| {
            self.queued.fetch_sub(cost, Ordering::Relaxed);
            closed()
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CloseReason {
    ClientClosed { code: Option<u16>, reason: String },
    ServerClosed { code: Option<u16>, reason: String },
    Shutdown,
    HandshakeTimeout { stage: String },
    ClientHandshakeFailed { message: String },
    UpstreamConnectFailed { message: String },
    UpstreamTlsFailed { message: String },
    UpstreamHandshakeFailed { message: String },
    CryptoFailed { message: String },
    Failed { message: String },
}

impl CloseReason {
    pub fn from_error(error: &TransportError) -> Self {
        match error {
            TransportError::Crypto(_) | TransportError::Rc4RecoveryFailed => Self::CryptoFailed {
                message: error.to_string(),
            },
            _ => Self::Failed {
                message: error.to_string(),
            },
        }
    }

    pub fn is_failure(&self) -> bool {
        !matches!(
            self,
            Self::ClientClosed { .. } | Self::ServerClosed { .. } | Self::Shutdown
        )
    }
}

fn write_close(
    f: &mut std::fmt::Formatter<'_>,
    side: &str,
    code: Option<u16>,
    reason: &str,
) -> std::fmt::Result {
    write!(f, "{side} closed")?;
    match (code, reason.is_empty()) {
        (Some(code), true) => write!(f, " ({code})"),
        (Some(code), false) => write!(f, " ({code}: {reason})"),
        (None, true) => Ok(()),
        (None, false) => write!(f, " ({reason})"),
    }
}

impl std::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClientClosed { code, reason } => write_close(f, "client", *code, reason),
            Self::ServerClosed { code, reason } => write_close(f, "server", *code, reason),
            Self::Shutdown => write!(f, "proxy shutdown"),
            Self::HandshakeTimeout { stage } => write!(f, "{stage} handshake timed out"),
            Self::ClientHandshakeFailed { message } => {
                write!(f, "client handshake failed: {message}")
            }
            Self::UpstreamConnectFailed { message } => {
                write!(f, "upstream connect failed: {message}")
            }
            Self::UpstreamTlsFailed { message } => write!(f, "upstream tls failed: {message}"),
            Self::UpstreamHandshakeFailed { message } => {
                write!(f, "upstream handshake failed: {message}")
            }
            Self::CryptoFailed { message } => write!(f, "crypto failed: {message}"),
            Self::Failed { message } => write!(f, "{message}"),
        }
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait InterceptHook: Send + Sync {
    fn on_open(&self, info: SessionInfo, injector: PacketInjector) -> BoxFuture<'_, ()>;

    fn on_packet(
        &self,
        session_id: u64,
        direction: Direction,
        index: i32,
        packet: Packet,
    ) -> BoxFuture<'_, Verdict>;

    fn on_close(&self, session_id: u64, reason: CloseReason) -> BoxFuture<'_, ()>;

    fn on_connect_failed(&self, host: String, reason: CloseReason) -> BoxFuture<'_, ()>;
}
