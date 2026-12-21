use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("packet error: {0}")]
    Packet(#[from] sulaq_packet::PacketError),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("websocket error: {0}")]
    WebSocket(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("hosts file error: {0}")]
    Hosts(String),
    #[error("dns resolution failed for {0}")]
    Dns(String),
    #[error("{}", crate::rc4::RECOVERY_FAILED)]
    Rc4RecoveryFailed,
    #[error("socks5 error: {0}")]
    Socks(String),
    #[error("system proxy error: {0}")]
    SystemProxy(String),
    #[error("{0} is already redirected by another Sulaq window")]
    HostTaken(String),
    #[error("another Sulaq window already intercepts the browser")]
    ProxyTaken,
}
