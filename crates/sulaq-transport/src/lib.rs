pub mod config;
pub mod error;
pub mod hosts;
pub mod process;
pub mod protocol;
pub mod proxy;
pub mod rc4;
pub mod session;
pub mod tls;

#[cfg(feature = "debug-tools")]
pub mod debug;

pub use config::{HotelTarget, ProxyMode, SocksConfig, default_html5_hotels};
pub use error::TransportError;
pub use hosts::{HostRedirect, HostsFile};
pub use session::{
    CloseReason, InjectQueue, InterceptHook, OutboundCommand, PacketInjector, SessionInfo, Verdict,
};
pub use tls::{LocalCa, SniCertResolver};
