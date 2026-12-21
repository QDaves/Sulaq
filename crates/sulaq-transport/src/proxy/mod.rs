pub mod evawire_pipe;
pub mod http_mitm;
#[cfg(feature = "debug-tools")]
pub mod plain;
pub mod socks;
pub mod sys_proxy;
pub mod wss;

use std::net::SocketAddr;

use tokio::sync::watch;

pub use http_mitm::{HttpMitmConfig, start_http_mitm_proxy};
#[cfg(feature = "debug-tools")]
pub use plain::{PlainRoute, start_plain_proxy};
pub use sys_proxy::SystemProxyRegistration;
pub use wss::{WssRoute, start_wss_proxy};

pub struct RunningProxy {
    pub(crate) local_addr: SocketAddr,
    pub(crate) shutdown_tx: watch::Sender<bool>,
}

impl RunningProxy {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(crate) async fn closing(closer: &tokio::sync::Notify, shutdown: &mut watch::Receiver<bool>) {
    tokio::select! {
        () = closer.notified() => {}
        () = async {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => {}
    }
}
