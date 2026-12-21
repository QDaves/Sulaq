use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sulaq_packet::{ClientKind, Direction};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::proxy::RunningProxy;
use crate::proxy::evawire_pipe::{EvaSessionState, make_injector};
use crate::proxy::socks::connect_upstream;
use crate::{CloseReason, InterceptHook, SocksConfig, TransportError};

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct PlainRoute {
    pub local_bind: SocketAddr,
    pub upstream: SocketAddr,
    pub domain: String,
    pub client_kind: ClientKind,
    pub socks: Option<SocksConfig>,
}

pub async fn start_plain_proxy(
    route: PlainRoute,
    hook: Arc<dyn InterceptHook>,
) -> Result<RunningProxy, TransportError> {
    let listener = TcpListener::bind(route.local_bind).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let route = Arc::new(route);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((client, peer)) = accepted else {
                        break;
                    };
                    let _ = client.set_nodelay(true);
                    let route = Arc::clone(&route);
                    let hook = Arc::clone(&hook);
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let server = match connect_upstream(route.upstream, route.socks.as_ref()).await {
                            Ok(server) => server,
                            Err(error) => {
                                hook.on_connect_failed(
                                    route.domain.clone(),
                                    CloseReason::UpstreamConnectFailed {
                                        message: format!("{}: {error}", route.upstream),
                                    },
                                )
                                .await;
                                return;
                            }
                        };
                        let session_id = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
                        bridge_evawire(
                            PlainPeer {
                                session_id,
                                client,
                                server,
                                peer_port: Some(peer.port()),
                            },
                            &route,
                            hook,
                            &mut conn_shutdown,
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(RunningProxy {
        local_addr,
        shutdown_tx,
    })
}

struct PlainPeer {
    session_id: u64,
    client: TcpStream,
    server: TcpStream,
    peer_port: Option<u16>,
}

async fn bridge_evawire(
    peer: PlainPeer,
    route: &PlainRoute,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let session_id = peer.session_id;
    let (mut c_read, mut c_write) = peer.client.into_split();
    let (mut s_read, mut s_write) = peer.server.into_split();
    let (injector, mut inject_rx) = make_injector();
    let closer = injector.closer();
    let mut state = EvaSessionState::new(
        session_id,
        route.domain.clone(),
        route.upstream.port(),
        peer.peer_port,
        route.client_kind,
    );
    let mut c_buf = vec![0u8; 16_384];
    let mut s_buf = vec![0u8; 16_384];

    let outcome: Result<CloseReason, TransportError> = async {
        let reason = loop {
            if *shutdown_rx.borrow() {
                break CloseReason::Shutdown;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break CloseReason::Shutdown;
                    }
                }
                () = closer.notified() => break CloseReason::Shutdown,
                n = c_read.read(&mut c_buf) => {
                    let n = match n {
                        Ok(0) => break client_closed(None),
                        Ok(n) => n,
                        Err(error) => break client_closed(Some(error)),
                    };
                    let chunks = tokio::select! {
                        chunks = state.ingest_client_bytes(&c_buf[..n], &hook, &injector) => chunks?,
                        () = super::closing(&closer, shutdown_rx) => break CloseReason::Shutdown,
                    };
                    for chunk in chunks {
                        s_write.write_all(&chunk).await?;
                    }
                }
                n = s_read.read(&mut s_buf) => {
                    let n = match n {
                        Ok(0) => break server_closed(None),
                        Ok(n) => n,
                        Err(error) => break server_closed(Some(error)),
                    };
                    let chunks = tokio::select! {
                        chunks = state.ingest_server_bytes(&s_buf[..n], &hook) => chunks?,
                        () = super::closing(&closer, shutdown_rx) => break CloseReason::Shutdown,
                    };
                    for chunk in chunks {
                        c_write.write_all(&chunk).await?;
                    }
                }
                Some(cmd) = inject_rx.recv() => {
                    if let Some(encoded) = state.encode_injected(cmd.direction, &cmd.packet) {
                        match cmd.direction {
                            Direction::ToServer => s_write.write_all(&encoded).await?,
                            Direction::ToClient => c_write.write_all(&encoded).await?,
                        }
                    }
                }
            }
        };
        Ok(reason)
    }
    .await;

    let reason = outcome.unwrap_or_else(|error| CloseReason::from_error(&error));
    if state.datastream {
        hook.on_close(session_id, reason).await;
    } else if reason.is_failure() {
        hook.on_connect_failed(state.host.clone(), reason).await;
    }
}

fn client_closed(error: Option<std::io::Error>) -> CloseReason {
    CloseReason::ClientClosed {
        code: None,
        reason: error.map(|error| error.to_string()).unwrap_or_default(),
    }
}

fn server_closed(error: Option<std::io::Error>) -> CloseReason {
    CloseReason::ServerClosed {
        code: None,
        reason: error.map(|error| error.to_string()).unwrap_or_default(),
    }
}
