use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use sulaq_packet::{ClientKind, Direction};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{Callback, ErrorResponse, Request, Response};
use tokio_tungstenite::{accept_hdr_async, client_async};

use crate::proxy::evawire_pipe::{EvaSessionState, make_injector};
use crate::proxy::RunningProxy;
use crate::proxy::socks::connect_upstream;
use crate::tls::{LocalCa, SniCertResolver};
use crate::{CloseReason, InterceptHook, SocksConfig, TransportError};

static WSS_SESSION_SEQ: AtomicU64 = AtomicU64::new(100_000);
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const ABNORMAL_CLOSE: u16 = 1006;

pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    cursor: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            cursor: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.cursor < self.prefix.len() {
            let remaining = &self.prefix[self.cursor..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.cursor += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct WssRoute {
    pub local_bind: SocketAddr,
    pub upstream_addr: SocketAddr,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub upstream_path: Option<String>,
    pub client_kind: ClientKind,
    pub socks: Option<SocksConfig>,
    pub custom_upstream_ca: Option<rustls_pki_types::CertificateDer<'static>>,
}

pub async fn start_wss_proxy(
    route: WssRoute,
    ca: Arc<LocalCa>,
    hook: Arc<dyn InterceptHook>,
) -> Result<RunningProxy, TransportError> {
    let resolver = Arc::new(SniCertResolver::new(ca, route.upstream_host.clone()));
    let warm_resolver = Arc::clone(&resolver);
    let warm_host = route.upstream_host.clone();
    tokio::task::spawn_blocking(move || {
        let _ = warm_resolver.resolve_host(&warm_host);
        let _ = build_upstream_tls_config(None);
    });
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| TransportError::Tls(error.to_string()))?
    .with_no_client_auth()
    .with_cert_resolver(resolver);

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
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
                    let Ok((tcp, peer)) = accepted else {
                        break;
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let route = Arc::clone(&route);
                    let hook = Arc::clone(&hook);
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        bridge_wss_session(
                            tcp,
                            peer.port(),
                            acceptor,
                            route,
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

type UpstreamTls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

async fn open_upstream_tls(route: Arc<WssRoute>) -> Result<UpstreamTls, CloseReason> {
    let upstream_tcp = connect_upstream(route.upstream_addr, route.socks.as_ref())
        .await
        .map_err(|error| CloseReason::UpstreamConnectFailed {
            message: format!("{}: {error}", route.upstream_addr),
        })?;
    tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        connect_upstream_tls(upstream_tcp, &route.upstream_host, route.custom_upstream_ca.as_ref()),
    )
    .await
    .map_err(|_| CloseReason::HandshakeTimeout {
        stage: "upstream tls".to_owned(),
    })?
    .map_err(|error| CloseReason::UpstreamTlsFailed {
        message: error.to_string(),
    })
}

pub(crate) async fn bridge_wss_session(
    tcp: tokio::net::TcpStream,
    peer_port: u16,
    acceptor: TlsAcceptor,
    route: Arc<WssRoute>,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let upstream_task = tokio::spawn(open_upstream_tls(Arc::clone(&route)));
    let accepted = match tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(CloseReason::ClientHandshakeFailed {
            message: format!("tls: {error}"),
        }),
        Err(_) => Err(CloseReason::HandshakeTimeout {
            stage: "client tls".to_owned(),
        }),
    };
    let tls_client = match accepted {
        Ok(stream) => stream,
        Err(reason) => {
            upstream_task.abort();
            hook.on_connect_failed(route.upstream_host.clone(), reason)
                .await;
            return;
        }
    };
    let host = route.upstream_host.clone();
    let reporter = Arc::clone(&hook);
    if let Err(reason) = open_mitm_wss_stream(
        tls_client,
        peer_port,
        route,
        hook,
        shutdown_rx,
        Some(upstream_task),
    )
    .await
    {
        reporter.on_connect_failed(host, reason).await;
    }
}

pub(crate) async fn bridge_mitm_wss_stream<S>(
    client_stream: S,
    peer_port: u16,
    route: Arc<WssRoute>,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = route.upstream_host.clone();
    let reporter = Arc::clone(&hook);
    let upstream_task = tokio::spawn(open_upstream_tls(Arc::clone(&route)));
    if let Err(reason) = open_mitm_wss_stream(
        client_stream,
        peer_port,
        route,
        hook,
        shutdown_rx,
        Some(upstream_task),
    )
    .await
    {
        reporter.on_connect_failed(host, reason).await;
    }
}

async fn open_mitm_wss_stream<S>(
    client_stream: S,
    peer_port: u16,
    route: Arc<WssRoute>,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
    upstream_task: Option<tokio::task::JoinHandle<Result<UpstreamTls, CloseReason>>>,
) -> Result<(), CloseReason>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut headers = ClientHeaders::default();

    let client_ws_result = tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        accept_hdr_async(client_stream, &mut headers),
    )
    .await
    .map_err(|_| CloseReason::HandshakeTimeout {
        stage: "client websocket".to_owned(),
    })
    .and_then(|res| {
        res.map_err(|error| CloseReason::ClientHandshakeFailed {
            message: format!("websocket: {error}"),
        })
    });

    let client_ws = match client_ws_result {
        Ok(ws) => ws,
        Err(reason) => {
            if let Some(task) = upstream_task {
                task.abort();
            }
            return Err(reason);
        }
    };

    let path = route
        .upstream_path
        .as_deref()
        .unwrap_or_else(|| if headers.path.is_empty() { "/" } else { &headers.path });
    let port_suffix = if route.upstream_port == 443 {
        String::new()
    } else {
        format!(":{}", route.upstream_port)
    };
    let host_authority =
        if route.upstream_host.contains(':') && !route.upstream_host.starts_with('[') {
            format!("[{}]", route.upstream_host)
        } else {
            route.upstream_host.clone()
        };
    let ws_url = format!("wss://{host_authority}{port_suffix}{path}");

    let mut upstream_req =
        ws_url
            .as_str()
            .into_client_request()
            .map_err(|error| CloseReason::Failed {
                message: format!("invalid upstream url {ws_url}: {error}"),
            })?;
    if let Some(proto) = &headers.subprotocol
        && let Ok(header_val) = proto.parse()
    {
        upstream_req
            .headers_mut()
            .insert("sec-websocket-protocol", header_val);
    }
    if let Some(origin) = &headers.origin
        && let Ok(header_val) = origin.parse()
    {
        upstream_req.headers_mut().insert("origin", header_val);
    }
    if let Some(cookie) = &headers.cookie
        && let Ok(header_val) = cookie.parse()
    {
        upstream_req.headers_mut().insert("cookie", header_val);
    }
    if let Some(agent) = &headers.user_agent
        && let Ok(header_val) = agent.parse()
    {
        upstream_req.headers_mut().insert("user-agent", header_val);
    }

    let tls_server = match upstream_task {
        Some(task) => task.await.map_err(|error| CloseReason::Failed {
            message: format!("upstream task failed: {error}"),
        })??,
        None => open_upstream_tls(Arc::clone(&route)).await?,
    };
    let (server_ws, _) = tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, client_async(upstream_req, tls_server))
        .await
        .map_err(|_| CloseReason::HandshakeTimeout {
            stage: "upstream websocket".to_owned(),
        })?
        .map_err(|error| CloseReason::UpstreamHandshakeFailed {
            message: error.to_string(),
        })?;
    run_ws_loop(client_ws, server_ws, peer_port, route, hook, shutdown_rx).await;
    Ok(())
}

#[derive(Default)]
struct ClientHeaders {
    path: String,
    subprotocol: Option<String>,
    origin: Option<String>,
    cookie: Option<String>,
    user_agent: Option<String>,
}

impl Callback for &mut ClientHeaders {
    fn on_request(self, req: &Request, mut resp: Response) -> Result<Response, ErrorResponse> {
        if let Some(path_query) = req.uri().path_and_query() {
            self.path = path_query.as_str().to_owned();
        }
        if let Some(proto) = req.headers().get("sec-websocket-protocol")
            && let Ok(value) = proto.to_str()
            && let Some(first) = value
                .split(',')
                .next()
                .map(str::trim)
                .filter(|item| !item.is_empty())
        {
            self.subprotocol = Some(first.to_owned());
            if let Ok(header_val) = first.parse() {
                resp.headers_mut()
                    .insert("sec-websocket-protocol", header_val);
            }
        }
        if let Some(origin) = req.headers().get("origin")
            && let Ok(value) = origin.to_str()
        {
            self.origin = Some(value.to_owned());
        }
        let cookies: Vec<&str> = req
            .headers()
            .get_all("cookie")
            .iter()
            .filter_map(|val| val.to_str().ok())
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .collect();
        if !cookies.is_empty() {
            self.cookie = Some(cookies.join("; "));
        }
        if let Some(agent) = req.headers().get("user-agent")
            && let Ok(value) = agent.to_str()
        {
            self.user_agent = Some(value.to_owned());
        }
        Ok(resp)
    }
}

async fn run_ws_loop<C, U>(
    client_ws: tokio_tungstenite::WebSocketStream<C>,
    server_ws: tokio_tungstenite::WebSocketStream<U>,
    peer_port: u16,
    route: Arc<WssRoute>,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_sink, mut client_stream) = client_ws.split();
    let (mut server_sink, mut server_stream) = server_ws.split();

    let session_id = WSS_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let (injector, mut inject_rx) = make_injector();
    let closer = injector.closer();
    let mut state = EvaSessionState::new(
        session_id,
        route.upstream_host.clone(),
        route.upstream_port,
        Some(peer_port),
        route.client_kind,
    );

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
            item = client_stream.next() => {
                let message = match item {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => break CloseReason::ClientClosed {
                        code: Some(ABNORMAL_CLOSE),
                        reason: error.to_string(),
                    },
                    None => break CloseReason::ClientClosed {
                        code: Some(ABNORMAL_CLOSE),
                        reason: String::new(),
                    },
                };
                match message {
                    Message::Binary(payload) => {
                        let chunks = tokio::select! {
                            chunks = state.ingest_client_bytes(&payload, &hook, &injector) => chunks?,
                            () = super::closing(&closer, shutdown_rx) => break CloseReason::Shutdown,
                        };
                        for chunk in chunks {
                            server_sink
                                .send(Message::Binary(chunk.into()))
                                .await
                                .map_err(|error| TransportError::WebSocket(format!("send to server: {error}")))?;
                        }
                    }
                    Message::Ping(bytes) => {
                        server_sink
                            .send(Message::Ping(bytes))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to server: {error}")))?;
                    }
                    Message::Pong(bytes) => {
                        server_sink
                            .send(Message::Pong(bytes))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to server: {error}")))?;
                    }
                    Message::Text(text) => {
                        server_sink
                            .send(Message::Text(text))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to server: {error}")))?;
                    }
                    Message::Close(frame) => {
                        let (code, reason) = close_details(frame.as_ref());
                        let _ = server_sink.send(Message::Close(frame)).await;
                        break CloseReason::ClientClosed { code, reason };
                    }
                    Message::Frame(_) => {}
                }
            }
            item = server_stream.next() => {
                let message = match item {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => break CloseReason::ServerClosed {
                        code: Some(ABNORMAL_CLOSE),
                        reason: error.to_string(),
                    },
                    None => break CloseReason::ServerClosed {
                        code: Some(ABNORMAL_CLOSE),
                        reason: String::new(),
                    },
                };
                match message {
                    Message::Binary(payload) => {
                        let chunks = tokio::select! {
                            chunks = state.ingest_server_bytes(&payload, &hook) => chunks?,
                            () = super::closing(&closer, shutdown_rx) => break CloseReason::Shutdown,
                        };
                        for chunk in chunks {
                            client_sink
                                .send(Message::Binary(chunk.into()))
                                .await
                                .map_err(|error| TransportError::WebSocket(format!("send to client: {error}")))?;
                        }
                    }
                    Message::Ping(bytes) => {
                        client_sink
                            .send(Message::Ping(bytes))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to client: {error}")))?;
                    }
                    Message::Pong(bytes) => {
                        client_sink
                            .send(Message::Pong(bytes))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to client: {error}")))?;
                    }
                    Message::Text(text) => {
                        client_sink
                            .send(Message::Text(text))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to client: {error}")))?;
                    }
                    Message::Close(frame) => {
                        let (code, reason) = close_details(frame.as_ref());
                        let _ = client_sink.send(Message::Close(frame)).await;
                        break CloseReason::ServerClosed { code, reason };
                    }
                    Message::Frame(_) => {}
                }
            }
            Some(command) = inject_rx.recv() => {
                let Some(encoded) = state.encode_injected(command.direction, &command.packet) else {
                    continue;
                };
                match command.direction {
                    Direction::ToServer => {
                        server_sink
                            .send(Message::Binary(encoded.into()))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to server: {error}")))?;
                    }
                    Direction::ToClient => {
                        client_sink
                            .send(Message::Binary(encoded.into()))
                            .await
                            .map_err(|error| TransportError::WebSocket(format!("send to client: {error}")))?;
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
        hook.on_connect_failed(route.upstream_host.clone(), reason)
            .await;
    }
}

fn close_details(
    frame: Option<&tokio_tungstenite::tungstenite::protocol::CloseFrame>,
) -> (Option<u16>, String) {
    match frame {
        Some(frame) => (Some(u16::from(frame.code)), frame.reason.to_string()),
        None => (None, String::new()),
    }
}

static DEFAULT_UPSTREAM_TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

fn build_upstream_tls_config(
    custom_ca: Option<&rustls_pki_types::CertificateDer<'static>>,
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    if let Some(ca_der) = custom_ca {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        roots
            .add(ca_der.clone())
            .map_err(|error| TransportError::Tls(error.to_string()))?;
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| TransportError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        return Ok(Arc::new(tls_cfg));
    }

    if let Some(cached) = DEFAULT_UPSTREAM_TLS.get() {
        return Ok(Arc::clone(cached));
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| TransportError::Tls(error.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let shared = Arc::new(tls_cfg);
    let _ = DEFAULT_UPSTREAM_TLS.set(Arc::clone(&shared));
    Ok(shared)
}

pub(crate) async fn connect_upstream_tls(
    tcp: tokio::net::TcpStream,
    host: &str,
    custom_ca: Option<&rustls_pki_types::CertificateDer<'static>>,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, TransportError> {
    let tls_cfg = build_upstream_tls_config(custom_ca)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|error| TransportError::Tls(error.to_string()))
}
