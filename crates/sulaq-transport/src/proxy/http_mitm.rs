use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sulaq_packet::ClientKind;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::hosts::is_valid_hostname;
use crate::proxy::RunningProxy;
use crate::proxy::socks::connect_upstream;
use crate::proxy::wss::{PrefixedStream, WssRoute, bridge_mitm_wss_stream, connect_upstream_tls};
use crate::tls::{LocalCa, SniCertResolver};
use crate::{CloseReason, InterceptHook, SocksConfig, TransportError};

const MAX_HTTP_HEAD: usize = 32 * 1024;
const HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
struct ScopedCertResolver {
    shared: Arc<SniCertResolver>,
    fallback_host: String,
}

impl ResolvesServerCert for ScopedCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .filter(|name| !name.is_empty())
            .unwrap_or(&self.fallback_host);
        self.shared.resolve_host(host).ok()
    }
}

#[derive(Debug, Clone)]
pub struct HttpMitmConfig {
    pub local_bind: SocketAddr,
    pub intercept_hosts: Vec<String>,
    pub client_kind: ClientKind,
    pub socks: Option<SocksConfig>,
    pub custom_upstream_ca: Option<rustls_pki_types::CertificateDer<'static>>,
    pub upstream_overrides: HashMap<String, SocketAddr>,
}

pub async fn start_http_mitm_proxy(
    config: HttpMitmConfig,
    ca: Arc<LocalCa>,
    hook: Arc<dyn InterceptHook>,
) -> Result<RunningProxy, TransportError> {
    let listener = TcpListener::bind(config.local_bind).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let config = Arc::new(config);
    let cert_cache = Arc::new(SniCertResolver::new(ca, "localhost".to_owned()));

    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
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
                    let cfg = Arc::clone(&config);
                    let certs = Arc::clone(&cert_cache);
                    let hook = Arc::clone(&hook);
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _ = serve_client(
                            tcp,
                            peer.port(),
                            local_addr,
                            cfg,
                            certs,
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

async fn serve_client(
    mut tcp: TcpStream,
    peer_port: u16,
    proxy_addr: SocketAddr,
    config: Arc<HttpMitmConfig>,
    cert_cache: Arc<SniCertResolver>,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), TransportError> {
    let head = read_http_head(&mut tcp).await?;
    let text = String::from_utf8_lossy(&head);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("GET") && target.ends_with("/sulaq.pac") {
        let pac = build_pac_script(proxy_addr, &config.intercept_hosts);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store, max-age=0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac.len(),
            pac
        );
        tcp.write_all(resp.as_bytes()).await?;
        let _ = tcp.shutdown().await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("POST") && target.ends_with("/__sulaq_key") {
        let token = header_value(&text, "x-sulaq-token").unwrap_or("");
        if token != crate::rc4::key_token() {
            tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await?;
            let _ = tcp.shutdown().await;
            return Ok(());
        }
        let length = header_value(&text, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        if length == 0 || length > 8192 || !length.is_multiple_of(256) {
            tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await?;
            let _ = tcp.shutdown().await;
            return Ok(());
        }
        let mut body = vec![0u8; length];
        if tokio::time::timeout(HTTP_HEAD_TIMEOUT, tcp.read_exact(&mut body))
            .await
            .is_ok_and(|res| res.is_ok())
        {
            for &table in body.as_chunks::<256>().0 {
                crate::rc4::submit_table(table);
            }
            tcp.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await?;
        } else {
            tcp.write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n")
                .await?;
        }
        let _ = tcp.shutdown().await;
        return Ok(());
    }

    if !method.eq_ignore_ascii_case("CONNECT") {
        if let Some((host, port, path)) = parse_http_url(target)
            && !is_self_target(&host, port, proxy_addr)
        {
            let upstream_addr = resolve_target(&host, port, &config.upstream_overrides).await?;
            let rewritten = rewrite_proxy_http_head(&head, &path);
            let mut upstream = connect_upstream(upstream_addr, config.socks.as_ref()).await?;
            upstream.write_all(&rewritten).await?;
            relay(&mut tcp, &mut upstream, shutdown_rx).await;
            return Ok(());
        }

        let body = "sulaq proxy";
        let resp = format!(
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tcp.write_all(resp.as_bytes()).await?;
        let _ = tcp.shutdown().await;
        return Ok(());
    }

    let Some((host, port)) = parse_authority(target) else {
        tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    if is_self_target(&host, port, proxy_addr) {
        tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await?;
        let _ = tcp.shutdown().await;
        return Ok(());
    }

    let intercepted = matches_intercept_host(&host, &config.intercept_hosts);
    let upstream_addr = match resolve_target(&host, port, &config.upstream_overrides).await {
        Ok(addr) => addr,
        Err(error) => {
            let _ = tcp
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            let _ = tcp.shutdown().await;
            if intercepted {
                hook.on_connect_failed(
                    host,
                    CloseReason::UpstreamConnectFailed {
                        message: error.to_string(),
                    },
                )
                .await;
            }
            return Err(error);
        }
    };

    if !intercepted || !cert_cache.ca().permits_host(&host) {
        let mut upstream = match connect_upstream(upstream_addr, config.socks.as_ref()).await {
            Ok(stream) => stream,
            Err(error) => {
                let _ = tcp
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = tcp.shutdown().await;
                return Err(error);
            }
        };
        tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        relay(&mut tcp, &mut upstream, shutdown_rx).await;
        return Ok(());
    }

    tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let reporter = Arc::clone(&hook);
    let tunnel = InterceptedTunnel {
        host: host.clone(),
        port,
        peer_port,
        proxy_addr,
        upstream_addr,
    };
    if let Err(reason) = serve_intercepted_tunnel(tcp, tunnel, &config, cert_cache, hook, shutdown_rx).await {
        reporter.on_connect_failed(host, reason).await;
    }
    Ok(())
}

struct InterceptedTunnel {
    host: String,
    port: u16,
    peer_port: u16,
    proxy_addr: SocketAddr,
    upstream_addr: SocketAddr,
}

async fn serve_intercepted_tunnel(
    tcp: TcpStream,
    tunnel: InterceptedTunnel,
    config: &HttpMitmConfig,
    cert_cache: Arc<SniCertResolver>,
    hook: Arc<dyn InterceptHook>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), CloseReason> {
    let InterceptedTunnel {
        host,
        port,
        peer_port,
        proxy_addr,
        upstream_addr,
    } = tunnel;
    let resolver = Arc::new(ScopedCertResolver {
        shared: cert_cache,
        fallback_host: host.clone(),
    });
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| CloseReason::Failed {
        message: format!("tls config: {error}"),
    })?
    .with_no_client_auth()
    .with_cert_resolver(resolver);

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let mut tls_client = match tokio::time::timeout(HTTP_HEAD_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            return Err(CloseReason::ClientHandshakeFailed {
                message: format!("tls: {error}"),
            });
        }
        Err(_) => {
            return Err(CloseReason::HandshakeTimeout {
                stage: "client tls".to_owned(),
            });
        }
    };

    let inner_head = read_http_head(&mut tls_client).await.map_err(|error| {
        CloseReason::ClientHandshakeFailed {
            message: format!("request head: {error}"),
        }
    })?;
    if !is_websocket_upgrade(&inner_head) {
        let upstream_tcp = connect_upstream(upstream_addr, config.socks.as_ref())
            .await
            .map_err(|error| CloseReason::UpstreamConnectFailed {
                message: format!("{upstream_addr}: {error}"),
            })?;
        let mut tls_upstream = tokio::time::timeout(
            HTTP_HEAD_TIMEOUT,
            connect_upstream_tls(upstream_tcp, &host, config.custom_upstream_ca.as_ref()),
        )
        .await
        .map_err(|_| CloseReason::HandshakeTimeout {
            stage: "upstream tls".to_owned(),
        })?
        .map_err(|error| CloseReason::UpstreamTlsFailed {
            message: error.to_string(),
        })?;
        tls_upstream
            .write_all(&inner_head)
            .await
            .map_err(|error| CloseReason::ServerClosed {
                code: None,
                reason: error.to_string(),
            })?;
        relay(&mut tls_client, &mut tls_upstream, shutdown_rx).await;
        return Ok(());
    }

    let route = Arc::new(WssRoute {
        local_bind: proxy_addr,
        upstream_addr,
        upstream_host: host,
        upstream_port: port,
        upstream_path: None,
        client_kind: config.client_kind,
        socks: config.socks.clone(),
        custom_upstream_ca: config.custom_upstream_ca.clone(),
    });
    bridge_mitm_wss_stream(PrefixedStream::new(inner_head, tls_client), peer_port, route, hook, shutdown_rx).await;
    Ok(())
}

async fn relay<C, U>(client: &mut C, upstream: &mut U, shutdown_rx: &mut watch::Receiver<bool>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let stopped = async {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        _ = tokio::io::copy_bidirectional(client, upstream) => {}
        () = stopped => {}
    }
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, TransportError> {
    tokio::time::timeout(HTTP_HEAD_TIMEOUT, async move {
        let mut buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        while buf.len() < MAX_HTTP_HEAD {
            let count = stream.read(&mut byte).await?;
            if count == 0 {
                break;
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(buf);
            }
        }
        Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incomplete http request",
        )))
    })
    .await
    .map_err(|_| {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "http header timeout",
        ))
    })?
}

fn is_websocket_upgrade(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.lines().skip(1).any(|line| {
        if let Some((name, value)) = line.split_once(':') {
            name.trim().eq_ignore_ascii_case("upgrade")
                && value.trim().eq_ignore_ascii_case("websocket")
        } else {
            false
        }
    })
}

fn parse_http_url(target: &str) -> Option<(String, u16, String)> {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("ws://"))?;
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], rest[pos..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (host_part, tail) = after_open.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(port_str) => port_str.parse::<u16>().ok()?,
            None if tail.is_empty() => 80,
            None => return None,
        };
        (host_part.to_owned(), port)
    } else if let Some((host_part, port_str)) = authority.rsplit_once(':')
        && !host_part.contains(':')
    {
        (host_part.to_owned(), port_str.parse::<u16>().ok()?)
    } else {
        (authority.to_owned(), 80)
    };
    (!host.is_empty()).then_some((host, port, path))
}

fn rewrite_proxy_http_head(head: &[u8], path: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let Some((first_line, rest)) = text.split_once("\r\n") else {
        return head.to_vec();
    };
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let _old_target = parts.next();
    let version = parts.next().unwrap_or("HTTP/1.1");
    let mut out = format!("{method} {path} {version}\r\n");
    for line in rest.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("proxy-connection")
                || trimmed.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn is_self_target(host: &str, port: u16, proxy_addr: SocketAddr) -> bool {
    if port != proxy_addr.port() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "::1"
        || lower == proxy_addr.ip().to_string()
}

fn parse_authority(target: &str) -> Option<(String, u16)> {
    let (host, port_str) = target.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let cleaned = host.trim_matches(['[', ']']);
    if cleaned.is_empty() {
        return None;
    }
    Some((cleaned.to_owned(), port))
}

async fn resolve_target(
    host: &str,
    port: u16,
    overrides: &HashMap<String, SocketAddr>,
) -> Result<SocketAddr, TransportError> {
    if let Some(addr) = overrides
        .get(&format!("{host}:{port}"))
        .or_else(|| overrides.get(host))
    {
        return Ok(*addr);
    }
    let mut addrs = lookup_host((host, port)).await?;
    addrs
        .next()
        .ok_or_else(|| TransportError::Dns(host.to_owned()))
}

fn matches_intercept_host(host: &str, patterns: &[String]) -> bool {
    let lower = host.to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let pat = pattern.to_ascii_lowercase();
        lower == pat || lower.ends_with(&format!(".{pat}"))
    })
}

fn header_value<'a>(head: &'a str, wanted: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case(wanted).then(|| value.trim())
    })
}

pub fn build_pac_script(proxy_addr: SocketAddr, domains: &[String]) -> String {
    let checks: Vec<String> = domains
        .iter()
        .filter(|domain| is_valid_hostname(domain))
        .map(|domain| format!("dnsDomainIs(host, \"{domain}\")"))
        .collect();
    let condition = if checks.is_empty() {
        "false".to_owned()
    } else {
        checks.join(" || ")
    };
    format!(
        "function FindProxyForURL(url, host) {{ if ({condition}) {{ return \"PROXY {proxy_addr}\"; }} return \"DIRECT\"; }}"
    )
}
