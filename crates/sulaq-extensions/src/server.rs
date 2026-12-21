use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::cookies::{CookieJar, Verdict};
use crate::hub::{ExtensionHub, ExtensionId};
use crate::protocol::{ExtensionInfo, Inbound, Outbound};

pub const FIRST_PORT: u16 = 9092;
const MAX_FRAME: usize = 64 * 1024 * 1024;
const MAX_GREETING: usize = 64 * 1024;
const GREETING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const ACCEPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(200);
const MAX_CONNECTIONS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnverifiedPolicy {
    Accept,
    Reject,
}

pub struct ExtensionServer {
    port: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl ExtensionServer {
    pub async fn start(
        hub: Arc<ExtensionHub>,
        cookies: Arc<CookieJar>,
        policy: UnverifiedPolicy,
        preferred: Option<u16>,
    ) -> io::Result<Self> {
        let (primary, port) = match preferred {
            Some(port) => {
                let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
                let bound = listener.local_addr()?.port();
                (listener, bound)
            }
            None => bind_first_free(FIRST_PORT).await?,
        };
        Ok(Self::serve(primary, port, hub, cookies, policy).await)
    }

    async fn serve(
        primary: TcpListener,
        port: u16,
        hub: Arc<ExtensionHub>,
        cookies: Arc<CookieJar>,
        policy: UnverifiedPolicy,
    ) -> Self {
        let secondary = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await.ok();

        let mut tasks = vec![tokio::spawn(accept_loop(
            primary,
            Arc::clone(&hub),
            Arc::clone(&cookies),
            policy,
        ))];
        if let Some(listener) = secondary {
            tasks.push(tokio::spawn(accept_loop(listener, hub, cookies, policy)));
        }
        Self { port, tasks }
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for ExtensionServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn bind_first_free(start: u16) -> io::Result<(TcpListener, u16)> {
    for port in start..=u16::MAX {
        if let Ok(listener) = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await {
            return Ok((listener, port));
        }
    }
    Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "no free extension port"))
}

async fn accept_loop(
    listener: TcpListener,
    hub: Arc<ExtensionHub>,
    cookies: Arc<CookieJar>,
    policy: UnverifiedPolicy,
) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                    warn!(%peer, "extension connection limit reached");
                    continue;
                };
                debug!(%peer, "extension connected");
                let _ = stream.set_nodelay(true);
                let hub = Arc::clone(&hub);
                let cookies = Arc::clone(&cookies);
                tokio::spawn(async move {
                    serve(stream, hub, cookies, policy).await;
                    drop(slot);
                });
            }
            Err(error) => {
                warn!(%error, "extension accept failed");
                tokio::time::sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

async fn serve(stream: TcpStream, hub: Arc<ExtensionHub>, cookies: Arc<CookieJar>, policy: UnverifiedPolicy) {
    serve_with_timeout(stream, hub, cookies, policy, GREETING_TIMEOUT).await;
}

async fn serve_with_timeout(
    stream: TcpStream,
    hub: Arc<ExtensionHub>,
    cookies: Arc<CookieJar>,
    policy: UnverifiedPolicy,
    greeting_timeout: std::time::Duration,
) {
    let (read_half, mut write_half) = stream.into_split();
    let (outbox, mut frames) = mpsc::channel::<Vec<u8>>(crate::hub::OUTBOX_CAP);
    let closer = Arc::new(Notify::new());

    let stalled = Arc::clone(&closer);
    let writer = tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            match tokio::time::timeout(WRITE_TIMEOUT, write_half.write_all(&frame)).await {
                Ok(Ok(())) => {}
                _ => {
                    stalled.notify_one();
                    break;
                }
            }
        }
        let _ = tokio::time::timeout(WRITE_TIMEOUT, write_half.shutdown()).await;
    });

    let _ = outbox.try_send(Outbound::InfoRequest.encode());
    let mut reader = BufReader::new(read_half);
    let mut attached: Option<ExtensionId> = None;
    let greeting_deadline = tokio::time::Instant::now() + greeting_timeout;

    loop {
        let limit = if attached.is_some() { MAX_FRAME } else { MAX_GREETING };
        let frame = tokio::select! {
            frame = read_frame(&mut reader, limit) => frame,
            () = closer.notified() => break,
            () = tokio::time::sleep_until(greeting_deadline), if attached.is_none() => break,
        };
        let (header, body) = match frame {
            Ok(Some(frame)) => frame,
            Ok(None) => continue,
            Err(_) => break,
        };
        let inbound = match Inbound::decode(header, &body) {
            Ok(inbound) => inbound,
            Err(error) => {
                debug!(header, %error, "dropping extension frame");
                continue;
            }
        };
        match (inbound, attached) {
            (Inbound::Info(info), _) => {
                if !admit(&cookies, &info, policy) {
                    break;
                }
                if let Some(previous) = attached.take() {
                    hub.detach(previous);
                }
                attached = Some(hub.attach(info, outbox.clone(), Arc::clone(&closer)));
            }
            (inbound, Some(id)) => hub.receive(id, inbound),
            (_, None) => debug!(header, "frame before extension info"),
        }
    }

    if let Some(id) = attached {
        hub.detach(id);
    }
    drop(outbox);
    let _ = writer.await;
}

fn admit(cookies: &CookieJar, info: &ExtensionInfo, policy: UnverifiedPolicy) -> bool {
    match cookies.judge(info) {
        Verdict::Trusted => true,
        Verdict::Unverified => policy == UnverifiedPolicy::Accept,
        Verdict::Rejected => false,
    }
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R, limit: usize) -> io::Result<Option<(u16, Vec<u8>)>> {
    let len = reader.read_u32().await? as usize;
    if len > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "extension frame too large"));
    }
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    let read = (&mut *reader).take(len as u64).read_to_end(&mut payload).await?;
    if read != len {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "extension frame truncated"));
    }
    if len < 2 {
        return Ok(None);
    }
    let header = u16::from_be_bytes([payload[0], payload[1]]);
    payload.drain(..2);
    Ok(Some((header, payload)))
}
