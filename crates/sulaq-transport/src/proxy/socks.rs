use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{SocksConfig, TransportError};

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub async fn connect_upstream(
    target: SocketAddr,
    socks: Option<&SocksConfig>,
) -> Result<TcpStream, TransportError> {
    let Some(cfg) = socks else {
        let stream = tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| {
                TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream tcp connect timed out",
                ))
            })??;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    };

    tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, connect_via_socks5(target, cfg))
        .await
        .map_err(|_| TransportError::Socks("socks5 handshake timed out".to_owned()))?
}

async fn connect_via_socks5(
    target: SocketAddr,
    cfg: &SocksConfig,
) -> Result<TcpStream, TransportError> {
    let mut stream = TcpStream::connect((cfg.host.as_str(), cfg.port)).await?;
    let _ = stream.set_nodelay(true);

    let has_auth = cfg.username.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err(TransportError::Socks("invalid socks5 version".to_owned()));
    }

    match greeting[1] {
        0x00 => {}
        0x02 => {
            let user = cfg.username.as_deref().unwrap_or("");
            let pass = cfg.password.as_deref().unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err(TransportError::Socks("credentials too long".to_owned()));
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stream.write_all(&auth).await?;

            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[0] != 0x01 {
                return Err(TransportError::Socks(
                    "invalid socks5 auth version".to_owned(),
                ));
            }
            if resp[1] != 0x00 {
                return Err(TransportError::Socks("authentication rejected".to_owned()));
            }
        }
        method => {
            return Err(TransportError::Socks(format!(
                "unsupported auth method {method}"
            )));
        }
    }

    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        SocketAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(TransportError::Socks(
            "invalid socks5 reply version".to_owned(),
        ));
    }
    if head[1] != 0x00 {
        return Err(TransportError::Socks(format!(
            "connect failed with code {}",
            head[1]
        )));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => return Err(TransportError::Socks("invalid atyp".to_owned())),
    }

    Ok(stream)
}
