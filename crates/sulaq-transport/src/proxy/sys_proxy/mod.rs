use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::time::Duration;

use crate::TransportError;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(all(unix, not(target_os = "macos")))]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;
#[cfg(windows)]
use windows as system;

struct Owned {
    url: String,
    previous: Option<String>,
}

static OWNED: Mutex<Option<Owned>> = Mutex::new(None);

pub struct SystemProxyRegistration {
    url: String,
    previous: Option<String>,
    active: bool,
}

impl SystemProxyRegistration {
    pub fn register_pac(pac_url: &str) -> Result<Self, TransportError> {
        let current = system::active_pac();
        if current
            .as_deref()
            .is_some_and(|value| value != pac_url && is_sulaq_pac(value) && pac_alive(value))
        {
            return Err(TransportError::ProxyTaken);
        }
        let previous = state_before(current.as_deref(), system::saved_backup, system::snapshot);
        system::save_backup(previous.as_deref())?;
        system::apply(pac_url)?;
        if let Ok(mut owned) = OWNED.lock() {
            *owned = Some(Owned { url: pac_url.to_owned(), previous: previous.clone() });
        }
        Ok(Self { url: pac_url.to_owned(), previous, active: true })
    }

    pub fn unregister(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        release_if_current(&self.url, self.previous.as_deref());
        if let Ok(mut owned) = OWNED.lock()
            && owned.as_ref().is_some_and(|entry| entry.url == self.url)
        {
            *owned = None;
        }
    }

    pub fn cleanup_stale() {
        match system::active_pac() {
            Some(current) if is_sulaq_pac(&current) && pac_alive(&current) => {}
            Some(current) if is_sulaq_pac(&current) => {
                system::restore(system::saved_backup().flatten().as_deref());
                system::drop_backup();
            }
            _ => system::drop_backup(),
        }
    }

    pub fn active_address() -> Option<String> {
        system::active_pac()
    }

    pub fn emergency_release() {
        let owned = OWNED.try_lock().ok().and_then(|guard| guard.as_ref().map(|entry| (entry.url.clone(), entry.previous.clone())));
        if let Some((url, previous)) = owned {
            release_if_current(&url, previous.as_deref());
        }
    }
}

impl Drop for SystemProxyRegistration {
    fn drop(&mut self) {
        self.unregister();
    }
}

fn state_before(
    current: Option<&str>,
    backup: impl FnOnce() -> Option<Option<String>>,
    snapshot: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if current.is_some_and(is_sulaq_pac) { backup().flatten() } else { snapshot() }
}

fn release_if_current(url: &str, previous: Option<&str>) {
    if system::active_pac().as_deref() == Some(url) {
        system::restore(previous);
    }
    system::drop_backup();
}

fn pac_port(value: &str) -> Option<u16> {
    value.strip_prefix("http://127.0.0.1:")?.strip_suffix("/sulaq.pac")?.parse().ok()
}

fn is_sulaq_pac(value: &str) -> bool {
    pac_port(value).is_some()
}

fn pac_alive(value: &str) -> bool {
    pac_port(value).is_some_and(|port| match crate::process::listener_owner(port) {
        Some(owner) => crate::process::is_sulaq_process(owner),
        None => TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), Duration::from_millis(300)).is_ok(),
    })
}
