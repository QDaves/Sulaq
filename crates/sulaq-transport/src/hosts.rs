use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::join_all;
use tokio::net::lookup_host;

use crate::TransportError;

const MARKER: &str = "# SULAQ";
const UTF8_BOM: &[u8] = &[0xef, 0xbb, 0xbf];

#[derive(Debug, Clone)]
pub struct HostRedirect {
    pub domain: String,
    pub local_ip: Ipv4Addr,
    pub real_ip: IpAddr,
}

pub struct HostsFile {
    path: PathBuf,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub domains: HashSet<String>,
    pub addresses: HashSet<Ipv4Addr>,
}

impl HostsFile {
    pub fn system() -> Self {
        #[cfg(windows)]
        let path = {
            let root = std::env::var_os("SystemRoot")
                .or_else(|| std::env::var_os("WinDir"))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            root.join(r"System32\drivers\etc\hosts")
        };
        #[cfg(not(windows))]
        let path = PathBuf::from("/etc/hosts");
        Self { path }
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn resolve_real_ips(domains: &[String]) -> HashMap<String, IpAddr> {
        let mut resolved = resolve_batch(domains).await;
        if resolved.is_empty() && !domains.is_empty() {
            tokio::time::sleep(Duration::from_millis(250)).await;
            resolved = resolve_batch(domains).await;
        }
        resolved
    }

    pub fn assign_loopbacks(
        domains: &[String],
        real_ips: &HashMap<String, IpAddr>,
        taken: &HashSet<Ipv4Addr>,
    ) -> Vec<HostRedirect> {
        let mut redirects = Vec::new();
        let mut index = 0usize;
        for domain in domains {
            if !is_valid_hostname(domain) {
                continue;
            }
            let Some(&real_ip) = real_ips.get(domain) else {
                continue;
            };
            let local_ip = loop {
                let slot = index + 1;
                index += 1;
                let Ok(third) = u8::try_from(slot / 254) else {
                    return redirects;
                };
                let candidate = Ipv4Addr::new(127, 0, third, (1 + (slot % 254)) as u8);
                if !taken.contains(&candidate) {
                    break candidate;
                }
            };
            redirects.push(HostRedirect {
                domain: domain.clone(),
                local_ip,
                real_ip,
            });
        }
        redirects
    }

    pub fn claimed_by_others(&self, alive: impl Fn(u32) -> bool) -> Claimed {
        self.claimed_by_others_for(std::process::id(), alive)
    }

    pub fn claimed_by_others_for(&self, own: u32, alive: impl Fn(u32) -> bool) -> Claimed {
        let Ok(raw) = std::fs::read(&self.path) else {
            return Claimed::default();
        };
        let mut claimed = Claimed::default();
        for line in lines_of(split_bom(&raw).1).into_iter().filter(|line| foreign(line, own, &alive)) {
            let line = String::from_utf8_lossy(line);
            let mut parts = line.split_whitespace();
            if let (Some(address), Some(domain)) = (parts.next(), parts.next()) {
                if let Ok(address) = address.parse() {
                    claimed.addresses.insert(address);
                }
                claimed.domains.insert(domain.to_ascii_lowercase());
            }
        }
        claimed
    }

    pub fn apply(&self, redirects: &[HostRedirect], alive: impl Fn(u32) -> bool) -> Result<(), TransportError> {
        self.apply_for_owner(std::process::id(), redirects, alive)
    }

    pub fn apply_for_owner(
        &self,
        own: u32,
        redirects: &[HostRedirect],
        alive: impl Fn(u32) -> bool,
    ) -> Result<(), TransportError> {
        for redirect in redirects {
            if !is_valid_hostname(&redirect.domain) {
                return Err(TransportError::Hosts(format!(
                    "invalid hostname: {}",
                    redirect.domain
                )));
            }
        }
        let _lock = self.lock();
        let claimed = self.claimed_by_others_for(own, &alive);
        if let Some(redirect) = redirects.iter().find(|redirect| {
            claimed.domains.contains(&redirect.domain.to_ascii_lowercase()) || claimed.addresses.contains(&redirect.local_ip)
        }) {
            return Err(TransportError::HostTaken(redirect.domain.clone()));
        }
        let raw =
            std::fs::read(&self.path).map_err(|error| TransportError::Hosts(error.to_string()))?;
        self.ensure_backup(&raw)?;
        let (has_bom, body) = split_bom(&raw);
        let kept = kept_lines(body, own, &alive);
        let output = build_document(has_bom, &kept, newline_of(body), redirects, own);
        write_atomic(&self.path, &output)
    }

    pub fn release(&self, alive: impl Fn(u32) -> bool) -> Result<(), TransportError> {
        self.release_for_owner(std::process::id(), alive)
    }

    pub fn release_for_owner(&self, own: u32, alive: impl Fn(u32) -> bool) -> Result<(), TransportError> {
        let _lock = self.lock();
        let raw =
            std::fs::read(&self.path).map_err(|error| TransportError::Hosts(error.to_string()))?;
        let (has_bom, body) = split_bom(&raw);
        let marked: Vec<&[u8]> = lines_of(body).into_iter().filter(|line| marked_owner(line).is_some()).collect();
        if marked.iter().all(|line| foreign(line, own, &alive)) {
            return Ok(());
        }
        let kept = kept_lines(body, own, &alive);
        let output = build_document(has_bom, &kept, newline_of(body), &[], own);
        write_atomic(&self.path, &output)
    }

    fn lock(&self) -> Option<File> {
        let name = self.path.file_name().and_then(|part| part.to_str()).unwrap_or("hosts");
        let path = self.path.with_file_name(format!("{name}.sulaq-lock"));
        let file = OpenOptions::new().create(true).truncate(false).write(true).open(&path).ok()?;
        for _ in 0..60 {
            match file.try_lock() {
                Ok(()) => return Some(file),
                Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
                Err(std::fs::TryLockError::Error(_)) => return None,
            }
        }
        None
    }

    fn ensure_backup(&self, original: &[u8]) -> Result<(), TransportError> {
        let backup = backup_path(&self.path);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&backup)
        {
            Ok(mut file) => file
                .write_all(original)
                .and_then(|()| file.sync_all())
                .map_err(|error| TransportError::Hosts(format!("backup failed: {error}"))),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(TransportError::Hosts(format!("backup failed: {error}"))),
        }
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("hosts");
    path.with_file_name(format!("{name}.sulaq-backup"))
}

async fn resolve_batch(domains: &[String]) -> HashMap<String, IpAddr> {
    let tasks = domains.iter().map(|domain| {
        let target = domain.clone();
        async move {
            let found = lookup_host((target.as_str(), 443)).await.ok().and_then(|iter| {
                let mut fallback_v6 = None;
                for candidate in iter {
                    let ip = candidate.ip();
                    if ip.is_loopback() {
                        continue;
                    }
                    if ip.is_ipv4() {
                        return Some(ip);
                    }
                    if fallback_v6.is_none() {
                        fallback_v6 = Some(ip);
                    }
                }
                fallback_v6
            });
            (target, found)
        }
    });
    let mut resolved = HashMap::new();
    for (domain, ip) in join_all(tasks).await {
        if let Some(real_ip) = ip {
            resolved.insert(domain, real_ip);
        }
    }
    resolved
}

pub fn is_valid_hostname(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    domain
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

fn split_bom(raw: &[u8]) -> (bool, &[u8]) {
    if let Some(rest) = raw.strip_prefix(UTF8_BOM) {
        (true, rest)
    } else {
        (false, raw)
    }
}

fn lines_of(body: &[u8]) -> Vec<&[u8]> {
    body.split(|&byte| byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line)).collect()
}

fn newline_of(body: &[u8]) -> &'static [u8] {
    if body.windows(2).any(|pair| pair == b"\r\n") {
        b"\r\n"
    } else if body.contains(&b'\n') {
        b"\n"
    } else if cfg!(windows) {
        b"\r\n"
    } else {
        b"\n"
    }
}

fn marked_owner(line: &[u8]) -> Option<Option<u32>> {
    let marker = MARKER.as_bytes();
    let start = line.windows(marker.len()).position(|window| window == marker)?;
    let tail = &line[start + marker.len()..];
    Some(std::str::from_utf8(tail).ok().and_then(|tail| tail.trim().parse().ok()))
}

fn foreign(line: &[u8], own: u32, alive: &dyn Fn(u32) -> bool) -> bool {
    matches!(marked_owner(line), Some(Some(owner)) if owner != own && alive(owner))
}

fn kept_lines<'a>(body: &'a [u8], own: u32, alive: &dyn Fn(u32) -> bool) -> Vec<&'a [u8]> {
    let mut lines: Vec<&[u8]> =
        lines_of(body).into_iter().filter(|line| marked_owner(line).is_none() || foreign(line, own, alive)).collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines
}

fn build_document(has_bom: bool, lines: &[&[u8]], newline: &[u8], redirects: &[HostRedirect], own: u32) -> Vec<u8> {
    let added: Vec<Vec<u8>> = redirects
        .iter()
        .map(|redirect| format!("{} {} {MARKER} {own}", redirect.local_ip, redirect.domain).into_bytes())
        .collect();
    let mut bytes = Vec::new();
    if has_bom {
        bytes.extend_from_slice(UTF8_BOM);
    }
    for line in lines.iter().copied().chain(added.iter().map(Vec::as_slice)) {
        bytes.extend_from_slice(line);
        bytes.extend_from_slice(newline);
    }
    bytes
}

fn write_atomic(target: &Path, content: &[u8]) -> Result<(), TransportError> {
    let base_name = target
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("hosts");
    let temp = target.with_file_name(format!("{base_name}.sulaq-tmp.{}", std::process::id()));
    let write_outcome = (|| -> std::io::Result<()> {
        let mut file = File::create(&temp)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    if write_outcome.is_ok() {
        let swap_outcome = replace_file(&temp, target);
        if swap_outcome.is_ok() {
            return Ok(());
        }
        let _ = std::fs::remove_file(&temp);
    } else {
        let _ = std::fs::remove_file(&temp);
    }
    write_in_place_with_retry(target, content)
}

fn write_in_place_with_retry(target: &Path, content: &[u8]) -> Result<(), TransportError> {
    let mut last_error = None;
    for attempt in 0..4 {
        let result = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(target)
            .and_then(|mut file| {
                file.write_all(content)?;
                file.sync_all()
            });
        match result {
            Ok(()) => return Ok(()),
            Err(error) => {
                last_error = Some(error);
                if attempt < 3 {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
    Err(TransportError::Hosts(
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "hosts write failed".to_owned()),
    ))
}

#[cfg(windows)]
fn replace_file(temp: &Path, target: &Path) -> Result<(), TransportError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        REPLACEFILE_IGNORE_MERGE_ERRORS, ReplaceFileW,
    };

    let mut target_wide: Vec<u16> = target.as_os_str().encode_wide().collect();
    target_wide.push(0);
    let mut temp_wide: Vec<u16> = temp.as_os_str().encode_wide().collect();
    temp_wide.push(0);

    if target.exists() {
        let replaced = unsafe {
            ReplaceFileW(
                target_wide.as_ptr(),
                temp_wide.as_ptr(),
                std::ptr::null(),
                REPLACEFILE_IGNORE_MERGE_ERRORS,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if replaced != 0 {
            return Ok(());
        }
    }

    let moved = unsafe {
        MoveFileExW(
            temp_wide.as_ptr(),
            target_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved != 0 {
        Ok(())
    } else {
        Err(TransportError::Hosts(
            std::io::Error::last_os_error().to_string(),
        ))
    }
}

#[cfg(not(windows))]
fn replace_file(temp: &Path, target: &Path) -> Result<(), TransportError> {
    std::fs::rename(temp, target).map_err(|error| TransportError::Hosts(error.to_string()))
}
