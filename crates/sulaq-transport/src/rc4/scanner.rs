use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;

use super::cipher::Rc4;
use super::cracker::{crack_stream, crack_stream_fast};
use super::devtools;
use super::memory::{self, Process};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProfile {
    All,
    Chromium,
    Gecko,
}

impl ScanProfile {
    pub fn for_image(path_or_name: &str) -> Self {
        let file_name = path_or_name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(path_or_name)
            .to_ascii_lowercase();
        let name = file_name.strip_suffix(".exe").unwrap_or(&file_name);
        if name.starts_with("firefox")
            || matches!(name, "librewolf" | "waterfox" | "floorp" | "zen")
            || name.contains("plugin-container")
        {
            return Self::Gecko;
        }
        if name.contains("habbo")
            || name.contains("electron")
            || name.contains("chrome")
            || name.contains("chromium")
            || name.contains("edge")
            || name.contains("brave")
            || name.contains("opera")
            || name.contains("vivaldi")
            || name == "arc"
        {
            return Self::Chromium;
        }
        Self::All
    }
}

pub struct RecoveryHit {
    pub rc4: Rc4,
    pub owner_pid: Option<u32>,
    pub tables: Vec<[u8; 256]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableEncoding {
    PlainU32,
    V8Smi32,
    RawU8,
    V8Smi64,
    GeckoInt32,
}

const GECKO_INT32_TAG: u32 = 0xfff9_0000;
const CROWDED: usize = 4096;

#[derive(Debug, Clone)]
pub struct CandidateTable {
    pub bytes: [u8; 256],
    pub encoding: TableEncoding,
}

pub fn scan_buffer(buf: &[u8], out: &mut Vec<CandidateTable>) {
    scan_buffer_with(buf, ScanProfile::All, out);
}

pub fn scan_buffer_with(buf: &[u8], profile: ScanProfile, out: &mut Vec<CandidateTable>) {
    match profile {
        ScanProfile::Chromium => {
            scan_u32_stride(buf, TableEncoding::V8Smi32, out);
            scan_u32_stride(buf, TableEncoding::PlainU32, out);
            scan_u8_stride(buf, out);
        }
        ScanProfile::Gecko => {
            scan_u32_stride(buf, TableEncoding::PlainU32, out);
            scan_u8_stride(buf, out);
            scan_u64_stride(buf, TableEncoding::GeckoInt32, out);
        }
        ScanProfile::All => {
            scan_u32_stride(buf, TableEncoding::PlainU32, out);
            scan_u32_stride(buf, TableEncoding::V8Smi32, out);
            scan_u8_stride(buf, out);
            scan_u64_stride(buf, TableEncoding::V8Smi64, out);
            scan_u64_stride(buf, TableEncoding::GeckoInt32, out);
        }
    }
}

fn keep(out: &mut Vec<CandidateTable>, floor: &mut usize, bytes: [u8; 256], encoding: TableEncoding) {
    out.push(CandidateTable { bytes, encoding });
    if out.len() - *floor < CROWDED {
        return;
    }
    let mut fresh = out.split_off(*floor);
    fresh.sort_unstable_by_key(|table| table.bytes);
    fresh.dedup_by(|left, right| left.bytes == right.bytes);
    out.append(&mut fresh);
    if out.len() - *floor > CROWDED / 2 {
        *floor = out.len();
    }
}

fn decode_u32_entry(raw: u32, encoding: TableEncoding) -> Option<u8> {
    match encoding {
        TableEncoding::PlainU32 => {
            if (raw & 0xffff_ff00) == 0 {
                Some(raw as u8)
            } else {
                None
            }
        }
        TableEncoding::V8Smi32 => {
            if (raw & 0xffff_fe01) == 0 {
                Some((raw >> 1) as u8)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn scan_u32_stride(buf: &[u8], encoding: TableEncoding, out: &mut Vec<CandidateTable>) {
    if buf.len() < 1024 {
        return;
    }
    let words = buf.len() / 4;
    let word_at = |idx: usize| -> Option<u8> {
        let off = idx * 4;
        let raw = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        decode_u32_entry(raw, encoding)
    };
    let mut floor = out.len();
    let mut probe = 0usize;
    let mut seen_at = [usize::MAX; 256];

    while probe < words {
        if let Some(val) = word_at(probe) {
            let left_ok = probe > 0 && word_at(probe - 1).is_some_and(|other| other != val);
            let right_ok = probe + 1 < words && word_at(probe + 1).is_some_and(|other| other != val);
            if left_ok || right_ok {
                let lo = probe.saturating_sub(255);
                let hi = (probe + 256).min(words);
                seen_at.fill(usize::MAX);
                let mut window_start = lo;

                for idx in lo..hi {
                    if window_start > probe {
                        break;
                    }
                    let Some(v) = word_at(idx) else {
                        window_start = idx + 1;
                        continue;
                    };
                    let prev = seen_at[v as usize];
                    if prev != usize::MAX && prev >= window_start {
                        window_start = prev + 1;
                    }
                    seen_at[v as usize] = idx;

                    if idx + 1 - window_start == 256 {
                        let mut table = [0u8; 256];
                        for (slot_idx, slot) in table.iter_mut().enumerate() {
                            *slot = word_at(window_start + slot_idx).unwrap_or(0);
                        }
                        if !is_identity(&table) {
                            keep(out, &mut floor, table, encoding);
                        }
                        window_start += 1;
                    }
                }
            }
        }
        probe += 256;
    }
}

fn scan_u8_stride(buf: &[u8], out: &mut Vec<CandidateTable>) {
    if buf.len() < 256 {
        return;
    }
    let len = buf.len();
    let mut floor = out.len();
    let mut probe = 0usize;
    let mut seen_at = [usize::MAX; 256];

    while probe < len {
        let val = buf[probe];
        let left_ok = probe > 0 && buf[probe - 1] != val;
        let right_ok = probe + 1 < len && buf[probe + 1] != val;
        if left_ok || right_ok {
            let lo = probe.saturating_sub(255);
            let hi = (probe + 256).min(len);
            seen_at.fill(usize::MAX);
            let mut window_start = lo;

            for (idx, &v) in buf[lo..hi].iter().enumerate().map(|(off, b)| (lo + off, b)) {
                if window_start > probe {
                    break;
                }
                let prev = seen_at[v as usize];
                if prev != usize::MAX && prev >= window_start {
                    window_start = prev + 1;
                }
                seen_at[v as usize] = idx;

                if idx + 1 - window_start == 256 {
                    let mut table = [0u8; 256];
                    table.copy_from_slice(&buf[window_start..window_start + 256]);
                    if !is_identity(&table) {
                        keep(out, &mut floor, table, TableEncoding::RawU8);
                    }
                    window_start += 1;
                }
            }
        }
        probe += 256;
    }
}

fn decode_u64_entry(low: u32, high: u32, encoding: TableEncoding) -> Option<u8> {
    match encoding {
        TableEncoding::V8Smi64 => (low == 0 && high <= 255).then_some(high as u8),
        TableEncoding::GeckoInt32 => (high == GECKO_INT32_TAG && low <= 255).then_some(low as u8),
        _ => None,
    }
}

fn scan_u64_stride(buf: &[u8], encoding: TableEncoding, out: &mut Vec<CandidateTable>) {
    scan_u64_aligned(buf, 0, encoding, out);
    if buf.len() >= 2052 {
        scan_u64_aligned(buf, 4, encoding, out);
    }
}

fn scan_u64_aligned(buf: &[u8], base_offset: usize, encoding: TableEncoding, out: &mut Vec<CandidateTable>) {
    if buf.len() < base_offset + 2048 {
        return;
    }
    let entry = |slot: usize| {
        let at = base_offset + slot * 8;
        let low = u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
        let high = u32::from_le_bytes([buf[at + 4], buf[at + 5], buf[at + 6], buf[at + 7]]);
        decode_u64_entry(low, high, encoding)
    };
    let slots = (buf.len() - base_offset) / 8;
    let mut floor = out.len();
    let mut probe = 0usize;
    let mut seen_at = [usize::MAX; 256];

    while probe < slots {
        if let Some(val) = entry(probe) {
            let left_ok = probe > 0 && entry(probe - 1).is_some_and(|other| other != val);
            let right_ok = probe + 1 < slots && entry(probe + 1).is_some_and(|other| other != val);
            if left_ok || right_ok {
                let lo = probe.saturating_sub(255);
                let hi = (probe + 256).min(slots);
                seen_at.fill(usize::MAX);
                let mut window_start = lo;

                for idx in lo..hi {
                    if window_start > probe {
                        break;
                    }
                    let Some(v) = entry(idx) else {
                        window_start = idx + 1;
                        continue;
                    };
                    let prev = seen_at[v as usize];
                    if prev != usize::MAX && prev >= window_start {
                        window_start = prev + 1;
                    }
                    seen_at[v as usize] = idx;

                    if idx + 1 - window_start == 256 {
                        let mut table = [0u8; 256];
                        for (slot_idx, slot) in table.iter_mut().enumerate() {
                            *slot = entry(window_start + slot_idx).unwrap_or(0);
                        }
                        if !is_identity(&table) {
                            keep(out, &mut floor, table, encoding);
                        }
                        window_start += 1;
                    }
                }
            }
        }
        probe += 256;
    }
}

fn is_identity(table: &[u8; 256]) -> bool {
    table.iter().enumerate().all(|(i, &v)| v == i as u8)
}

pub fn dedup_tables(candidates: Vec<CandidateTable>) -> Vec<[u8; 256]> {
    let mut seen = HashSet::with_capacity(candidates.len());
    let mut unique = Vec::with_capacity(candidates.len());
    for item in candidates {
        if seen.insert(item.bytes) {
            unique.push(item.bytes);
        }
    }
    unique
}

const CLIENT_IMAGES: &[&str] = &[
    "arc",
    "brave",
    "brave-browser",
    "chrome",
    "chromium",
    "chromium-browser",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "floorp",
    "librewolf",
    "microsoft-edge",
    "msedge",
    "opera",
    "vivaldi",
    "vivaldi-bin",
    "waterfox",
    "zen",
];

const CLIENT_FAMILIES: &[&str] = &[
    "arc",
    "brave browser",
    "chromium helper",
    "firefox",
    "google chrome",
    "microsoft edge",
    "opera",
    "opera helper",
    "vivaldi helper",
];

fn is_browser_image(path_or_name: &str) -> bool {
    let file_name = path_or_name.rsplit(['\\', '/']).next().unwrap_or(path_or_name).to_ascii_lowercase();
    let name = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    if name.is_empty() {
        return false;
    }
    CLIENT_IMAGES.contains(&name)
        || CLIENT_FAMILIES.iter().any(|family| name.strip_prefix(family).is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '-'])))
}

fn is_client_image(path_or_name: &str) -> bool {
    let file_name = path_or_name.rsplit(['\\', '/']).next().unwrap_or(path_or_name).to_ascii_lowercase();
    let name = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    if name.is_empty() {
        return false;
    }
    name.contains("habbo")
        || name.contains("plugin-container")
        || name.contains("electron")
        || is_browser_image(name)
}

fn collect_related_pids(root: u32, listing: &[Process], self_pid: u32) -> Vec<u32> {
    let image_of = |pid: u32| listing.iter().find(|process| process.pid == pid).map(|process| process.image.as_str());
    let root_image = image_of(root).unwrap_or_default();

    let mut top = root;
    if !root_image.is_empty() {
        for _ in 0..8 {
            let Some(parent) = listing.iter().find(|process| process.pid == top).map(|process| process.parent) else {
                break;
            };
            if parent == 0 || parent == top || image_of(parent) != Some(root_image) {
                break;
            }
            top = parent;
        }
    }

    let mut family = vec![top];
    if top != root {
        family.push(root);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for process in listing {
            if process.pid != self_pid && family.contains(&process.parent) && !family.contains(&process.pid) {
                family.push(process.pid);
                changed = true;
            }
        }
    }
    family.retain(|&pid| pid != self_pid);
    family
}

pub fn scan_client_processes(peer_port: Option<u16>) -> Vec<[u8; 256]> {
    let own = std::process::id();
    let listing = memory::processes();
    let mut pids = Vec::new();
    if let Some(owner) = peer_port.and_then(memory::connection_owner) {
        pids.push(owner);
        pids.extend(collect_related_pids(owner, &listing, own));
    }
    if pids.is_empty() {
        pids = client_pids(&listing);
    }
    let mut tables = scan_all(pids, &listing);
    add_inspected(&mut tables, &listing);
    tables
}

pub fn scan_all_candidate_processes() -> Vec<[u8; 256]> {
    let listing = memory::processes();
    scan_all(client_pids(&listing), &listing)
}

pub fn recover_from_processes(
    peer_port: Option<u16>,
    preferred_pid: Option<u32>,
    broaden: bool,
    encrypted: &[u8],
    to_server: bool,
) -> (Option<RecoveryHit>, Vec<[u8; 256]>) {
    let own = std::process::id();
    let listing = memory::processes();
    let profile_of = |pid: u32| {
        if broaden {
            return ScanProfile::All;
        }
        listing
            .iter()
            .find(|proc_info| proc_info.pid == pid)
            .map_or(ScanProfile::All, |proc_info| ScanProfile::for_image(&proc_info.image))
    };

    if let Some(pid) = preferred_pid.filter(|&pid| pid != 0 && pid != own)
        && let Some(hit) = scan_single_early(pid, profile_of(pid), encrypted, to_server)
    {
        let tables = hit.tables.clone();
        return (Some(hit), tables);
    }

    let mut pids = Vec::new();
    if let Some(owner) = peer_port.and_then(memory::connection_owner) {
        pids.push(owner);
        pids.extend(collect_related_pids(owner, &listing, own));
    }
    if pids.is_empty() || broaden {
        pids.extend(client_pids(&listing));
    }
    pids.retain(|&pid| pid != 0 && pid != own && Some(pid) != preferred_pid);
    pids.sort_unstable_by(|left, right| right.cmp(left));
    pids.dedup();

    let cancel = AtomicBool::new(false);
    let winner: Mutex<Option<RecoveryHit>> = Mutex::new(None);
    let collected: Vec<CandidateTable> = pids
        .par_iter()
        .flat_map_iter(|&pid| {
            let mut found = Vec::new();
            let profile = profile_of(pid);
            let mut hit_rc4: Option<Rc4> = None;
            memory::scan_until(pid, profile, &cancel, &mut found, |fresh| {
                let batch: Vec<[u8; 256]> = fresh.iter().map(|entry| entry.bytes).collect();
                if let Some(rc4) = crack_stream_fast(&batch, encrypted, to_server) {
                    hit_rc4 = Some(rc4);
                    cancel.store(true, Ordering::Release);
                    return true;
                }
                false
            });
            if let Some(rc4) = hit_rc4 {
                let tables = dedup_tables(std::mem::take(&mut found));
                if let Ok(mut slot) = winner.lock()
                    && slot.is_none()
                {
                    *slot = Some(RecoveryHit {
                        rc4,
                        owner_pid: Some(pid),
                        tables,
                    });
                }
            }
            found
        })
        .collect();

    if let Ok(mut slot) = winner.lock()
        && let Some(hit) = slot.take()
    {
        let tables = hit.tables.clone();
        return (Some(hit), tables);
    }

    let mut tables = dedup_tables(collected);
    if let Some(rc4) = crack_stream(&tables, encrypted, to_server) {
        return (
            Some(RecoveryHit {
                rc4,
                owner_pid: None,
                tables: tables.clone(),
            }),
            tables,
        );
    }

    let before = tables.len();
    add_inspected(&mut tables, &listing);
    if tables.len() > before
        && let Some(rc4) = crack_stream(&tables[before..], encrypted, to_server)
    {
        return (
            Some(RecoveryHit {
                rc4,
                owner_pid: None,
                tables: tables.clone(),
            }),
            tables,
        );
    }

    (None, tables)
}

fn scan_single_early(
    pid: u32,
    profile: ScanProfile,
    encrypted: &[u8],
    to_server: bool,
) -> Option<RecoveryHit> {
    let cancel = AtomicBool::new(false);
    let mut found = Vec::new();
    let mut hit_rc4: Option<Rc4> = None;
    memory::scan_until(pid, profile, &cancel, &mut found, |fresh| {
        let batch: Vec<[u8; 256]> = fresh.iter().map(|entry| entry.bytes).collect();
        if let Some(rc4) = crack_stream_fast(&batch, encrypted, to_server) {
            hit_rc4 = Some(rc4);
            cancel.store(true, Ordering::Release);
            return true;
        }
        false
    });
    let tables = dedup_tables(found);
    let rc4 = hit_rc4.or_else(|| crack_stream(&tables, encrypted, to_server))?;
    Some(RecoveryHit {
        rc4,
        owner_pid: Some(pid),
        tables,
    })
}

pub fn debugging_ports() -> Vec<u16> {
    ports_of(&memory::processes())
}

pub fn browser_debugging_ports() -> Vec<u16> {
    let listing = memory::processes();
    let mut ports: Vec<u16> = listing
        .iter()
        .filter(|process| is_browser_image(&process.image))
        .filter_map(|process| devtools::port_of(&memory::arguments(process.pid)))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn ports_of(listing: &[Process]) -> Vec<u16> {
    let mut ports: Vec<u16> = client_pids(listing).into_iter().filter_map(|pid| devtools::port_of(&memory::arguments(pid))).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn add_inspected(tables: &mut Vec<[u8; 256]>, listing: &[Process]) {
    for table in ports_of(listing).into_iter().flat_map(devtools::tables) {
        if !is_identity(&table) && !tables.contains(&table) {
            tables.push(table);
        }
    }
}

fn client_pids(listing: &[Process]) -> Vec<u32> {
    listing.iter().filter(|process| is_client_image(&process.image)).map(|process| process.pid).collect()
}

fn scan_all(mut pids: Vec<u32>, listing: &[Process]) -> Vec<[u8; 256]> {
    let own = std::process::id();
    pids.retain(|&pid| pid != 0 && pid != own);
    pids.sort_unstable();
    pids.dedup();
    let cancel = AtomicBool::new(false);
    let all: Vec<CandidateTable> = pids
        .par_iter()
        .flat_map_iter(|&pid| {
            let profile = listing
                .iter()
                .find(|proc_info| proc_info.pid == pid)
                .map_or(ScanProfile::All, |proc_info| ScanProfile::for_image(&proc_info.image));
            let mut found = Vec::new();
            memory::scan_until(pid, profile, &cancel, &mut found, |_| false);
            found
        })
        .collect();
    dedup_tables(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shuffled_table() -> [u8; 256] {
        let mut table = [0u8; 256];
        for (idx, slot) in table.iter_mut().enumerate() {
            *slot = ((idx * 37 + 13) & 0xff) as u8;
        }
        table
    }

    #[test]
    fn stride_skip_finds_all_encodings_at_any_alignment() {
        let target = shuffled_table();
        for offset in [0usize, 1, 17, 255, 256, 257, 511] {
            let mut raw = vec![0u8; offset + 256 + 64];
            raw[offset..offset + 256].copy_from_slice(&target);
            let mut found = Vec::new();
            scan_u8_stride(&raw, &mut found);
            assert!(found.iter().any(|item| item.bytes == target), "raw offset {offset}");

            let mut v8 = vec![0u8; (offset + 256 + 64) * 4];
            for (i, &b) in target.iter().enumerate() {
                let p = (offset + i) * 4;
                v8[p..p + 4].copy_from_slice(&((u32::from(b)) << 1).to_le_bytes());
            }
            let mut found = Vec::new();
            scan_u32_stride(&v8, TableEncoding::V8Smi32, &mut found);
            assert!(found.iter().any(|item| item.bytes == target), "v8smi32 offset {offset}");

            let mut gecko = vec![0u8; (offset + 256 + 64) * 8];
            for (i, &b) in target.iter().enumerate() {
                let p = (offset + i) * 8;
                gecko[p..p + 4].copy_from_slice(&u32::from(b).to_le_bytes());
                gecko[p + 4..p + 8].copy_from_slice(&GECKO_INT32_TAG.to_le_bytes());
            }
            let mut found = Vec::new();
            scan_u64_stride(&gecko, TableEncoding::GeckoInt32, &mut found);
            assert!(found.iter().any(|item| item.bytes == target), "gecko offset {offset}");
        }
    }
}
