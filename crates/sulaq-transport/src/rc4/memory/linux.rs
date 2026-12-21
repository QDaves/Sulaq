use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{MAX_REGION_SIZE, Process, windows_of};
use crate::process::established_owner;
use crate::rc4::scanner::{CandidateTable, ScanProfile, scan_buffer_with};

pub const RECOVERY_FAILED: &str = "rc4 key recovery failed";

pub fn connection_owner(port: u16) -> Option<u32> {
    established_owner(port)
}

pub fn processes() -> Vec<Process> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = fs::read_to_string(entry.path().join("stat")).ok()?;
            let (name, parent) = name_and_parent(&stat)?;
            let image = fs::read_link(entry.path().join("exe"))
                .ok()
                .map(|path| path.to_string_lossy().into_owned())
                .or_else(|| first_argument(&fs::read(entry.path().join("cmdline")).ok()?))
                .unwrap_or_else(|| name.to_owned());
            Some(Process { pid, parent, image: file_name(&image).to_ascii_lowercase() })
        })
        .collect()
}

pub fn arguments(pid: u32) -> Vec<String> {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|raw| raw.split(|&byte| byte == 0).filter(|part| !part.is_empty()).map(|part| String::from_utf8_lossy(part).into_owned()).collect())
        .unwrap_or_default()
}

pub fn scan_until<F>(
    pid: u32,
    profile: ScanProfile,
    cancel: &AtomicBool,
    out: &mut Vec<CandidateTable>,
    mut on_batch: F,
) where
    F: FnMut(&[CandidateTable]) -> bool,
{
    if cancel.load(Ordering::Relaxed) {
        return;
    }
    let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return;
    };
    let Ok(memory) = File::open(format!("/proc/{pid}/mem")) else {
        return;
    };
    let mut chunk = vec![0u8; super::CHUNK_SIZE];
    for (start, size) in maps.lines().filter_map(private_writable).filter(|(_, size)| *size <= MAX_REGION_SIZE) {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        for (offset, length) in windows_of(size) {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if let Ok(read) = memory.read_at(&mut chunk[..length], start + offset as u64)
                && read >= 256
            {
                let before = out.len();
                scan_buffer_with(&chunk[..read], profile, out);
                if out.len() > before && on_batch(&out[before..]) {
                    return;
                }
            }
        }
    }
}

fn name_and_parent(stat: &str) -> Option<(&str, u32)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let parent = stat.get(close + 1..)?.split_whitespace().nth(1)?.parse().ok()?;
    Some((stat.get(open + 1..close)?, parent))
}

fn first_argument(cmdline: &[u8]) -> Option<String> {
    let first = cmdline.split(|&byte| byte == 0).next().filter(|argument| !argument.is_empty())?;
    Some(String::from_utf8_lossy(first).into_owned())
}

fn file_name(path: &str) -> &str {
    path.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(path)
}

fn private_writable(line: &str) -> Option<(u64, usize)> {
    let mut fields = line.split_whitespace();
    let (start, end) = fields.next()?.split_once('-')?;
    if fields.next()? != "rw-p" {
        return None;
    }
    let backing = fields.nth(3).unwrap_or_default();
    if !(backing.is_empty() || backing == "[heap]" || backing.starts_with("[anon")) {
        return None;
    }
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((start, usize::try_from(end.checked_sub(start)?).ok()?))
}
