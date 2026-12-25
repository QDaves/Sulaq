use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use super::{MAX_REGION_SIZE, Process, windows_of};
use crate::process::established_owner;
use crate::rc4::scanner::{CandidateTable, ScanProfile, TableEncoding, scan_buffer_with};

pub const RECOVERY_FAILED: &str = "rc4 key recovery failed; grant cap_sys_ptrace to sulaq (sudo setcap cap_sys_ptrace=ep <sulaq>)";

const WORKER_FLAG: &str = "--sulaq-rc4-scan";
const CAP_SYS_PTRACE_BIT: u32 = 19;
const RECORD_BYTES: usize = 257;

static PROMPTED_CAP: AtomicBool = AtomicBool::new(false);

pub fn connection_owner(port: u16) -> Option<u32> {
    established_owner(port)
}

pub fn has_ptrace_access() -> bool {
    if fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .is_ok_and(|value| value.trim() == "0")
    {
        return true;
    }
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status.lines().find_map(|line| {
        let hex = line.strip_prefix("CapEff:")?.trim();
        let mask = u64::from_str_radix(hex, 16).ok()?;
        Some((mask & (1u64 << CAP_SYS_PTRACE_BIT)) != 0)
    }).unwrap_or(false)
}

pub fn ensure_ptrace_access() {
    if has_ptrace_access() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if exe_has_ptrace_cap(&exe) || PROMPTED_CAP.swap(true, Ordering::AcqRel) {
        return;
    }
    let setcap = find_cap_tool("setcap");
    let _ = Command::new("pkexec")
        .arg(setcap)
        .arg("cap_sys_ptrace=ep")
        .arg(&exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn scan_worker_main() -> Option<ExitCode> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some(WORKER_FLAG) {
        return None;
    }
    let Some(pid) = args.next().and_then(|raw| raw.parse::<u32>().ok()) else {
        return Some(ExitCode::FAILURE);
    };
    let Some(profile) = args.next().as_deref().and_then(parse_profile) else {
        return Some(ExitCode::FAILURE);
    };
    let cancel = AtomicBool::new(false);
    let mut stdout = BufWriter::new(std::io::stdout().lock());
    let mut collected = Vec::new();
    scan_in_process(pid, profile, &cancel, &mut collected, |batch| {
        let mut record = [0u8; RECORD_BYTES];
        for item in batch {
            record[0] = encode_tag(item.encoding);
            record[1..].copy_from_slice(&item.bytes);
            if stdout.write_all(&record).is_err() {
                cancel.store(true, Ordering::Release);
                return true;
            }
        }
        if stdout.flush().is_err() {
            cancel.store(true, Ordering::Release);
            return true;
        }
        false
    });
    let _ = stdout.flush();
    Some(ExitCode::SUCCESS)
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
    on_batch: F,
) where
    F: FnMut(&[CandidateTable]) -> bool,
{
    if cancel.load(Ordering::Relaxed) {
        return;
    }
    if has_ptrace_access() {
        scan_in_process(pid, profile, cancel, out, on_batch);
    } else {
        scan_via_worker(pid, profile, cancel, out, on_batch);
    }
}

fn scan_in_process<F>(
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

fn scan_via_worker<F>(
    pid: u32,
    profile: ScanProfile,
    cancel: &AtomicBool,
    out: &mut Vec<CandidateTable>,
    mut on_batch: F,
) where
    F: FnMut(&[CandidateTable]) -> bool,
{
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if !exe_has_ptrace_cap(&exe) {
        return;
    }
    let Ok(mut child) = Command::new(&exe)
        .args([WORKER_FLAG, &pid.to_string(), format_profile(profile)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    };
    let mut reader = BufReader::new(stdout);
    let mut record = [0u8; RECORD_BYTES];
    while !cancel.load(Ordering::Relaxed) {
        if reader.read_exact(&mut record).is_err() {
            break;
        }
        let Some(encoding) = decode_tag(record[0]) else {
            continue;
        };
        let mut bytes = [0u8; 256];
        bytes.copy_from_slice(&record[1..]);
        let before = out.len();
        out.push(CandidateTable { bytes, encoding });
        if on_batch(&out[before..]) {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn exe_has_ptrace_cap(exe: &Path) -> bool {
    let getcap = find_cap_tool("getcap");
    let Ok(output) = Command::new(getcap)
        .arg(exe)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.contains("cap_sys_ptrace") && (text.contains("=ep") || text.contains("+ep"))
}

fn find_cap_tool(name: &str) -> PathBuf {
    for dir in ["/usr/sbin", "/sbin", "/usr/bin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

fn format_profile(profile: ScanProfile) -> &'static str {
    match profile {
        ScanProfile::All => "all",
        ScanProfile::Chromium => "chromium",
        ScanProfile::Gecko => "gecko",
    }
}

fn parse_profile(raw: &str) -> Option<ScanProfile> {
    match raw {
        "all" => Some(ScanProfile::All),
        "chromium" => Some(ScanProfile::Chromium),
        "gecko" => Some(ScanProfile::Gecko),
        _ => None,
    }
}

fn encode_tag(encoding: TableEncoding) -> u8 {
    match encoding {
        TableEncoding::PlainU32 => 0,
        TableEncoding::V8Smi32 => 1,
        TableEncoding::RawU8 => 2,
        TableEncoding::V8Smi64 => 3,
        TableEncoding::GeckoInt32 => 4,
    }
}

fn decode_tag(tag: u8) -> Option<TableEncoding> {
    match tag {
        0 => Some(TableEncoding::PlainU32),
        1 => Some(TableEncoding::V8Smi32),
        2 => Some(TableEncoding::RawU8),
        3 => Some(TableEncoding::V8Smi64),
        4 => Some(TableEncoding::GeckoInt32),
        _ => None,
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
