use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE,
    VirtualQueryEx,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use super::{CHUNK_SIZE, MAX_REGION_SIZE, Process, windows_of};
use crate::rc4::scanner::{CandidateTable, ScanProfile, scan_buffer_with};

pub const RECOVERY_FAILED: &str = "rc4 key recovery failed";

const TCP_STATE_ESTAB: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

pub fn connection_owner(port: u16) -> Option<u32> {
    pid_for_local_port_v4(port).or_else(|| pid_for_local_port_v6(port))
}

pub fn arguments(_pid: u32) -> Vec<String> {
    Vec::new()
}

fn query_tcp_table(family: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize + 4096];
    let mut cap = buf.len() as u32;
    let mut rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut cap,
            0,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc == ERROR_INSUFFICIENT_BUFFER && cap > 0 {
        buf.resize(cap as usize + 4096, 0);
        cap = buf.len() as u32;
        rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut cap,
                0,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
    }
    if rc != 0 {
        return None;
    }
    Some(buf)
}

fn table_rows<Row: Copy>(buf: &[u8], header: usize) -> Vec<Row> {
    let Some(declared) = buf.get(..4).map(|bytes| u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize) else {
        return Vec::new();
    };
    let fits = buf.len().saturating_sub(header) / size_of::<Row>();
    // bounds checked via fits and rows can be unaligned in the raw table buffer
    (0..declared.min(fits))
        .map(|index| unsafe { buf.as_ptr().add(header + index * size_of::<Row>()).cast::<Row>().read_unaligned() })
        .collect()
}

fn port_owner(rows: impl Iterator<Item = (u32, u32, u32)>, port: u16) -> Option<u32> {
    let target_be = u32::from(port.to_be());
    let self_pid = std::process::id();
    let mut fallback = None;
    for (local_port, state, owner) in rows {
        if (local_port & 0xffff) == target_be && owner != self_pid {
            if state == TCP_STATE_ESTAB {
                return Some(owner);
            }
            fallback.get_or_insert(owner);
        }
    }
    fallback
}

fn pid_for_local_port_v4(port: u16) -> Option<u32> {
    let buf = query_tcp_table(AF_INET as u32)?;
    let rows: Vec<MIB_TCPROW_OWNER_PID> = table_rows(&buf, std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table));
    port_owner(rows.iter().map(|row| (row.dwLocalPort, row.dwState, row.dwOwningPid)), port)
}

fn pid_for_local_port_v6(port: u16) -> Option<u32> {
    let buf = query_tcp_table(AF_INET6 as u32)?;
    let rows: Vec<MIB_TCP6ROW_OWNER_PID> = table_rows(&buf, std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table));
    port_owner(rows.iter().map(|row| (row.dwLocalPort, row.dwState, row.dwOwningPid)), port)
}

struct Handle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn processes() -> Vec<Process> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe = String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
            entries.push(Process { pid: entry.th32ProcessID, parent: entry.th32ParentProcessID, image: exe });
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    entries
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
    if pid == std::process::id() || cancel.load(Ordering::Relaxed) {
        return;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return;
    }
    let handle = Handle(handle);
    let mut sys_info: SYSTEM_INFO = unsafe { zeroed() };
    unsafe { GetSystemInfo(&mut sys_info) };

    let mut addr = sys_info.lpMinimumApplicationAddress as usize;
    let max_addr = sys_info.lpMaximumApplicationAddress as usize;
    let mut chunk = vec![0u8; CHUNK_SIZE];

    while addr < max_addr && !cancel.load(Ordering::Relaxed) {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let res = unsafe {
            VirtualQueryEx(
                handle.0,
                addr as *const c_void,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if res == 0 || mbi.RegionSize == 0 {
            break;
        }
        let rw_protect = (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0;
        let readable = mbi.State == MEM_COMMIT
            && mbi.Type == MEM_PRIVATE
            && (mbi.Protect & PAGE_GUARD) == 0
            && (mbi.Protect & PAGE_NOACCESS) == 0
            && rw_protect
            && mbi.RegionSize <= MAX_REGION_SIZE;

        if readable {
            let base = mbi.BaseAddress as usize;
            for (offset, length) in windows_of(mbi.RegionSize) {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let mut read_len = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(handle.0, (base + offset) as *const c_void, chunk.as_mut_ptr().cast(), length, &mut read_len)
                };
                if ok != 0 && read_len >= 256 {
                    let before = out.len();
                    scan_buffer_with(&chunk[..read_len], profile, out);
                    if out.len() > before && on_batch(&out[before..]) {
                        return;
                    }
                }
            }
        }

        let Some(next) = (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) else {
            break;
        };
        if next <= addr {
            break;
        }
        addr = next;
    }
}
