use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use mach2::kern_return::KERN_SUCCESS;
use mach2::mach_port::mach_port_deallocate;
use mach2::message::mach_msg_type_number_t;
use mach2::port::{MACH_PORT_NULL, mach_port_t};
use mach2::traps::{mach_task_self, task_for_pid};
use mach2::vm::{mach_vm_read_overwrite, mach_vm_region};
use mach2::vm_prot::{VM_PROT_READ, VM_PROT_WRITE};
use mach2::vm_region::{VM_REGION_BASIC_INFO_64, vm_region_basic_info_64, vm_region_info_t};
use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

use super::{CHUNK_SIZE, MAX_REGION_SIZE, Process, windows_of};
use crate::rc4::scanner::{CandidateTable, ScanProfile, scan_buffer_with};

pub const RECOVERY_FAILED: &str = "the key of the stream cipher could not be read; play in the browser window that Sulaq opens when it connects";

const PATH_CAPACITY: usize = 4096;

pub fn connection_owner(port: u16) -> Option<u32> {
    let own = std::process::id();
    let output = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-sTCP:ESTABLISHED", "-Fpn"])
        .arg(format!("-iTCP:{port}"))
        .stderr(Stdio::null())
        .output()
        .ok()?;
    local_port_owner(&String::from_utf8_lossy(&output.stdout), port, own)
}

pub fn processes() -> Vec<Process> {
    let capacity = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let Ok(capacity) = usize::try_from(capacity) else {
        return Vec::new();
    };
    let mut pids = vec![0i32; capacity + 64];
    let filled = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), (pids.len() * size_of::<i32>()) as i32) };
    let Ok(filled) = usize::try_from(filled) else {
        return Vec::new();
    };
    pids.truncate(filled.min(pids.len()));
    pids.into_iter().filter(|&pid| pid > 0).filter_map(described).collect()
}

pub fn arguments(pid: u32) -> Vec<String> {
    Command::new("/bin/ps")
        .args(["-ww", "-o", "args=", "-p"])
        .arg(pid.to_string())
        .stderr(Stdio::null())
        .output()
        .map(|listed| String::from_utf8_lossy(&listed.stdout).split_whitespace().map(str::to_owned).collect())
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
    let Ok(pid) = i32::try_from(pid) else {
        return;
    };
    let mut task: mach_port_t = MACH_PORT_NULL;
    if unsafe { task_for_pid(mach_task_self(), pid, &mut task) } != KERN_SUCCESS {
        return;
    }
    let mut chunk = vec![0u8; CHUNK_SIZE];
    let mut address: mach_vm_address_t = 0;
    'regions: loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut size: mach_vm_size_t = 0;
        let mut info = vm_region_basic_info_64::default();
        let mut count = vm_region_basic_info_64::count();
        let mut object: mach_port_t = MACH_PORT_NULL;
        let found = unsafe {
            mach_vm_region(
                task,
                &mut address,
                &mut size,
                VM_REGION_BASIC_INFO_64,
                (&raw mut info) as vm_region_info_t,
                &mut count as *mut mach_msg_type_number_t,
                &mut object,
            )
        };
        if found != KERN_SUCCESS || size == 0 {
            break;
        }
        let writable = info.protection & (VM_PROT_READ | VM_PROT_WRITE) == (VM_PROT_READ | VM_PROT_WRITE);
        if writable && info.shared == 0 && size as usize <= MAX_REGION_SIZE {
            for (offset, length) in windows_of(size as usize) {
                if cancel.load(Ordering::Relaxed) {
                    break 'regions;
                }
                let mut read: mach_vm_size_t = 0;
                let copied = unsafe {
                    mach_vm_read_overwrite(
                        task,
                        address + offset as mach_vm_address_t,
                        length as mach_vm_size_t,
                        chunk.as_mut_ptr() as mach_vm_address_t,
                        &mut read,
                    )
                };
                if copied == KERN_SUCCESS && read >= 256 {
                    let before = out.len();
                    scan_buffer_with(&chunk[..read as usize], profile, out);
                    if out.len() > before && on_batch(&out[before..]) {
                        break 'regions;
                    }
                }
            }
        }
        let Some(next) = address.checked_add(size) else {
            break;
        };
        address = next;
    }
    unsafe {
        mach_port_deallocate(mach_task_self(), task);
    }
}

fn described(pid: i32) -> Option<Process> {
    let mut image = [0u8; PATH_CAPACITY];
    let written = unsafe { libc::proc_pidpath(pid, image.as_mut_ptr().cast::<c_void>(), PATH_CAPACITY as u32) };
    let length = usize::try_from(written).ok().filter(|&length| length > 0 && length <= PATH_CAPACITY)?;
    let path = String::from_utf8_lossy(&image[..length]);
    let mut facts: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let wanted = size_of::<libc::proc_bsdinfo>() as i32;
    let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut facts).cast::<c_void>(), wanted) };
    Some(Process {
        pid: u32::try_from(pid).ok()?,
        parent: if got == wanted { facts.pbi_ppid } else { 0 },
        image: path.rsplit('/').next().unwrap_or(&path).to_ascii_lowercase(),
    })
}

fn local_port_owner(listing: &str, port: u16, own: u32) -> Option<u32> {
    let local = format!(":{port}->");
    let mut current = None;
    for line in listing.lines() {
        if let Some(pid) = line.strip_prefix('p') {
            current = pid.parse::<u32>().ok();
        } else if line.strip_prefix('n').is_some_and(|name| name.contains(&local))
            && let Some(pid) = current.filter(|&pid| pid != own)
        {
            return Some(pid);
        }
    }
    None
}
