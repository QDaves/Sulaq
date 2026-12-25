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

pub use system::RECOVERY_FAILED;
#[cfg(all(unix, not(target_os = "macos")))]
pub use system::{ensure_ptrace_access as ensure_linux_ptrace_access, scan_worker_main as linux_scan_worker};
pub(super) use system::{arguments, connection_owner, processes, scan_until};

const MAX_REGION_SIZE: usize = 512 * 1024 * 1024;
const CHUNK_SIZE: usize = 512 * 1024;
const CHUNK_OVERLAP: usize = 2048;

pub(super) struct Process {
    pub pid: u32,
    pub parent: u32,
    pub image: String,
}

fn windows_of(size: usize) -> impl Iterator<Item = (usize, usize)> {
    let mut offset = 0usize;
    let mut done = size == 0;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        let length = CHUNK_SIZE.min(size - offset);
        let window = (offset, length);
        if offset + length >= size {
            done = true;
        } else {
            offset += length - CHUNK_OVERLAP;
        }
        Some(window)
    })
}
