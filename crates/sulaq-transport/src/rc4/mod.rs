use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::Notify;

pub mod cipher;
pub mod cracker;
mod devtools;
mod memory;
pub mod scanner;

pub use cipher::Rc4;
pub use cracker::{crack_candidates, crack_fresh, crack_stream, crack_stream_fast};
pub use memory::RECOVERY_FAILED;
#[cfg(all(unix, not(target_os = "macos")))]
pub use memory::{ensure_linux_ptrace_access, linux_scan_worker};
pub use scanner::{
    CandidateTable, RecoveryHit, ScanProfile, TableEncoding, browser_debugging_ports, debugging_ports,
    recover_from_processes, scan_all_candidate_processes, scan_buffer, scan_buffer_with, scan_client_processes,
};

const SUBMITTED_CAP: usize = 64;

fn submitted_store() -> &'static Mutex<VecDeque<[u8; 256]>> {
    static STORE: OnceLock<Mutex<VecDeque<[u8; 256]>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(VecDeque::with_capacity(SUBMITTED_CAP)))
}

fn submitted_notify() -> &'static Notify {
    static NOTIFY: OnceLock<Notify> = OnceLock::new();
    NOTIFY.get_or_init(Notify::new)
}

pub fn key_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut bytes = [0u8; 16];
        let _ = rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut bytes);
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    })
}

pub fn is_valid_permutation(table: &[u8; 256]) -> bool {
    let mut seen = [false; 256];
    for &value in table {
        let slot = usize::from(value);
        if seen[slot] {
            return false;
        }
        seen[slot] = true;
    }
    true
}

pub fn submit_table(table: [u8; 256]) -> bool {
    if !is_valid_permutation(&table) {
        return false;
    }
    if let Ok(mut guard) = submitted_store().lock() {
        if let Some(pos) = guard.iter().position(|known| known == &table) {
            guard.remove(pos);
        }
        if guard.len() >= SUBMITTED_CAP {
            guard.pop_front();
        }
        guard.push_back(table);
    }
    submitted_notify().notify_waiters();
    true
}

pub fn submitted_tables() -> Vec<[u8; 256]> {
    submitted_store()
        .lock()
        .map(|guard| guard.iter().rev().copied().collect())
        .unwrap_or_default()
}

pub async fn wait_submitted(timeout: Duration) {
    let _ = tokio::time::timeout(timeout, submitted_notify().notified()).await;
}
