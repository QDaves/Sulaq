use std::io;
use std::sync::Mutex;

use tokio::process::{Child, Command};

#[derive(Default)]
pub struct ProcessGroup {
    leaders: Mutex<Vec<libc::pid_t>>,
}

impl ProcessGroup {
    pub fn new() -> io::Result<Self> {
        Ok(Self::default())
    }

    pub fn prepare(command: &mut Command) {
        command.process_group(0);
    }

    pub fn adopt(&self, child: &Child) -> io::Result<()> {
        let Some(leader) = child.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) else {
            return Ok(());
        };
        self.leaders().push(leader);
        Ok(())
    }

    pub fn active(&self) -> u32 {
        self.leaders().iter().filter(|&&leader| unsafe { libc::killpg(leader, 0) } == 0).count() as u32
    }

    pub fn terminate(&self) {
        for &leader in self.leaders().iter() {
            unsafe {
                libc::killpg(leader, libc::SIGKILL);
            }
        }
    }

    fn leaders(&self) -> std::sync::MutexGuard<'_, Vec<libc::pid_t>> {
        self.leaders.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.terminate();
    }
}
