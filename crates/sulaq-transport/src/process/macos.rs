use std::ffi::c_void;
use std::process::{Command, Stdio};

const PATH_CAPACITY: usize = 4096;

pub fn is_sulaq_process(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    let mut image = [0u8; PATH_CAPACITY];
    let written = unsafe { libc::proc_pidpath(pid, image.as_mut_ptr().cast::<c_void>(), PATH_CAPACITY as u32) };
    usize::try_from(written)
        .ok()
        .filter(|&length| length > 0 && length <= PATH_CAPACITY)
        .is_some_and(|length| super::carries_our_name(&String::from_utf8_lossy(&image[..length])))
}

pub fn listener_owner(port: u16) -> Option<u32> {
    let output = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-sTCP:LISTEN", "-Fp"])
        .arg(format!("-iTCP:{port}"))
        .stderr(Stdio::null())
        .output()
        .ok()?;
    first_listed(&String::from_utf8_lossy(&output.stdout))
}

fn first_listed(listing: &str) -> Option<u32> {
    listing.lines().find_map(|line| line.strip_prefix('p')?.parse().ok())
}
