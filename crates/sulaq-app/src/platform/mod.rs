#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(all(unix, not(target_os = "macos")))]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;
#[cfg(windows)]
use windows as system;

pub use system::{SYSTEM, prefers_dark, report_fatal, start, typefaces};

pub const HOSTS_FILE: bool = cfg!(windows);

pub fn keeps_on_top() -> bool {
    !(cfg!(all(unix, not(target_os = "macos"))) && std::env::var_os("WAYLAND_DISPLAY").is_some_and(|display| !display.is_empty()))
}

pub struct Typefaces {
    pub text: String,
    pub display: String,
    pub mono: String,
}
