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

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) use system::established_owner;
pub use system::{is_sulaq_process, listener_owner};

fn carries_our_name(image: &str) -> bool {
    image.rsplit(['\\', '/']).next().is_some_and(|file| file.to_ascii_lowercase().starts_with("sulaq"))
}
