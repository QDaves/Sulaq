use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::OnceLock;

use tokio::runtime::Handle;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_DWORD, RegCloseKey, RegOpenKeyExW, RegQueryValueExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

use super::Typefaces;
use crate::System;

pub const SYSTEM: System = System::Windows;

static CLEANUP: OnceLock<fn()> = OnceLock::new();

pub fn start(_tokio: &Handle, cleanup: fn()) {
    type CtrlHandler = unsafe extern "system" fn(u32) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<CtrlHandler>, add: i32) -> i32;
    }

    unsafe extern "system" fn on_console_signal(_ctrl_type: u32) -> i32 {
        if let Some(cleanup) = CLEANUP.get() {
            cleanup();
        }
        0
    }

    if CLEANUP.set(cleanup).is_ok() {
        unsafe {
            SetConsoleCtrlHandler(Some(on_console_signal), 1);
        }
    }
}

pub fn typefaces() -> Typefaces {
    Typefaces {
        text: "Segoe UI Variable Text".to_owned(),
        display: "Segoe UI Variable Display".to_owned(),
        mono: mono_family().to_owned(),
    }
}

fn mono_family() -> &'static str {
    let fonts = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts");
    let user_fonts = std::env::var_os("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join(r"Microsoft\Windows\Fonts"));
    let has_cascadia = fonts.join("CascadiaMono.ttf").exists() || user_fonts.is_some_and(|dir| dir.join("CascadiaMono.ttf").exists());
    if has_cascadia { "Cascadia Mono" } else { "Consolas" }
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn prefers_dark() -> bool {
    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let mut handle = std::ptr::null_mut();
    let opened = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) };
    if opened != ERROR_SUCCESS {
        return true;
    }
    let value_name = wide("AppsUseLightTheme");
    let mut value_type: u32 = 0;
    let mut light: u32 = 0;
    let mut byte_len = std::mem::size_of::<u32>() as u32;
    let queried = unsafe {
        RegQueryValueExW(handle, value_name.as_ptr(), std::ptr::null(), &mut value_type, (&mut light as *mut u32).cast(), &mut byte_len)
    };
    unsafe { RegCloseKey(handle) };
    if queried == ERROR_SUCCESS && value_type == REG_DWORD && byte_len == 4 { light == 0 } else { true }
}

pub fn report_fatal(message: &str) {
    let title = wide("Sulaq");
    let body = wide(message);
    unsafe {
        MessageBoxW(std::ptr::null_mut(), body.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}
