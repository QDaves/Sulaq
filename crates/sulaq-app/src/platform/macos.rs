use std::process::{Command, Stdio};

use objc2_foundation::{NSString, NSUserDefaults};
use tokio::runtime::Handle;

use super::Typefaces;
use crate::System;

pub const SYSTEM: System = System::Macos;

pub fn start(tokio: &Handle, cleanup: fn()) {
    super::unix::watch_termination(tokio, cleanup);
}

pub fn report_fatal(message: &str) {
    eprintln!("Sulaq: {message}");
    let shown = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display alert \"Sulaq\" message (item 1 of argv) as critical",
            "-e",
            "end run",
            "--",
            message,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !shown {
        super::unix::report_fatal(message);
    }
}

pub fn prefers_dark() -> bool {
    let style = NSUserDefaults::standardUserDefaults().stringForKey(&NSString::from_str("AppleInterfaceStyle"));
    style.is_some_and(|style| style.to_string().eq_ignore_ascii_case("dark"))
}

pub fn typefaces() -> Typefaces {
    Typefaces {
        text: String::new(),
        display: String::new(),
        mono: "Menlo".to_owned(),
    }
}
