use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ashpd::desktop::settings::{ColorScheme, Settings};
use futures_util::StreamExt;
use tokio::runtime::Handle;

use super::Typefaces;
pub use super::unix::report_fatal;
use crate::System;

pub const SYSTEM: System = System::Linux;

const PORTAL_PATIENCE: Duration = Duration::from_millis(600);

static DARK: AtomicBool = AtomicBool::new(true);

pub fn start(tokio: &Handle, cleanup: fn()) {
    super::unix::watch_termination(tokio, cleanup);
    let settings = tokio.block_on(async {
        let settings = tokio::time::timeout(PORTAL_PATIENCE, Settings::new()).await.ok()?.ok()?;
        if let Ok(Ok(scheme)) = tokio::time::timeout(PORTAL_PATIENCE, settings.color_scheme()).await {
            remember(scheme);
        }
        Some(settings)
    });
    if let Some(settings) = settings {
        tokio.spawn(async move {
            let Ok(mut changes) = settings.receive_color_scheme_changed().await else {
                return;
            };
            while let Some(scheme) = changes.next().await {
                remember(scheme);
            }
        });
    }
}

fn remember(scheme: ColorScheme) {
    match scheme {
        ColorScheme::PreferDark => DARK.store(true, Ordering::Relaxed),
        ColorScheme::PreferLight => DARK.store(false, Ordering::Relaxed),
        ColorScheme::NoPreference => {}
    }
}

pub fn prefers_dark() -> bool {
    DARK.load(Ordering::Relaxed)
}

pub fn typefaces() -> Typefaces {
    Typefaces {
        text: String::new(),
        display: String::new(),
        mono: matched_family("monospace").unwrap_or_else(|| "monospace".to_owned()),
    }
}

fn matched_family(pattern: &str) -> Option<String> {
    let output = Command::new("fc-match").args(["--format", "%{family[0]}", pattern]).output().ok()?;
    let family = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (output.status.success() && !family.is_empty()).then_some(family)
}
