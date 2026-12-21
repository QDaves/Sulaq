use tokio::runtime::Handle;
use tokio::signal::unix::{SignalKind, signal};

pub fn watch_termination(tokio: &Handle, cleanup: fn()) {
    tokio.spawn(async move {
        let (Ok(mut interrupt), Ok(mut terminate), Ok(mut hangup)) =
            (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup()))
        else {
            return;
        };
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hangup.recv() => {}
        }
        cleanup();
        std::process::exit(1);
    });
}

pub fn report_fatal(message: &str) {
    eprintln!("Sulaq: {message}");
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Sulaq")
        .set_description(message)
        .show();
}
