use std::sync::Once;

use sulaq_transport::hosts::HostsFile;
use sulaq_transport::proxy::SystemProxyRegistration;

static GUARD_INSTALLED: Once = Once::new();

pub fn install() {
    GUARD_INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            crate::logfile::write("panic", &info.to_string());
            if ends_the_app(std::thread::current().name()) {
                emergency_cleanup();
            }
            previous(info);
        }));
    });
}

fn ends_the_app(thread: Option<&str>) -> bool {
    thread == Some("main")
}

pub fn emergency_cleanup() {
    #[cfg(target_os = "macos")]
    crate::browser::close_all();
    let _ = crate::hosts_helper::release_hosts(&HostsFile::system());
    SystemProxyRegistration::emergency_release();
}
