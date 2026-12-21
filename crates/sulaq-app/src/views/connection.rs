use std::sync::Arc;
use std::sync::atomic::Ordering;

use slint::{ComponentHandle, SharedString};
use sulaq_transport::ProxyMode;

use crate::i18n;
use crate::{MainWindow, Palette};
use crate::runtime::{AppRuntime, is_custom_target_label};
use crate::views::{
    client_from_index, copy_clipboard, extensions, injector, rules, status, window as app_window,
};

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    {
        let runtime_ref = Arc::clone(runtime);
        window.on_mode_changed(move |index| {
            if let Ok(mut guard) = runtime_ref.proxy_mode.write() {
                *guard = if index == 1 {
                    ProxyMode::HttpMitm
                } else {
                    ProxyMode::Hosts
                };
            }
            runtime_ref.persist();
        });
    }

    {
        let weak = window.as_weak();
        window.on_copy_pac(move || {
            if let Some(current_window) = weak.upgrade() {
                copy_clipboard(current_window.get_pac_url().as_str());
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_install_ca(move || {
            if runtime_ref
                .ca_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            if let Some(current_window) = weak.upgrade() {
                current_window.set_ca_busy(true);
            }
            let weak_cb = weak.clone();
            let runtime_bg = Arc::clone(&runtime_ref);
            std::thread::spawn(move || {
                let message = match runtime_bg.install_root_ca() {
                    Ok(ok_message) => ok_message,
                    Err(error) => error,
                };
                let installed = runtime_bg.is_root_ca_installed();
                runtime_bg.ca_busy.store(false, Ordering::Release);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(current_window) = weak_cb.upgrade() {
                        current_window.set_ca_busy(false);
                        current_window.set_ca_installed(installed);
                        current_window.set_ca_message(SharedString::from(message));
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_remove_ca(move || {
            if runtime_ref
                .ca_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            if let Some(current_window) = weak.upgrade() {
                current_window.set_ca_busy(true);
            }
            let weak_cb = weak.clone();
            let runtime_bg = Arc::clone(&runtime_ref);
            std::thread::spawn(move || {
                let message = match runtime_bg.remove_root_ca() {
                    Ok(ok_message) => ok_message,
                    Err(error) => error,
                };
                let installed = runtime_bg.is_root_ca_installed();
                runtime_bg.ca_busy.store(false, Ordering::Release);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(current_window) = weak_cb.upgrade() {
                        current_window.set_ca_busy(false);
                        current_window.set_ca_installed(installed);
                        current_window.set_ca_message(SharedString::from(message));
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_ca_decline(move || {
            if let Ok(mut slot) = runtime_ref.pending_connect.lock() {
                *slot = None;
            }
            if let Some(current_window) = weak.upgrade() {
                current_window.set_ca_required_prompt(false);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_ca_accept(move || {
            if runtime_ref
                .ca_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            let pending = runtime_ref
                .pending_connect
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            if let Some(current_window) = weak.upgrade() {
                current_window.set_ca_required_prompt(false);
                current_window.set_connect_error(SharedString::default());
                current_window.set_ca_busy(true);
            }
            let weak_cb = weak.clone();
            let runtime_bg = Arc::clone(&runtime_ref);
            std::thread::spawn(move || {
                let outcome = runtime_bg.install_root_ca();
                let installed = runtime_bg.is_root_ca_installed();
                runtime_bg.ca_busy.store(false, Ordering::Release);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(current_window) = weak_cb.upgrade() {
                        current_window.set_ca_busy(false);
                        current_window.set_ca_installed(installed);
                        match outcome {
                            Ok(ok_message) if installed => {
                                current_window.set_ca_message(SharedString::from(ok_message));
                                if let Some((slot, connect)) = pending {
                                    status::launch_connect(&weak_cb, &runtime_bg, slot, connect);
                                }
                            }
                            Ok(_) => {
                                let lang = runtime_bg.current_language();
                                current_window.set_ca_message(SharedString::default());
                                if let Some((slot, _)) = &pending {
                                    runtime_bg.update_tab(*slot, |tab| tab.error = i18n::ca_not_installed(&lang).to_owned());
                                }
                                status::sync(&current_window, &runtime_bg);
                            }
                            Err(error) => {
                                current_window.set_ca_message(SharedString::from(&error));
                                if let Some((slot, _)) = &pending {
                                    runtime_bg.update_tab(*slot, |tab| tab.error.clone_from(&error));
                                }
                                status::sync(&current_window, &runtime_bg);
                            }
                        }
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_save_api_url(move || {
            if let Some(current_window) = weak.upgrade() {
                if let Ok(mut guard) = runtime_ref.api_url.write() {
                    *guard = current_window.get_api_url().trim().to_owned();
                }
                runtime_ref.persist();
                runtime_ref.reload_active_catalogs();
                let lang = runtime_ref.current_language();
                current_window.set_api_message(SharedString::from(i18n::saved(&lang)));
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_use_sulek_changed(move |enabled| {
            runtime_ref.set_use_sulek(enabled);
            if let Some(current_window) = weak.upgrade() {
                current_window.set_use_custom_server(runtime_ref.use_custom_server());
            }
            runtime_ref.reload_active_catalogs();
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_use_custom_server_changed(move |enabled| {
            runtime_ref.set_use_custom_server(enabled);
            if let Some(current_window) = weak.upgrade() {
                current_window.set_use_sulek(runtime_ref.use_sulek());
            }
            runtime_ref.reload_active_catalogs();
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_language_changed(move |index| {
            let code = i18n::code_for(index);
            i18n::apply(code);
            runtime_ref.set_language(code);
            if let Some(current_window) = weak.upgrade() {
                let kind = client_from_index(current_window.get_client_index());
                let prev_hotel = current_window.get_hotel_index();
                status::update_hotel_options(&current_window, &runtime_ref, kind);
                let options = current_window.get_hotel_options();
                let count = slint::Model::row_count(&options) as i32;
                if prev_hotel >= 0 && prev_hotel < count {
                    current_window.set_hotel_index(prev_hotel);
                    let show_custom = slint::Model::row_data(&options, prev_hotel as usize)
                        .is_some_and(|label| is_custom_target_label(label.as_str()));
                    current_window.set_custom_hotel_visible(show_custom);
                }
                status::sync(&current_window, &runtime_ref);
                injector::refresh_validation(&current_window, &runtime_ref);
                rules::sync(&current_window, &runtime_ref);
                extensions::sync_installed(&current_window, &runtime_ref);
                extensions::sync_store(&current_window, &runtime_ref);
                if current_window.get_ca_installed() {
                    current_window.set_ca_message(SharedString::from(i18n::ca_installed(code)));
                }
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_theme_mode_changed(move |mode| {
            let dark = match mode {
                1 => false,
                2 => true,
                _ => crate::platform::prefers_dark(),
            };
            runtime_ref.set_theme_mode(mode);
            runtime_ref.apply_effective_theme(dark);
            if let Some(current_window) = weak.upgrade() {
                current_window.global::<Palette>().set_dark(dark);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_keep_on_top_changed(move |enabled| {
            runtime_ref.set_always_on_top(enabled);
            if let Some(current_window) = weak.upgrade() {
                app_window::apply_always_on_top(&current_window, enabled);
            }
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_always_admin_changed(move |enabled| {
            runtime_ref.set_always_admin(enabled);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_update_check_changed(move |wanted| {
            runtime_ref.set_update_check(wanted);
            if let Some(current_window) = weak.upgrade() {
                current_window.set_update_version(SharedString::from(runtime_ref.updates.newer().unwrap_or_default()));
            }
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_open_update(move || {
            if let Some(page) = runtime_ref.updates.page() {
                super::extensions::open_url(&page);
            }
        });
    }
}
