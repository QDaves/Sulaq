use std::path::{Path, PathBuf};
use std::sync::Arc;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use sulaq_extensions::{Catalogue, Installation, Installed, Listing, NATIVE_EXTENSION};

use crate::i18n;
use crate::runtime::{AppRuntime, RuntimePrompt};
use crate::views::{client_from_index, copy_clipboard};
use crate::{InstalledExtData, LogLineData, MainWindow, StoreExtData};

pub fn target_slot(window: &MainWindow, runtime: &AppRuntime) -> (usize, Option<u16>) {
    let wanted = super::active_slot(window);
    match runtime.extensions.port(wanted) {
        Some(port) => (wanted, Some(port)),
        None => (0, runtime.extensions.port(0)),
    }
}

pub fn badge(window: &MainWindow, runtime: &AppRuntime) -> i32 {
    let (slot, _) = target_slot(window, runtime);
    let count = runtime.extensions.extensions().iter().filter(|(owner, _, _)| *owner == slot).count();
    i32::try_from(count).unwrap_or(i32::MAX)
}

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    let load_store = {
        let runtime_ref = Arc::clone(runtime);
        let weak = window.as_weak();
        move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            current_window.set_store_loading(true);
            current_window.set_store_error(SharedString::default());
            let runtime_bg = Arc::clone(&runtime_ref);
            let weak_cb = weak.clone();
            runtime_ref.tokio_handle().spawn(async move {
                let outcome = runtime_bg.store.catalogue().await;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(target_window) = weak_cb.upgrade() {
                        target_window.set_store_loading(false);
                        match outcome {
                            Ok(catalogue) => {
                                if let Ok(mut guard) = runtime_bg.cached_catalogue.lock() {
                                    *guard = Some(catalogue);
                                }
                                sync_installed(&target_window, &runtime_bg);
                                sync_store(&target_window, &runtime_bg);
                            }
                            Err(error) => {
                                target_window.set_store_error(SharedString::from(error.to_string()));
                            }
                        }
                    }
                });
            });
        }
    };

    {
        let load = load_store.clone();
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_open_store(move || {
            let needs_fetch = runtime_ref
                .cached_catalogue
                .lock()
                .map(|guard| guard.as_ref().is_none_or(|catalogue| catalogue.stale))
                .unwrap_or(true);
            if let Some(current_window) = weak.upgrade() {
                sync_store(&current_window, &runtime_ref);
            }
            if needs_fetch {
                load();
            }
        });
    }

    {
        let load = load_store.clone();
        let runtime_ref = Arc::clone(runtime);
        window.on_refresh_store(move || {
            runtime_ref.icons.clear_failed();
            load();
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_store_filter_changed(move || {
            if let Some(current_window) = weak.upgrade() {
                sync_store(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_start_ext(move |filename| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            current_window.set_ext_action_error(SharedString::default());
            let Some(port) = target_slot(&current_window, &runtime_ref).1 else {
                return;
            };
            if let Some(missing) = runtime_ref.launcher.missing_runtime(filename.as_str()) {
                let prompt = RuntimePrompt::for_missing(missing, &runtime_ref.current_language());
                runtime_ref.request_runtime_prompt(prompt);
                return;
            }
            let _guard = runtime_ref.tokio_handle().enter();
            if let Err(error) = runtime_ref.launcher.start(filename.as_str(), port) {
                current_window.set_ext_action_error(SharedString::from(error.to_string()));
            }
            runtime_ref.changes.bump_extensions();
            sync_installed(&current_window, &runtime_ref);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_stop_ext(move |filename| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            if let Some(port) = target_slot(&current_window, &runtime_ref).1 {
                runtime_ref.launcher.stop(filename.as_str(), port);
            }
            runtime_ref.changes.bump_extensions();
            sync_installed(&current_window, &runtime_ref);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_restart_ext(move |filename| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            if !current_window.get_ext_busy_key().is_empty() {
                return;
            }
            let Some(port) = target_slot(&current_window, &runtime_ref).1 else {
                return;
            };
            if let Some(missing) = runtime_ref.launcher.missing_runtime(filename.as_str()) {
                let prompt = RuntimePrompt::for_missing(missing, &runtime_ref.current_language());
                runtime_ref.request_runtime_prompt(prompt);
                return;
            }
            current_window.set_ext_busy_key(filename.clone());
            current_window.set_ext_action_error(SharedString::default());
            let runtime_bg = Arc::clone(&runtime_ref);
            let weak_cb = weak.clone();
            let name = filename.to_string();
            runtime_ref.tokio_handle().spawn(async move {
                let outcome = runtime_bg.launcher.restart(&name, port).await;
                runtime_bg.changes.bump_extensions();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(target_window) = weak_cb.upgrade() {
                        target_window.set_ext_busy_key(SharedString::default());
                        if let Err(error) = outcome {
                            target_window.set_ext_action_error(SharedString::from(error.to_string()));
                        }
                        sync_installed(&target_window, &runtime_bg);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_uninstall_ext(move |filename| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            current_window.set_ext_action_error(SharedString::default());
            if let Err(error) = runtime_ref.launcher.uninstall(filename.as_str()) {
                current_window.set_ext_action_error(SharedString::from(error.to_string()));
            }
            runtime_ref.changes.bump_extensions();
            sync_installed(&current_window, &runtime_ref);
            sync_store(&current_window, &runtime_ref);
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_click_ext(move |extension_id| {
            if extension_id >= 0 {
                runtime_ref.extensions.click(extension_id as u64);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_install_store_ext(move |title| {
            run_store_action(&weak, &runtime_ref, title, false);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_update_store_ext(move |title| {
            run_store_action(&weak, &runtime_ref, title, true);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_filter_logs(move |source| {
            if let Some(current_window) = weak.upgrade() {
                current_window.set_log_filter(source);
                sync_logs(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        window.on_copy_ext_logs(move || {
            if let Some(current_window) = weak.upgrade() {
                let text = current_window.get_ext_log_text();
                if !text.is_empty() {
                    copy_clipboard(text.as_str());
                }
            }
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_open_ext_folder(move || {
            let folder = runtime_ref.launcher.root();
            let _ = std::fs::create_dir_all(folder);
            open_folder(folder);
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_open_ext_dir(move |filename| {
            let installed = runtime_ref.launcher.installed().unwrap_or_default();
            let root = runtime_ref.launcher.root();
            let _ = std::fs::create_dir_all(root);
            match resolve_open_target(&installed, root, filename.as_str()) {
                OpenTarget::Folder(path) => open_folder(&path),
                OpenTarget::SelectFile(path) => reveal_file(&path),
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_install_ext_file(move || {
            let Some(source) = rfd::FileDialog::new()
                .add_filter("Extension", &["jar", "py", "py3", "js", NATIVE_EXTENSION])
                .pick_file()
            else {
                return;
            };
            let port = weak.upgrade().and_then(|current_window| target_slot(&current_window, &runtime_ref).1);
            let outcome = runtime_ref.launcher.install_file(&source).and_then(|filename| {
                let Some(port) = port else {
                    return Ok(());
                };
                if let Some(missing) = runtime_ref.launcher.missing_runtime(&filename) {
                    let prompt = RuntimePrompt::for_missing(missing, &runtime_ref.current_language());
                    runtime_ref.request_runtime_prompt(prompt);
                    return Ok(());
                }
                let _guard = runtime_ref.tokio_handle().enter();
                runtime_ref.launcher.start(&filename, port).map_err(std::io::Error::other)
            });
            runtime_ref.changes.bump_extensions();
            if let Some(current_window) = weak.upgrade() {
                match outcome {
                    Ok(()) => current_window.set_ext_action_error(SharedString::default()),
                    Err(error) => {
                        current_window.set_ext_action_error(SharedString::from(error.to_string()));
                    }
                }
                sync_installed(&current_window, &runtime_ref);
            }
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_open_url(move |url| {
            let target = url.to_string();
            if let Some(version) = crate::runtime::parse_liberica_version(&target) {
                runtime_ref.tokio_handle().spawn(async move {
                    let direct = crate::runtime::resolve_liberica_download(version)
                        .await
                        .unwrap_or(target);
                    open_url(&direct);
                });
            } else {
                open_url(&target);
            }
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_leave_ext(move |id| {
            if let Ok(id) = u64::try_from(id) {
                runtime_ref.extensions.leave(id);
            }
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OpenTarget {
    Folder(PathBuf),
    SelectFile(PathBuf),
}

fn resolve_open_target(installed: &[Installed], root: &Path, filename: &str) -> OpenTarget {
    if let Some(found) = installed.iter().find(|item| item.filename() == filename) {
        return match found {
            Installed::Folder { path, .. } => OpenTarget::Folder(path.clone()),
            Installed::File { path, .. } => OpenTarget::SelectFile(path.clone()),
        };
    }
    OpenTarget::Folder(root.to_path_buf())
}

fn hand_off(command: &mut std::process::Command) {
    if let Ok(mut child) = command.spawn() {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

fn open_folder(path: &Path) {
    #[cfg(windows)]
    hand_off(std::process::Command::new("explorer").arg(path));
    #[cfg(target_os = "macos")]
    hand_off(std::process::Command::new("open").arg(path));
    #[cfg(all(unix, not(target_os = "macos")))]
    hand_off(std::process::Command::new("xdg-open").arg(path));
}

fn reveal_file(path: &Path) {
    #[cfg(windows)]
    {
        let mut arg = std::ffi::OsString::from("/select,");
        arg.push(path.as_os_str());
        hand_off(std::process::Command::new("explorer").arg(arg));
    }
    #[cfg(target_os = "macos")]
    hand_off(std::process::Command::new("open").arg("-R").arg(path));
    #[cfg(all(unix, not(target_os = "macos")))]
    hand_off(std::process::Command::new("xdg-open").arg(path.parent().unwrap_or(path)));
}

fn run_store_action(
    weak: &slint::Weak<MainWindow>,
    runtime: &Arc<AppRuntime>,
    title: SharedString,
    is_update: bool,
) {
    let Some(current_window) = weak.upgrade() else {
        return;
    };
    if !current_window.get_ext_busy_key().is_empty() {
        return;
    }
    current_window.set_ext_busy_key(title.clone());
    current_window.set_ext_action_error(SharedString::default());
    let runtime_bg = Arc::clone(runtime);
    let weak_cb = weak.clone();
    let name = title.to_string();
    runtime.tokio_handle().spawn(async move {
        let outcome = match runtime_bg.find_listing(&name).await {
            Ok(listing) if is_update => runtime_bg
                .store
                .update(&listing)
                .await
                .map_err(|error| error.to_string()),
            Ok(listing) => runtime_bg
                .store
                .install(&listing)
                .await
                .map_err(|error| error.to_string()),
            Err(error) => Err(error),
        };
        runtime_bg.changes.bump_extensions();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(target_window) = weak_cb.upgrade() {
                target_window.set_ext_busy_key(SharedString::default());
                if let Err(error) = outcome {
                    target_window.set_ext_action_error(SharedString::from(error));
                }
                sync_installed(&target_window, &runtime_bg);
                sync_store(&target_window, &runtime_bg);
            }
        });
    });
}

fn match_listing<'a>(
    catalogue: Option<&'a Catalogue>,
    primary: &str,
    secondary: Option<&str>,
) -> Option<&'a Listing> {
    let listings = &catalogue?.listings;
    let try_find = |needle: &str| -> Option<&'a Listing> {
        if needle.is_empty() {
            return None;
        }
        listings
            .iter()
            .find(|item| item.title == needle)
            .or_else(|| {
                listings
                    .iter()
                    .find(|item| item.title.eq_ignore_ascii_case(needle))
            })
    };
    try_find(primary).or_else(|| secondary.and_then(try_find))
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn local_ext_icon_path(item: &Installed) -> Option<PathBuf> {
    let Installed::Folder { path, .. } = item else {
        return None;
    };
    let direct = path.join("icon.png");
    if direct.is_file() {
        return Some(direct);
    }
    let nested = path.join("extension").join("icon.png");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

fn listing_icon_url(runtime: &AppRuntime, listing: &Listing) -> String {
    runtime
        .store
        .asset_url(&["store", "extensions", &listing.title, "icon.png"])
}

pub fn sync_installed(window: &MainWindow, runtime: &AppRuntime) {
    let (slot, port) = target_slot(window, runtime);
    let installed_items = runtime.launcher.installed().unwrap_or_default();
    let connected: Vec<(u64, sulaq_extensions::ExtensionInfo)> = runtime
        .extensions
        .extensions()
        .into_iter()
        .filter(|(owner, _, _)| *owner == slot)
        .map(|(_, id, info)| (id, info))
        .collect();
    let connected_count = connected.len();
    let lang = runtime.current_language();
    let catalogue_guard = runtime.cached_catalogue.lock().ok();
    let catalogue_ref = catalogue_guard.as_deref().and_then(|slot| slot.as_ref());
    let mut info_cache = runtime.ext_info_cache.lock().ok();
    let mut rows = Vec::with_capacity(installed_items.len() + connected.len());
    let mut matched_ids = Vec::new();
    let mut pending_icons = Vec::new();

    for item in installed_items {
        let filename = item.filename().to_owned();
        let is_folder = matches!(item, Installed::Folder { .. });
        let running = port.is_some_and(|port| runtime.launcher.is_running(&filename, port));
        let live = connected
            .iter()
            .find(|(_, info)| info.file.as_deref() == Some(filename.as_str()));
        if let Some((extension_id, info)) = live {
            matched_ids.push(*extension_id);
            if let Some(cache) = info_cache.as_mut() {
                cache.insert(filename.clone(), info.clone());
            }
        }
        let known_info = live
            .map(|(_, info)| info)
            .or_else(|| info_cache.as_deref().and_then(|cache| cache.get(&filename)));
        let (title_fallback, version_fallback) = match filename.rsplit_once('_') {
            Some((title_part, ver_part)) if is_folder => (title_part.to_owned(), ver_part.to_owned()),
            _ => (filename.clone(), String::new()),
        };
        let display_title = known_info
            .map(|info| info.title.clone())
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| title_fallback.clone());
        let listing = match_listing(catalogue_ref, &display_title, Some(&title_fallback));
        let source_url = listing.map(|entry| entry.source.clone()).unwrap_or_default();
        let readme_url = listing
            .and_then(|entry| entry.readme.clone())
            .unwrap_or_default();
        let icon = if let Some(local_path) = local_ext_icon_path(&item)
            && let Some(loaded) = runtime.icons.local_image(&local_path)
        {
            loaded
        } else if let Some(entry) = listing {
            let url = listing_icon_url(runtime, entry);
            match runtime.icons.cached_for_url(&url) {
                Some(loaded) => loaded,
                None => {
                    pending_icons.push(url);
                    slint::Image::default()
                }
            }
        } else {
            slint::Image::default()
        };
        let (status_label, status_tone) = if live.is_some() {
            (i18n::ext_connected(&lang), "in")
        } else if running {
            (i18n::ext_starting(&lang), "accent")
        } else {
            (i18n::ext_stopped(&lang), "neutral")
        };
        let description = listing
            .map(|entry| entry.description.as_str())
            .filter(|text| !text.is_empty())
            .or_else(|| known_info.map(|info| info.description.as_str()).filter(|text| !text.is_empty()))
            .unwrap_or_default()
            .to_owned();
        let author_fallback = listing
            .map(|entry| {
                entry
                    .authors
                    .iter()
                    .map(|author| author.name.as_str())
                    .collect::<Vec<&str>>()
                    .join(", ")
            })
            .unwrap_or_default();
        rows.push(InstalledExtData {
            filename: SharedString::from(filename),
            title: SharedString::from(display_title),
            description: SharedString::from(description.clone()),
            summary: SharedString::from(one_line(&description)),
            author: SharedString::from(
                known_info
                    .map(|info| info.author.clone())
                    .filter(|text| !text.is_empty())
                    .unwrap_or(author_fallback),
            ),
            version: SharedString::from(
                known_info
                    .map(|info| info.version.clone())
                    .filter(|text| !text.is_empty())
                    .unwrap_or(version_fallback),
            ),
            status_label: SharedString::from(status_label),
            status_tone: SharedString::from(status_tone),
            running,
            connected_id: live.map(|(extension_id, _)| *extension_id as i32).unwrap_or(-1),
            on_click_used: live.is_some_and(|(_, info)| info.on_click_used),
            external: false,
            can_leave: live.is_some_and(|(_, info)| info.can_leave),
            can_delete: live.is_none_or(|(_, info)| info.can_delete),
            icon,
            source_url: SharedString::from(source_url),
            readme_url: SharedString::from(readme_url),
        });
    }

    for (extension_id, info) in connected {
        if matched_ids.contains(&extension_id) {
            continue;
        }
        let listing = match_listing(catalogue_ref, &info.title, None);
        let source_url = listing.map(|entry| entry.source.clone()).unwrap_or_default();
        let readme_url = listing
            .and_then(|entry| entry.readme.clone())
            .unwrap_or_default();
        let icon = if let Some(entry) = listing {
            let url = listing_icon_url(runtime, entry);
            match runtime.icons.cached_for_url(&url) {
                Some(loaded) => loaded,
                None => {
                    pending_icons.push(url);
                    slint::Image::default()
                }
            }
        } else {
            slint::Image::default()
        };
        let filename = info.file.clone().unwrap_or_else(|| info.title.clone());
        rows.push(InstalledExtData {
            filename: SharedString::from(filename),
            title: SharedString::from(info.title),
            summary: SharedString::from(one_line(&info.description)),
            description: SharedString::from(info.description),
            author: SharedString::from(info.author),
            version: SharedString::from(info.version),
            status_label: SharedString::from(i18n::ext_external(&lang)),
            status_tone: SharedString::from("in"),
            running: true,
            connected_id: extension_id as i32,
            on_click_used: info.on_click_used,
            external: true,
            can_leave: info.can_leave,
            can_delete: false,
            icon,
            source_url: SharedString::from(source_url),
            readme_url: SharedString::from(readme_url),
        });
    }
    drop(info_cache);
    drop(catalogue_guard);

    if !pending_icons.is_empty() {
        let changes = Arc::clone(&runtime.changes);
        runtime.icons.queue_downloads(
            runtime.tokio_handle(),
            pending_icons,
            Arc::new(move || changes.bump_icons()),
        );
    }

    window.set_ext_badge(i32::try_from(connected_count).unwrap_or(i32::MAX));
    let filter = window.get_log_filter();
    let selected = if filter.is_empty() {
        None
    } else {
        rows.iter().position(|row| row.filename == filter)
    };
    window.set_installed_exts(ModelRc::new(VecModel::from(rows)));
    match selected {
        Some(index) => window.set_ext_selected(index as i32),
        None => {
            window.set_ext_selected(-1);
            if !filter.is_empty() {
                window.set_log_filter(SharedString::default());
                sync_logs(window, runtime);
            }
        }
    }
}

pub fn sync_store(window: &MainWindow, runtime: &AppRuntime) {
    let Ok(guard) = runtime.cached_catalogue.lock() else {
        return;
    };
    let Some(catalogue) = guard.as_ref() else {
        return;
    };
    let kind = client_from_index(window.get_client_index());
    let query = window.get_store_query().to_string().to_lowercase();
    let compat_only = window.get_store_compatible_only();

    let categories: Vec<String> = catalogue.config.categories.iter().map(|category| category.name.clone()).collect();
    let category_index = usize::try_from(window.get_store_category()).unwrap_or(0);
    let category = category_index.checked_sub(1).and_then(|slot| categories.get(slot)).cloned();
    let mut category_options = vec![SharedString::from(i18n::all_categories(&runtime.current_language()))];
    category_options.extend(categories.iter().map(|name| SharedString::from(name.as_str())));
    window.set_store_categories(ModelRc::new(VecModel::from(category_options)));

    let mut listings: Vec<&Listing> = catalogue
        .listings
        .iter()
        .filter(|listing| !compat_only || (listing.runs_here() && listing.supports(kind)))
        .filter(|listing| category.as_ref().is_none_or(|wanted| listing.categories.contains(wanted)))
        .filter(|listing| {
            query.is_empty() || {
                let authors: Vec<&str> = listing.authors.iter().map(|author| author.name.as_str()).collect();
                format!("{} {} {} {}", listing.title, listing.description, listing.framework.name, authors.join(" "))
                    .to_lowercase()
                    .contains(&query)
            }
        })
        .collect();
    match window.get_store_sort() {
        1 => listings.sort_by_key(|listing| std::cmp::Reverse(store_date(&listing.update_date))),
        2 => listings.sort_by_key(|listing| listing.title.to_lowercase()),
        _ => listings.sort_by_key(|listing| std::cmp::Reverse(listing.rating)),
    }

    let mut pending_icons = Vec::new();
    let rows: Vec<StoreExtData> = listings
        .into_iter()
        .map(|listing| {
            let install_state = match runtime.store.installation(listing) {
                Installation::Absent => "absent",
                Installation::Current => "current",
                Installation::Different => "different",
            };
            let authors: Vec<&str> = listing.authors.iter().map(|author| author.name.as_str()).collect();
            let icon_url = listing_icon_url(runtime, listing);
            let icon = match runtime.icons.cached_for_url(&icon_url) {
                Some(loaded) => loaded,
                None => {
                    pending_icons.push(icon_url);
                    slint::Image::default()
                }
            };
            StoreExtData {
                title: SharedString::from(listing.title.clone()),
                description: SharedString::from(listing.description.clone()),
                summary: SharedString::from(one_line(&listing.description)),
                framework: SharedString::from(if listing.framework.name.is_empty() {
                    listing.language.clone()
                } else {
                    listing.framework.name.clone()
                }),
                version: SharedString::from(listing.version.clone()),
                clients: SharedString::from(listing.compatibility.clients.join(", ")),
                install_state: SharedString::from(install_state),
                authors: SharedString::from(authors.join(", ")),
                rating: i32::try_from(listing.rating).unwrap_or(i32::MAX),
                categories: SharedString::from(listing.categories.join(", ")),
                updated: SharedString::from(listing.update_date.split(' ').next().unwrap_or_default()),
                outdated: listing.is_outdated,
                stable: listing.stable,
                language: SharedString::from(listing.language.clone()),
                systems: SharedString::from(listing.compatibility.systems.join(", ")),
                source_url: SharedString::from(listing.source.clone()),
                readme_url: SharedString::from(listing.readme.clone().unwrap_or_default()),
                icon,
            }
        })
        .collect();
    let is_stale = catalogue.stale;
    drop(guard);

    if !pending_icons.is_empty() {
        let changes = Arc::clone(&runtime.changes);
        runtime.icons.queue_downloads(
            runtime.tokio_handle(),
            pending_icons,
            Arc::new(move || changes.bump_icons()),
        );
    }

    window.set_store_stale(is_stale);
    window.set_store_exts(ModelRc::new(VecModel::from(rows)));
}

fn store_date(raw: &str) -> (u32, u32, u32, String) {
    let mut parts = raw.split(['-', ' ']);
    let day = parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
    let month = parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
    let year = parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
    (year, month, day, parts.next().unwrap_or_default().to_owned())
}

pub fn open_url(url: &str) {
    let trimmed = url.trim();
    if !is_safe_http_url(trimmed) {
        return;
    }
    #[cfg(windows)]
    hand_off(std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", trimmed]));
    #[cfg(target_os = "macos")]
    hand_off(std::process::Command::new("open").arg(trimmed));
    #[cfg(all(unix, not(target_os = "macos")))]
    hand_off(std::process::Command::new("xdg-open").arg(trimmed));
}

fn is_safe_http_url(url: &str) -> bool {
    if url.len() > 2048 || !(url.starts_with("https://") || url.starts_with("http://")) {
        return false;
    }
    !url.bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'"' | b'\'' | b'<' | b'>'))
}

pub fn sync_logs(window: &MainWindow, runtime: &AppRuntime) {
    let filter = window.get_log_filter();
    let rows: Vec<LogLineData> = if filter.is_empty() {
        Vec::new()
    } else {
        let target = target_slot(window, runtime).1;
        let Ok(guard) = runtime.console.lock() else {
            return;
        };
        guard
            .iter()
            .filter(|entry| entry.source == filter.as_str() && entry.port.is_none_or(|port| Some(port) == target))
            .map(|entry| {
                let (tone, body) = parse_log_prefix(&entry.text);
                LogLineData {
                    text: SharedString::from(body),
                    tone: SharedString::from(tone),
                }
            })
            .collect()
    };
    let mut joined = String::new();
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            joined.push('\n');
        }
        joined.push_str(row.text.as_str());
    }
    if window.get_ext_log_text().as_str() != joined {
        window.set_ext_log_text(SharedString::from(joined));
    }
    window.set_ext_logs(ModelRc::new(VecModel::from(rows)));
}

fn parse_log_prefix(text: &str) -> (&'static str, &str) {
    if let Some(rest) = text.strip_prefix('[')
        && let Some((tag, body)) = rest.split_once(']')
    {
        let tone = match tag.to_ascii_lowercase().as_str() {
            "red" => "red",
            "green" => "green",
            "yellow" | "orange" => "yellow",
            "purple" => "purple",
            _ => "neutral",
        };
        return (tone, body);
    }
    ("neutral", text)
}
