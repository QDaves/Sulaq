use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use sulaq_core::ScheduleItem;
use sulaq_packet::Direction;

use crate::i18n;
use crate::runtime::AppRuntime;
use crate::views::{clear_notice, show_error, show_toast};
use crate::{MainWindow, ScheduleRowData};

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_add_schedule(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let expression = current_window.get_sched_expr().trim().to_owned();
            if expression.is_empty() {
                return;
            }
            let direction = if current_window.get_sched_dir() == 1 {
                Direction::ToClient
            } else {
                Direction::ToServer
            };
            let (interval_ms, offset_ms) =
                parse_interval_spec(current_window.get_sched_interval().as_str());
            let raw_label = current_window.get_sched_label().trim().to_owned();
            let lang = runtime_ref.current_language();
            let label = if raw_label.is_empty() {
                i18n::schedule_fallback(&lang).to_owned()
            } else {
                raw_label
            };
            let _guard = runtime_ref.tokio_handle().enter();
            if let Err(error) = runtime_ref.scheduler.add(
                ScheduleItem {
                    id: 0,
                    label,
                    direction,
                    expression,
                    interval_ms,
                    offset_ms,
                    enabled: true,
                    max_runs: None,
                    sent_count: 0,
                    slot: super::active_slot(&current_window),
                },
                Arc::clone(&runtime_ref.core),
            ) {
                crate::logfile::write("scheduler", &format!("add failed: {error}"));
                show_error(&current_window, 1, &error.to_string());
                return;
            }
            clear_notice(&current_window, 1);
            runtime_ref.changes.bump_schedules();
            current_window.set_sched_label(SharedString::default());
            current_window.set_sched_expr(SharedString::default());
            show_toast(&current_window, i18n::repeat_started(&lang));
            sync(&current_window, &runtime_ref);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_toggle_schedule(move |schedule_id, enabled| {
            let _guard = runtime_ref.tokio_handle().enter();
            if let Err(error) = runtime_ref.scheduler.set_enabled(
                schedule_id as u64,
                enabled,
                Arc::clone(&runtime_ref.core),
            ) {
                crate::logfile::write("scheduler", &format!("toggle {schedule_id} failed: {error}"));
            }
            runtime_ref.changes.bump_schedules();
            if let Some(current_window) = weak.upgrade() {
                sync(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_remove_schedule(move |schedule_id| {
            if let Err(error) = runtime_ref.scheduler.remove(schedule_id as u64) {
                crate::logfile::write("scheduler", &format!("remove {schedule_id} failed: {error}"));
            }
            runtime_ref.changes.bump_schedules();
            if let Some(current_window) = weak.upgrade() {
                sync(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_save_schedules(move || {
            let Some(path) = rfd::FileDialog::new()
                .add_filter("Schedules", &["sched"])
                .set_file_name("schedules.sched")
                .save_file()
            else {
                return;
            };
            let outcome = runtime_ref.scheduler.save_sched_file(&path);
            if let Some(current_window) = weak.upgrade() {
                let lang = runtime_ref.current_language();
                match outcome {
                    Ok(count) => {
                        clear_notice(&current_window, 1);
                        show_toast(&current_window, &i18n::schedules_saved(&lang, count));
                    }
                    Err(error) => show_error(&current_window, 1, &i18n::schedules_save_failed(&lang, &error.to_string()),
                    ),
                }
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_load_schedules(move || {
            let Some(path) = rfd::FileDialog::new()
                .add_filter("Schedules", &["sched"])
                .pick_file()
            else {
                return;
            };
            let _guard = runtime_ref.tokio_handle().enter();
            let outcome = runtime_ref.scheduler.load_sched_file(
                &path,
                Arc::clone(&runtime_ref.core),
                true,
            );
            runtime_ref.changes.bump_schedules();
            if let Some(current_window) = weak.upgrade() {
                let lang = runtime_ref.current_language();
                match outcome {
                    Ok(count) => {
                        clear_notice(&current_window, 1);
                        show_toast(&current_window, &i18n::schedules_loaded(&lang, count));
                    }
                    Err(error) => show_error(&current_window, 1, &i18n::schedules_load_failed(&lang, &error.to_string()),
                    ),
                }
                sync(&current_window, &runtime_ref);
            }
        });
    }
}

pub fn sync(window: &MainWindow, runtime: &AppRuntime) {
    let list = runtime.scheduler.list();
    let multi = super::multi_session(window);
    let live = if multi { runtime.core.session_slots() } else { Vec::new() };
    let lang = runtime.current_language();
    let target = |slot: usize| {
        if !multi {
            return String::new();
        }
        live.iter()
            .find(|entry| entry.slot == slot)
            .and_then(|entry| entry.account.clone())
            .unwrap_or_else(|| i18n::session_label(&lang, slot + 1))
    };
    window.set_schedules_active(list.iter().filter(|item| item.enabled).count() as i32);
    let rows: Vec<ScheduleRowData> = list
        .into_iter()
        .map(|item| ScheduleRowData {
            id: item.id as i32,
            enabled: item.enabled,
            label: SharedString::from(item.label),
            incoming: item.direction == Direction::ToClient,
            interval_ms: item.interval_ms as i32,
            target: SharedString::from(target(item.slot)),
            expression: SharedString::from(crate::packet_model::one_line(item.expression)),
            sent_count: item.sent_count as i32,
        })
        .collect();
    let current = window.get_schedules();
    if let Some(model) = current.as_any().downcast_ref::<VecModel<ScheduleRowData>>()
        && model.row_count() == rows.len()
        && (0..rows.len()).all(|index| model.row_data(index).is_some_and(|old| old.id == rows[index].id))
    {
        for (index, row) in rows.into_iter().enumerate() {
            if model.row_data(index).as_ref() != Some(&row) {
                model.set_row_data(index, row);
            }
        }
    } else {
        window.set_schedules(ModelRc::new(VecModel::from(rows)));
    }
}

fn parse_interval_spec(raw: &str) -> (u64, u64) {
    let trimmed = raw.trim();
    if let Some((delay_part, offset_part)) = trimmed.split_once('+') {
        let delay = delay_part.trim().parse::<u64>().unwrap_or(1000).max(1);
        let offset = offset_part.trim().parse::<u64>().unwrap_or(0);
        (delay, offset)
    } else {
        let delay = trimmed.parse::<u64>().unwrap_or(1000).max(1);
        (delay, 0)
    }
}
