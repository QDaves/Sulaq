use std::sync::Arc;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use sulaq_core::split_packet_expressions;
use sulaq_packet::{Direction, expr};

use crate::i18n;
use crate::runtime::AppRuntime;
use crate::settings::SavedHistoryItem;
use crate::views::{clear_notice, show_error};
use crate::{ExpressionCheck, HistoryItem, MainWindow};

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    apply_history(window, &runtime.inject_history());

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_validate_inject(move || {
            if let Some(current_window) = weak.upgrade() {
                refresh_validation(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_send_inject(move || {
            if let Some(current_window) = weak.upgrade() {
                let raw_dir = current_window.get_inject_dir();
                dispatch_send(&current_window, &runtime_ref, raw_dir);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_send_inject_to(move |raw_dir| {
            if let Some(current_window) = weak.upgrade() {
                current_window.set_inject_dir(raw_dir);
                dispatch_send(&current_window, &runtime_ref, raw_dir);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_pick_history(move |index| {
            let Ok(item_index) = usize::try_from(index) else {
                return;
            };
            let items = runtime_ref.inject_history();
            if let Some(current_window) = weak.upgrade()
                && let Some(picked) = items.get(item_index)
            {
                current_window.set_inject_dir(if picked.direction == Direction::ToClient {
                    1
                } else {
                    0
                });
                current_window.set_inject_expr(SharedString::from(picked.expression.as_str()));
                current_window.set_inject_feedback(SharedString::default());
                refresh_validation(&current_window, &runtime_ref);
            }
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_check_expression(move |raw| match check_expressions(raw.as_str(), &runtime_ref) {
            Some(checked) => ExpressionCheck {
                valid: checked.valid,
                message: SharedString::from(checked.message),
                direction: checked.auto_dir,
            },
            None => ExpressionCheck {
                valid: false,
                message: SharedString::default(),
                direction: -1,
            },
        });
    }
}

fn apply_history(window: &MainWindow, items: &[SavedHistoryItem]) {
    let rows: Vec<HistoryItem> = items
        .iter()
        .map(|entry| HistoryItem {
            incoming: entry.direction == Direction::ToClient,
            expression: SharedString::from(crate::packet_model::one_line(entry.expression.clone())),
        })
        .collect();
    window.set_inject_history(ModelRc::new(VecModel::from(rows)));
}

fn send_target(window: &MainWindow, runtime: &AppRuntime) -> Option<String> {
    if !super::multi_session(window) {
        return None;
    }
    let slot = super::active_slot(window);
    let lang = runtime.current_language();
    let label = match runtime.core.session_slots().into_iter().find(|entry| entry.slot == slot) {
        Some(entry) => entry.account.unwrap_or_else(|| i18n::session_label(&lang, slot + 1)),
        None => i18n::session_offline(&lang, slot + 1),
    };
    Some(label)
}

struct SingleValidation {
    auto_dir: i32,
    valid: bool,
    message: String,
    byte_len: usize,
}

fn validate_single(trimmed: &str, runtime: &AppRuntime) -> SingleValidation {
    let packet = match expr::parse_expr(trimmed) {
        Ok(packet) => packet,
        Err(error) => {
            return SingleValidation {
                auto_dir: -1,
                valid: false,
                message: error.to_string(),
                byte_len: 0,
            };
        }
    };

    let byte_len = packet.len();
    let catalog = runtime.catalog.current();
    let catalog_loaded = !catalog.entries().is_empty();
    let lang = runtime.current_language();

    if let Some(identifier) = packet.identifier() {
        if let Some(explicit_dir) = packet.identifier_direction() {
            let auto_dir = if explicit_dir == Direction::ToClient {
                1
            } else {
                0
            };
            if let Some(entry) = catalog.by_label(explicit_dir, identifier) {
                let header_id = entry.id;
                let label = entry.name.as_deref().unwrap_or(identifier);
                return SingleValidation {
                    auto_dir,
                    valid: true,
                    message: i18n::header_bytes(&lang, &format!("{label} ({header_id})"), byte_len),
                    byte_len,
                };
            }
            if let Ok(numeric_id) = identifier.parse::<u16>() {
                let display_name = catalog
                    .by_id(explicit_dir, numeric_id)
                    .and_then(|entry| entry.name.as_deref())
                    .map(|name| format!("{name} ({numeric_id})"))
                    .unwrap_or_else(|| format!("Header {numeric_id}"));
                return SingleValidation {
                    auto_dir,
                    valid: true,
                    message: i18n::header_bytes(&lang, &display_name, byte_len),
                    byte_len,
                };
            }
            if !catalog_loaded {
                return SingleValidation {
                    auto_dir,
                    valid: true,
                    message: i18n::header_bytes(&lang, identifier, byte_len),
                    byte_len,
                };
            }
            return SingleValidation {
                auto_dir,
                valid: false,
                message: i18n::unknown_header(&lang, identifier),
                byte_len,
            };
        }

        let server_entry = catalog.by_label(Direction::ToServer, identifier);
        let client_entry = catalog.by_label(Direction::ToClient, identifier);
        return match (server_entry, client_entry) {
            (Some(entry), None) => {
                let label = entry.name.as_deref().unwrap_or(identifier);
                SingleValidation {
                    auto_dir: 0,
                    valid: true,
                    message: i18n::header_bytes(&lang, &format!("{label} ({})", entry.id), byte_len),
                    byte_len,
                }
            }
            (None, Some(entry)) => {
                let label = entry.name.as_deref().unwrap_or(identifier);
                SingleValidation {
                    auto_dir: 1,
                    valid: true,
                    message: i18n::header_bytes(&lang, &format!("{label} ({})", entry.id), byte_len),
                    byte_len,
                }
            }
            (Some(_), Some(_)) => SingleValidation {
                auto_dir: -1,
                valid: true,
                message: i18n::known_both_directions(&lang, identifier, byte_len),
                byte_len,
            },
            (None, None) if catalog_loaded => SingleValidation {
                auto_dir: -1,
                valid: false,
                message: i18n::unknown_header(&lang, identifier),
                byte_len,
            },
            (None, None) => SingleValidation {
                auto_dir: -1,
                valid: true,
                message: i18n::header_bytes(&lang, identifier, byte_len),
                byte_len,
            },
        };
    }

    if packet.is_corrupted() {
        return SingleValidation {
            auto_dir: -1,
            valid: false,
            message: sulaq_packet::PacketError::InvalidExpression.to_string(),
            byte_len,
        };
    }

    let Ok(header_id) = packet.header_id() else {
        return SingleValidation {
            auto_dir: -1,
            valid: false,
            message: sulaq_packet::PacketError::InvalidExpression.to_string(),
            byte_len,
        };
    };

    let server_entry = catalog.by_id(Direction::ToServer, header_id);
    let client_entry = catalog.by_id(Direction::ToClient, header_id);
    match (server_entry, client_entry) {
        (Some(entry), None) => {
            let label = entry
                .name
                .as_deref()
                .map(|name| format!("{name} ({header_id})"))
                .unwrap_or_else(|| format!("Header {header_id}"));
            SingleValidation {
                auto_dir: 0,
                valid: true,
                message: i18n::header_bytes(&lang, &label, byte_len),
                byte_len,
            }
        }
        (None, Some(entry)) => {
            let label = entry
                .name
                .as_deref()
                .map(|name| format!("{name} ({header_id})"))
                .unwrap_or_else(|| format!("Header {header_id}"));
            SingleValidation {
                auto_dir: 1,
                valid: true,
                message: i18n::header_bytes(&lang, &label, byte_len),
                byte_len,
            }
        }
        (Some(_), Some(_)) => SingleValidation {
            auto_dir: -1,
            valid: true,
            message: i18n::known_both_directions(&lang, &format!("Header {header_id}"), byte_len),
            byte_len,
        },
        (None, None) => SingleValidation {
            auto_dir: -1,
            valid: true,
            message: i18n::header_bytes(&lang, &format!("Header {header_id}"), byte_len),
            byte_len,
        },
    }
}

pub struct Checked {
    pub auto_dir: i32,
    pub valid: bool,
    pub message: String,
}

pub fn check_expressions(raw: &str, runtime: &AppRuntime) -> Option<Checked> {
    let expressions = split_packet_expressions(raw);
    if expressions.is_empty() {
        return None;
    }
    if expressions.len() == 1 {
        let single = validate_single(&expressions[0], runtime);
        return Some(Checked {
            auto_dir: single.auto_dir,
            valid: single.valid,
            message: single.message,
        });
    }

    let mut total_bytes = 0usize;
    let mut shared_dir: Option<i32> = None;
    for (index, item) in expressions.iter().enumerate() {
        let result = validate_single(item, runtime);
        if !result.valid {
            return Some(Checked {
                auto_dir: -1,
                valid: false,
                message: format!("#{}: {}", index + 1, result.message),
            });
        }
        total_bytes += result.byte_len;
        shared_dir = match (shared_dir, result.auto_dir) {
            (None, dir) => Some(dir),
            (Some(prev), dir) if prev == dir => Some(prev),
            _ => Some(-1),
        };
    }

    let lang = runtime.current_language();
    Some(Checked {
        auto_dir: shared_dir.unwrap_or(-1),
        valid: true,
        message: i18n::packets_batch_summary(&lang, expressions.len(), total_bytes),
    })
}

pub fn refresh_validation(window: &MainWindow, runtime: &AppRuntime) {
    let raw = window.get_inject_expr().to_string();
    match check_expressions(&raw, runtime) {
        Some(checked) => {
            let message = match send_target(window, runtime) {
                Some(target) if checked.valid => format!("{} · {target}", checked.message),
                _ => checked.message,
            };
            window.set_inject_auto_dir(checked.auto_dir);
            window.set_inject_valid(checked.valid);
            window.set_inject_validation(SharedString::from(message));
        }
        None => {
            window.set_inject_auto_dir(-1);
            window.set_inject_validation(SharedString::default());
            window.set_inject_valid(true);
        }
    }
}

fn dispatch_send(window: &MainWindow, runtime: &AppRuntime, raw_dir: i32) {
    let full_text = window.get_inject_expr().trim().to_owned();
    let expressions = split_packet_expressions(&full_text);
    if expressions.is_empty() {
        return;
    }
    let direction = if raw_dir == 1 {
        Direction::ToClient
    } else {
        Direction::ToServer
    };
    let lang = runtime.current_language();
    let slot = super::active_slot(window);
    let target = runtime.core.session_in_slot(slot);
    if target.is_none() && !runtime.core.active_sessions().is_empty() {
        window.set_inject_feedback(SharedString::default());
        show_error(window, 0, &i18n::session_offline(&lang, slot + 1));
        return;
    }

    for expression in &expressions {
        let effective_direction = if expressions.len() > 1 {
            explicit_expression_direction(expression).unwrap_or(direction)
        } else {
            direction
        };
        match runtime
            .core
            .inject_expression(target, effective_direction, expression)
        {
            Ok(()) => {}
            Err(sulaq_core::CoreError::UnsafePacket(header_id)) => {
                window.set_inject_feedback(SharedString::default());
                show_error(window, 0, &i18n::unsafe_packet(&lang, header_id));
                return;
            }
            Err(error) => {
                window.set_inject_feedback(SharedString::default());
                show_error(window, 0, &i18n::send_failed(&lang, &error.to_string()));
                return;
            }
        }
    }

    let updated = runtime.record_inject_history(direction, full_text);
    apply_history(window, &updated);
    clear_notice(window, 0);
    window.set_inject_feedback(SharedString::from(if expressions.len() > 1 {
        i18n::sent_batch(&lang, expressions.len())
    } else {
        i18n::sent(&lang).to_owned()
    }));
}

fn explicit_expression_direction(expression: &str) -> Option<Direction> {
    let trimmed = expression.trim_start();
    if trimmed.starts_with("{in:") {
        Some(Direction::ToClient)
    } else if trimmed.starts_with("{out:") {
        Some(Direction::ToServer)
    } else {
        None
    }
}
