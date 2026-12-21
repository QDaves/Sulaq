use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use sulaq_core::{InterceptRule, RuleAction};
use sulaq_packet::{Direction, expr};

use crate::i18n;
use crate::runtime::AppRuntime;
use crate::views::show_toast;
use crate::{MainWindow, RuleHeaderSuggestion, RuleRowData};

const MAX_SUGGESTIONS: usize = 8;

pub fn bind(window: &MainWindow, runtime: &Arc<AppRuntime>) {
    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_add_rule(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let kind = current_window.get_rule_kind();
            let direction = match current_window.get_rule_dir() {
                1 => Some(Direction::ToClient),
                2 => Some(Direction::ToServer),
                _ => None,
            };
            let (header_id, packet_name, client_version) =
                resolve_rule_target(&runtime_ref, current_window.get_rule_header().as_str(), direction);
            let lang = runtime_ref.current_language();
            let action = match build_rule_action(
                kind,
                header_id,
                packet_name.as_deref(),
                current_window.get_rule_find().as_str(),
                current_window.get_rule_replace().as_str(),
                &runtime_ref,
                direction,
            ) {
                Ok(parsed) => parsed,
                Err(problem) => {
                    current_window.set_rule_error(SharedString::from(problem.message(&lang)));
                    return;
                }
            };
            current_window.set_rule_error(SharedString::default());
            let target_tag = packet_name
                .clone()
                .or_else(|| header_id.map(|val| format!("#{val}")))
                .unwrap_or_else(|| "*".to_owned());
            let label = i18n::rule_fallback(&lang, &target_tag);
            let editing_id = current_window.get_rule_editing_id();

            if editing_id > 0 {
                let keep_enabled = runtime_ref
                    .core
                    .rules()
                    .get(editing_id as u64)
                    .map(|existing| existing.enabled)
                    .unwrap_or(true);
                let _ = runtime_ref.core.rules().update(
                    editing_id as u64,
                    InterceptRule {
                        id: editing_id as u64,
                        label,
                        enabled: keep_enabled,
                        direction,
                        header_id,
                        packet_name,
                        client_version,
                        action,
                        hits: 0,
                    },
                );
                show_toast(&current_window, i18n::saved(&lang));
            } else {
                show_toast(&current_window, &i18n::rule_created(&lang, &label));
                runtime_ref.core.rules().add(InterceptRule {
                    id: 0,
                    label,
                    enabled: true,
                    direction,
                    header_id,
                    packet_name,
                    client_version,
                    action,
                    hits: 0,
                });
            }

            runtime_ref.persist();
            runtime_ref.changes.bump_rules();
            clear_draft(&current_window);
            sync(&current_window, &runtime_ref);
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_edit_rule(move |rule_id| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let Some(rule) = runtime_ref.core.rules().get(rule_id as u64) else {
                return;
            };
            let dir = match rule.direction {
                Some(Direction::ToClient) => 1,
                Some(Direction::ToServer) => 2,
                None => 0,
            };
            let header = rule
                .packet_name
                .or_else(|| rule.header_id.map(|val| val.to_string()))
                .unwrap_or_default();
            let (kind, find, replace) = match rule.action {
                RuleAction::Block => (0, String::new(), String::new()),
                RuleAction::ReplaceExpression { expression } => (1, String::new(), expression),
                RuleAction::ReplaceString { find, replace } => (2, find, replace),
                RuleAction::ReplaceSubstring { find, replace } => (3, find, replace),
                RuleAction::ReplaceInt { find, replace } => (4, find.to_string(), replace.to_string()),
                RuleAction::ReplaceBytes { .. } => (0, String::new(), String::new()),
            };
            current_window.set_rule_editing_id(rule_id);
            current_window.set_rule_dir(dir);
            current_window.set_rule_kind(kind);
            current_window.set_rule_header(SharedString::from(header));
            current_window.set_rule_find(SharedString::from(find));
            current_window.set_rule_replace(SharedString::from(replace));
            current_window.set_rule_error(SharedString::default());
            current_window.set_rule_header_suggestions(ModelRc::new(VecModel::<RuleHeaderSuggestion>::default()));
        });
    }

    {
        let weak = window.as_weak();
        window.on_cancel_rule_edit(move || {
            if let Some(current_window) = weak.upgrade() {
                clear_draft(&current_window);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_toggle_rule(move |rule_id, enabled| {
            let _ = runtime_ref.core.rules().set_enabled(rule_id as u64, enabled);
            runtime_ref.persist();
            runtime_ref.changes.bump_rules();
            if let Some(current_window) = weak.upgrade() {
                sync(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_remove_rule(move |rule_id| {
            let _ = runtime_ref.core.rules().remove(rule_id as u64);
            runtime_ref.persist();
            runtime_ref.changes.bump_rules();
            if let Some(current_window) = weak.upgrade() {
                if current_window.get_rule_editing_id() == rule_id {
                    clear_draft(&current_window);
                }
                sync(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_toggle_all_rules(move |enabled| {
            runtime_ref.core.rules().set_all_enabled(enabled);
            runtime_ref.persist();
            runtime_ref.changes.bump_rules();
            if let Some(current_window) = weak.upgrade() {
                sync(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_clear_rules(move || {
            runtime_ref.core.rules().clear();
            runtime_ref.persist();
            runtime_ref.changes.bump_rules();
            if let Some(current_window) = weak.upgrade() {
                clear_draft(&current_window);
                sync(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_rule_header_search(move |query, direction| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let matches = search_header_suggestions(&runtime_ref, query.as_str(), direction);
            current_window.set_rule_header_suggestions(ModelRc::new(VecModel::from(matches)));
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_describe_header(move |raw, direction| {
            SharedString::from(describe_header(&runtime_ref, raw.as_str(), direction))
        });
    }
}

fn clear_draft(window: &MainWindow) {
    window.set_rule_editing_id(0);
    window.set_rule_header(SharedString::default());
    window.set_rule_find(SharedString::default());
    window.set_rule_replace(SharedString::default());
    window.set_rule_error(SharedString::default());
    window.set_rule_header_suggestions(ModelRc::new(VecModel::<RuleHeaderSuggestion>::default()));
}

pub fn sync(window: &MainWindow, runtime: &AppRuntime) {
    let list = runtime.core.rules().list();
    window.set_rules_active(list.iter().filter(|rule| rule.enabled).count() as i32);
    let rows: Vec<RuleRowData> = list
        .into_iter()
        .map(|rule| {
            let (dir_label, dir_tone) = match rule.direction {
                Some(Direction::ToClient) => ("IN", "in"),
                Some(Direction::ToServer) => ("OUT", "out"),
                None => ("ALL", "neutral"),
            };
            let header_display = format_header_target(rule.header_id, rule.packet_name.as_deref());
            let scope_tag = rule
                .packet_name
                .clone()
                .or_else(|| rule.header_id.map(|val| format!("#{val}")))
                .unwrap_or_default();
            let (kind_code, kind_label, target, scope, replacement) = match rule.action {
                RuleAction::Block => (0, "Block", header_display, String::new(), String::new()),
                RuleAction::ReplaceExpression { expression } => {
                    (1, "Packet", header_display, String::new(), expression)
                }
                RuleAction::ReplaceString { find, replace } => (
                    2,
                    "String",
                    format!("\"{find}\""),
                    scope_tag,
                    format!("\"{replace}\""),
                ),
                RuleAction::ReplaceSubstring { find, replace } => (
                    3,
                    "Substring",
                    format!("\"{find}\""),
                    scope_tag,
                    format!("\"{replace}\""),
                ),
                RuleAction::ReplaceInt { find, replace } => (
                    4,
                    "Int",
                    find.to_string(),
                    scope_tag,
                    replace.to_string(),
                ),
                RuleAction::ReplaceBytes { find, replace } => (
                    5,
                    "Bytes",
                    format!("{} B", find.len()),
                    scope_tag,
                    format!("{} B", replace.len()),
                ),
            };
            RuleRowData {
                id: rule.id as i32,
                enabled: rule.enabled,
                kind_code,
                kind_label: SharedString::from(kind_label),
                dir_label: SharedString::from(dir_label),
                dir_tone: SharedString::from(dir_tone),
                target: SharedString::from(target),
                scope: SharedString::from(scope),
                replacement: SharedString::from(replacement),
                hits: rule.hits as i32,
            }
        })
        .collect();
    let current = window.get_rules();
    if let Some(model) = current.as_any().downcast_ref::<VecModel<RuleRowData>>()
        && model.row_count() == rows.len()
        && (0..rows.len()).all(|index| model.row_data(index).is_some_and(|old| old.id == rows[index].id))
    {
        for (index, row) in rows.into_iter().enumerate() {
            if model.row_data(index).as_ref() != Some(&row) {
                model.set_row_data(index, row);
            }
        }
    } else {
        window.set_rules(ModelRc::new(VecModel::from(rows)));
    }
}

fn format_header_target(header_id: Option<u16>, packet_name: Option<&str>) -> String {
    if let Some(name) = packet_name {
        return name.to_owned();
    }
    if let Some(id) = header_id {
        return format!("#{id}");
    }
    "ALL".to_owned()
}

fn resolve_rule_target(
    runtime: &AppRuntime,
    raw: &str,
    direction: Option<Direction>,
) -> (Option<u16>, Option<String>, Option<String>) {
    let (header_id, packet_name) = parse_rule_target(raw);
    let catalog = runtime.catalog.current();
    let active_version = (!catalog.entries().is_empty()
        && catalog.hotel_version() != "pending"
        && !catalog.hotel_version().is_empty())
    .then(|| catalog.hotel_version().to_owned());

    if let Some(name) = packet_name {
        if active_version.is_some() {
            let matched = match direction {
                Some(dir) => catalog.by_label(dir, &name),
                None => catalog
                    .by_label(Direction::ToServer, &name)
                    .or_else(|| catalog.by_label(Direction::ToClient, &name)),
            };
            if let Some(entry) = matched {
                let canonical = entry.name.clone().unwrap_or(name);
                return (Some(entry.id), Some(canonical), active_version);
            }
        }
        return (None, Some(name), active_version);
    }

    if let Some(id) = header_id {
        return (Some(id), None, active_version);
    }

    (None, None, None)
}

fn search_header_suggestions(
    runtime: &AppRuntime,
    raw: &str,
    preferred_dir: i32,
) -> Vec<RuleHeaderSuggestion> {
    if runtime.core.active_sessions().is_empty() {
        return Vec::new();
    }
    let catalog = runtime.catalog.current();
    if catalog.entries().is_empty()
        || catalog.hotel_version().is_empty()
        || catalog.hotel_version() == "pending"
    {
        return Vec::new();
    }
    let query = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if query.is_empty() || query == "*" {
        return Vec::new();
    }
    let query_lower = query.to_ascii_lowercase();
    let numeric = query.parse::<u16>().ok();
    let preferred = match preferred_dir {
        1 => Some(Direction::ToClient),
        2 => Some(Direction::ToServer),
        _ => None,
    };

    let mut ranked: Vec<(u8, u8, u16, RuleHeaderSuggestion)> = Vec::new();
    for entry in catalog.entries() {
        let name = entry.name.as_deref().unwrap_or("");
        let id_str = entry.id.to_string();
        let rank = if numeric == Some(entry.id) {
            0
        } else if numeric.is_some() && id_str.starts_with(query) {
            1
        } else if !name.is_empty() && name.eq_ignore_ascii_case(&query_lower) {
            2
        } else if !name.is_empty() && name.to_ascii_lowercase().starts_with(&query_lower) {
            3
        } else if !name.is_empty() && name.to_ascii_lowercase().contains(&query_lower) {
            4
        } else {
            continue;
        };
        if name.is_empty() && rank > 0 {
            continue;
        }
        let dir_bias = match preferred {
            Some(side) if entry.direction == side => 0,
            _ => 1,
        };
        ranked.push((
            rank,
            dir_bias,
            entry.id,
            RuleHeaderSuggestion {
                header_id: i32::from(entry.id),
                name: SharedString::from(name),
                incoming: entry.direction == Direction::ToClient,
            },
        ));
    }

    ranked.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.3.name.as_str().cmp(right.3.name.as_str()))
            .then_with(|| left.2.cmp(&right.2))
    });
    ranked.truncate(MAX_SUGGESTIONS);
    ranked.into_iter().map(|(_, _, _, item)| item).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleProblem {
    MissingTarget,
    EmptyFind,
    SameValues,
    InvalidNumber,
    InvalidPacket,
}

impl RuleProblem {
    fn message(self, lang: &str) -> &'static str {
        match self {
            Self::MissingTarget => match lang {
                "de" => "Ziel-Header (ID oder Name) eingeben.",
                _ => "Enter a target header ID or name.",
            },
            Self::EmptyFind => i18n::rule_find_empty(lang),
            Self::SameValues => match lang {
                "de" => "Suchwert und Ersatz dürfen nicht gleich sein.",
                _ => "Find and replacement cannot be identical.",
            },
            Self::InvalidNumber => i18n::rule_number_invalid(lang),
            Self::InvalidPacket => match lang {
                "de" => "Ungültiger Paket-Ausdruck.",
                _ => "Invalid packet expression.",
            },
        }
    }
}

fn build_rule_action(
    kind: i32,
    header_id: Option<u16>,
    packet_name: Option<&str>,
    find: &str,
    replace: &str,
    runtime: &AppRuntime,
    direction: Option<Direction>,
) -> Result<RuleAction, RuleProblem> {
    match kind {
        1 => {
            if header_id.is_none() && packet_name.is_none() {
                return Err(RuleProblem::MissingTarget);
            }
            let expression = replace.trim();
            if expression.is_empty() {
                return Err(RuleProblem::InvalidPacket);
            }
            let mut parsed = expr::parse_expr(expression).map_err(|_| RuleProblem::InvalidPacket)?;
            if parsed.is_incomplete()
                && let Some(ident) = parsed.identifier()
            {
                let catalog = runtime.catalog.current();
                let target_dir = parsed
                    .identifier_direction()
                    .or(direction)
                    .unwrap_or(Direction::ToServer);
                if let Some(entry) = catalog.by_label(target_dir, ident) {
                    let _ = parsed.complete(entry.id);
                }
            }
            if parsed.is_corrupted() {
                return Err(RuleProblem::InvalidPacket);
            }
            Ok(RuleAction::ReplaceExpression {
                expression: expression.to_owned(),
            })
        }
        2 => {
            if find.is_empty() {
                return Err(RuleProblem::EmptyFind);
            }
            if find == replace {
                return Err(RuleProblem::SameValues);
            }
            Ok(RuleAction::ReplaceString {
                find: find.to_owned(),
                replace: replace.to_owned(),
            })
        }
        3 => {
            if find.is_empty() {
                return Err(RuleProblem::EmptyFind);
            }
            if find == replace {
                return Err(RuleProblem::SameValues);
            }
            Ok(RuleAction::ReplaceSubstring {
                find: find.to_owned(),
                replace: replace.to_owned(),
            })
        }
        4 => {
            let parsed_find = find
                .trim()
                .parse::<i32>()
                .map_err(|_| RuleProblem::InvalidNumber)?;
            let parsed_replace = replace
                .trim()
                .parse::<i32>()
                .map_err(|_| RuleProblem::InvalidNumber)?;
            if parsed_find == parsed_replace {
                return Err(RuleProblem::SameValues);
            }
            Ok(RuleAction::ReplaceInt {
                find: parsed_find,
                replace: parsed_replace,
            })
        }
        _ => Ok(RuleAction::Block),
    }
}

pub fn describe_header(runtime: &AppRuntime, raw: &str, direction: i32) -> String {
    let lang = runtime.current_language();
    let (header_id, packet_name) = parse_rule_target(raw);
    let catalog = runtime.catalog.current();
    let directions: &[Direction] = match direction {
        1 => &[Direction::ToClient],
        2 => &[Direction::ToServer],
        _ => &[Direction::ToClient, Direction::ToServer],
    };
    let mut found = Vec::new();
    for dir in directions {
        let name = match (header_id, packet_name.as_deref()) {
            (Some(id), _) => catalog
                .describe(*dir, id)
                .and_then(|meta| meta.name)
                .map(|name| format!("{name} #{id}")),
            (None, Some(name)) => catalog
                .entries()
                .iter()
                .find(|entry| {
                    entry.direction == *dir
                        && entry
                            .name
                            .as_deref()
                            .is_some_and(|known| known.eq_ignore_ascii_case(name))
                })
                .map(|entry| format!("{} #{}", entry.name.as_deref().unwrap_or(name), entry.id)),
            (None, None) => None,
        };
        if let Some(label) = name {
            found.push(format!(
                "{label} · {}",
                i18n::direction_word(&lang, *dir == Direction::ToClient)
            ));
        }
    }
    found.join("  ·  ")
}

fn parse_rule_target(raw: &str) -> (Option<u16>, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return (None, None);
    }
    let numeric = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if let Ok(id) = numeric.parse::<u16>() {
        return (Some(id), None);
    }
    (None, Some(trimmed.to_owned()))
}
