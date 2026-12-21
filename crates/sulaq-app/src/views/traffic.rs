use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use sulaq_core::{
    CaptureFormat, InterceptRule, LogFilter, PacketDetail, RuleAction, export_capture,
    import_capture_into_slot,
};
use sulaq_packet::{Direction, Packet, expr, predict};

use crate::i18n;
use crate::packet_model::PacketTableModel;
use crate::runtime::{AppRuntime, Desk};
use crate::views::{clear_notice, copy_clipboard, injector, rules, show_error, show_toast};
use crate::{ExcludeItemData, MainWindow, PacketDetailData};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExcludeEntry {
    HeaderId(u16),
    HeaderName(String),
    TextTerm(String),
}

#[derive(Default)]
struct ExclusionList {
    next_id: i32,
    items: Vec<(i32, ExcludeEntry)>,
}

impl ExclusionList {
    fn push_unique(&mut self, entry: ExcludeEntry) -> bool {
        let duplicate = self.items.iter().any(|(_, existing)| match (existing, &entry) {
            (ExcludeEntry::HeaderId(a), ExcludeEntry::HeaderId(b)) => a == b,
            (ExcludeEntry::HeaderName(a), ExcludeEntry::HeaderName(b)) => a.eq_ignore_ascii_case(b),
            (ExcludeEntry::TextTerm(a), ExcludeEntry::TextTerm(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        });
        if duplicate {
            return false;
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.items.push((self.next_id, entry));
        true
    }

    fn remove(&mut self, id: i32) {
        self.items.retain(|(item_id, _)| *item_id != id);
    }

    fn clear(&mut self) {
        self.items.clear();
    }

    fn to_rows(&self, catalog: &sulaq_headers::Catalog) -> Vec<ExcludeItemData> {
        self.items
            .iter()
            .map(|(id, entry)| match entry {
                ExcludeEntry::HeaderId(header_id) => {
                    let name = catalog
                        .describe(Direction::ToServer, *header_id)
                        .or_else(|| catalog.describe(Direction::ToClient, *header_id))
                        .and_then(|meta| meta.name);
                    match name {
                        Some(name) => ExcludeItemData {
                            id: *id,
                            kind: 0,
                            label: SharedString::from(name),
                            detail: SharedString::from(format!("#{header_id}")),
                        },
                        None => ExcludeItemData {
                            id: *id,
                            kind: 0,
                            label: SharedString::from(format!("#{header_id}")),
                            detail: SharedString::default(),
                        },
                    }
                }
                ExcludeEntry::HeaderName(name) => {
                    let resolved = catalog
                        .by_label(Direction::ToServer, name)
                        .or_else(|| catalog.by_label(Direction::ToClient, name));
                    match resolved {
                        Some(entry) => ExcludeItemData {
                            id: *id,
                            kind: 0,
                            label: SharedString::from(entry.name.as_deref().unwrap_or(name)),
                            detail: SharedString::from(format!("#{}", entry.id)),
                        },
                        None => ExcludeItemData {
                            id: *id,
                            kind: 0,
                            label: SharedString::from(name.as_str()),
                            detail: SharedString::default(),
                        },
                    }
                }
                ExcludeEntry::TextTerm(text) => ExcludeItemData {
                    id: *id,
                    kind: 1,
                    label: SharedString::from(text.as_str()),
                    detail: SharedString::default(),
                },
            })
            .collect()
    }
}

pub fn bind(
    window: &MainWindow,
    runtime: &Arc<AppRuntime>,
    packet_model: Rc<PacketTableModel>,
) {
    window.set_packet_rows(ModelRc::from(packet_model.clone()));
    let exclusions: Rc<RefCell<ExclusionList>> = Rc::new(RefCell::new(ExclusionList::default()));

    {
        let weak = window.as_weak();
        let model = Rc::clone(&packet_model);
        let excludes = Rc::clone(&exclusions);
        window.on_filter_changed(move || {
            if let Some(current_window) = weak.upgrade() {
                model.set_filter(build_filter(&current_window, &excludes.borrow()));
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_select_packet(move |sequence| {
            let Ok(seq_u64) = u64::try_from(sequence) else {
                return;
            };
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            current_window.set_selected_seq(sequence);
            if let Some(detail) = lookup_detail(&runtime_ref, seq_u64) {
                let raw_packet = runtime_ref
                    .core
                    .log()
                    .packet_by_seq(seq_u64)
                    .map(|(_, _, packet)| packet);
                let lang = runtime_ref.current_language();
                current_window.set_packet_detail(build_detail_data(detail, raw_packet.as_ref(), &lang));
            }
        });
    }

    {
        let weak = window.as_weak();
        window.on_close_inspector(move || {
            if let Some(current_window) = weak.upgrade() {
                current_window.set_selected_seq(-1);
                current_window.set_packet_detail(PacketDetailData::default());
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let model = Rc::clone(&packet_model);
        window.on_clear_log(move || {
            match weak.upgrade() {
                Some(current_window) if super::multi_session(&current_window) => {
                    runtime_ref.core.log().clear_slot(super::active_slot(&current_window));
                }
                _ => runtime_ref.core.log().clear(),
            }
            let _ = model.sync_from_log();
            runtime_ref.changes.bump_status();
            if let Some(current_window) = weak.upgrade() {
                current_window.set_selected_seq(-1);
                current_window.set_packet_detail(PacketDetailData::default());
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let excludes = Rc::clone(&exclusions);
        window.on_export_packets(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let Some(path) = rfd::FileDialog::new()
                .add_filter("Sulaq Capture (JSONL)", &["jsonl"])
                .add_filter("Packet Expressions (Text)", &["txt"])
                .set_file_name("capture.jsonl")
                .save_file()
            else {
                return;
            };
            let mut filter = build_filter(&current_window, &excludes.borrow());
            filter.tentative_matches = runtime_ref.catalog.current().tentative_matching(&filter.query);
            let format = CaptureFormat::from_path(&path);
            let lang = runtime_ref.current_language();
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            match export_capture(runtime_ref.core.log(), &filter, &path, format) {
                Ok(count) => {
                    clear_notice(&current_window, 0);
                    show_toast(&current_window, &i18n::exported(&lang, count, &file_name));
                }
                Err(error) => show_error(&current_window, 0, &i18n::export_failed(&lang, &error.to_string()),
                ),
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let model = Rc::clone(&packet_model);
        window.on_import_packets(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let Some(path) = rfd::FileDialog::new()
                .add_filter("Packet Capture", &["jsonl", "txt", "log"])
                .pick_file()
            else {
                return;
            };
            let lang = runtime_ref.current_language();
            match import_capture_into_slot(runtime_ref.core.log(), &path, super::active_slot(&current_window)) {
                Ok(count) => {
                    let _ = model.sync_from_log();
                    runtime_ref.changes.bump_status();
                    current_window.set_selected_seq(-1);
                    current_window.set_packet_detail(PacketDetailData::default());
                    clear_notice(&current_window, 0);
                    show_toast(&current_window, &i18n::imported(&lang, count));
                }
                Err(error) => show_error(&current_window, 0, &i18n::import_failed(&lang, &error.to_string()),
                ),
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_copy_detail(move |tab| {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let sequence = current_window.get_selected_seq();
            if sequence >= 0
                && let Some(raw_detail) = lookup_detail(&runtime_ref, sequence as u64)
            {
                let text = match tab {
                    3 => current_window.get_packet_detail().structure.to_string(),
                    2 => raw_detail.hex,
                    1 => raw_detail.display,
                    _ if !raw_detail.expression.is_empty() => raw_detail.expression,
                    _ => raw_detail.display,
                };
                copy_clipboard(&text);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_inject_detail(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let sequence = current_window.get_selected_seq();
            if sequence >= 0
                && let Some(raw_detail) = lookup_detail(&runtime_ref, sequence as u64)
            {
                current_window.set_inject_dir(if raw_detail.direction == Direction::ToClient {
                    1
                } else {
                    0
                });
                let payload = if raw_detail.expression.is_empty() {
                    raw_detail.display
                } else {
                    raw_detail.expression
                };
                current_window.set_inject_expr(SharedString::from(payload));
                current_window.set_inject_feedback(SharedString::default());
                injector::refresh_validation(&current_window, &runtime_ref);
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_resend_detail(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let sequence = current_window.get_selected_seq();
            if sequence >= 0
                && let Some((origin, direction, packet)) =
                    runtime_ref.core.log().packet_by_seq(sequence as u64)
            {
                let lang = runtime_ref.current_language();
                let slot = super::active_slot(&current_window);
                let target = runtime_ref
                    .core
                    .session_slot(origin)
                    .map(|_| origin)
                    .or_else(|| runtime_ref.core.session_in_slot(slot));
                if target.is_none() && !runtime_ref.core.active_sessions().is_empty() {
                    show_error(&current_window, 0, &i18n::session_offline(&lang, slot + 1));
                    return;
                }
                match runtime_ref.core.inject_packet(target, direction, packet) {
                    Ok(()) => show_toast(&current_window, i18n::resent(&lang)),
                    Err(error) => show_error(&current_window, 0, &i18n::send_failed(&lang, &error.to_string()),
                    ),
                }
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let model = Rc::clone(&packet_model);
        let excludes = Rc::clone(&exclusions);
        window.on_hide_header(move |header_id| {
            let Ok(id_u16) = u16::try_from(header_id) else {
                return;
            };
            excludes.borrow_mut().push_unique(ExcludeEntry::HeaderId(id_u16));
            if let Some(current_window) = weak.upgrade() {
                sync_exclusions(&current_window, &runtime_ref, &model, &excludes.borrow());
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let model = Rc::clone(&packet_model);
        let excludes = Rc::clone(&exclusions);
        window.on_add_exclude(move |kind, raw| {
            let mut list = excludes.borrow_mut();
            let mut added = false;
            for part in raw.as_str().split([',', ';', '\n']) {
                let token = part.trim();
                if token.is_empty() {
                    continue;
                }
                let entry = if kind == 1 {
                    ExcludeEntry::TextTerm(token.to_owned())
                } else {
                    let numeric = token.strip_prefix('#').unwrap_or(token);
                    if let Ok(id) = numeric.parse::<u16>() {
                        ExcludeEntry::HeaderId(id)
                    } else {
                        ExcludeEntry::HeaderName(token.to_owned())
                    }
                };
                if list.push_unique(entry) {
                    added = true;
                }
            }
            drop(list);
            if added && let Some(current_window) = weak.upgrade() {
                sync_exclusions(&current_window, &runtime_ref, &model, &excludes.borrow());
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let model = Rc::clone(&packet_model);
        let excludes = Rc::clone(&exclusions);
        window.on_remove_exclude(move |item_id| {
            excludes.borrow_mut().remove(item_id);
            if let Some(current_window) = weak.upgrade() {
                sync_exclusions(&current_window, &runtime_ref, &model, &excludes.borrow());
            }
        });
    }

    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        let model = Rc::clone(&packet_model);
        let excludes = Rc::clone(&exclusions);
        window.on_clear_excludes(move || {
            excludes.borrow_mut().clear();
            if let Some(current_window) = weak.upgrade() {
                sync_exclusions(&current_window, &runtime_ref, &model, &excludes.borrow());
            }
        });
    }
    {
        let weak = window.as_weak();
        let runtime_ref = Arc::clone(runtime);
        window.on_block_detail(move || {
            let Some(current_window) = weak.upgrade() else {
                return;
            };
            let detail = current_window.get_packet_detail();
            let direction = if detail.incoming {
                Direction::ToClient
            } else {
                Direction::ToServer
            };
            let lang = runtime_ref.current_language();
            let target_tag = if detail.name.is_empty() {
                format!("#{}", detail.header_id)
            } else {
                detail.name.to_string()
            };
            let catalog = runtime_ref.catalog.current();
            let active_version = (!catalog.entries().is_empty()
                && catalog.hotel_version() != "pending"
                && !catalog.hotel_version().is_empty())
            .then(|| catalog.hotel_version().to_owned());
            let packet_name = (!detail.name.is_empty()).then(|| detail.name.to_string());
            let label = i18n::block_label(&lang, &target_tag);
            show_toast(&current_window, &i18n::rule_created(&lang, &label));
            runtime_ref.core.rules().add(InterceptRule {
                id: 0,
                label,
                enabled: true,
                direction: Some(direction),
                header_id: u16::try_from(detail.header_id).ok(),
                packet_name,
                client_version: active_version,
                action: RuleAction::Block,
                hits: 0,
            });
            runtime_ref.persist();
            runtime_ref.changes.bump_rules();
            rules::sync(&current_window, &runtime_ref);
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_packet_view_changed(move |view| {
            runtime_ref.set_packet_view(view);
        });
    }

    {
        let runtime_ref = Arc::clone(runtime);
        window.on_packet_wrap_changed(move |wrap| {
            runtime_ref.set_packet_wrap(wrap);
        });
    }

}

pub fn desk(window: &MainWindow) -> Desk {
    Desk {
        draft: Arc::from(window.get_inject_expr().as_str()),
        direction: window.get_inject_dir(),
        selected: u64::try_from(window.get_selected_seq()).ok(),
    }
}

pub fn show_desk(window: &MainWindow, desk: &Desk) {
    window.set_inject_expr(SharedString::from(&*desk.draft));
    window.set_inject_dir(desk.direction);
    window.set_inject_feedback(SharedString::default());
    window.set_selected_seq(-1);
    window.set_selected_index(-1);
    window.set_packet_detail(PacketDetailData::default());
    let rows = window.get_packet_rows();
    let Some(model) = rows.as_any().downcast_ref::<PacketTableModel>() else {
        return;
    };
    let kept = desk.selected.filter(|seq| model.holds(*seq)).and_then(|seq| Some((seq, i32::try_from(seq).ok()?)));
    if let Some((seq, sequence)) = kept {
        window.invoke_select_packet(sequence);
        window.set_selected_index(model.position(seq).and_then(|index| i32::try_from(index).ok()).unwrap_or(-1));
    }
}

fn lookup_detail(runtime: &AppRuntime, seq: u64) -> Option<PacketDetail> {
    let catalog = runtime.catalog.current();
    runtime
        .core
        .log()
        .detail_with_lookup(seq, |direction, header_id| {
            catalog.describe(direction, header_id)
        })
}

fn sync_exclusions(
    window: &MainWindow,
    runtime: &AppRuntime,
    model: &PacketTableModel,
    exclusions: &ExclusionList,
) {
    let catalog = runtime.catalog.current();
    let rows = exclusions.to_rows(&catalog);
    window.set_exclude_items(ModelRc::new(VecModel::from(rows)));
    model.set_filter(build_filter(window, exclusions));
}

fn build_filter(window: &MainWindow, exclusions: &ExclusionList) -> LogFilter {
    let direction = match window.get_filter_dir() {
        1 => Some(Direction::ToClient),
        2 => Some(Direction::ToServer),
        _ => None,
    };
    let mut hidden_headers = Vec::new();
    let mut excluded_headers = Vec::new();
    let mut excluded_terms = Vec::new();
    for (_, entry) in &exclusions.items {
        match entry {
            ExcludeEntry::HeaderId(id) => hidden_headers.push(*id),
            ExcludeEntry::HeaderName(name) => excluded_headers.push(name.to_ascii_lowercase()),
            ExcludeEntry::TextTerm(text) => excluded_terms.push(text.to_ascii_lowercase()),
        }
    }
    LogFilter {
        slot: Some(super::active_slot(window)),
        direction,
        header_ids: Vec::new(),
        hidden_headers,
        excluded_headers,
        excluded_terms,
        query: window.get_filter_query().to_string(),
        tentative_matches: Vec::new(),
        blocked_only: window.get_filter_blocked(),
        edited_only: window.get_filter_edited(),
    }
}

fn build_detail_data(detail: PacketDetail, packet: Option<&Packet>, lang: &str) -> PacketDetailData {
    let structure_view = render_structure_view(detail.structure.as_deref(), packet, lang);
    PacketDetailData {
        visible: true,
        seq: detail.seq as i32,
        incoming: detail.direction == Direction::ToClient,
        header_id: i32::from(detail.header_id),
        name: SharedString::from(detail.name.unwrap_or_default()),
        size: detail.size as i32,
        structure: SharedString::from(structure_view),
        expression: SharedString::from(detail.expression),
        display: SharedString::from(detail.display),
        hex: SharedString::from(hex_dump(&detail.hex, 8)),
    }
}

fn render_structure_view(catalog_spec: Option<&str>, packet: Option<&Packet>, lang: &str) -> String {
    let Some(pkt) = packet else {
        return catalog_spec.unwrap_or_default().to_owned();
    };
    if pkt.is_corrupted() {
        return String::new();
    }
    let (spec, predicted) = if let Some(known) = catalog_spec
        && expr::matches_structure(pkt, known)
    {
        (known.to_owned(), false)
    } else if pkt.len() < 3000 {
        match predict::predict_structure(pkt) {
            Some(guessed) => (guessed, true),
            None => return String::new(),
        }
    } else if let Some(known) = catalog_spec {
        (known.to_owned(), false)
    } else {
        return String::new();
    };

    if spec.is_empty() {
        return i18n::empty_payload(lang).to_owned();
    }

    let header_line = if predicted {
        format!("~{spec}")
    } else {
        spec.clone()
    };

    match expr::format_structure_fields(pkt, &spec) {
        Ok(fields) if !fields.is_empty() => format!("{header_line}\n\n{fields}"),
        _ => header_line,
    }
}

fn hex_dump(hex: &str, per_line: usize) -> String {
    let bytes: Vec<u8> = hex
        .split_whitespace()
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect();
    let mut output = String::with_capacity(bytes.len() * 4 + 16);
    for (row, chunk) in bytes.chunks(per_line).enumerate() {
        if row > 0 {
            output.push('\n');
        }
        output.push_str(&format!("{:04X}  ", row * per_line));
        for slot in 0..per_line {
            match chunk.get(slot) {
                Some(byte) => output.push_str(&format!("{byte:02X} ")),
                None => output.push_str("   "),
            }
        }
        output.push(' ');
        for byte in chunk {
            output.push(if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '·'
            });
        }
    }
    output
}
