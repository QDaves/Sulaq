use super::{LogFilter, StoredPacket};

pub(super) struct CompiledFilter<'a> {
    raw: &'a LogFilter,
    query: &'a str,
    query_id: Option<u16>,
    query_has_bracket: bool,
    excluded_ids: Vec<u16>,
    excluded_names: Vec<&'a str>,
    excluded_terms: Vec<(&'a str, bool)>,
}

impl<'a> CompiledFilter<'a> {
    pub(super) fn new(raw: &'a LogFilter) -> Self {
        let query = raw.query.trim();
        let query_id = query.strip_prefix('#').unwrap_or(query).parse::<u16>().ok();
        let query_has_bracket = query.contains('[');
        let mut excluded_ids = Vec::new();
        let mut excluded_names = Vec::new();
        for token in &raw.excluded_headers {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(id) = trimmed.strip_prefix('#').unwrap_or(trimmed).parse::<u16>() {
                excluded_ids.push(id);
            } else {
                excluded_names.push(trimmed);
            }
        }
        let excluded_terms = raw
            .excluded_terms
            .iter()
            .map(|term| term.trim())
            .filter(|term| !term.is_empty())
            .map(|term| (term, term.contains('[')))
            .collect();
        Self {
            raw,
            query,
            query_id,
            query_has_bracket,
            excluded_ids,
            excluded_names,
            excluded_terms,
        }
    }

    pub(super) fn matches(&self, entry: &StoredPacket) -> bool {
        if let Some(dir) = self.raw.direction
            && entry.direction != dir
        {
            return false;
        }
        if self.raw.blocked_only && !entry.blocked {
            return false;
        }
        if self.raw.edited_only && !entry.edited {
            return false;
        }
        if !self.raw.header_ids.is_empty() && !self.raw.header_ids.contains(&entry.header_id) {
            return false;
        }
        if self.raw.hidden_headers.contains(&entry.header_id) {
            return false;
        }
        if self.excluded_ids.contains(&entry.header_id) {
            return false;
        }
        let name = entry.meta.as_ref().and_then(|m| m.name.as_deref());
        if !self.excluded_names.is_empty()
            && let Some(name_str) = name
            && self
                .excluded_names
                .iter()
                .any(|needle| contains_ignore_ascii_case(name_str.as_bytes(), needle.as_bytes()))
        {
            return false;
        }
        if !self.excluded_terms.is_empty() {
            let mut preview_cache: Option<String> = None;
            for &(term, has_bracket) in &self.excluded_terms {
                let hit_name =
                    name.is_some_and(|n| contains_ignore_ascii_case(n.as_bytes(), term.as_bytes()));
                let hit_body = if has_bracket {
                    let preview = preview_cache.get_or_insert_with(|| entry.preview());
                    contains_ignore_ascii_case(preview.as_bytes(), term.as_bytes())
                } else {
                    contains_ignore_ascii_case(&entry.bytes, term.as_bytes())
                };
                if hit_name || hit_body {
                    return false;
                }
            }
        }
        if !self.query.is_empty() {
            let id_match = self.query_id == Some(entry.header_id);
            let name_match =
                name.is_some_and(|n| contains_ignore_ascii_case(n.as_bytes(), self.query.as_bytes()));
            let tentative_match = !name_match
                && name.is_none()
                && self
                    .raw
                    .tentative_matches
                    .contains(&(entry.direction, entry.header_id));
            let preview_match = if self.query_has_bracket {
                contains_ignore_ascii_case(entry.preview().as_bytes(), self.query.as_bytes())
            } else {
                contains_ignore_ascii_case(&entry.bytes, self.query.as_bytes())
            };
            if !id_match && !name_match && !tentative_match && !preview_match {
                return false;
            }
        }
        true
    }
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use sulaq_packet::{Direction, HeaderMeta, Packet};

    use super::super::{LogFilter, PacketLog, RecordEntry};

    fn make_entry(header: u16, name: &str, text: &str) -> RecordEntry {
        let mut p = Packet::new(header);
        p.push_string(text);
        RecordEntry {
            session_id: 1,
            direction: Direction::ToClient,
            packet: p,
            meta: Some(HeaderMeta {
                direction: Direction::ToClient,
                id: header,
                name: Some(name.to_owned()),
                hash: None,
                structure: None,
            }),
            blocked: false,
            edited: false,
        }
    }

    #[test]
    fn compiled_filter_excludes_headers_and_terms_case_insensitively() {
        let log = PacketLog::new(1024);
        log.record_with_timestamp(make_entry(10, "Ping", "ok"), 1);
        log.record_with_timestamp(make_entry(20, "Chat", "Hello World"), 2);
        log.record_with_timestamp(make_entry(30, "UserUpdate", "walk"), 3);

        let filter = LogFilter {
            excluded_headers: vec!["#10".to_owned(), "userupdate".to_owned()],
            excluded_terms: vec!["world".to_owned()],
            ..LogFilter::default()
        };
        assert_eq!(log.query_viewport(&filter, 0, 50).total_matched, 0);

        let keep_chat = LogFilter {
            excluded_headers: vec!["10".to_owned(), "USERUPDATE".to_owned()],
            ..LogFilter::default()
        };
        let page = log.query_viewport(&keep_chat, 0, 50);
        assert_eq!(page.total_matched, 1);
        assert_eq!(page.rows[0].header_id, 20);
    }

    #[test]
    fn ring_wraparound_reports_exact_drop_and_add_in_o1() {
        let log = PacketLog::new(1024);
        for i in 0..1024u16 {
            log.record_with_timestamp(make_entry(i, "Tick", "x"), u64::from(i));
        }
        let first = log.first_seq();
        let next = log.latest_seq();
        for i in 0..5u16 {
            log.record_with_timestamp(make_entry(i, "Tick", "y"), 2000 + u64::from(i));
        }
        let delta = log
            .count_since(&LogFilter::default(), 1024, first, next)
            .expect("wraparound delta");
        assert_eq!(delta.0, 1024);
        assert_eq!(delta.3, 5);
        assert_eq!(delta.4, 5);
        assert_eq!(delta.5, 5);
    }
}
