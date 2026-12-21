pub fn split_packet_expressions(raw: &str) -> Vec<String> {
    let lines: Vec<&str> = raw.split('\n').collect();
    let mut packets = Vec::new();
    let mut index = 0usize;

    while index < lines.len() {
        let mut current = lines[index].trim_end_matches('\r').to_owned();
        while is_expression_incomplete(&current) && index + 1 < lines.len() {
            index += 1;
            current.push('\n');
            current.push_str(lines[index].trim_end_matches('\r'));
        }
        let trimmed = current.trim();
        if !trimmed.is_empty() {
            packets.push(trimmed.to_owned());
        }
        index += 1;
    }

    packets
}

fn is_expression_incomplete(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut open_brace = false;
    let mut in_quotes = false;
    let mut escaped = false;

    for &byte in bytes {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if open_brace && byte == b'"' {
            in_quotes = true;
        } else if byte == b'{' {
            open_brace = true;
        } else if byte == b'}' {
            open_brace = false;
        }
    }

    open_brace || in_quotes
}
