pub fn to_structure(tokens: &str, unresolved: u32) -> Option<String> {
    if unresolved > 0 || tokens.contains('?') {
        return None;
    }
    let mut out = String::with_capacity(tokens.len());
    let mut groups = 0usize;
    for ch in tokens.chars() {
        match ch {
            'i' | 's' | 'd' | 'f' | 'l' => out.push(ch),
            'b' => out.push('B'),
            'B' => out.push('b'),
            'h' => out.push('u'),
            '[' => {
                if !out.ends_with('i') {
                    return None;
                }
                out.push('(');
                groups += 1;
            }
            ']' => {
                groups = groups.checked_sub(1)?;
                out.push(')');
            }
            '(' | ')' => {}
            _ => return None,
        }
    }
    (groups == 0).then_some(out)
}
