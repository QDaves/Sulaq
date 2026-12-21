use sulaq_packet::Direction;

pub fn trace_frame(session_id: u64, direction: Direction, bytes: &[u8]) {
    tracing::debug!(
        session = session_id,
        dir = direction.as_wire_str(),
        len = bytes.len(),
        preview = %sulaq_packet::debug::hex_dump(&bytes[..bytes.len().min(64)]),
        "raw frame"
    );
}

pub fn trace_rc4_scan(pid_port: Option<u16>, candidates: usize, elapsed_ms: u128, cracked: bool) {
    tracing::debug!(
        peer_port = ?pid_port,
        candidates,
        elapsed_ms,
        cracked,
        "rc4 scan"
    );
}
