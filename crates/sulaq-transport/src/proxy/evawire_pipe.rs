use std::sync::Arc;

use sulaq_packet::{ClientKind, Direction, Packet, expr};

use crate::protocol::evawire::{
    EvaFrameBuf, parse_client_hello, probe_client_dh_complete, probe_server_dh_complete,
};
use crate::rc4::{Rc4, crack_fresh, crack_stream, recover_from_processes};
use crate::{InjectQueue, InterceptHook, PacketInjector, SessionInfo, TransportError, Verdict};

const CRACK_CHUNK_LIMIT: usize = 12;
const CRACK_BYTE_LIMIT: usize = 256 * 1024;
const DEFERRED_LIMIT: usize = 1024;

pub struct DirectionPipe {
    frames: EvaFrameBuf,
    index: i32,
    encrypted: bool,
    decrypt: Option<Rc4>,
    encrypt: Option<Rc4>,
    pending_encrypted: Vec<u8>,
    pending_chunks: usize,
    deferred: Vec<Packet>,
}

impl DirectionPipe {
    pub fn new() -> Self {
        Self {
            frames: EvaFrameBuf::new(),
            index: 0,
            encrypted: false,
            decrypt: None,
            encrypt: None,
            pending_encrypted: Vec::new(),
            pending_chunks: 0,
            deferred: Vec::new(),
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn enable_encryption(&mut self) {
        self.encrypted = true;
    }

    pub fn has_cipher(&self) -> bool {
        self.decrypt.is_some()
    }

    pub fn awaiting_cipher(&self) -> bool {
        self.encrypted && self.decrypt.is_none()
    }

    pub fn set_cipher(&mut self, rc4: Rc4) {
        self.encrypted = true;
        let mut dec = rc4.clone();
        self.encrypt = Some(rc4);
        if !self.pending_encrypted.is_empty() {
            let plain = dec.apply(&self.pending_encrypted);
            self.pending_encrypted.clear();
            self.pending_chunks = 0;
            self.frames.push(&plain);
        }
        self.decrypt = Some(dec);
    }

    pub fn push_wire(&mut self, data: &[u8]) -> bool {
        if !self.encrypted {
            self.frames.push(data);
            return false;
        }
        if let Some(dec) = self.decrypt.as_mut() {
            let plain = dec.apply(data);
            self.frames.push(&plain);
            return false;
        }
        self.pending_encrypted.extend_from_slice(data);
        self.pending_chunks += 1;
        self.pending_chunks >= 3 || self.pending_encrypted.len() >= 18
    }

    pub fn pending_encrypted(&self) -> &[u8] {
        &self.pending_encrypted
    }

    fn crack_exhausted(&self) -> bool {
        self.pending_chunks >= CRACK_CHUNK_LIMIT || self.pending_encrypted.len() >= CRACK_BYTE_LIMIT
    }

    pub fn drain_packets(&mut self) -> Vec<Packet> {
        self.frames.drain_packets()
    }

    pub fn has_invalid_frame(&self) -> bool {
        self.frames.has_invalid_frame()
    }

    fn take_buffered(&mut self) -> Vec<u8> {
        self.frames.take_remaining()
    }

    pub fn next_index(&mut self) -> i32 {
        let cur = self.index;
        self.index = self.index.wrapping_add(1);
        cur
    }

    pub fn encode_wire(&mut self, packet: &Packet) -> Vec<u8> {
        let raw = packet.bytes();
        if self.encrypted
            && let Some(enc) = self.encrypt.as_mut()
        {
            enc.apply(raw)
        } else {
            raw.to_vec()
        }
    }

    fn release_deferred(&mut self) -> Vec<Vec<u8>> {
        if self.awaiting_cipher() || self.deferred.is_empty() {
            return Vec::new();
        }
        let queued = std::mem::take(&mut self.deferred);
        queued
            .iter()
            .map(|packet| self.encode_wire(packet))
            .collect()
    }
}

impl Default for DirectionPipe {
    fn default() -> Self {
        Self::new()
    }
}

pub struct EvaSessionState {
    pub session_id: u64,
    pub host: String,
    pub port: u16,
    pub peer_port: Option<u16>,
    pub datastream: bool,
    pub dh_probe_active: bool,
    pub c2s: DirectionPipe,
    pub s2c: DirectionPipe,
    pub cached_tables: Option<Vec<[u8; 256]>>,
    pub owner_pid: Option<u32>,
    pub client_kind: ClientKind,
    hello_buf: Vec<u8>,
}

impl EvaSessionState {
    pub fn new(
        session_id: u64,
        host: String,
        port: u16,
        peer_port: Option<u16>,
        default_kind: ClientKind,
    ) -> Self {
        Self {
            session_id,
            host,
            port,
            peer_port,
            datastream: false,
            dh_probe_active: false,
            c2s: DirectionPipe::new(),
            s2c: DirectionPipe::new(),
            cached_tables: None,
            owner_pid: None,
            client_kind: default_kind,
            hello_buf: Vec::new(),
        }
    }

    pub async fn ingest_client_bytes(
        &mut self,
        data: &[u8],
        hook: &Arc<dyn InterceptHook>,
        injector: &PacketInjector,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        #[cfg(feature = "debug-tools")]
        crate::debug::trace_frame(self.session_id, Direction::ToServer, data);

        if !self.datastream {
            if self.hello_buf.is_empty() && !could_be_client_hello_start(data) {
                return Ok(vec![data.to_vec()]);
            }
            self.hello_buf.extend_from_slice(data);
            if self.hello_buf.len() < 4 {
                if !could_be_client_hello_start(&self.hello_buf) {
                    return Ok(vec![std::mem::take(&mut self.hello_buf)]);
                }
                return Ok(Vec::new());
            }
            let declared = u32::from_be_bytes([
                self.hello_buf[0],
                self.hello_buf[1],
                self.hello_buf[2],
                self.hello_buf[3],
            ]) as usize;
            if !(6..=4096).contains(&declared) {
                return Ok(vec![std::mem::take(&mut self.hello_buf)]);
            }
            if self.hello_buf.len() < declared + 4 {
                return Ok(Vec::new());
            }
            let assembled = std::mem::take(&mut self.hello_buf);
            let Some(hello) = parse_client_hello(&assembled) else {
                return Ok(vec![assembled]);
            };
            self.datastream = true;
            self.dh_probe_active = match self.client_kind {
                ClientKind::Html5 => true,
            };
            let info = SessionInfo {
                id: self.session_id,
                host: self.host.clone(),
                port: self.port,
                hotel_version: hello.hotel_version,
                client_identifier: hello.client_identifier,
                client_kind: self.client_kind,
            };
            hook.on_open(info, injector.clone()).await;
            return self.ingest(Direction::ToServer, &assembled, hook).await;
        }

        self.ingest(Direction::ToServer, data, hook).await
    }

    pub async fn ingest_server_bytes(
        &mut self,
        data: &[u8],
        hook: &Arc<dyn InterceptHook>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        #[cfg(feature = "debug-tools")]
        crate::debug::trace_frame(self.session_id, Direction::ToClient, data);

        if !self.datastream {
            return Ok(vec![data.to_vec()]);
        }
        self.ingest(Direction::ToClient, data, hook).await
    }

    async fn ingest(
        &mut self,
        direction: Direction,
        data: &[u8],
        hook: &Arc<dyn InterceptHook>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let mut to_send = Vec::new();
        let mut input = data.to_vec();

        while !input.is_empty() {
            let need_scan = self.pipe(direction).push_wire(&input);
            if self.pipe(direction).awaiting_cipher() {
                let fast_rc4 = if direction == Direction::ToClient {
                    let pending = self.s2c.pending_encrypted();
                    if pending.len() >= 6
                        && let Some(tables) = self.cached_tables.as_ref()
                    {
                        crack_stream(tables, pending, false)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(rc4) = fast_rc4 {
                    self.pipe(direction).set_cipher(rc4);
                } else if need_scan
                    || (direction == Direction::ToClient
                        && self.s2c.pending_encrypted().len() >= 6)
                {
                    self.recover_rc4(direction).await?;
                }
            }
            input.clear();

            let mut packets = self.pipe(direction).drain_packets().into_iter();
            let mut switched_to_encrypted = false;
            while let Some(packet) = packets.next() {
                let index = self.pipe(direction).next_index();
                let was_plain = !self.pipe(direction).is_encrypted();
                self.observe_handshake(direction, &packet, index);

                let verdict = hook
                    .on_packet(self.session_id, direction, index, packet.clone())
                    .await;
                let outgoing = match verdict {
                    Verdict::Block => None,
                    Verdict::Forward => Some(packet),
                    Verdict::Replace(replaced) => Some(replaced),
                };
                if let Some(outgoing) = outgoing {
                    if was_plain {
                        to_send.push(outgoing.bytes().to_vec());
                    } else {
                        to_send.push(self.pipe(direction).encode_wire(&outgoing));
                    }
                }

                if was_plain && self.pipe(direction).is_encrypted() {
                    switched_to_encrypted = true;
                    for rest in packets.by_ref() {
                        input.extend_from_slice(rest.bytes());
                    }
                    let buffered = self.pipe(direction).take_buffered();
                    input.extend_from_slice(&buffered);
                    break;
                }
            }

            if !switched_to_encrypted && self.pipe(direction).has_invalid_frame() {
                let side = match direction {
                    Direction::ToServer => "client",
                    Direction::ToClient => "server",
                };
                if self.pipe(direction).is_encrypted() {
                    return Err(TransportError::Crypto(format!(
                        "invalid evawire frame length from {side} after rc4 decrypt"
                    )));
                }
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid evawire frame length from {side}"),
                )));
            }
        }

        to_send.extend(self.pipe(direction).release_deferred());
        Ok(to_send)
    }

    fn observe_handshake(&mut self, direction: Direction, packet: &Packet, index: i32) {
        if !self.dh_probe_active || packet.is_corrupted() {
            return;
        }
        let server_key = expr::matches_structure(packet, "sb") && packet.len() > 500;
        match direction {
            Direction::ToClient => {
                if let Some(activation) = probe_server_dh_complete(packet, index) {
                    if activation.c2s_encrypted {
                        self.c2s.enable_encryption();
                    }
                    if activation.s2c_encrypted {
                        self.s2c.enable_encryption();
                    }
                    self.dh_probe_active = false;
                } else if index > 1 {
                    self.dh_probe_active = false;
                }
            }
            Direction::ToServer => {
                if server_key {
                    self.c2s.enable_encryption();
                    self.dh_probe_active = false;
                } else if !self.c2s.is_encrypted() && probe_client_dh_complete(packet) {
                    self.c2s.enable_encryption();
                } else if index > 1 && !self.c2s.is_encrypted() {
                    self.dh_probe_active = false;
                }
            }
        }
    }

    pub fn encode_injected(&mut self, direction: Direction, packet: &Packet) -> Option<Vec<u8>> {
        let pipe = self.pipe(direction);
        if pipe.awaiting_cipher() {
            if pipe.deferred.len() < DEFERRED_LIMIT {
                pipe.deferred.push(packet.clone());
            }
            return None;
        }
        Some(pipe.encode_wire(packet))
    }

    fn pipe(&mut self, direction: Direction) -> &mut DirectionPipe {
        match direction {
            Direction::ToServer => &mut self.c2s,
            Direction::ToClient => &mut self.s2c,
        }
    }

    async fn recover_rc4(&mut self, direction: Direction) -> Result<(), TransportError> {
        let encrypted = self.pipe(direction).pending_encrypted().to_vec();
        let to_server = direction == Direction::ToServer;

        if let Some(tables) = self.cached_tables.as_ref()
            && let Some(rc4) = crack_fresh(tables, &encrypted)
                .or_else(|| crack_stream(tables, &encrypted, to_server))
        {
            self.pipe(direction).set_cipher(rc4);
            return Ok(());
        }

        let submitted = crate::rc4::submitted_tables();
        if !submitted.is_empty()
            && let Some(rc4) = crack_fresh(&submitted, &encrypted)
                .or_else(|| crack_stream(&submitted, &encrypted, to_server))
        {
            self.merge_cached_tables(submitted);
            self.pipe(direction).set_cipher(rc4);
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                crate::rc4::wait_submitted(remaining.min(std::time::Duration::from_millis(50))).await;
                let fresh = crate::rc4::submitted_tables();
                if !fresh.is_empty()
                    && let Some(rc4) = crack_fresh(&fresh, &encrypted)
                        .or_else(|| crack_stream(&fresh, &encrypted, to_server))
                {
                    self.merge_cached_tables(fresh);
                    self.pipe(direction).set_cipher(rc4);
                    return Ok(());
                }
            }
        }

        let peer_port = self.peer_port;
        let preferred_pid = self.owner_pid;
        let broaden_scan = self.pipe(direction).pending_chunks >= 4;
        #[cfg(feature = "debug-tools")]
        let started = std::time::Instant::now();

        let (hit, tables) = tokio::task::spawn_blocking(move || {
            recover_from_processes(peer_port, preferred_pid, broaden_scan, &encrypted, to_server)
        })
        .await
        .map_err(|_| TransportError::Rc4RecoveryFailed)?;

        #[cfg(feature = "debug-tools")]
        crate::debug::trace_rc4_scan(
            peer_port,
            tables.len(),
            started.elapsed().as_millis(),
            hit.is_some(),
        );

        self.merge_cached_tables(tables);

        match hit {
            Some(found) => {
                if found.owner_pid.is_some() {
                    self.owner_pid = found.owner_pid;
                }
                self.pipe(direction).set_cipher(found.rc4);
                Ok(())
            }
            None if self.pipe(direction).crack_exhausted() => {
                Err(TransportError::Rc4RecoveryFailed)
            }
            None => Ok(()),
        }
    }

    fn merge_cached_tables(&mut self, tables: Vec<[u8; 256]>) {
        if tables.is_empty() {
            return;
        }
        match self.cached_tables.as_mut() {
            Some(existing) => {
                for table in tables {
                    if !existing.contains(&table) {
                        existing.push(table);
                    }
                }
            }
            None => self.cached_tables = Some(tables),
        }
    }
}

fn could_be_client_hello_start(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    if data[0] != 0 {
        return false;
    }
    if data.len() >= 2 && data[1] != 0 {
        return false;
    }
    if data.len() >= 4 {
        let declared = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        return (6..=4096).contains(&declared);
    }
    true
}

pub fn make_injector() -> (PacketInjector, InjectQueue) {
    PacketInjector::channel()
}
