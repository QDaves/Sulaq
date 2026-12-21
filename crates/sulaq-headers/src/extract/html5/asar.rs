use std::collections::HashMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::extract::{ExtractError, sha256_hex};

const PREFIX_BYTES: usize = 16;
const MAXIMUM_HEADER_BYTES: usize = 64 * 1024 * 1024;
const MAXIMUM_ENTRIES: usize = 262_144;
const MAXIMUM_DEPTH: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    pub hash: String,
    pub block_size: usize,
    pub blocks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub offset: u64,
    pub size: u64,
    pub unpacked: bool,
    pub integrity: Option<Integrity>,
}

pub struct Archive<'d> {
    data: &'d [u8],
    content_offset: usize,
    entries: HashMap<String, Entry>,
}

fn fail(message: impl Into<String>) -> ExtractError {
    ExtractError::Asar(message.into())
}

fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub fn is_archive(data: &[u8]) -> bool {
    let (Some(size_field), Some(header_size), Some(pickle_size), Some(json_length)) =
        (le_u32(data, 0), le_u32(data, 4), le_u32(data, 8), le_u32(data, 12))
    else {
        return false;
    };
    let json_length = json_length as i32;
    size_field == 4
        && header_size >= 8
        && pickle_size == header_size - 4
        && json_length > 0
        && (json_length as u32) <= pickle_size - 4
        && data.len() > PREFIX_BYTES
        && data[PREFIX_BYTES] == b'{'
}

impl<'d> Archive<'d> {
    pub fn read(data: &'d [u8]) -> Result<Self, ExtractError> {
        if !is_archive(data) {
            return Err(fail("the file is not an asar archive"));
        }
        let header_size = le_u32(data, 4).unwrap_or(0) as usize;
        let json_length = le_u32(data, 12).unwrap_or(0) as usize;
        if header_size > MAXIMUM_HEADER_BYTES || 8 + header_size > data.len() || PREFIX_BYTES + json_length > data.len() {
            return Err(fail("the asar header exceeds the archive bounds"));
        }
        let content_offset = 8 + header_size;
        let header: Value = serde_json::from_slice(&data[PREFIX_BYTES..PREFIX_BYTES + json_length])
            .map_err(|error| fail(format!("the asar header is not valid JSON: {error}")))?;
        let mut entries = HashMap::new();
        read_directory(&header, "", 0, &mut entries)?;
        let content_length = (data.len() - content_offset) as u64;
        for (path, entry) in &entries {
            if entry.unpacked {
                continue;
            }
            if entry.size > content_length || entry.offset > content_length - entry.size {
                return Err(fail(format!("the asar entry '{path}' exceeds the archive bounds")));
            }
        }
        Ok(Self { data, content_offset, entries })
    }

    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn read_file(&self, path: &str) -> Result<&'d [u8], ExtractError> {
        let entry = self.entries.get(path).ok_or_else(|| fail(format!("the asar archive does not contain '{path}'")))?;
        if entry.unpacked {
            return Err(fail(format!("the asar entry '{path}' is stored outside the archive")));
        }
        let start = usize::try_from(entry.offset)
            .ok()
            .and_then(|offset| offset.checked_add(self.content_offset))
            .ok_or_else(|| fail(format!("the asar entry '{path}' is too large")))?;
        let size = usize::try_from(entry.size).map_err(|_| fail(format!("the asar entry '{path}' is too large")))?;
        let content = start
            .checked_add(size)
            .and_then(|end| self.data.get(start..end))
            .ok_or_else(|| fail(format!("the asar entry '{path}' exceeds the archive bounds")))?;
        if let Some(integrity) = &entry.integrity {
            verify(path, integrity, content)?;
        }
        Ok(content)
    }
}

fn read_directory(node: &Value, prefix: &str, depth: usize, entries: &mut HashMap<String, Entry>) -> Result<(), ExtractError> {
    if depth > MAXIMUM_DEPTH {
        return Err(fail("the asar directory tree is too deep"));
    }
    let files = node
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| fail("the asar header does not describe a directory"))?;
    for (name, value) in files {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            return Err(fail(format!("the asar directory '{prefix}' contains an invalid name")));
        }
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if !value.is_object() {
            return Err(fail(format!("the asar entry '{path}' is malformed")));
        }
        if value.get("files").is_some() {
            read_directory(value, &path, depth + 1, entries)?;
            continue;
        }
        if value.get("link").is_some() {
            continue;
        }
        if entries.len() >= MAXIMUM_ENTRIES {
            return Err(fail("the asar archive contains too many entries"));
        }
        let entry = read_entry(&path, value)?;
        entries.insert(path, entry);
    }
    Ok(())
}

fn read_entry(path: &str, value: &Value) -> Result<Entry, ExtractError> {
    let size = value
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| fail(format!("the asar entry '{path}' has no valid size")))?;
    let unpacked = value.get("unpacked").and_then(Value::as_bool).unwrap_or(false);
    let offset = if unpacked {
        0
    } else {
        value
            .get("offset")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or_else(|| fail(format!("the asar entry '{path}' has no valid offset")))?
    };
    let integrity = match value.get("integrity") {
        Some(node) => Some(read_integrity(path, node)?),
        None => None,
    };
    Ok(Entry { offset, size, unpacked, integrity })
}

fn normalize_hash(path: &str, value: Option<&str>) -> Result<String, ExtractError> {
    match value {
        Some(text) if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) => Ok(text.to_ascii_lowercase()),
        _ => Err(fail(format!("the asar entry '{path}' has a malformed integrity hash"))),
    }
}

fn read_integrity(path: &str, node: &Value) -> Result<Integrity, ExtractError> {
    let malformed = || fail(format!("the asar entry '{path}' has malformed integrity data"));
    let algorithm = node.get("algorithm").and_then(Value::as_str).ok_or_else(malformed)?;
    if !algorithm.eq_ignore_ascii_case("SHA256") {
        return Err(fail(format!("the asar entry '{path}' uses the unsupported integrity algorithm '{algorithm}'")));
    }
    let hash = normalize_hash(path, node.get("hash").and_then(Value::as_str))?;
    let block_size = node
        .get("blockSize")
        .and_then(Value::as_u64)
        .filter(|size| (1..=i32::MAX as u64).contains(size))
        .ok_or_else(malformed)? as usize;
    let blocks = node
        .get("blocks")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?
        .iter()
        .map(|block| normalize_hash(path, block.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Integrity { hash, block_size, blocks })
}

fn verify(path: &str, integrity: &Integrity, content: &[u8]) -> Result<(), ExtractError> {
    if sha256_hex(content) != integrity.hash {
        return Err(fail(format!("the asar entry '{path}' failed its integrity check")));
    }
    let expected = if content.is_empty() { 1 } else { content.len().div_ceil(integrity.block_size) };
    if integrity.blocks.len() != expected {
        return Err(fail(format!("the asar entry '{path}' has an inconsistent integrity block count")));
    }
    let chunks: Vec<&[u8]> = if content.is_empty() { vec![content] } else { content.chunks(integrity.block_size).collect() };
    for (index, (chunk, expected)) in chunks.iter().zip(&integrity.blocks).enumerate() {
        let digest = Sha256::digest(chunk);
        if hex(&digest) != *expected {
            return Err(fail(format!("the asar entry '{path}' failed its integrity check in block {index}")));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 15) as usize] as char);
    }
    text
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub release_id: String,
    pub protocol: Option<String>,
    pub bundle_sha256: Option<String>,
}

pub fn read_manifest(content: &[u8], bundle_path: &str) -> Result<Manifest, ExtractError> {
    let invalid = |message: &str| ExtractError::Script(format!("release manifest: {message}"));
    let root: Value = serde_json::from_slice(content).map_err(|_| invalid("not valid JSON"))?;
    let release_id = root
        .get("releaseId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| invalid("no release ID"))?
        .to_owned();
    let protocol = root.get("protocol").and_then(Value::as_str).map(str::to_owned);
    let mut bundle_sha256 = None;
    if let Some(files) = root.get("files").and_then(Value::as_array) {
        for file in files {
            if file.get("path").and_then(Value::as_str) != Some(bundle_path) {
                continue;
            }
            match file.get("sha256").and_then(Value::as_str) {
                Some(hash) if bundle_sha256.is_none() && hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                    bundle_sha256 = Some(hash.to_ascii_lowercase());
                }
                _ => return Err(invalid("invalid bundle entry")),
            }
        }
    }
    Ok(Manifest { release_id, protocol, bundle_sha256 })
}
