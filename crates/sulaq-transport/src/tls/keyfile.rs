use std::path::Path;

use crate::TransportError;

const SEALED_PREFIX: &str = "dpapi:";

pub fn is_sealed(raw: &str) -> bool {
    raw.trim_start().starts_with(SEALED_PREFIX)
}

pub fn write(path: &Path, key_pem: &str) -> Result<(), TransportError> {
    let payload = match seal(key_pem.as_bytes()) {
        Some(sealed) => format!("{SEALED_PREFIX}{}", encode_hex(&sealed)),
        None => key_pem.to_owned(),
    };
    store(path, payload.as_bytes())?;
    Ok(())
}

pub fn read(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix(SEALED_PREFIX) {
        let encrypted = decode_hex(hex)?;
        let plain = open(&encrypted)?;
        String::from_utf8(plain).ok()
    } else {
        Some(raw.to_owned())
    }
}

#[cfg(windows)]
fn store(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, payload)
}

#[cfg(unix)]
fn store(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(payload)
}

#[cfg(windows)]
use dpapi::{open, seal};

#[cfg(unix)]
fn seal(_plain: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(unix)]
fn open(_sealed: &[u8]) -> Option<Vec<u8>> {
    None
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(windows)]
mod dpapi {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    const ENTROPY: &[u8] = b"sulaq.local-root-ca-key/1";

    fn blob(data: &[u8]) -> Option<CRYPT_INTEGER_BLOB> {
        let len = u32::try_from(data.len()).ok()?;
        Some(CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: data.as_ptr().cast_mut(),
        })
    }

    fn take(output: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if output.pbData.is_null() {
            return Vec::new();
        }
        // dpapi allocates pbData with localalloc and fills cbData bytes
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
        unsafe {
            LocalFree(output.pbData as HLOCAL);
        }
        bytes
    }

    pub fn seal(plain: &[u8]) -> Option<Vec<u8>> {
        let input = blob(plain)?;
        let entropy = blob(ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        (ok != 0).then(|| take(output))
    }

    pub fn open(sealed: &[u8]) -> Option<Vec<u8>> {
        let input = blob(sealed)?;
        let entropy = blob(ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        (ok != 0).then(|| take(output))
    }
}
