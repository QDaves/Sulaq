use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::ptr::null;

use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER, CertCloseStore,
    CertEnumCertificatesInStore, CertFreeCertificateContext, CertOpenStore,
};

use super::COMMON_NAME;
use crate::TransportError;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn is_trusted(target_der: &[u8]) -> bool {
    let store_name: Vec<u16> = "Root\0".encode_utf16().collect();
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG,
            store_name.as_ptr().cast::<c_void>(),
        )
    };
    if store.is_null() {
        return false;
    }
    let mut found = false;
    let mut current = null();
    loop {
        let next = unsafe { CertEnumCertificatesInStore(store, current) };
        if next.is_null() {
            break;
        }
        // cert context stays valid until the next enum step or explicit free
        let encoded = unsafe {
            std::slice::from_raw_parts((*next).pbCertEncoded, (*next).cbCertEncoded as usize)
        };
        if encoded == target_der {
            found = true;
            unsafe {
                CertFreeCertificateContext(next);
            }
            break;
        }
        current = next;
    }
    unsafe {
        CertCloseStore(store, 0);
    }
    found
}

pub fn install(cert_path: &Path) -> Result<(), TransportError> {
    let status = std::process::Command::new("certutil")
        .args(["-user", "-addstore", "-f", "Root"])
        .arg(cert_path)
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(TransportError::Tls(format!(
            "certutil exited with status {status}"
        )))
    }
}

pub fn remove() -> Result<(), TransportError> {
    let status = std::process::Command::new("certutil")
        .args(["-user", "-delstore", "Root", COMMON_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(TransportError::Tls(format!(
            "certutil remove exited with status {status}"
        )))
    }
}
