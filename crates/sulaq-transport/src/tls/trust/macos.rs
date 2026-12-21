use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use super::COMMON_NAME;
use crate::TransportError;

const TOOL: &str = "/usr/bin/security";
const LOGIN_KEYCHAIN: &str = "Library/Keychains/login.keychain-db";

pub fn is_trusted(cert_der: &[u8]) -> bool {
    let Some(keychain) = login_keychain() else {
        return false;
    };
    stored(&keychain).iter().any(|found| found.as_ref() == cert_der) && trust_settings_name_us()
}

pub fn install(cert_path: &Path) -> Result<(), TransportError> {
    let keychain = login_keychain().ok_or_else(|| TransportError::Tls("the login keychain is unknown".to_owned()))?;
    let added = run(Command::new(TOOL).args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"]).arg(&keychain).arg(cert_path));
    if added.is_err() {
        let _ = run(Command::new(TOOL).args(["delete-certificate", "-c", COMMON_NAME]).arg(&keychain));
    }
    added
}

pub fn remove() -> Result<(), TransportError> {
    let keychain = login_keychain().ok_or_else(|| TransportError::Tls("the login keychain is unknown".to_owned()))?;
    if stored(&keychain).is_empty() {
        return Ok(());
    }
    run(Command::new(TOOL).args(["delete-certificate", "-t", "-c", COMMON_NAME]).arg(keychain))
}

fn stored(keychain: &Path) -> Vec<CertificateDer<'static>> {
    Command::new(TOOL)
        .args(["find-certificate", "-a", "-p", "-c", COMMON_NAME])
        .arg(keychain)
        .stderr(Stdio::null())
        .output()
        .map(|listed| CertificateDer::pem_slice_iter(&listed.stdout).flatten().collect())
        .unwrap_or_default()
}

fn login_keychain() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(LOGIN_KEYCHAIN))
}

fn trust_settings_name_us() -> bool {
    Command::new(TOOL)
        .arg("dump-trust-settings")
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|output| output.status.success() && String::from_utf8_lossy(&output.stdout).contains(COMMON_NAME))
}

fn run(command: &mut Command) -> Result<(), TransportError> {
    let output = command.stdin(Stdio::null()).output()?;
    if output.status.success() {
        Ok(())
    } else {
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(TransportError::Tls(format!("security failed: {}", reason.trim())))
    }
}
