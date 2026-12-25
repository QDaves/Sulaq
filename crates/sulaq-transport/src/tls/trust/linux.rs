use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::COMMON_NAME;
use crate::TransportError;

const TOOL: &str = "certutil";
const SHARED_STORE: &str = ".pki/nssdb";
const STORE_MARKER: &str = "cert9.db";
const TRUSTED_FOR_WEBSITES: &str = "C,,";
const CHROMIUM_STORES: &[&str] = &[".pki/nssdb", "snap/chromium/current/.pki/nssdb"];
const PROFILE_ROOTS: &[&str] = &[
    ".mozilla/firefox",
    ".config/mozilla/firefox",
    "snap/firefox/common/.mozilla/firefox",
    ".var/app/org.mozilla.firefox/.mozilla/firefox",
    ".var/app/org.mozilla.firefox/.config/mozilla/firefox",
    ".librewolf",
    ".config/librewolf",
    ".waterfox",
    ".zen",
    ".config/zen",
    ".cachy",
    ".config/cachy",
];

pub fn is_trusted(cert_der: &[u8]) -> bool {
    let Some(home) = home() else {
        return false;
    };
    let stores = stores(&home);
    !stores.is_empty() && stores.iter().all(|store| stored(store).is_some_and(|found| found == cert_der))
}

pub fn install(cert_path: &Path) -> Result<(), TransportError> {
    let home = home().ok_or_else(|| TransportError::Tls("the home directory is unknown".to_owned()))?;
    let shared = home.join(SHARED_STORE);
    if !shared.join(STORE_MARKER).is_file() {
        std::fs::create_dir_all(&shared)?;
        run(Command::new(TOOL).args(["-N", "--empty-password", "-d"]).arg(address(&shared)))?;
    }
    for store in stores(&home) {
        let _ = run(Command::new(TOOL).args(["-D", "-n", COMMON_NAME, "-d"]).arg(address(&store)));
        run(Command::new(TOOL)
            .args(["-A", "-t", TRUSTED_FOR_WEBSITES, "-n", COMMON_NAME, "-i"])
            .arg(cert_path)
            .arg("-d")
            .arg(address(&store)))?;
    }
    Ok(())
}

pub fn remove() -> Result<(), TransportError> {
    let home = home().ok_or_else(|| TransportError::Tls("the home directory is unknown".to_owned()))?;
    for store in stores(&home) {
        if stored(&store).is_some() {
            run(Command::new(TOOL).args(["-D", "-n", COMMON_NAME, "-d"]).arg(address(&store)))?;
        }
    }
    Ok(())
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|path| path.is_absolute())
}

fn stores(home: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = CHROMIUM_STORES.iter().map(|store| home.join(store)).filter(|store| store.join(STORE_MARKER).is_file()).collect();
    for root in PROFILE_ROOTS {
        let Ok(profiles) = std::fs::read_dir(home.join(root)) else {
            continue;
        };
        found.extend(profiles.flatten().map(|profile| profile.path()).filter(|profile| profile.join(STORE_MARKER).is_file()));
    }
    found.sort();
    found.dedup();
    found
}

fn address(store: &Path) -> String {
    format!("sql:{}", store.display())
}

fn stored(store: &Path) -> Option<Vec<u8>> {
    let output = Command::new(TOOL)
        .args(["-L", "-r", "-n", COMMON_NAME, "-d"])
        .arg(address(store))
        .stderr(Stdio::null())
        .output()
        .ok()?;
    (output.status.success() && !output.stdout.is_empty()).then_some(output.stdout)
}

fn run(command: &mut Command) -> Result<(), TransportError> {
    let output = command.stdin(Stdio::null()).output().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            TransportError::Tls(match install_command(on_search_path) {
                Some(command) => format!("certutil is missing. Run \"{command}\" and try again"),
                None => "certutil is missing. Install the NSS tools of your distribution and try again".to_owned(),
            })
        } else {
            TransportError::Io(error)
        }
    })?;
    if output.status.success() {
        Ok(())
    } else {
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(TransportError::Tls(format!("certutil failed: {}", reason.trim())))
    }
}

fn install_command(available: impl Fn(&str) -> bool) -> Option<&'static str> {
    const PACKAGE_MANAGERS: &[(&str, &str)] = &[
        ("apt-get", "sudo apt install libnss3-tools"),
        ("dnf", "sudo dnf install nss-tools"),
        ("zypper", "sudo zypper install mozilla-nss-tools"),
        ("pacman", "sudo pacman -S nss"),
    ];
    PACKAGE_MANAGERS.iter().find(|(program, _)| available(program)).map(|(_, command)| *command)
}

fn on_search_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|folder| folder.join(program).is_file()))
}
