use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::TransportError;

const TOOL: &str = "/usr/sbin/networksetup";
const BACKUP_FILE: &str = "Library/Application Support/Sulaq/system-proxy";
const NO_ADDRESS: &str = " ";
const CMD_TIMEOUT: Duration = Duration::from_secs(5);

struct Service {
    name: String,
    address: String,
    enabled: bool,
}

pub fn active_pac() -> Option<String> {
    services().into_iter().find(|service| service.enabled && !service.address.is_empty()).map(|service| service.address)
}

pub fn snapshot() -> Option<String> {
    let lines: Vec<String> = services().iter().map(encode).collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

pub fn apply(pac_url: &str) -> Result<(), TransportError> {
    let services = services();
    if services.is_empty() {
        return Err(TransportError::SystemProxy("no network service found".to_owned()));
    }
    let mut applied = 0usize;
    let mut last_error = None;
    for service in &services {
        match run(&["-setautoproxyurl", &service.name, pac_url]) {
            Ok(()) => {
                let _ = run(&["-setautoproxystate", &service.name, "on"]);
                applied += 1;
            }
            Err(error) => {
                last_error = Some(error);
            }
        }
    }
    if applied == 0 {
        return Err(last_error.unwrap_or_else(|| TransportError::SystemProxy("networksetup could not update any service".to_owned())));
    }
    Ok(())
}

pub fn restore(previous: Option<&str>) {
    let saved: Vec<Service> = previous.map(|state| state.lines().filter_map(decode).collect()).unwrap_or_default();
    for service in services() {
        let (address, enabled) = saved
            .iter()
            .find(|known| known.name == service.name)
            .map_or(("", false), |known| (known.address.as_str(), known.enabled));
        let _ = run(&["-setautoproxyurl", &service.name, if address.is_empty() { NO_ADDRESS } else { address }]);
        let _ = run(&["-setautoproxystate", &service.name, if enabled { "on" } else { "off" }]);
    }
}

pub fn saved_backup() -> Option<Option<String>> {
    let saved = std::fs::read_to_string(backup_path()?).ok()?;
    Some(Some(saved.trim_end().to_owned()).filter(|state| !state.is_empty()))
}

pub fn save_backup(previous: Option<&str>) -> Result<(), TransportError> {
    let path = backup_path().ok_or_else(|| TransportError::SystemProxy("the home directory is unknown".to_owned()))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, previous.unwrap_or_default())?;
    Ok(())
}

pub fn drop_backup() {
    if let Some(path) = backup_path() {
        let _ = std::fs::remove_file(path);
    }
}

fn backup_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(BACKUP_FILE))
}

fn services() -> Vec<Service> {
    let Some(listing) = read(&["-listallnetworkservices"]) else {
        return Vec::new();
    };
    listed_names(&listing)
        .into_iter()
        .filter_map(|name| {
            let (address, enabled) = described(&read(&["-getautoproxyurl", name])?);
            Some(Service { name: name.to_owned(), address, enabled })
        })
        .collect()
}

fn listed_names(listing: &str) -> Vec<&str> {
    listing.lines().skip(1).map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('*')).collect()
}

fn described(answer: &str) -> (String, bool) {
    let field = |label: &str| answer.lines().find_map(|line| line.strip_prefix(label)).map(str::trim).unwrap_or_default();
    let address = field("URL:");
    (if address == "(null)" { String::new() } else { address.to_owned() }, field("Enabled:").eq_ignore_ascii_case("yes"))
}

fn encode(service: &Service) -> String {
    format!("{}\t{}\t{}", service.name, service.address, if service.enabled { "on" } else { "off" })
}

fn decode(line: &str) -> Option<Service> {
    let mut fields = line.split('\t');
    let name = fields.next().filter(|name| !name.is_empty())?;
    let address = fields.next()?;
    let enabled = fields.next()? == "on";
    Some(Service { name: name.to_owned(), address: address.to_owned(), enabled })
}

fn run_timed(arguments: &[&str]) -> Result<(bool, String, String), TransportError> {
    let mut child = Command::new(TOOL)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + CMD_TIMEOUT;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TransportError::SystemProxy("networksetup timed out".to_owned()));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    Ok((status.success(), stdout, stderr))
}

fn read(arguments: &[&str]) -> Option<String> {
    let (ok, stdout, _) = run_timed(arguments).ok()?;
    ok.then_some(stdout)
}

fn run(arguments: &[&str]) -> Result<(), TransportError> {
    let (ok, stdout, stderr) = run_timed(arguments)?;
    if ok {
        Ok(())
    } else {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        let message = if detail.is_empty() {
            "networksetup failed (administrator permission may be required)".to_owned()
        } else {
            format!("networksetup failed: {detail}")
        };
        Err(TransportError::SystemProxy(message))
    }
}
