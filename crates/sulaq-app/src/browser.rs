use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::proxy_control::{is_auto_target_label, parse_target_host_port};

const BROWSERS: &[&str] = &["Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium", "Vivaldi", "Arc", "Opera"];
const PAGES: &[(&str, &str)] = &[
    ("game-us.habbo.com", "https://www.habbo.com/hotel"),
    ("game-de.habbo.com", "https://www.habbo.de/hotel"),
    ("game-br.habbo.com", "https://www.habbo.com.br/hotel"),
    ("game-es.habbo.com", "https://www.habbo.es/hotel"),
    ("game-fi.habbo.com", "https://www.habbo.fi/hotel"),
    ("game-fr.habbo.com", "https://www.habbo.fr/hotel"),
    ("game-it.habbo.com", "https://www.habbo.it/hotel"),
    ("game-nl.habbo.com", "https://www.habbo.nl/hotel"),
    ("game-tr.habbo.com", "https://www.habbo.com.tr/hotel"),
    ("game-s2.habbo.com", "https://sandbox.habbo.com/hotel"),
];
const PATIENCE: Duration = Duration::from_secs(5);

static OPEN: Mutex<Vec<u32>> = Mutex::new(Vec::new());

pub enum Plan {
    Present,
    Embedded(PathBuf),
    Start(PathBuf),
}

pub struct Opened {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

impl Opened {
    fn is_alive(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    pub fn open_tab(&mut self, slot: usize, page: Option<&str>) -> bool {
        if !self.is_alive() {
            return false;
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return false;
        };
        let line = match page {
            Some(url) if !url.is_empty() => format!("OPEN {slot} {url}\n"),
            _ => format!("OPEN {slot}\n"),
        };
        stdin.write_all(line.as_bytes()).is_ok() && stdin.flush().is_ok()
    }

    pub fn close_tab(&mut self, slot: usize) -> bool {
        if !self.is_alive() {
            return false;
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return false;
        };
        let line = format!("CLOSE {slot}\n");
        stdin.write_all(line.as_bytes()).is_ok() && stdin.flush().is_ok()
    }

    pub fn label_tab(&mut self, slot: usize, label: &str) {
        if !self.is_alive() {
            return;
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return;
        };
        let clean: String = label
            .chars()
            .filter(|ch| !matches!(ch, '\r' | '\n'))
            .take(40)
            .collect();
        if clean.is_empty() {
            return;
        }
        let line = format!("LABEL {slot} {clean}\n");
        let _ = stdin.write_all(line.as_bytes());
        let _ = stdin.flush();
    }
}

pub fn plan() -> Option<Plan> {
    if held_back() {
        return Some(Plan::Present);
    }
    if supports_webview_proxy()
        && let Some(helper) = embedded_binary()
    {
        return Some(Plan::Embedded(helper));
    }
    installed().map(Plan::Start)
}

pub fn open_embedded<F>(
    executable: &Path,
    slot: usize,
    page: Option<String>,
    proxy_addr: SocketAddr,
    ca_path: &Path,
    match_domains: &[String],
    on_tab_closed: F,
) -> std::io::Result<Opened>
where
    F: Fn(usize) + Send + 'static,
{
    let mut command = Command::new(executable);
    command
        .arg("--slot")
        .arg(slot.to_string())
        .arg("--proxy-host")
        .arg(proxy_addr.ip().to_string())
        .arg("--proxy-port")
        .arg(proxy_addr.port().to_string())
        .arg("--key-url")
        .arg(format!("http://{proxy_addr}/__sulaq_key"))
        .env("SULAQ_KEY_TOKEN", sulaq_transport::rc4::key_token());
    if !match_domains.is_empty() {
        command.arg("--match-domains").arg(match_domains.join(","));
    }
    if ca_path.is_file() {
        command.arg("--ca").arg(ca_path);
    }
    if let Some(page) = page {
        command.arg("--url").arg(page);
    }
    crate::logfile::write(
        "browser",
        &format!("launch embedded {} slot={slot} proxy={proxy_addr}", executable.display()),
    );
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdin = child.stdin.take();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if let Some(rest) = line.trim().strip_prefix("CLOSED ")
                    && let Ok(slot_num) = rest.trim().parse::<usize>()
                    && slot_num >= 1
                {
                    on_tab_closed(slot_num - 1);
                }
            }
        });
    }
    if let Ok(mut open) = OPEN.lock() {
        open.push(child.id());
    }
    Ok(Opened {
        child: Some(child),
        stdin,
    })
}

pub fn hotel_page(target: &str, last_hotel: &str) -> Option<String> {
    let target = target.trim();
    let host = if target.is_empty() || is_auto_target_label(target) {
        if last_hotel.is_empty() {
            return None;
        }
        last_hotel.to_owned()
    } else {
        parse_target_host_port(target, 30001)?.0
    };
    PAGES.iter().find(|(game, _)| game.eq_ignore_ascii_case(&host)).map(|(_, page)| (*page).to_owned())
}

pub fn is_hotel(host: &str) -> bool {
    PAGES.iter().any(|(game, _)| game.eq_ignore_ascii_case(host))
}

pub fn open(
    executable: &Path,
    profile: &Path,
    page: Option<String>,
    pac_url: Option<&str>,
) -> std::io::Result<Opened> {
    std::fs::create_dir_all(profile)?;
    std::fs::set_permissions(profile, std::fs::Permissions::from_mode(0o700))?;
    clear_stale_singleton(profile);
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?.port();
    let mut folder = OsString::from("--user-data-dir=");
    folder.push(profile);
    let mut command = Command::new(executable);
    command
        .arg(format!("--remote-debugging-port={port}"))
        .arg(folder)
        .args(["--no-first-run", "--no-default-browser-check"]);
    if let Some(pac) = pac_url {
        command.arg(format!("--proxy-pac-url={pac}"));
    }
    if let Some(page) = page {
        command.arg(page);
    }
    crate::logfile::write(
        "browser",
        &format!(
            "launch {} port={port} pac={}",
            executable.display(),
            pac_url.unwrap_or("none")
        ),
    );
    let child = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    if let Ok(mut open) = OPEN.lock() {
        open.push(child.id());
    }
    Ok(Opened {
        child: Some(child),
        stdin: None,
    })
}

fn clear_stale_singleton(profile: &Path) {
    let lock = profile.join("SingletonLock");
    let Ok(target) = std::fs::read_link(&lock) else {
        return;
    };
    let text = target.to_string_lossy();
    let alive = text
        .rsplit_once('-')
        .and_then(|(_, pid)| pid.parse::<u32>().ok())
        .is_some_and(process_alive);
    if !alive {
        for name in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
            let _ = std::fs::remove_file(profile.join(name));
        }
    }
}

fn process_alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub fn close_all() {
    let pids = OPEN.lock().map(|mut open| std::mem::take(&mut *open)).unwrap_or_default();
    for pid in pids {
        ask_to_quit(pid);
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        self.stdin.take();
        let Some(mut child) = self.child.take() else {
            return;
        };
        let pid = child.id();
        if let Ok(mut open) = OPEN.lock() {
            open.retain(|&known| known != pid);
        }
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        ask_to_quit(pid);
        std::thread::spawn(move || {
            let deadline = Instant::now() + PATIENCE;
            while Instant::now() < deadline {
                if !matches!(child.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = child.kill();
            let _ = child.wait();
        });
    }
}

fn ask_to_quit(pid: u32) {
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn installed() -> Option<PathBuf> {
    let mut folders = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) {
        folders.push(PathBuf::from(home).join("Applications"));
    }
    BROWSERS
        .iter()
        .flat_map(|name| folders.iter().map(move |folder| folder.join(format!("{name}.app/Contents/MacOS/{name}"))))
        .find(|executable| executable.is_file())
}

fn embedded_binary() -> Option<PathBuf> {
    let helper = std::env::current_exe().ok()?.parent()?.join("sulaq-browser");
    helper.is_file().then_some(helper)
}

fn supports_webview_proxy() -> bool {
    let Ok(output) = Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .is_some_and(|major| major >= 14)
}

fn held_back() -> bool {
    cfg!(feature = "debug-tools") && std::env::var_os("SULAQ_CAPTURE_SHOTS").is_some()
}
