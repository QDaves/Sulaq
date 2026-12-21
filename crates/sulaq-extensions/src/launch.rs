use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, oneshot};
use tracing::warn;

use crate::cookies::CookieJar;
use crate::java;
use crate::job::ProcessGroup;

const COMMAND_FILE: &str = "command.txt";
const WORKDIR: &str = "extension";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingRuntime {
    Java { version: u32 },
    JavaFx { version: u32 },
    Python,
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone)]
pub enum LaunchEvent {
    Started { filename: String, port: u16 },
    Output { filename: String, port: u16, stream: Stream, line: String },
    Exited { filename: String, port: u16, code: Option<i32> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    Folder { filename: String, path: PathBuf },
    File { filename: String, path: PathBuf },
}

impl Installed {
    pub fn filename(&self) -> &str {
        match self {
            Self::Folder { filename, .. } | Self::File { filename, .. } => filename,
        }
    }

    pub fn path(&self) -> &Path {
        match self {
            Self::Folder { path, .. } | Self::File { path, .. } => path,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    #[error("{0} is not installed")]
    Missing(String),
    #[error("{0} has no runnable command")]
    NoCommand(String),
    #[error("{0} is already running")]
    Running(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    program: String,
    args: Vec<String>,
    workdir: Option<PathBuf>,
    required: bool,
    stamp_files: &'static [&'static str],
}

struct Running {
    generation: u64,
    cookie: String,
    stop: oneshot::Sender<()>,
    group: Arc<ProcessGroup>,
}

type Instance = (String, u16);

pub struct Launcher {
    root: PathBuf,
    cookies: Arc<CookieJar>,
    running: Mutex<HashMap<Instance, Running>>,
    generation: AtomicU64,
    events: broadcast::Sender<LaunchEvent>,
}

impl Launcher {
    pub fn new(root: PathBuf, cookies: Arc<CookieJar>) -> io::Result<Arc<Self>> {
        std::fs::create_dir_all(&root)?;
        let (events, _) = broadcast::channel(4096);
        Ok(Arc::new(Self { root, cookies, running: Mutex::new(HashMap::new()), generation: AtomicU64::new(0), events }))
    }

    pub fn cookies(&self) -> &Arc<CookieJar> {
        &self.cookies
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LaunchEvent> {
        self.events.subscribe()
    }

    fn running(&self) -> MutexGuard<'_, HashMap<Instance, Running>> {
        self.running.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn is_running(&self, filename: &str, port: u16) -> bool {
        self.running().contains_key(&(filename.to_owned(), port))
    }

    pub fn running_ports(&self, filename: &str) -> Vec<u16> {
        let mut ports: Vec<u16> =
            self.running().keys().filter(|(name, _)| name == filename).map(|(_, port)| *port).collect();
        ports.sort_unstable();
        ports
    }

    pub fn installed(&self) -> io::Result<Vec<Installed>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            let filename = entry.file_name().to_string_lossy().into_owned();
            if filename.starts_with('.') {
                continue;
            }
            if path.is_dir() {
                if path.join(COMMAND_FILE).is_file() {
                    found.push(Installed::Folder { filename, path });
                }
            } else if runner(&filename).is_some() {
                found.push(Installed::File { filename, path });
            }
        }
        found.sort_by(|a, b| a.filename().cmp(b.filename()));
        Ok(found)
    }

    pub fn recommended_java_version(&self, filename: &str) -> u32 {
        let Some(item) = self.installed().ok().and_then(|list| {
            list.into_iter().find(|entry| entry.filename() == filename)
        }) else {
            return 11;
        };
        let Some(steps) = plan(&item, 0, "") else {
            return 11;
        };
        for step in steps {
            if step.args.first().map(String::as_str) == Some("-jar")
                && let Some(jar) = step.args.get(1)
            {
                let jar_path = step
                    .workdir
                    .as_ref()
                    .map(|dir| dir.join(jar))
                    .unwrap_or_else(|| PathBuf::from(jar));
                let (min_major, _) = java::jar_requirements(&jar_path);
                return java::recommended_lts(min_major);
            }
        }
        11
    }

    pub fn missing_runtime(&self, filename: &str) -> Option<MissingRuntime> {
        let item = self.installed().ok()?.into_iter().find(|entry| entry.filename() == filename)?;
        let steps = plan(&item, 0, "")?;
        for step in steps {
            if !step.required {
                continue;
            }
            let base = Path::new(&step.program)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or(&step.program)
                .to_ascii_lowercase();
            if base == "java" || base == "javaw" {
                let jar_info = if step.args.first().map(String::as_str) == Some("-jar")
                    && let Some(jar) = step.args.get(1)
                {
                    let jar_path = step
                        .workdir
                        .as_ref()
                        .map(|dir| dir.join(jar))
                        .unwrap_or_else(|| PathBuf::from(jar));
                    Some(java::jar_requirements(&jar_path))
                } else {
                    None
                };
                if let Some((min_major, uses_javafx)) = jar_info {
                    let lts = java::recommended_lts(min_major);
                    if !program_available(&step.program) {
                        return Some(if uses_javafx {
                            MissingRuntime::JavaFx { version: lts }
                        } else {
                            MissingRuntime::Java { version: lts }
                        });
                    }
                    if uses_javafx && !java::has_compatible_runtime(min_major, true) {
                        return Some(MissingRuntime::JavaFx { version: lts });
                    }
                    if !uses_javafx && !java::has_compatible_runtime(min_major, false) {
                        return Some(MissingRuntime::Java { version: lts });
                    }
                } else if !java::has_compatible_runtime(8, false) {
                    return Some(MissingRuntime::Java { version: 11 });
                }
            } else if matches!(base.as_str(), "python" | "python3" | "py") {
                if !program_available(&step.program) {
                    return Some(MissingRuntime::Python);
                }
            } else if matches!(base.as_str(), "node" | "npm" | "npx")
                && !program_available(&step.program)
            {
                return Some(MissingRuntime::Node);
            }
        }
        None
    }

    pub async fn start_all(self: &Arc<Self>, port: u16) -> Vec<(String, LaunchError)> {
        let mut failures = Vec::new();
        let installed = match self.installed() {
            Ok(list) => list,
            Err(error) => return vec![(String::new(), error.into())],
        };
        for item in installed {
            let filename = item.filename().to_owned();
            if let Err(error) = self.start(&filename, port) {
                warn!(%filename, %error, "extension failed to start");
                failures.push((filename, error));
            }
        }
        failures
    }

    pub fn start(self: &Arc<Self>, filename: &str, port: u16) -> Result<(), LaunchError> {
        let item = self
            .installed()?
            .into_iter()
            .find(|item| item.filename() == filename)
            .ok_or_else(|| LaunchError::Missing(filename.to_owned()))?;
        let cookie = self.cookies.issue(filename);
        let Some(steps) = plan(&item, port, &cookie) else {
            self.cookies.revoke_one(filename, &cookie);
            return Err(LaunchError::NoCommand(filename.to_owned()));
        };

        let group = match ProcessGroup::new() {
            Ok(group) => Arc::new(group),
            Err(error) => {
                self.cookies.revoke_one(filename, &cookie);
                return Err(error.into());
            }
        };
        let (stop, stopped) = oneshot::channel();
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let key = (filename.to_owned(), port);
        {
            let mut running = self.running();
            if running.contains_key(&key) {
                drop(running);
                self.cookies.revoke_one(filename, &cookie);
                return Err(LaunchError::Running(filename.to_owned()));
            }
            running.insert(
                key.clone(),
                Running {
                    generation,
                    cookie: cookie.clone(),
                    stop,
                    group: Arc::clone(&group),
                },
            );
        }
        let _ = self.events.send(LaunchEvent::Started { filename: filename.to_owned(), port });

        let launcher = Arc::clone(self);
        let name = filename.to_owned();
        tokio::spawn(async move {
            let current = || launcher.running().get(&key).is_some_and(|entry| entry.generation == generation);
            let mut stopped = stopped;
            let mut code = None;
            let last = steps.len() - 1;
            for (index, step) in steps.iter().enumerate() {
                if !current() {
                    break;
                }
                let child = match launcher.spawn(&name, port, step) {
                    Ok(child) => child,
                    Err(error) => {
                        let _ = launcher.events.send(LaunchEvent::Output {
                            filename: name.clone(),
                            port,
                            stream: Stream::Stderr,
                            line: format!("{}: {error}", step.program),
                        });
                        break;
                    }
                };
                let _ = group.adopt(&child);
                let (finished, interrupted) = watch(child, &mut stopped).await;
                code = finished;
                if !interrupted
                    && finished == Some(0)
                    && !step.stamp_files.is_empty()
                    && let Some(workdir) = &step.workdir
                {
                    setup::save_stamp(workdir, step.stamp_files);
                }
                if interrupted || (index < last && finished != Some(0) && step.required) {
                    break;
                }
            }
            while group.active() > 0 && current() {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            {
                let mut running = launcher.running();
                if running.get(&key).is_some_and(|entry| entry.generation == generation) {
                    running.remove(&key);
                }
            }
            launcher.cookies.revoke_one(&name, &cookie);
            let _ = launcher.events.send(LaunchEvent::Exited { filename: name, port, code });
        });
        Ok(())
    }

    fn spawn(&self, filename: &str, port: u16, step: &Plan) -> io::Result<Child> {
        let mut command = build(step);
        command
            .env_remove("NoDefaultCurrentDirectoryInExePath")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        ProcessGroup::prepare(&mut command);
        let mut child = command.spawn()?;
        self.forward(filename, port, Stream::Stdout, child.stdout.take());
        self.forward(filename, port, Stream::Stderr, child.stderr.take());
        Ok(child)
    }

    fn stop_instance(&self, filename: &str, port: u16) -> Option<Arc<ProcessGroup>> {
        let running = self.running().remove(&(filename.to_owned(), port))?;
        self.cookies.revoke_one(filename, &running.cookie);
        running.group.terminate();
        let _ = running.stop.send(());
        Some(running.group)
    }

    pub fn stop(&self, filename: &str, port: u16) -> bool {
        self.stop_instance(filename, port).is_some()
    }

    pub fn stop_everywhere(&self, filename: &str) -> bool {
        let mut stopped = false;
        for port in self.running_ports(filename) {
            stopped |= self.stop(filename, port);
        }
        stopped
    }

    fn stop_and_wait(&self, filename: &str) {
        let groups: Vec<Arc<ProcessGroup>> = self
            .running_ports(filename)
            .into_iter()
            .filter_map(|port| self.stop_instance(filename, port))
            .collect();
        if groups.is_empty() {
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while groups.iter().any(|group| group.active() > 0) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    pub fn stop_port(&self, port: u16) {
        let names: Vec<String> = self.running().keys().filter(|(_, owner)| *owner == port).map(|(name, _)| name.clone()).collect();
        for name in names {
            self.stop(&name, port);
        }
    }

    pub fn stop_all(&self) {
        let instances: Vec<Instance> = self.running().keys().cloned().collect();
        for (name, port) in instances {
            self.stop(&name, port);
        }
    }

    pub async fn restart(self: &Arc<Self>, filename: &str, port: u16) -> Result<(), LaunchError> {
        let mut events = self.subscribe();
        if self.stop(filename, port) {
            let wait_exit = async {
                loop {
                    match events.recv().await {
                        Ok(LaunchEvent::Exited { filename: name, port: exited, .. }) if name == filename && exited == port => {
                            break;
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            };
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), wait_exit).await;
        }
        self.start(filename, port)
    }

    pub fn install_file(&self, source: &Path) -> io::Result<String> {
        let name = source
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file name is not valid"))?;
        let (stem, extension) = name
            .rsplit_once('.')
            .filter(|(_, extension)| runner(&format!("x.{extension}")).is_some())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unsupported extension file"))?;
        let suffix: String = (0..12).map(|_| char::from(b'0' + rand::random_range(0..10u8))).collect();
        let filename = format!("{stem}-{suffix}.{extension}");
        std::fs::copy(source, self.root.join(&filename))?;
        Ok(filename)
    }

    pub fn uninstall(&self, filename: &str) -> io::Result<()> {
        if !crate::store::safe_component(filename) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "path escapes extension directory"));
        }
        self.stop_and_wait(filename);
        self.cookies.revoke(filename);
        let path = self.root.join(filename);
        if path.parent() != Some(self.root.as_path()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "path escapes extension directory"));
        }
        if path.is_dir() {
            let trash = self.root.join(format!(".removing-{filename}-{}", rand::random::<u32>()));
            retry_fs(|| std::fs::rename(&path, &trash))?;
            if let Err(error) = retry_fs(|| std::fs::remove_dir_all(&trash)) {
                tracing::warn!(%error, path = %trash.display(), "leftover extension trash folder");
            }
            Ok(())
        } else {
            retry_fs(|| std::fs::remove_file(&path))
        }
    }

    fn forward<R>(&self, filename: &str, port: u16, stream: Stream, source: Option<R>)
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let Some(source) = source else {
            return;
        };
        let events = self.events.clone();
        let filename = filename.to_owned();
        tokio::spawn(async move {
            let mut reader = BufReader::new(source);
            while let Some(line) = read_capped_line(&mut reader).await {
                let _ = events.send(LaunchEvent::Output { filename: filename.clone(), port, stream, line });
            }
        });
    }
}

impl Drop for Launcher {
    fn drop(&mut self) {
        self.stop_all();
    }
}

async fn watch(mut child: Child, stopped: &mut oneshot::Receiver<()>) -> (Option<i32>, bool) {
    tokio::select! {
        status = child.wait() => (status.ok().and_then(|status| status.code()), false),
        _ = stopped => {
            let _ = child.kill().await;
            (None, true)
        }
    }
}

pub const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };
pub const NATIVE_EXTENSION: &str = if cfg!(windows) { "exe" } else { "sh" };

fn runner(filename: &str) -> Option<&'static [&'static str]> {
    let extension = filename.rsplit_once('.')?.1.to_ascii_lowercase();
    match extension.as_str() {
        "jar" => Some(&["java", "-jar"]),
        "py" => Some(&[PYTHON]),
        "py3" => Some(&["python3"]),
        "js" => Some(&["node"]),
        native if native == NATIVE_EXTENSION => Some(&[]),
        _ => None,
    }
}

fn plan(item: &Installed, port: u16, cookie: &str) -> Option<Vec<Plan>> {
    match item {
        Installed::Folder { filename, path } => {
            let raw = std::fs::read_to_string(path.join(COMMAND_FILE)).ok()?;
            let template: Vec<String> = serde_json::from_str(&raw).ok()?;
            let port = port.to_string();
            let mut argv: Vec<String> = template
                .into_iter()
                .map(|part| {
                    part.replace("{port}", &port)
                        .replace("{filename}", filename)
                        .replace("{cookie}", cookie)
                })
                .collect();
            let workdir = path.join(WORKDIR);
            if let Some(steps) = setup::replace(&argv, &workdir) {
                return Some(steps);
            }
            if argv.first().map(String::as_str) == Some("java")
                && argv.get(1).map(String::as_str) == Some("-jar")
                && let Some(jar) = argv.get(2)
                && let Some(java) = java::java_for_jar(&workdir.join(jar))
            {
                argv[0] = java.to_string_lossy().into_owned();
            }
            Some(vec![Plan::new(argv, Some(workdir))?])
        }
        Installed::File { filename, path } => {
            let prefix = runner(filename)?;
            let absolute = path.to_string_lossy().into_owned();
            let mut argv: Vec<String> = prefix.iter().map(|part| (*part).to_owned()).collect();
            argv.push(absolute);
            argv.extend(["-p".into(), port.to_string(), "-f".into(), filename.clone(), "-c".into(), cookie.to_owned()]);
            if prefix.first() == Some(&"java")
                && let Some(java) = java::java_for_jar(path)
            {
                argv[0] = java.to_string_lossy().into_owned();
            }
            Some(vec![Plan::new(argv, None)?])
        }
    }
}

impl Plan {
    fn new(mut argv: Vec<String>, workdir: Option<PathBuf>) -> Option<Self> {
        if argv.is_empty() {
            return None;
        }
        let program = argv.remove(0);
        Some(Self { program, args: argv, workdir, required: true, stamp_files: &[] })
    }

    fn optional(mut self) -> Self {
        self.required = false;
        self
    }

    fn with_stamp_files(mut self, files: &'static [&'static str]) -> Self {
        self.stamp_files = files;
        self
    }
}

mod setup {
    use std::path::{Path, PathBuf};

    use super::Plan;

    const NODE_SETUP: &str = "NodeExtensionSetup.jar";
    const PYTHON_SETUP: &str = "PyExtensionSetup.jar";
    const DEPS_STAMP: &str = ".sulaq-deps-stamp";
    const NODE_MANIFESTS: &[&str] = &["package.json", "package-lock.json"];
    const PYTHON_MANIFESTS: &[&str] = &["requirements.txt"];

    pub(super) fn replace(argv: &[String], workdir: &Path) -> Option<Vec<Plan>> {
        if argv.first().map(String::as_str) != Some("java") || argv.get(1).map(String::as_str) != Some("-jar") {
            return None;
        }
        let rest = argv.get(3..)?;
        match argv.get(2)?.as_str() {
            NODE_SETUP => node(rest, workdir),
            PYTHON_SETUP => python(rest, workdir),
            _ => None,
        }
    }

    pub(super) fn save_stamp(workdir: &Path, files: &[&str]) {
        if let Some((path, value)) = manifest_stamp(workdir, files)
            && let Err(error) = std::fs::write(&path, value)
        {
            tracing::warn!(path = %path.display(), %error, "failed to write extension dependency stamp");
        }
    }

    fn argument<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
        let at = args.iter().position(|arg| names.iter().any(|name| arg.eq_ignore_ascii_case(name)))?;
        args.get(at + 1).map(String::as_str)
    }

    fn identity(args: &[String]) -> Option<Vec<String>> {
        let mut out = vec!["-p".to_owned(), argument(args, &["-p", "--port"])?.to_owned()];
        if let Some(file) = argument(args, &["-f", "--filename"]) {
            out.extend(["-f".to_owned(), file.to_owned()]);
        }
        if let Some(cookie) = argument(args, &["-c", "--auth-token"]) {
            out.extend(["-c".to_owned(), cookie.to_owned()]);
        }
        Some(out)
    }

    fn npm() -> &'static str {
        if cfg!(windows) { "npm.cmd" } else { "npm" }
    }

    fn manifest_stamp(workdir: &Path, files: &[&str]) -> Option<(PathBuf, String)> {
        let mut hash: u64 = 0xcbf29ce484222325;
        let mut any = false;
        let mut total_len: u64 = 0;
        for name in files {
            let Ok(bytes) = std::fs::read(workdir.join(name)) else {
                continue;
            };
            if bytes.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            any = true;
            total_len = total_len.wrapping_add(bytes.len() as u64);
            for &byte in name.as_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100000001b3);
            }
            hash ^= 0xff;
            hash = hash.wrapping_mul(0x100000001b3);
            for &byte in &bytes {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100000001b3);
            }
        }
        any.then(|| (workdir.join(DEPS_STAMP), format!("{total_len}:{hash:016x}")))
    }

    fn stamp_matches(path: &Path, expected: &str) -> bool {
        std::fs::read_to_string(path).is_ok_and(|saved| saved.trim() == expected)
    }

    fn needs_node_modules(workdir: &Path) -> bool {
        let Ok(raw) = std::fs::read_to_string(workdir.join("package.json")) else {
            return false;
        };
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return true;
        };
        ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
            .iter()
            .any(|key| doc.get(*key).and_then(|val| val.as_object()).is_some_and(|map| !map.is_empty()))
    }

    fn node(args: &[String], workdir: &Path) -> Option<Vec<Plan>> {
        let identity = identity(args)?;
        let mut steps = Vec::new();
        if needs_node_modules(workdir)
            && let Some((stamp_path, stamp_value)) = manifest_stamp(workdir, NODE_MANIFESTS)
            && !(workdir.join("node_modules").is_dir() && stamp_matches(&stamp_path, &stamp_value))
        {
            let install = Plan::new(vec![npm().into(), "install".into()], Some(workdir.to_path_buf()))?
                .optional()
                .with_stamp_files(NODE_MANIFESTS);
            steps.push(install);
        }
        let run = if let Some(script) = argument(args, &["-npm", "--npm-run"]) {
            let mut argv = vec![npm().to_owned(), "run".into(), script.to_owned(), "--".into()];
            argv.extend(identity);
            argv
        } else {
            let entry = argument(args, &["-e", "--extension"])?;
            let mut argv = vec!["node".to_owned(), entry.to_owned()];
            argv.extend(identity);
            argv
        };
        steps.push(Plan::new(run, Some(workdir.to_path_buf()))?);
        Some(steps)
    }

    fn python(args: &[String], workdir: &Path) -> Option<Vec<Plan>> {
        let identity = identity(args)?;
        let entry = argument(args, &["-e", "--extension"])?;
        let mut steps = Vec::new();
        if let Some((stamp_path, stamp_value)) = manifest_stamp(workdir, PYTHON_MANIFESTS)
            && !stamp_matches(&stamp_path, &stamp_value)
        {
            let install = [super::PYTHON, "-m", "pip", "install", "-r", "requirements.txt"]
                .map(str::to_owned)
                .to_vec();
            steps.push(
                Plan::new(install, Some(workdir.to_path_buf()))?
                    .optional()
                    .with_stamp_files(PYTHON_MANIFESTS),
            );
        }
        let mut run = vec![super::PYTHON.to_owned(), entry.to_owned()];
        run.extend(identity);
        steps.push(Plan::new(run, Some(workdir.to_path_buf()))?);
        Some(steps)
    }
}

const MAX_LINE: usize = 16 * 1024;

fn decode_output(bytes: &[u8], truncated: bool) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(error) if truncated && error.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..error.valid_up_to()]).into_owned()
        }
        Err(_) => decode_legacy(bytes),
    }
}

#[cfg(windows)]
fn decode_legacy(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{CP_ACP, CP_OEMCP, MultiByteToWideChar};

    let Ok(length) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    let code_page = if bytes.iter().any(|byte| (0x80..=0x9f).contains(byte)) { CP_OEMCP } else { CP_ACP };
    let needed = unsafe { MultiByteToWideChar(code_page, 0, bytes.as_ptr(), length, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe { MultiByteToWideChar(code_page, 0, bytes.as_ptr(), length, wide.as_mut_ptr(), needed) };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    String::from_utf16_lossy(&wide[..written as usize])
}

#[cfg(not(windows))]
fn decode_legacy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

async fn read_capped_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Option<String> {
    let mut line = Vec::new();
    let mut truncated = false;
    loop {
        let available = reader.fill_buf().await.ok()?;
        if available.is_empty() {
            return (!line.is_empty()).then(|| finish_line(line, truncated));
        }
        let (chunk, consumed, done) = match available.iter().position(|&byte| byte == b'\n') {
            Some(end) => (&available[..end], end + 1, true),
            None => (available, available.len(), false),
        };
        let room = MAX_LINE.saturating_sub(line.len());
        truncated |= chunk.len() > room;
        line.extend_from_slice(&chunk[..chunk.len().min(room)]);
        reader.consume(consumed);
        if done {
            return Some(finish_line(line, truncated));
        }
    }
}

fn finish_line(mut line: Vec<u8>, truncated: bool) -> String {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let mut text = decode_output(&line, truncated);
    if truncated {
        text.push('…');
    }
    text
}

fn build(plan: &Plan) -> Command {
    let mut command = Command::new(&plan.program);
    #[cfg(windows)]
    {
        let batch = std::path::Path::new(&plan.program)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("cmd") || extension.eq_ignore_ascii_case("bat"));
        if batch {
            command.args(&plan.args);
        } else {
            for arg in &plan.args {
                command.raw_arg(java_quote(arg));
            }
        }
    }
    #[cfg(not(windows))]
    command.args(&plan.args);
    if let Some(workdir) = &plan.workdir {
        command.current_dir(workdir);
    }
    command
}

#[cfg_attr(not(windows), allow(dead_code))]
fn java_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_owned();
    }
    let quoted = arg.len() >= 2 && arg.starts_with('"') && arg.ends_with('"');
    if quoted || !arg.contains([' ', '\t']) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 3);
    out.push('"');
    out.push_str(arg);
    if arg.ends_with('\\') {
        out.push('\\');
    }
    out.push('"');
    out
}

fn program_available(program: &str) -> bool {
    let path = Path::new(program);
    if program.contains(std::path::MAIN_SEPARATOR) || program.contains('/') {
        return path.is_file();
    }
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        for ext in [".exe", ".cmd", ".bat"] {
            if dir.join(format!("{program}{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}

fn retry_fs<F>(mut op: F) -> io::Result<()>
where
    F: FnMut() -> io::Result<()>,
{
    let mut attempt = 0u32;
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(error) => {
                let locked = error.kind() == io::ErrorKind::PermissionDenied
                    || matches!(error.raw_os_error(), Some(5 | 32 | 145));
                if !locked || attempt >= 25 {
                    return Err(error);
                }
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workdir(tag: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sulaq_launch_{tag}_{}_{stamp}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn skips_npm_install_after_deps_stamp_matches() {
        let dir = temp_workdir("node");
        std::fs::write(dir.join("package.json"), r#"{"dependencies":{"ws":"^8.0.0"}}"#).unwrap();
        let argv: Vec<String> = ["java", "-jar", "NodeExtensionSetup.jar", "-e", "index.js", "-p", "9092"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let first = setup::replace(&argv, &dir).unwrap();
        assert_eq!(first.len(), 2);
        assert!(!first[0].stamp_files.is_empty());

        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(dir.join("package-lock.json"), r#"{"lockfileVersion":3}"#).unwrap();
        setup::save_stamp(&dir, first[0].stamp_files);

        let second = setup::replace(&argv, &dir).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].program, "node");

        std::fs::write(dir.join("package.json"), r#"{"dependencies":{"ws":"^9.0.0"}}"#).unwrap();
        let third = setup::replace(&argv, &dir).unwrap();
        assert_eq!(third.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_pip_install_after_requirements_stamp_matches() {
        let dir = temp_workdir("py");
        std::fs::write(dir.join("requirements.txt"), "g-python==0.1.0\n").unwrap();
        let argv: Vec<String> = ["java", "-jar", "PyExtensionSetup.jar", "-e", "main.py", "-p", "9092"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let first = setup::replace(&argv, &dir).unwrap();
        assert_eq!(first.len(), 2);
        setup::save_stamp(&dir, first[0].stamp_files);

        let second = setup::replace(&argv, &dir).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].program, PYTHON);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
