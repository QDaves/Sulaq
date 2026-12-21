#[cfg(not(windows))]
use std::process::ExitCode;

#[cfg(not(windows))]
use sulaq_transport::TransportError;
#[cfg(not(windows))]
use sulaq_transport::hosts::{HostRedirect, HostsFile};
#[cfg(not(windows))]
use sulaq_transport::process::is_sulaq_process;

#[cfg(not(windows))]
pub fn worker_main() -> Option<ExitCode> {
    None
}

#[cfg(not(windows))]
pub fn apply_hosts(hosts: &HostsFile, redirects: &[HostRedirect]) -> Result<(), TransportError> {
    hosts.apply(redirects, is_sulaq_process)
}

#[cfg(not(windows))]
pub fn release_hosts(hosts: &HostsFile) -> Result<(), TransportError> {
    hosts.release(is_sulaq_process)
}

#[cfg(windows)]
pub use win::{apply_hosts, release_hosts, worker_main};

#[cfg(windows)]
mod win {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use rand::Rng;
    use sulaq_transport::TransportError;
    use sulaq_transport::hosts::{HostRedirect, HostsFile, is_valid_hostname};
    use sulaq_transport::process::is_sulaq_process;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, GetLastError, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, INFINITE, OpenProcess, OpenProcessToken, PROCESS_SYNCHRONIZE,
        WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const WORKER_FLAG: &str = "--hosts-helper";

    struct Link {
        writer: TcpStream,
        reader: BufReader<TcpStream>,
    }

    static HELPER: OnceLock<Mutex<Option<Link>>> = OnceLock::new();

    fn helper_slot() -> &'static Mutex<Option<Link>> {
        HELPER.get_or_init(|| Mutex::new(None))
    }

    pub fn worker_main() -> Option<ExitCode> {
        let mut args = std::env::args_os();
        let _ = args.next();
        if args.next().and_then(|v| v.into_string().ok()).as_deref() != Some(WORKER_FLAG) {
            return None;
        }
        let parent_pid: u32 = match args.next().and_then(|v| v.into_string().ok()).and_then(|s| s.parse().ok()) {
            Some(pid) if pid > 0 => pid,
            _ => return Some(ExitCode::from(2)),
        };
        let port: u16 = match args.next().and_then(|v| v.into_string().ok()).and_then(|s| s.parse().ok()) {
            Some(p) if p > 0 => p,
            _ => return Some(ExitCode::from(2)),
        };
        let Some(token_path) = args.next().map(PathBuf::from) else {
            return Some(ExitCode::from(2));
        };
        let code = run_worker(parent_pid, port, token_path);
        Some(code)
    }

    pub fn apply_hosts(hosts: &HostsFile, redirects: &[HostRedirect]) -> Result<(), TransportError> {
        let mut guard = helper_slot().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(conn) = guard.as_mut() {
            match send_apply(conn, redirects) {
                Ok(res) => return res,
                Err(_) => *guard = None,
            }
        }
        match hosts.apply(redirects, is_sulaq_process) {
            Ok(()) => Ok(()),
            Err(TransportError::HostTaken(domain)) => Err(TransportError::HostTaken(domain)),
            Err(TransportError::Hosts(msg)) => {
                if is_elevated() || hosts.path() != HostsFile::system().path() {
                    return Err(TransportError::Hosts(msg));
                }
                let mut conn = spawn_helper()?;
                let outcome = send_apply(&mut conn, redirects)
                    .map_err(|e| TransportError::Hosts(format!("hosts helper failed: {e}")))?;
                *guard = Some(conn);
                outcome
            }
            Err(other) => Err(other),
        }
    }

    pub fn release_hosts(hosts: &HostsFile) -> Result<(), TransportError> {
        let mut guard = helper_slot().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(conn) = guard.as_mut() {
            match send_release(conn) {
                Ok(res) => return res,
                Err(_) => *guard = None,
            }
        }
        match hosts.release(is_sulaq_process) {
            Ok(()) => Ok(()),
            Err(TransportError::Hosts(msg)) => {
                if is_elevated() || hosts.path() != HostsFile::system().path() {
                    return Err(TransportError::Hosts(msg));
                }
                let mut conn = spawn_helper()?;
                let outcome = send_release(&mut conn)
                    .map_err(|e| TransportError::Hosts(format!("hosts helper failed: {e}")))?;
                *guard = Some(conn);
                outcome
            }
            Err(other) => Err(other),
        }
    }

    fn send_apply(conn: &mut Link, redirects: &[HostRedirect]) -> std::io::Result<Result<(), TransportError>> {
        let mut line = String::from("apply");
        for item in redirects {
            line.push(' ');
            line.push_str(&item.local_ip.to_string());
            line.push(' ');
            line.push_str(&item.domain);
        }
        line.push('\n');
        conn.writer.write_all(line.as_bytes())?;
        conn.writer.flush()?;
        read_reply(&mut conn.reader)
    }

    fn send_release(conn: &mut Link) -> std::io::Result<Result<(), TransportError>> {
        conn.writer.write_all(b"release\n")?;
        conn.writer.flush()?;
        read_reply(&mut conn.reader)
    }

    fn read_reply(reader: &mut BufReader<TcpStream>) -> std::io::Result<Result<(), TransportError>> {
        let mut reply = String::new();
        let n = reader.read_line(&mut reply)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "helper closed"));
        }
        let trimmed = reply.trim();
        if trimmed == "ok" {
            Ok(Ok(()))
        } else if let Some(domain) = trimmed.strip_prefix("taken ") {
            Ok(Err(TransportError::HostTaken(domain.to_owned())))
        } else if let Some(msg) = trimmed.strip_prefix("err ") {
            Ok(Err(TransportError::Hosts(msg.to_owned())))
        } else {
            Ok(Err(TransportError::Hosts(format!("unexpected helper reply: {trimmed}"))))
        }
    }

    fn spawn_helper() -> Result<Link, TransportError> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|e| TransportError::Hosts(format!("helper bind failed: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| TransportError::Hosts(format!("helper addr failed: {e}")))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| TransportError::Hosts(format!("helper socket setup failed: {e}")))?;

        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        let token = hex_encode(&secret);
        let pid = std::process::id();
        let token_path = std::env::temp_dir().join(format!("sulaq-hosts-{pid}-{}.tok", &token[..12]));
        std::fs::write(&token_path, &token)
            .map_err(|e| TransportError::Hosts(format!("helper token write failed: {e}")))?;

        let exe = std::env::current_exe()
            .map_err(|e| TransportError::Hosts(format!("current exe lookup failed: {e}")))?;
        let params = format!(
            "{WORKER_FLAG} {pid} {port} \"{}\"",
            token_path.to_string_lossy()
        );
        let proc_handle = match launch_elevated(&exe, &params) {
            Ok(handle) => handle,
            Err(err) => {
                let _ = std::fs::remove_file(&token_path);
                return Err(err);
            }
        };

        let deadline = Instant::now() + Duration::from_secs(15);
        let accepted = loop {
            match listener.accept() {
                Ok((stream, _)) => break Ok(stream),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if !proc_handle.is_null() {
                        let exited = unsafe { WaitForSingleObject(proc_handle, 0) } == WAIT_OBJECT_0;
                        if exited {
                            break Err(TransportError::Hosts("elevated hosts helper exited early".to_owned()));
                        }
                    }
                    if Instant::now() >= deadline {
                        break Err(TransportError::Hosts("timed out waiting for hosts helper".to_owned()));
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
                Err(err) => break Err(TransportError::Hosts(format!("helper accept failed: {err}"))),
            }
        };
        if !proc_handle.is_null() {
            unsafe { CloseHandle(proc_handle) };
        }
        let _ = std::fs::remove_file(&token_path);
        let stream = accepted?;
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        let reader_stream = stream
            .try_clone()
            .map_err(|e| TransportError::Hosts(format!("helper stream clone failed: {e}")))?;
        let mut reader = BufReader::new(reader_stream);
        let mut auth = String::new();
        reader
            .read_line(&mut auth)
            .map_err(|e| TransportError::Hosts(format!("helper auth failed: {e}")))?;
        if auth.trim() != token {
            return Err(TransportError::Hosts("helper authentication mismatch".to_owned()));
        }
        Ok(Link { writer: stream, reader })
    }

    fn launch_elevated(exe: &Path, params: &str) -> Result<HANDLE, TransportError> {
        let verb = wide("runas");
        let file = wide_os(exe.as_os_str());
        let args = wide(params);
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = args.as_ptr();
        info.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED {
                return Err(TransportError::Hosts(
                    "administrator permission denied".to_owned(),
                ));
            }
            return Err(TransportError::Hosts(format!(
                "elevation failed (os error {code})"
            )));
        }
        Ok(info.hProcess)
    }

    fn run_worker(parent_pid: u32, port: u16, token_path: PathBuf) -> ExitCode {
        let token = match std::fs::read_to_string(&token_path) {
            Ok(text) => {
                let _ = std::fs::remove_file(&token_path);
                text.trim().to_owned()
            }
            Err(_) => return ExitCode::from(1),
        };
        if token.len() < 32 {
            return ExitCode::from(1);
        }

        let parent_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid) };
        if parent_handle.is_null() {
            return ExitCode::from(1);
        }

        let Ok(mut stream) = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_secs(10),
        ) else {
            unsafe { CloseHandle(parent_handle) };
            return ExitCode::from(1);
        };

        if stream.write_all(format!("{token}\n").as_bytes()).is_err() || stream.flush().is_err() {
            unsafe { CloseHandle(parent_handle) };
            return ExitCode::from(1);
        }

        let watch_stream = stream.try_clone().ok();
        let parent_raw = parent_handle as usize;
        std::thread::spawn(move || {
            // handle ownership moved into the watcher thread so it closes exactly once
            let handle = parent_raw as HANDLE;
            unsafe {
                WaitForSingleObject(handle, INFINITE);
                CloseHandle(handle);
            }
            if let Some(s) = watch_stream {
                let _ = s.shutdown(Shutdown::Both);
            }
        });

        let hosts = HostsFile::system();
        let reader_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return ExitCode::from(1),
        };
        let mut reader = BufReader::new(reader_stream);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let trimmed = line.trim();
            let response = if trimmed == "release" {
                format_result(hosts.release_for_owner(parent_pid, is_sulaq_process))
            } else if trimmed == "quit" {
                let _ = stream.write_all(b"ok\n");
                let _ = stream.flush();
                break;
            } else if let Some(rest) = trimmed.strip_prefix("apply") {
                match parse_redirects(rest) {
                    Ok(redirects) => {
                        format_result(hosts.apply_for_owner(parent_pid, &redirects, is_sulaq_process))
                    }
                    Err(msg) => format!("err {msg}\n"),
                }
            } else {
                "err unknown command\n".to_owned()
            };
            if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
        }
        let _ = hosts.release_for_owner(parent_pid, is_sulaq_process);
        ExitCode::SUCCESS
    }

    fn parse_redirects(input: &str) -> Result<Vec<HostRedirect>, String> {
        let tokens: Vec<&str> = input.split_whitespace().collect();
        let (pairs, extra) = tokens.as_chunks::<2>();
        if !extra.is_empty() {
            return Err("malformed redirect list".to_owned());
        }
        let mut out = Vec::with_capacity(pairs.len());
        for [ip_text, domain] in pairs {
            let ip: Ipv4Addr = ip_text.parse().map_err(|_| "invalid loopback ip".to_owned())?;
            if !ip.is_loopback() {
                return Err("non-loopback ip rejected".to_owned());
            }
            if !is_valid_hostname(domain) {
                return Err(format!("invalid hostname: {domain}"));
            }
            out.push(HostRedirect {
                domain: (*domain).to_owned(),
                local_ip: ip,
                real_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            });
        }
        Ok(out)
    }

    fn format_result(result: Result<(), TransportError>) -> String {
        match result {
            Ok(()) => "ok\n".to_owned(),
            Err(TransportError::HostTaken(domain)) => format!("taken {domain}\n"),
            Err(other) => {
                let msg = other.to_string().replace(['\r', '\n'], " ");
                format!("err {msg}\n")
            }
        }
    }

    fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let queried = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        unsafe { CloseHandle(token) };
        queried != 0 && elevation.TokenIsElevated != 0
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_os(text: &std::ffi::OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(DIGITS[(b >> 4) as usize] as char);
            out.push(DIGITS[(b & 0x0f) as usize] as char);
        }
        out
    }
}
