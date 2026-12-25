use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use sulaq_packet::ClientKind;
use sulaq_transport::hosts::{HostRedirect, HostsFile};
use sulaq_transport::process::is_sulaq_process;
use sulaq_transport::proxy::{HttpMitmConfig, RunningProxy, SystemProxyRegistration, WssRoute, start_http_mitm_proxy, start_wss_proxy};
use sulaq_transport::{InterceptHook, LocalCa, ProxyMode, SocksConfig, TransportError, default_html5_hotels};

use crate::i18n;
use crate::runtime::PendingConnect;
use crate::views::client_index;

pub enum LaunchFailure {
    BrowserTaken,
    HotelTaken(String),
    Failed(String),
}

impl From<String> for LaunchFailure {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl LaunchFailure {
    pub fn describe(self, lang: &str) -> String {
        match self {
            Self::BrowserTaken => i18n::browser_taken(lang).to_owned(),
            Self::HotelTaken(domain) => i18n::hotel_taken(lang, &domain),
            Self::Failed(message) => message,
        }
    }
}

pub struct ActiveProxy {
    pub proxies: Vec<RunningProxy>,
    pub redirects: Vec<HostRedirect>,
    pub pac_url: Option<String>,
    pub system_proxy: Option<SystemProxyRegistration>,
    #[cfg(target_os = "macos")]
    pub intercept_hosts: Vec<String>,
}

pub struct RoutePlan {
    pub browser: bool,
    pub domains: Vec<String>,
}

const TARGET_SCHEMES: &[&str] = if cfg!(feature = "debug-tools") {
    &["wss://", "ws://", "https://", "http://", "tcp://"]
} else {
    &["wss://", "ws://", "https://", "http://"]
};

pub fn is_plain_target(target: &str) -> bool {
    cfg!(feature = "debug-tools") && target.trim().get(..6).is_some_and(|scheme| scheme.eq_ignore_ascii_case("tcp://"))
}

fn route_mode(request: &PendingConnect) -> ProxyMode {
    if is_plain_target(&request.target) {
        ProxyMode::Hosts
    } else {
        effective_proxy_mode(request.kind, request.mode)
    }
}

pub fn plan_route(request: &PendingConnect) -> RoutePlan {
    let target = request.target.trim();
    let is_auto = target.is_empty() || is_auto_target_label(target);
    let browser = route_mode(request) == ProxyMode::HttpMitm;
    let domains = if browser {
        Vec::new()
    } else {
        resolve_targets(request.kind, target, is_auto)
            .unwrap_or_default()
            .into_iter()
            .filter(|(host, _)| host.parse::<IpAddr>().is_err())
            .map(|(host, _)| host.to_ascii_lowercase())
            .collect()
    };
    RoutePlan { browser, domains }
}

pub struct ProxyStartOutput {
    pub active: ActiveProxy,
    pub log_source: Option<&'static str>,
    pub log_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CliConnectArgs {
    pub client_index: i32,
    pub custom_target: Option<String>,
}

pub fn parse_cli_connect_args(args: &[String]) -> Option<CliConnectArgs> {
    let mode = find_arg(args, &["--connect", "-c"])?;
    let client_index = client_index(match mode.to_ascii_lowercase().as_str() {
        "html5" | "classic" | "classic-js" => ClientKind::Html5,
        _ => return None,
    });
    let host = find_arg(args, &["--host"]);
    let port = find_arg(args, &["--port"]);
    let custom_target = match (host, port) {
        (Some(host_val), Some(port_val)) if !host_val.is_empty() && !port_val.is_empty() => {
            Some(format!("{host_val}:{port_val}"))
        }
        (Some(host_val), None) if !host_val.is_empty() => Some(host_val.to_owned()),
        _ => None,
    };
    Some(CliConnectArgs {
        client_index,
        custom_target,
    })
}

fn find_arg<'a>(args: &'a [String], flags: &[&str]) -> Option<&'a str> {
    for window in args.windows(2) {
        if flags
            .iter()
            .any(|flag| window[0].eq_ignore_ascii_case(flag))
        {
            return Some(window[1].as_str());
        }
    }
    None
}

pub async fn launch_proxy(
    request: &PendingConnect,
    ca: Arc<LocalCa>,
    hook: Arc<dyn InterceptHook>,
    own: &[HostRedirect],
    register_system_pac: bool,
) -> Result<ProxyStartOutput, LaunchFailure> {
    let client_kind = request.kind;
    let socks = request.socks.clone();
    let trimmed_target = request.target.trim();

    let is_auto = trimmed_target.is_empty() || is_auto_target_label(trimmed_target);
    let effective_mode = route_mode(request);
    let targets = resolve_targets(client_kind, trimmed_target, is_auto)?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = tokio::task::spawn_blocking(sulaq_transport::rc4::ensure_linux_ptrace_access).await;

    if effective_mode == ProxyMode::HttpMitm {
        let intercept_hosts: Vec<String> = targets.iter().map(|(host, _)| host.clone()).collect();
        let first_config = HttpMitmConfig {
            local_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8088),
            intercept_hosts: intercept_hosts.clone(),
            client_kind,
            socks: socks.clone(),
            custom_upstream_ca: None,
            upstream_overrides: HashMap::new(),
        };
        let proxy = match start_http_mitm_proxy(first_config, Arc::clone(&ca), Arc::clone(&hook))
            .await
        {
            Ok(running) => running,
            Err(_) => start_http_mitm_proxy(
                HttpMitmConfig {
                    local_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    intercept_hosts: intercept_hosts.clone(),
                    client_kind,
                    socks,
                    custom_upstream_ca: None,
                    upstream_overrides: HashMap::new(),
                },
                ca,
                hook,
            )
            .await
            .map_err(|error| error.to_string())?,
        };
        let pac_url = format!("http://{}/sulaq.pac", proxy.local_addr());
        let mut log_source = None;
        let mut log_message = None;
        let system_proxy = if register_system_pac {
            match SystemProxyRegistration::register_pac(&pac_url) {
                Ok(registration) => Some(registration),
                Err(TransportError::ProxyTaken) => {
                    proxy.stop();
                    return Err(LaunchFailure::BrowserTaken);
                }
                Err(error) => {
                    log_source = Some("proxy");
                    log_message = Some(format!(
                        "[yellow]automatic proxy setup failed ({error}); set PAC URL to {pac_url}"
                    ));
                    None
                }
            }
        } else {
            None
        };
        return Ok(ProxyStartOutput {
            active: ActiveProxy {
                proxies: vec![proxy],
                redirects: Vec::new(),
                pac_url: Some(pac_url),
                system_proxy,
                #[cfg(target_os = "macos")]
                intercept_hosts,
            },
            log_source,
            log_message,
        });
    }

    let hosts = HostsFile::system();
    if own.is_empty()
        && let Err(error) = crate::hosts_helper::release_hosts(&hosts)
    {
        tracing::warn!(%error, "stale hosts cleanup failed");
    }

    if targets.len() == 1 && targets[0].0.parse::<IpAddr>().is_ok() {
        let (ref host, port) = targets[0];
        let real_ip: IpAddr = host.parse().map_err(|_| "invalid ip".to_owned())?;
        #[cfg(feature = "debug-tools")]
        if is_plain_target(trimmed_target) {
            let route = sulaq_transport::proxy::PlainRoute {
                local_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                upstream: SocketAddr::new(real_ip, port),
                domain: host.clone(),
                client_kind,
                socks,
            };
            let proxy = sulaq_transport::proxy::start_plain_proxy(route, hook)
                .await
                .map_err(|error| format!("bind 127.0.0.1:{port} failed: {error}"))?;
            return Ok(ProxyStartOutput {
                active: ActiveProxy {
                    proxies: vec![proxy],
                    redirects: Vec::new(),
                    pac_url: None,
                    system_proxy: None,
                    #[cfg(target_os = "macos")]
                    intercept_hosts: Vec::new(),
                },
                log_source: None,
                log_message: None,
            });
        }
        let proxy = spawn_route(
            client_kind,
            HostRedirect {
                domain: host.clone(),
                local_ip: Ipv4Addr::LOCALHOST,
                real_ip,
            },
            port,
            socks,
            ca,
            hook,
        )
        .await?;
        return Ok(ProxyStartOutput {
            active: ActiveProxy {
                proxies: vec![proxy],
                redirects: Vec::new(),
                pac_url: None,
                system_proxy: None,
                #[cfg(target_os = "macos")]
                intercept_hosts: Vec::new(),
            },
            log_source: None,
            log_message: None,
        });
    }

    let domains: Vec<String> = targets.iter().map(|(host, _)| host.clone()).collect();
    let claimed = hosts.claimed_by_others(is_sulaq_process);
    if let Some(domain) = domains.iter().find(|domain| {
        claimed.domains.contains(&domain.to_ascii_lowercase())
            || own.iter().any(|redirect| redirect.domain.eq_ignore_ascii_case(domain))
    }) {
        return Err(LaunchFailure::HotelTaken(domain.clone()));
    }
    let port_map: HashMap<String, u16> = targets.into_iter().collect();
    let real_ips = HostsFile::resolve_real_ips(&domains).await;
    if real_ips.is_empty() {
        return Err(LaunchFailure::Failed("dns lookup failed for all target hosts".to_owned()));
    }
    let mut taken = claimed.addresses.clone();
    taken.extend(own.iter().map(|redirect| redirect.local_ip));
    let redirects = HostsFile::assign_loopbacks(&domains, &real_ips, &taken);
    let union: Vec<HostRedirect> = own.iter().chain(redirects.iter()).cloned().collect();
    crate::hosts_helper::apply_hosts(&hosts, &union).map_err(|error| match error {
        TransportError::HostTaken(domain) => LaunchFailure::HotelTaken(domain),
        other => LaunchFailure::Failed(other.to_string()),
    })?;

    let mut proxies = Vec::with_capacity(redirects.len());
    for redirect in redirects.iter().cloned() {
        let port = port_map.get(&redirect.domain).copied().unwrap_or(30001);
        match spawn_route(
            client_kind,
            redirect,
            port,
            socks.clone(),
            Arc::clone(&ca),
            Arc::clone(&hook),
        )
        .await
        {
            Ok(proxy) => proxies.push(proxy),
            Err(error) => {
                for running in proxies {
                    running.stop();
                }
                restore_hosts(&hosts, own);
                return Err(LaunchFailure::Failed(error));
            }
        }
    }

    Ok(ProxyStartOutput {
        active: ActiveProxy {
            proxies,
            redirects,
            pac_url: None,
            system_proxy: None,
            #[cfg(target_os = "macos")]
            intercept_hosts: Vec::new(),
        },
        log_source: None,
        log_message: None,
    })
}

pub fn restore_hosts(hosts: &HostsFile, own: &[HostRedirect]) {
    let outcome = if own.is_empty() {
        crate::hosts_helper::release_hosts(hosts)
    } else {
        crate::hosts_helper::apply_hosts(hosts, own)
    };
    if let Err(error) = outcome {
        tracing::warn!(%error, "hosts restore failed");
        crate::logfile::write("hosts", &format!("restore failed: {error}"));
    }
}

pub fn effective_proxy_mode(client_kind: ClientKind, requested: ProxyMode) -> ProxyMode {
    match client_kind {
        ClientKind::Html5 if crate::platform::HOSTS_FILE => requested,
        ClientKind::Html5 => ProxyMode::HttpMitm,
    }
}

pub fn is_custom_target_label(label: &str) -> bool {
    i18n::LANGUAGES
        .iter()
        .any(|lang| i18n::custom_target(lang) == label)
}

pub(crate) fn is_auto_target_label(label: &str) -> bool {
    i18n::LANGUAGES
        .iter()
        .any(|lang| i18n::auto_target(lang) == label)
}

pub fn hotel_list_for(lang: &str) -> Vec<String> {
    vec![i18n::auto_target(lang).to_owned(), i18n::custom_target(lang).to_owned()]
}

pub fn parse_target_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    let mut trimmed = target.trim();
    for scheme in TARGET_SCHEMES.iter().copied() {
        if let Some(rest) = trimmed
            .get(..scheme.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(scheme))
            .map(|_| &trimmed[scheme.len()..])
        {
            trimmed = rest;
            break;
        }
    }
    let authority = trimmed
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (host_part, rest) = after_open.split_once(']')?;
        let host = host_part.trim();
        if host.is_empty() {
            return None;
        }
        let port = match rest.strip_prefix(':') {
            Some(port_part) => port_part.parse::<u16>().ok()?,
            None if rest.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host_part, port_part)) = authority.rsplit_once(':')
        && !host_part.contains(':')
        && let Ok(parsed) = port_part.parse::<u16>()
        && !host_part.trim().is_empty()
    {
        return Some((host_part.trim().to_owned(), parsed));
    }
    Some((authority.to_owned(), default_port))
}

fn resolve_targets(
    client_kind: ClientKind,
    target: &str,
    is_auto: bool,
) -> Result<Vec<(String, u16)>, String> {
    if is_auto {
        let defaults = match client_kind {
            ClientKind::Html5 => default_html5_hotels(),
        };
        return Ok(defaults
            .into_iter()
            .map(|hotel| (hotel.domain, hotel.port))
            .collect());
    }
    let default_port: u16 = match client_kind {
        ClientKind::Html5 => 30001,
    };
    let (host, port) = parse_target_host_port(target, default_port)
        .ok_or_else(|| "target host cannot be empty".to_owned())?;
    Ok(vec![(host, port)])
}

async fn spawn_route(
    client_kind: ClientKind,
    redirect: HostRedirect,
    port: u16,
    socks_config: Option<SocksConfig>,
    ca: Arc<LocalCa>,
    hook: Arc<dyn InterceptHook>,
) -> Result<RunningProxy, String> {
    let local_ip = IpAddr::V4(redirect.local_ip);
    start_wss_proxy(
        WssRoute {
            local_bind: SocketAddr::new(local_ip, port),
            upstream_addr: SocketAddr::new(redirect.real_ip, port),
            upstream_host: redirect.domain,
            upstream_port: port,
            upstream_path: None,
            client_kind,
            socks: socks_config,
            custom_upstream_ca: None,
        },
        ca,
        hook,
    )
    .await
    .map_err(|error| format!("bind {local_ip}:{port} failed: {error}"))
}
