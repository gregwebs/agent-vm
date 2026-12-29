//! `agent-vm _intercept-hook` is the subprocess adapter for matched OAuth and
//! scoped GitHub interception rules. It reads one request from stdin, selects the
//! GitHub policy path or the private OAuth-refresh deep module, and writes one
//! hook-protocol response to stdout. Stdout is protocol transport, not logging.
//!
//! OAuth validation, provider dispatch, locking, host CLI execution, host
//! credential parsing, bearer installation, and placeholder synthesis are kept
//! behind `oauth_refresh::handle`. That module completes validation before any
//! refresh side effect and returns only a response that contains guest-safe data.
//!
//! The `api.github.com` forwarder uses a blocking `ureq` transport with no Tokio
//! dependency, so this config-free route constructs no runtime (#879).

use std::{
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use clap::Args as ClapArgs;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::unversioned::transport::{Buffers as _, Connector as _};

use crate::{host_credential, secret_bytes::SecretBytes, secrets};

mod http;
mod oauth_refresh;
mod repo_routes;
mod response_filter;

#[derive(ClapArgs)]
pub struct Args {
    /// Per-project state directory (same one used by the launcher).
    /// We need it to know where to write the freshly-rotated token file.
    #[arg(long)]
    state_dir: PathBuf,

    /// Repo allow-list for the GitHub forwarding path. Repeated:
    /// `--allowed-repo owner/name` (case-insensitive). Requests to
    /// `api.github.com` paths outside this list get a synthesized 403.
    /// Built from `git remote -v` in the cwd plus `--repo` overrides
    /// at launcher time.
    #[arg(long = "allowed-repo")]
    allowed_repos: Vec<String>,

    /// SNI of the intercepted connection. Provided by microsandbox via
    /// the `MSB_INTERCEPT_SNI` env var the proxy sets on the hook.
    #[arg(env = "MSB_INTERCEPT_SNI")]
    sni: String,
}

pub fn run(args: Args) -> Result<()> {
    let mut request = Vec::new();
    std::io::stdin()
        .read_to_end(&mut request)
        .context("reading request from stdin")?;

    // GitHub gets its own dispatch — the request is forwarded upstream
    // after path-based allow-listing, not synthesized.
    if args.sni.eq_ignore_ascii_case(secrets::GITHUB_API_HOST) {
        let response = forward_github_api(&request, &args.allowed_repos, &args.state_dir)
            .unwrap_or_else(|_| {
                http::Response::error(502, "agent-vm github forwarder failed")
                    .expect("fixed response")
            });
        write_response(response.as_bytes())?;
        return Ok(());
    }

    // The git-smart-HTTP hosts (github.com, codeload, raw, objects)
    // are wired with `streaming_rule` upstream so the hook sees only
    // headers, not the (potentially MB-sized) pack body. We decide
    // based on the path alone: in-allow-list → empty stdout
    // (passthrough — proxy streams the rest to upstream with the
    // network secret layer substituting the placeholder bearer);
    // out-of-list → synthesized 403.
    let github_smart_hosts: [&str; 4] = [
        secrets::GITHUB_HOST,
        secrets::GITHUB_CODELOAD_HOST,
        secrets::GITHUB_RAW_HOST,
        secrets::GITHUB_OBJECTS_HOST,
    ];
    if github_smart_hosts
        .iter()
        .any(|h| args.sni.eq_ignore_ascii_case(h))
    {
        let response = match github_smart_decision(&request, &args.allowed_repos) {
            // Allow-listed: forward the request unchanged EXCEPT we
            // inject `Connection: close` so the upstream tears down
            // the TCP after responding. This prevents the
            // keep-alive bypass: msb's Interceptor goes to
            // State::Disabled after one dispatch, so any subsequent
            // HTTP/1.1 request on the same connection would be
            // forwarded with the secret-substituted Authorization
            // (real token) directly to upstream, even if it
            // targets a different (non-allow-listed) repo.
            GithubSmartOutcome::Authenticated => set_connection_close(&request),
            // Not allow-listed: passthrough with Authorization
            // stripped. Non-empty, non-`HTTP/` stdout tells the
            // proxy "forward THESE bytes instead." Also injects
            // `Connection: close` for the same reason (otherwise
            // the next request on the same connection — e.g. a
            // libcurl retry — bypasses the hook). GitHub treats
            // the request as third-party.
            GithubSmartOutcome::Anonymous => {
                set_connection_close(&strip_authorization_from_request(&request))
            }
            GithubSmartOutcome::Deny(msg) => http::Response::error(403, &msg)?.as_bytes().to_vec(),
            GithubSmartOutcome::Malformed => {
                http::Response::error(400, "agent-vm github smart-HTTP filter: malformed request")?
                    .as_bytes()
                    .to_vec()
            }
        };
        write_response(&response)?;
        return Ok(());
    }

    let response = oauth_refresh::handle(&request, &args.sni, &args.state_dir)?;
    write_response(response.as_bytes())?;
    Ok(())
}

/// The request the hook sends upstream, transport-neutral so tests inspect our
/// own values and the offline stub can stand in without a network.
pub(super) struct UpstreamRequest {
    pub(super) method: String,
    pub(super) url: String,
    pub(super) headers: Vec<(String, Vec<u8>)>,
    pub(super) body: Vec<u8>,
}

pub(super) struct UpstreamResponse {
    pub(super) status: u16,
    pub(super) reason: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

/// Upper bound on one buffered `api.github.com` response body.
///
/// Matches the proxy's `MAX_BUFFERED_REQUEST_BYTES` intercept cap so a guest
/// cannot grow the hook subprocess without bound in either direction. Larger
/// bodies (release assets, archives, blobs) fail closed with 502.
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

const RESPONSE_READ_CHUNK_BYTES: usize = 16 * 1024;

pub(super) trait UpstreamTransport {
    fn send(&self, request: &UpstreamRequest) -> Result<UpstreamResponse>;
}

/// Read `reader` into a buffer of at most `max_bytes` without buffering past
/// it. The extra byte asked for on the last read is only used to detect
/// overflow; it is never appended to the returned buffer.
fn read_bounded_response_body(mut reader: impl Read, max_bytes: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut chunk = [0u8; RESPONSE_READ_CHUNK_BYTES];
    loop {
        let remaining = max_bytes.saturating_sub(body.len());
        let limit = remaining.saturating_add(1).min(chunk.len());
        let read = reader
            .read(&mut chunk[..limit])
            .context("reading upstream response body")?;
        if read == 0 {
            return Ok(body);
        }
        if read > remaining {
            anyhow::bail!("upstream response body exceeds the {max_bytes}-byte limit");
        }
        body.extend_from_slice(&chunk[..read]);
    }
}

struct UreqTransport {
    agent: ureq::Agent,
}

/// One environment value, first matching name (even if empty, matching the
/// previous `hyper-util` matcher).
fn first_env(names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| std::env::var(name).ok())
}

/// System proxy settings, filled on macOS from System Configuration the way
/// `hyper-util`'s `client-proxy-system` did for the previous `reqwest` client.
#[derive(Clone, Debug, Default)]
struct SystemProxySettings {
    http: Option<String>,
    https: Option<String>,
}

#[cfg(target_os = "macos")]
fn system_proxy_settings() -> SystemProxySettings {
    use system_configuration::core_foundation::base::CFType;
    use system_configuration::core_foundation::dictionary::CFDictionary;
    use system_configuration::core_foundation::number::CFNumber;
    use system_configuration::core_foundation::string::{CFString, CFStringRef};
    use system_configuration::dynamic_store::SCDynamicStoreBuilder;
    use system_configuration::sys::schema_definitions::{
        kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPPort, kSCPropNetProxiesHTTPProxy,
        kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSPort, kSCPropNetProxiesHTTPSProxy,
    };

    fn setting(
        proxies_map: &CFDictionary<CFString, CFType>,
        enabled_key: CFStringRef,
        host_key: CFStringRef,
        port_key: CFStringRef,
    ) -> Option<String> {
        let enabled = proxies_map
            .find(enabled_key)
            .and_then(|flag| flag.downcast::<CFNumber>())
            .and_then(|flag| flag.to_i32())
            .unwrap_or(0)
            == 1;
        if !enabled {
            return None;
        }
        let host = proxies_map
            .find(host_key)
            .and_then(|host| host.downcast::<CFString>())
            .map(|host| host.to_string());
        let port = proxies_map
            .find(port_key)
            .and_then(|port| port.downcast::<CFNumber>())
            .and_then(|port| port.to_i32());
        match (host, port) {
            (Some(host), Some(port)) => Some(format!("{host}:{port}")),
            (Some(host), None) => Some(host),
            _ => None,
        }
    }

    let Some(store) = SCDynamicStoreBuilder::new("agent-vm-intercept-hook").build() else {
        return SystemProxySettings::default();
    };
    let Some(proxies_map) = store.get_proxies() else {
        return SystemProxySettings::default();
    };
    SystemProxySettings {
        http: setting(
            &proxies_map,
            unsafe { kSCPropNetProxiesHTTPEnable },
            unsafe { kSCPropNetProxiesHTTPProxy },
            unsafe { kSCPropNetProxiesHTTPPort },
        ),
        https: setting(
            &proxies_map,
            unsafe { kSCPropNetProxiesHTTPSEnable },
            unsafe { kSCPropNetProxiesHTTPSProxy },
            unsafe { kSCPropNetProxiesHTTPSPort },
        ),
    }
}

#[cfg(not(target_os = "macos"))]
fn system_proxy_settings() -> SystemProxySettings {
    SystemProxySettings::default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HttpProxyTarget {
    uri: ureq::http::Uri,
    authorization: Option<String>,
}

enum NormalizedProxy {
    Http(HttpProxyTarget),
    Socks,
}

/// Normalize a proxy value the way `hyper-util` parsed it: an allowed scheme
/// (defaulting to `http`), percent-decoded credentials kept separate from the
/// parsed proxy URI, and no path.
fn normalize_proxy_setting(value: &str) -> Option<NormalizedProxy> {
    let uri: ureq::http::Uri = value.parse().ok()?;
    let scheme = match uri.scheme_str() {
        Some(scheme) if scheme.eq_ignore_ascii_case("http") => "http",
        Some(scheme) if scheme.eq_ignore_ascii_case("https") => "https",
        Some(scheme)
            if matches!(
                scheme.to_ascii_lowercase().as_str(),
                "socks4" | "socks4a" | "socks5" | "socks5h"
            ) =>
        {
            return Some(NormalizedProxy::Socks);
        }
        Some(_) => return None,
        None => "http",
    };
    let authority = uri.authority()?.as_str();
    let (host_port, authorization) = match authority.split_once('@') {
        Some((userinfo, host_port)) => {
            let (user, pass) = match userinfo.split_once(':') {
                Some((user, pass)) => (user, Some(pass)),
                None => (userinfo, None),
            };
            let user = percent_encoding::percent_decode_str(user).decode_utf8_lossy();
            let pass =
                pass.map(|pass| percent_encoding::percent_decode_str(pass).decode_utf8_lossy());
            let mut decoded = user.into_owned();
            decoded.push(':');
            if let Some(pass) = pass {
                decoded.push_str(&pass);
            }
            use base64::Engine as _;
            let encoded = base64::prelude::BASE64_STANDARD.encode(decoded.as_bytes());
            (host_port, Some(format!("Basic {encoded}")))
        }
        None => (authority, None),
    };
    let uri = format!("{scheme}://{host_port}").parse().ok()?;
    Some(NormalizedProxy::Http(HttpProxyTarget {
        uri,
        authorization,
    }))
}

fn selected_proxy_candidate(value: &str, all: Option<&str>) -> Result<Option<HttpProxyTarget>> {
    let normalize = |value: &str| match normalize_proxy_setting(value) {
        Some(NormalizedProxy::Http(proxy)) => Ok(Some(proxy)),
        Some(NormalizedProxy::Socks) => {
            anyhow::bail!("SOCKS proxy settings are not supported by this build")
        }
        None => Ok(None),
    };
    match normalize(value)? {
        Some(proxy) => Ok(Some(proxy)),
        None => match all {
            Some(all) => normalize(all),
            None => Ok(None),
        },
    }
}

/// `NO_PROXY` rules with the same matching surface `hyper-util` used: exact
/// and subdomain names, IP addresses, CIDR networks, and `*`.
struct NoProxyRules {
    networks: Vec<ipnetwork::IpNetwork>,
    addresses: Vec<std::net::IpAddr>,
    domains: Vec<String>,
}

impl NoProxyRules {
    fn from_env() -> Self {
        let Some(raw) = first_env(&["NO_PROXY", "no_proxy"]) else {
            return Self {
                networks: Vec::new(),
                addresses: Vec::new(),
                domains: Vec::new(),
            };
        };
        let mut rules = Self {
            networks: Vec::new(),
            addresses: Vec::new(),
            domains: Vec::new(),
        };
        for entry in raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            if let Ok(network) = entry.parse::<ipnetwork::IpNetwork>() {
                rules.networks.push(network);
            } else if let Ok(address) = entry.parse::<std::net::IpAddr>() {
                rules.addresses.push(address);
            } else {
                rules.domains.push(entry.to_ascii_lowercase());
            }
        }
        rules
    }

    fn matches(&self, host: &str) -> bool {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(address) = bare.parse::<std::net::IpAddr>() {
            return self.addresses.contains(&address)
                || self
                    .networks
                    .iter()
                    .any(|network| network.contains(address));
        }
        let host = bare.to_ascii_lowercase();
        self.domains.iter().any(|pattern| {
            if pattern == "*" {
                return true;
            }
            let suffix = pattern.trim_start_matches('.');
            !suffix.is_empty() && (host == suffix || host.ends_with(&format!(".{suffix}")))
        })
    }
}

/// Select the HTTPS proxy with the previous client's precedence and bypass
/// rules: scheme-specific env first, macOS system settings only when that
/// setting is empty, `ALL_PROXY` as fallback, no `HTTP_PROXY` fallback for
/// HTTPS, and `NO_PROXY`/CGI suppression honored.
fn selected_proxy_with(
    scheme: &str,
    host: &str,
    system: &SystemProxySettings,
) -> Result<Option<HttpProxyTarget>> {
    // `hyper-util` disables environment proxies in CGI requests; preserve that.
    if std::env::var_os("REQUEST_METHOD").is_some() {
        return Ok(None);
    }
    if NoProxyRules::from_env().matches(host) {
        return Ok(None);
    }
    let all = first_env(&["ALL_PROXY", "all_proxy"]);
    let (environment, system_setting) = match scheme.to_ascii_lowercase().as_str() {
        "https" => (
            first_env(&["HTTPS_PROXY", "https_proxy"]),
            system.https.as_deref(),
        ),
        "http" => (
            first_env(&["HTTP_PROXY", "http_proxy"]),
            system.http.as_deref(),
        ),
        _ => return Ok(None),
    };
    let value = match environment.as_deref() {
        Some(value) if !value.is_empty() => value,
        _ => system_setting.unwrap_or(""),
    };
    selected_proxy_candidate(value, all.as_deref())
}

/// The absolute deadline for one ureq connection attempt, derived from the
/// request's selected timeout. Every underlying socket read and write is capped
/// to the remaining time so a TLS handshake or partial record cannot reset the
/// budget on each syscall.
fn connection_deadline(
    details: &ureq::unversioned::transport::ConnectionDetails,
) -> Option<Instant> {
    use ureq::unversioned::transport::time::{
        Duration as TransportDuration, Instant as TransportInstant,
    };
    match (details.now, details.timeout.after) {
        (TransportInstant::Exact(now), TransportDuration::Exact(after)) => Some(now + after),
        _ => None,
    }
}

/// Remaining time before `deadline`, or `Timeout` once it has passed.
fn remaining_until(
    deadline: Option<Instant>,
    reason: ureq::Timeout,
) -> std::result::Result<Option<Duration>, ureq::Error> {
    let Some(deadline) = deadline else {
        return Ok(None);
    };
    let now = Instant::now();
    if now >= deadline {
        return Err(ureq::Error::Timeout(reason));
    }
    Ok(Some(deadline.saturating_duration_since(now)))
}

/// Minimum timeout accepted by the std socket setters without rounding to
/// zero. Anything shorter is treated as already expired.
const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);

fn bounded_timeout(
    deadline: Option<Instant>,
    timeout: ureq::unversioned::transport::NextTimeout,
) -> std::result::Result<Option<Duration>, ureq::Error> {
    let configured = timeout.not_zero().map(|duration| *duration);
    let remaining = remaining_until(deadline, timeout.reason)?;
    let effective = match (configured, remaining) {
        (Some(configured), Some(remaining)) => Some(configured.min(remaining)),
        (Some(configured), None) => Some(configured),
        (None, Some(remaining)) => Some(remaining),
        (None, None) => None,
    };
    match effective {
        Some(limit) if limit < MIN_SOCKET_TIMEOUT => Err(ureq::Error::Timeout(timeout.reason)),
        _ => Ok(effective),
    }
}

/// A TCP transport that re-applies the remaining absolute deadline before every
/// read/write syscall. ureq's own `TcpTransport` is given one relative timeout
/// per outer call, which a TLS handshake or partial record can stretch across
/// many underlying syscalls.
struct DeadlineTcpTransport {
    stream: TcpStream,
    buffers: ureq::unversioned::transport::LazyBuffers,
    deadline: Option<Instant>,
}

impl std::fmt::Debug for DeadlineTcpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeadlineTcpTransport")
            .field("addr", &self.stream.peer_addr().ok())
            .field("deadline", &self.deadline)
            .finish()
    }
}

impl DeadlineTcpTransport {
    fn new(
        stream: TcpStream,
        buffers: ureq::unversioned::transport::LazyBuffers,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            stream,
            buffers,
            deadline,
        }
    }

    fn apply_socket_timeout(
        &self,
        timeout: std::result::Result<Option<Duration>, ureq::Error>,
        set: impl FnOnce(&TcpStream, Option<Duration>) -> std::io::Result<()>,
    ) -> std::result::Result<(), ureq::Error> {
        let timeout = timeout?;
        set(&self.stream, timeout).map_err(ureq::Error::Io)
    }
}

impl ureq::unversioned::transport::Transport for DeadlineTcpTransport {
    fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
        &mut self.buffers
    }

    fn transmit_output(
        &mut self,
        amount: usize,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<(), ureq::Error> {
        let mut written = 0;
        while written < amount {
            self.apply_socket_timeout(bounded_timeout(self.deadline, timeout), |stream, limit| {
                stream.set_write_timeout(limit)
            })?;
            let output = self.buffers.output();
            let slice = &output[written..amount];
            match self.stream.write(slice) {
                Ok(0) => {
                    return Err(ureq::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write to upstream socket",
                    )));
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(error) => return Err(ureq::Error::Io(error)),
            }
        }
        Ok(())
    }

    fn await_input(
        &mut self,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<bool, ureq::Error> {
        loop {
            self.apply_socket_timeout(bounded_timeout(self.deadline, timeout), |stream, limit| {
                stream.set_read_timeout(limit)
            })?;
            let input = self.buffers.input_append_buf();
            match self.stream.read(input) {
                Ok(0) => {
                    self.buffers.input_appended(0);
                    return Ok(false);
                }
                Ok(count) => {
                    self.buffers.input_appended(count);
                    return Ok(true);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(error) => return Err(ureq::Error::Io(error)),
            }
        }
    }

    fn is_open(&mut self) -> bool {
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        let open = matches!(
            self.stream.read(&mut byte),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        );
        let _ = self.stream.set_nonblocking(false);
        open
    }
}

#[derive(Debug, Default)]
struct DeadlineTcpConnector {
    deadline: Option<Instant>,
}

impl ureq::unversioned::transport::Connector<()> for DeadlineTcpConnector {
    type Out = DeadlineTcpTransport;

    fn connect(
        &self,
        details: &ureq::unversioned::transport::ConnectionDetails,
        _chained: Option<()>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        let deadline = self.deadline.or_else(|| connection_deadline(details));
        let stream =
            connect_deadline_tcp(&details.addrs, deadline, details.timeout, details.config)?;
        let buffers = ureq::unversioned::transport::LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(DeadlineTcpTransport::new(stream, buffers, deadline)))
    }
}

fn connect_deadline_tcp(
    addrs: &ureq::unversioned::resolver::ResolvedSocketAddrs,
    deadline: Option<Instant>,
    timeout: ureq::unversioned::transport::NextTimeout,
    config: &ureq::config::Config,
) -> std::result::Result<TcpStream, ureq::Error> {
    let num_addrs = addrs.len();
    let total_weight = 2.0 * (1.0 - 0.5_f64.powi(num_addrs as i32));
    let base_budget = timeout.not_zero().map(|duration| *duration);
    let mut weight = 1.0_f64;
    let mut attempted_timeout = false;

    for addr in addrs {
        let remaining = remaining_until(deadline, timeout.reason)?;
        let per_addr = base_budget.map(|budget| {
            let seconds = budget.as_secs_f64() * weight / total_weight;
            Duration::from_millis((seconds * 1000.0) as u64).max(Duration::from_millis(10))
        });
        let effective = match (per_addr, remaining) {
            (Some(per_addr), Some(remaining)) => Some(per_addr.min(remaining)),
            (Some(per_addr), None) => Some(per_addr),
            (None, Some(remaining)) => Some(remaining),
            (None, None) => None,
        };
        if matches!(effective, Some(timeout) if timeout < MIN_SOCKET_TIMEOUT) {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let result = match effective {
            Some(timeout) => TcpStream::connect_timeout(addr, timeout),
            None => TcpStream::connect(addr),
        };
        match result {
            Ok(stream) => {
                if remaining_until(deadline, timeout.reason).is_err() {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                if config.no_delay() {
                    stream.set_nodelay(true).map_err(ureq::Error::Io)?;
                }
                return Ok(stream);
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                weight /= 2.0;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                attempted_timeout = true;
                weight /= 2.0;
                if remaining_until(deadline, timeout.reason).is_err() {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
            }
            Err(error) => return Err(ureq::Error::Io(error)),
        }
    }

    if attempted_timeout {
        Err(ureq::Error::Timeout(timeout.reason))
    } else {
        Err(ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "Connection refused",
        )))
    }
}

#[derive(Debug)]
struct TunnelTransport(Box<dyn ureq::unversioned::transport::Transport>);

impl ureq::unversioned::transport::Transport for TunnelTransport {
    fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
        self.0.buffers()
    }

    fn transmit_output(
        &mut self,
        amount: usize,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<(), ureq::Error> {
        self.0.transmit_output(amount, timeout)
    }

    fn await_input(
        &mut self,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<bool, ureq::Error> {
        self.0.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }
}

/// Establishes the proxy tunnel itself so decoded credentials become the
/// `Proxy-Authorization` Basic value directly instead of being reparsed as URI
/// userinfo (which cannot carry spaces, slashes, `?`, or non-ASCII bytes).
#[derive(Debug)]
struct ProxyConnector {
    proxy: HttpProxyTarget,
}

impl ProxyConnector {
    fn remaining_timeout(
        deadline: Option<std::time::Instant>,
        reason: ureq::Timeout,
    ) -> std::result::Result<ureq::unversioned::transport::NextTimeout, ureq::Error> {
        use ureq::unversioned::transport::NextTimeout;
        use ureq::unversioned::transport::time::Duration as TransportDuration;
        let Some(deadline) = deadline else {
            return Ok(NextTimeout {
                after: TransportDuration::NotHappening,
                reason,
            });
        };
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(ureq::Error::Timeout(reason));
        }
        Ok(NextTimeout {
            after: TransportDuration::Exact(deadline.saturating_duration_since(now)),
            reason,
        })
    }

    fn write_all_with_deadline<T: ureq::unversioned::transport::Transport>(
        adapter: &mut ureq::unversioned::transport::TransportAdapter<T>,
        mut bytes: &[u8],
        deadline: Option<std::time::Instant>,
        reason: ureq::Timeout,
    ) -> std::result::Result<(), ureq::Error> {
        while !bytes.is_empty() {
            adapter.set_timeout(Self::remaining_timeout(deadline, reason)?);
            let written = adapter.write(bytes).map_err(ureq::Error::from)?;
            if written == 0 {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write proxy CONNECT request",
                )));
            }
            bytes = &bytes[written..];
        }
        Ok(())
    }
}

impl ureq::unversioned::transport::Connector<()> for ProxyConnector {
    type Out = Box<dyn ureq::unversioned::transport::Transport>;

    fn connect(
        &self,
        details: &ureq::unversioned::transport::ConnectionDetails,
        _chained: Option<()>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        use std::fmt::Write as _;
        use ureq::unversioned::transport::{RustlsConnector, TransportAdapter};

        let deadline = connection_deadline(details);
        let reason = details.timeout.reason;
        let resolve_timeout = Self::remaining_timeout(deadline, reason)?;
        let proxy_addrs =
            details
                .resolver
                .resolve(&self.proxy.uri, details.config, resolve_timeout)?;
        let proxy_details = ureq::unversioned::transport::ConnectionDetails {
            uri: &self.proxy.uri,
            addrs: proxy_addrs,
            config: details.config,
            request_level: details.request_level,
            resolver: details.resolver,
            now: details.now,
            timeout: Self::remaining_timeout(deadline, reason)?,
            current_time: details.current_time.clone(),
            run_connector: details.run_connector.clone(),
        };
        let transport =
            ().chain(DeadlineTcpConnector { deadline })
                .chain(RustlsConnector::default());
        let transport = transport.connect(&proxy_details, None)?.ok_or_else(|| {
            ureq::Error::ConnectProxyFailed("no proxy transport available".to_string())
        })?;

        let mut adapter = TransportAdapter::new(transport);
        let target = details.uri;
        let target_host = target
            .host()
            .ok_or_else(|| ureq::Error::BadUri("missing proxy target host".to_string()))?;
        let target_port = target.port_u16().unwrap_or_else(|| {
            if target.scheme_str() == Some("http") {
                80
            } else {
                443
            }
        });
        let mut connect_request = String::new();
        write!(
            connect_request,
            "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n"
        )
        .expect("writing to a string");
        if let Some(authorization) = &self.proxy.authorization {
            write!(connect_request, "Proxy-Authorization: {authorization}\r\n")
                .expect("writing to a string");
        }
        connect_request.push_str("\r\n");
        Self::write_all_with_deadline(&mut adapter, connect_request.as_bytes(), deadline, reason)?;

        let mut response = Vec::new();
        let mut chunk = [0u8; 1024];
        let head_end = loop {
            if let Some(position) = response.windows(4).position(|window| window == b"\r\n\r\n") {
                break position;
            }
            if response.len() > 64 * 1024 {
                return Err(ureq::Error::ConnectProxyFailed(
                    "proxy response headers too large".to_string(),
                ));
            }
            adapter.set_timeout(Self::remaining_timeout(deadline, reason)?);
            let read = adapter.read(&mut chunk).map_err(ureq::Error::from)?;
            if read == 0 {
                return Err(ureq::Error::ConnectProxyFailed(
                    "proxy server did not respond".to_string(),
                ));
            }
            response.extend_from_slice(&chunk[..read]);
        };
        let head = String::from_utf8_lossy(&response[..head_end]);
        let status_line = head.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        if status != 200 {
            let reason = status_line
                .split_once(' ')
                .map(|(_, rest)| rest)
                .unwrap_or(status_line);
            return Err(ureq::Error::ConnectProxyFailed(format!(
                "proxy server responded {status}/{reason}"
            )));
        }

        let tunnel: Box<dyn ureq::unversioned::transport::Transport> =
            Box::new(TunnelTransport(Box::new(adapter.into_inner())));
        let wrapped = RustlsConnector::default().connect(details, Some(tunnel))?;
        Ok(wrapped.map(|transport| Box::new(transport) as Self::Out))
    }
}

impl UreqTransport {
    fn new(scheme: &str, host: &str) -> Result<Self> {
        Self::new_with_system(scheme, host, &system_proxy_settings())
    }

    fn new_with_system(scheme: &str, host: &str, system: &SystemProxySettings) -> Result<Self> {
        let proxy = selected_proxy_with(scheme, host, system)?;
        Self::with_proxy(proxy)
    }

    fn with_proxy(proxy: Option<HttpProxyTarget>) -> Result<Self> {
        Self::with_proxy_timeout(proxy, std::time::Duration::from_secs(60))
    }

    fn with_proxy_timeout(
        proxy: Option<HttpProxyTarget>,
        global_timeout: std::time::Duration,
    ) -> Result<Self> {
        Self::with_proxy_timeout_and_roots(proxy, global_timeout, RootCerts::PlatformVerifier)
    }

    fn with_proxy_timeout_and_roots(
        proxy: Option<HttpProxyTarget>,
        global_timeout: std::time::Duration,
        roots: RootCerts,
    ) -> Result<Self> {
        let tls = TlsConfig::builder().root_certs(roots).build();
        // ureq only skips local origin resolution when its config names a
        // proxy. `ProxyConnector` performs the connection itself; this setting
        // just keeps ureq from resolving the destination before calling it.
        let config_proxy = proxy
            .as_ref()
            .map(|proxy| {
                ureq::Proxy::new(&proxy.uri.to_string())
                    .map_err(|error| anyhow::anyhow!("invalid proxy URI: {error}"))
            })
            .transpose()?;
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(global_timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            // The transport binds one absolute deadline per connection, so
            // pooled connections must not outlive the request that made them.
            .max_idle_connections(0)
            .proxy(config_proxy)
            .tls_config(tls)
            .build();
        let agent = match proxy {
            Some(proxy) => ureq::Agent::with_parts(
                config,
                ProxyConnector { proxy },
                ureq::unversioned::resolver::DefaultResolver::default(),
            ),
            None => ureq::Agent::with_parts(
                config,
                ().chain(DeadlineTcpConnector::default())
                    .chain(ureq::unversioned::transport::RustlsConnector::default()),
                ureq::unversioned::resolver::DefaultResolver::default(),
            ),
        };
        Ok(Self { agent })
    }
}

impl UpstreamTransport for UreqTransport {
    fn send(&self, request: &UpstreamRequest) -> Result<UpstreamResponse> {
        let method = ureq::http::Method::from_bytes(request.method.as_bytes())
            .context("invalid HTTP method")?;
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(&request.url);
        for (name, value) in &request.headers {
            let mut header = ureq::http::HeaderValue::from_bytes(value)
                .context("upstream request header value")?;
            if name.eq_ignore_ascii_case("authorization") {
                header.set_sensitive(true);
            }
            builder = builder.header(name.as_str(), header);
        }
        let response = if request.body.is_empty() {
            let req = builder.body(()).context("building upstream request")?;
            self.agent
                .run(req)
                .context("upstream send to api.github.com")?
        } else {
            let req = builder
                .body(request.body.clone())
                .context("building upstream request")?;
            self.agent
                .run(req)
                .context("upstream send to api.github.com")?
        };
        let (parts, body) = response.into_parts();
        let status = parts.status;
        let reason = status.canonical_reason().unwrap_or("").to_string();
        let headers: Vec<(String, String)> = parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        let body_bytes =
            read_bounded_response_body(body.into_reader(), MAX_UPSTREAM_RESPONSE_BYTES)?;
        Ok(UpstreamResponse {
            status: status.as_u16(),
            reason,
            headers,
            body: body_bytes,
        })
    }
}

/// Debug-only offline stub for the real hook subprocess test (#879 V2):
/// `AGENT_VM_TEST_HOOK_RESPONSE` names a file holding one HTTP/1.1 response;
/// `AGENT_VM_TEST_HOOK_REQUEST` names a file the transport records controlled
/// request metadata and a substitution witness to (never credential bytes,
/// header values, or the body). Release builds ignore all of them.
#[cfg(debug_assertions)]
struct StaticTransport {
    response: UpstreamResponse,
    record: Option<PathBuf>,
}

#[cfg(debug_assertions)]
fn debug_static_transport() -> Option<StaticTransport> {
    let response_path = std::env::var_os("AGENT_VM_TEST_HOOK_RESPONSE")?;
    let raw = std::fs::read(&response_path).unwrap_or_else(|error| {
        panic!(
            "reading AGENT_VM_TEST_HOOK_RESPONSE {}: {error}",
            crate::one_line::path(Path::new(&response_path))
        )
    });
    let response = parse_stub_response(&raw).unwrap_or_else(|error| {
        panic!(
            "parsing AGENT_VM_TEST_HOOK_RESPONSE {}: {error:#}",
            crate::one_line::path(Path::new(&response_path))
        )
    });
    Some(StaticTransport {
        response,
        record: std::env::var_os("AGENT_VM_TEST_HOOK_REQUEST").map(PathBuf::from),
    })
}

#[cfg(debug_assertions)]
fn parse_stub_response(raw: &[u8]) -> Result<UpstreamResponse> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("no header/body separator in stub response")?;
    let header_text = std::str::from_utf8(&raw[..split]).context("stub headers not UTF-8")?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().context("empty stub response")?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().context("missing HTTP version")?;
    if version != "HTTP/1.1" {
        anyhow::bail!("stub response is not HTTP/1.1");
    }
    let status = parts
        .next()
        .context("missing stub status")?
        .parse::<u16>()
        .context("invalid stub status")?;
    let reason = parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').context("malformed stub header")?;
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(UpstreamResponse {
        status,
        reason,
        headers,
        body: raw[split + 4..].to_vec(),
    })
}

#[cfg(debug_assertions)]
impl UpstreamTransport for StaticTransport {
    fn send(&self, request: &UpstreamRequest) -> Result<UpstreamResponse> {
        if let Some(path) = &self.record {
            record_static_request(path, request);
        }
        Ok(UpstreamResponse {
            status: self.response.status,
            reason: self.response.reason.clone(),
            headers: self.response.headers.clone(),
            body: self.response.body.clone(),
        })
    }
}

/// Record only controlled request metadata and a fixture-comparison witness.
/// The request URL and query, every header value, and the body stay out of the
/// file. The output is always a newly created 0600 file: any pre-existing entry
/// (including a loose-mode file) is removed first so it cannot receive
/// request-derived data.
#[cfg(debug_assertions)]
fn record_static_request(path: &Path, request: &UpstreamRequest) {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let authorization = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.as_slice());
    let mut record = String::new();
    record.push_str("upstream api.github.com\n");
    record.push_str(&format!("method {}\n", request.method));
    record.push_str(&format!("header_count {}\n", request.headers.len()));
    record.push_str(&format!(
        "authorization_present {}\n",
        authorization.is_some()
    ));
    if let Some(expected) = std::env::var_os("AGENT_VM_TEST_HOOK_EXPECT_AUTHORIZATION") {
        let expected = expected.to_string_lossy();
        let matches = authorization.is_some_and(|value| value == expected.as_bytes());
        record.push_str(&format!("authorization_matches_fixture {matches}\n"));
    }
    record.push_str(&format!("body_bytes {}\n", request.body.len()));
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_dir() {
                panic!(
                    "AGENT_VM_TEST_HOOK_REQUEST {} is a directory",
                    crate::one_line::path(path)
                );
            }
            std::fs::remove_file(path).unwrap_or_else(|error| {
                panic!(
                    "removing existing AGENT_VM_TEST_HOOK_REQUEST {}: {error}",
                    crate::one_line::path(path)
                )
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            panic!(
                "examining AGENT_VM_TEST_HOOK_REQUEST {}: {error}",
                crate::one_line::path(path)
            );
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|error| {
            panic!(
                "creating AGENT_VM_TEST_HOOK_REQUEST {}: {error}",
                crate::one_line::path(path)
            )
        });
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|error| {
            panic!(
                "making AGENT_VM_TEST_HOOK_REQUEST {} private: {error}",
                crate::one_line::path(path)
            )
        });
    file.write_all(record.as_bytes()).unwrap_or_else(|error| {
        panic!(
            "writing AGENT_VM_TEST_HOOK_REQUEST {}: {error}",
            crate::one_line::path(path)
        )
    });
}

/// Forward an `api.github.com` request to the real upstream after allow-list
/// filtering. Workflow:
///
/// 1. Parse the buffered HTTP/1.1 request bytes (method + path + headers + body).
/// 2. Extract the `owner/repo` slug and check it against `allowed_repos`;
///    user-scoped paths (`/user`, `/user/repos`) stay authenticated.
/// 3. Read the gh token from `<state>.secrets/gh` and substitute
///    `GH_TOKEN_PLACEHOLDER` in `Authorization` (or use the bearer fallback).
/// 4. Send the request through the blocking `ureq` transport (explicit proxy
///    policy, no redirects) and format the response for the proxy to encrypt
///    back to the guest. Raw-wire transport logging is suppressed by
///    [`crate::wire_log_guard`].
///
/// Buffered response bodies are capped at [`MAX_UPSTREAM_RESPONSE_BYTES`];
/// oversized responses fail closed with 502. Large pack streams are not
/// supported here.
fn forward_github_api(
    request: &[u8],
    allowed_repos: &[String],
    state_dir: &Path,
) -> Result<http::Response> {
    #[cfg(debug_assertions)]
    if let Some(transport) = debug_static_transport() {
        return forward_github_api_with(request, allowed_repos, state_dir, &transport);
    }
    let transport = UreqTransport::new("https", secrets::GITHUB_API_HOST)?;
    forward_github_api_with(request, allowed_repos, state_dir, &transport)
}

fn forward_github_api_with(
    request: &[u8],
    allowed_repos: &[String],
    state_dir: &Path,
    transport: &dyn UpstreamTransport,
) -> Result<http::Response> {
    let request = http::Request::parse(request).context("parsing intercepted github request")?;
    let method = request.method();
    let raw_target = request.target();
    let headers = request.headers();
    let body = request.body();
    let target =
        parse_github_target(raw_target).context("validating intercepted github request target")?;
    let path = target.origin_form;

    // `/graphql` carries its repo references in the body, not the
    // path — gh CLI does most reads (repo list/view, pr, issue) over
    // GraphQL, so it gets its own body-level allow-list filter. Only
    // POST with the strict GraphQL envelope can receive authentication.
    let (path_no_query, query_string) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path.as_str(), ""),
    };
    let access = if has_method_override(headers) {
        // The policy judges the request line; a header that changes the
        // method upstream would be judged by nobody.
        GithubAccess::Deny("agent-vm: HTTP method override headers are not permitted".to_string())
    } else if path_no_query == "/graphql" {
        // Our verdict comes from the body, so the body must be the only
        // thing GitHub can execute. Two guards on that:
        //
        //  * A query string is refused. We do not know that GitHub's
        //    GraphQL endpoint ignores `?query=`, and if it ever reads it
        //    (the graphql-ruby / Rails `params[:query]` idiom) the whole
        //    filter is bypassed by a benign-looking body. gh never sends
        //    one, so refusing costs nothing.
        //  * A non-JSON content type is refused, so a body encoding
        //    GitHub accepts but `serde_json` doesn't can't be judged on
        //    a parse failure of a different grammar.
        let content_type_is_json = is_single_json_content_type(headers);
        if method.eq_ignore_ascii_case("POST") && query_string.is_empty() && content_type_is_json {
            match crate::github_graphql::graphql_access(body, allowed_repos) {
                crate::github_graphql::GraphqlAccess::Authenticated => GithubAccess::Authenticated,
                // Deny, not Anonymous. GitHub's GraphQL endpoint has no
                // anonymous tier: a stripped-Authorization query comes
                // back `403 API rate limit exceeded for <host IP>`,
                // which tells the agent nothing true. Same posture — no
                // token leaves — with a failure someone can act on.
                crate::github_graphql::GraphqlAccess::Denied(why) => GithubAccess::Deny(why),
            }
        } else {
            GithubAccess::Deny(
                "agent-vm: /graphql requires POST, no query string, and a JSON content type"
                    .to_string(),
            )
        }
    } else {
        github_access(method, &path, allowed_repos)
    };
    if let GithubAccess::Deny(reason) = &access {
        return http::Response::error(403, reason);
    }
    let url = format!("https://{}{}", secrets::GITHUB_API_HOST, path);
    // Everything that can fail about the request itself happens here, before
    // the one network step: no token read, substitution, header conversion or
    // sizing error can reach `send`.
    let req = build_upstream_request(&request, &url, state_dir)?;

    let resp = transport.send(&req)?;
    anyhow::ensure!(
        resp.body.len() <= MAX_UPSTREAM_RESPONSE_BYTES,
        "upstream response body exceeds the {MAX_UPSTREAM_RESPONSE_BYTES}-byte limit"
    );
    let resp = match response_filter::redact(resp, method, &path) {
        Ok(resp) => resp,
        Err(why) => {
            return http::Response::error(
                502,
                &format!("agent-vm: GitHub response withheld: {why}"),
            );
        }
    };

    let mut out_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &resp.headers {
        let k_lower = k.to_ascii_lowercase();
        // Strip hop-by-hop headers (we set Content-Length below) AND
        // anything that lets the guest re-authenticate as the host
        // user without going through the substitution proxy. Review
        // finding #3: Set-Cookie + WWW-Authenticate would otherwise
        // let an in-VM agent harvest GitHub session cookies and
        // drive github.com directly.
        if matches!(
            k_lower.as_str(),
            "transfer-encoding"
                | "content-length"
                | "connection"
                | "keep-alive"
                | "set-cookie"
                | "set-cookie2"
                | "www-authenticate"
                | "proxy-authenticate"
        ) {
            continue;
        }
        out_headers.push((k.clone(), v.clone()));
    }

    let headers: Vec<_> = out_headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    http::Response::from_parts(resp.status, &resp.reason, &headers, &resp.body)
}

/// Assemble the upstream request: everything that happens before the network.
///
/// Reading the `gh` token, substituting it into the guest's Authorization, and
/// marking and sizing the header all live on this side of the boundary, so a
/// failure returns `Err` with no request to send.
fn build_upstream_request(
    request: &http::Request,
    url: &str,
    state_dir: &Path,
) -> Result<UpstreamRequest> {
    let token = read_gh_token(state_dir).context("reading <state>.secrets/gh")?;
    let real_token = token.trimmed()?;
    ureq::http::Method::from_bytes(request.method().as_bytes()).context("invalid HTTP method")?;
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut had_authorization = false;
    for (name, value) in request.headers() {
        // Strip hop-by-hop + protocol-level headers; the HTTP client will
        // re-emit appropriate ones. `Host` is required to point at
        // api.github.com (overrides whatever the guest sent).
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "te"
                | "keep-alive"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "trailer"
                | "upgrade"
                // Replaced below.
                | "accept-encoding"
        ) {
            continue;
        }
        if lower == "authorization" {
            had_authorization = true;
            // Substitute the placeholder → real token. Two forms:
            //   - `token <PLACEHOLDER>` / `Bearer <PLACEHOLDER>` —
            //     literal substring, handled by `replace`.
            //   - `Basic base64(x-access-token:<PLACEHOLDER>)` —
            //     the placeholder is base64-encoded, so a literal
            //     replace finds nothing. Decode, substitute, re-
            //     encode.
            let v = substitute_authorization_header(value, real_token)?;
            let header = sensitive_header(&v)?;
            headers.push(("Authorization".to_string(), header.as_bytes().to_vec()));
            continue;
        }
        let header = ureq::http::HeaderValue::from_bytes(value.as_bytes())
            .context("upstream request header value")?;
        headers.push((name.clone(), header.as_bytes().to_vec()));
    }
    if !had_authorization {
        // An authenticated route with no guest Authorization still gets
        // the bearer rather than a misleading anonymous upstream 401.
        let bearer = bearer_value(real_token)?;
        let header = sensitive_header(&bearer)?;
        headers.push(("Authorization".to_string(), header.as_bytes().to_vec()));
    }
    // Without the header GitHub already answers uncompressed.
    if request.header_values("accept-encoding").next().is_some() {
        let encoding =
            response_filter::upstream_accept_encoding(request.header_values("accept-encoding"));
        headers.push(("Accept-Encoding".to_string(), encoding.into()));
    }
    Ok(UpstreamRequest {
        method: request.method().to_string(),
        url: url.to_string(),
        headers,
        body: request.body().to_vec(),
    })
}

fn has_method_override(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, _)| {
        [
            "x-http-method-override",
            "x-http-method",
            "x-method-override",
        ]
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
    })
}

fn is_single_json_content_type(headers: &[(String, String)]) -> bool {
    let mut ct_values = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str());
    let Some(first) = ct_values.next() else {
        return false;
    };
    if ct_values.next().is_some() {
        return false;
    }
    let media_type = first.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

struct GithubTarget {
    /// The exact origin-form target whose repository scope was authorized.
    /// This same string is appended to the fixed upstream authority.
    origin_form: String,
}

fn parse_github_target(target: &str) -> Result<GithubTarget> {
    if target.contains('\\') || target.contains('#') || http::contains_escaped_path_escape(target) {
        anyhow::bail!("request target contains a forbidden path escape");
    }
    if target.starts_with('/') {
        if url::Url::parse(&format!("https://{}{}", secrets::GITHUB_API_HOST, target)).is_err() {
            anyhow::bail!("origin-form request target is invalid");
        }
        return Ok(GithubTarget {
            origin_form: target.to_string(),
        });
    }

    let url = url::Url::parse(target).context("absolute-form request target is invalid")?;
    if !url.scheme().eq_ignore_ascii_case("https")
        || !url
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case(secrets::GITHUB_API_HOST))
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        anyhow::bail!("absolute-form request authority does not match api.github.com");
    }
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let origin_form = match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    Ok(GithubTarget { origin_form })
}

#[cfg(test)]
mod target_tests {
    use super::*;

    #[test]
    fn github_target_rejects_normalization_and_authority_ambiguity() {
        for target in [
            "/repos/allowed/repo/%2e%2e/victim",
            "/repos/allowed/repo/%2Fvictim",
            "/repos/allowed/repo/%5cvictim",
            "/repos/allowed\\repo",
            "/repos/allowed/repo#fragment",
            "/repos/allowed/%zz",
            "https://attacker.invalid/repos/allowed/repo",
            "https://user@api.github.com/repos/allowed/repo",
            "https://api.github.com:444/repos/allowed/repo",
        ] {
            assert!(
                parse_github_target(target).is_err(),
                "{target} must be rejected"
            );
        }
    }

    #[test]
    fn github_target_authorizes_and_forwards_the_same_origin_form() {
        let target = parse_github_target("https://api.github.com/repos/allowed/repo?ref=main")
            .expect("valid absolute-form target");
        assert_eq!(target.origin_form, "/repos/allowed/repo?ref=main");
    }
}

/// Result of a GitHub access-policy decision.
///
/// - `Authenticated` — forward with the user's real token (the proxy
///   substitutes `GH_TOKEN_PLACEHOLDER` for the host bearer on the
///   wire).
/// - `Anonymous` — retained only for the smart-HTTP policy, where an
///   off-list request is deliberately forwarded without Authorization.
/// - `Deny(reason)` — synthesize a 403 with `reason`. Buffered GitHub
///   REST requests use this for every route outside the explicit policy.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum GithubAccess {
    Authenticated,
    Deny(String),
}

/// Policy decision for an api.github.com request.
///
/// **Spec:** the [`repo_routes`] of allow-listed repositories receive host
/// authentication; off-list, malformed, administrative, and unknown REST
/// routes receive a proxy 403.
///
/// The authenticated utility surface is intentionally method-specific:
/// `GET /user`, `GET /user/orgs[/...]`, `GET /rate_limit`, `GET /meta`,
/// and `POST /markdown`. In particular, account-wide mutations such as
/// `PATCH /user` cannot inherit the bearer.
fn github_access(method: &str, path: &str, allowed: &[String]) -> GithubAccess {
    let p = path.split_once('?').map(|(p, _)| p).unwrap_or(path);

    // Reject dot segments anywhere. GitHub server-normalises `..`,
    // so a crafted `/repos/<allowed>/.../../<victim>/private` could
    // otherwise resolve upstream to a different repo than we
    // approved. Cheap to reject up front for any method.
    for seg in p.split('/') {
        if seg == "." || seg == ".." {
            return GithubAccess::Deny(format!(
                "agent-vm: path {path:?} contains a '.' or '..' segment (traversal rejected)"
            ));
        }
    }

    // Repo-scoped: allow-list determines auth.
    if let Some(rest) = p.strip_prefix("/repos/") {
        let mut it = rest.split('/');
        let owner = it.next().unwrap_or("");
        let repo = it.next().unwrap_or("");
        if owner.is_empty() || repo.is_empty() {
            return GithubAccess::Deny("agent-vm: malformed repository route".to_string());
        }
        let slug = format!("{owner}/{repo}");
        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(&slug)) {
            return GithubAccess::Deny(format!(
                "agent-vm: repository {slug} is not on the allow-list"
            ));
        }
        if repo_routes::permits(method, &rest[slug.len()..]) {
            return GithubAccess::Authenticated;
        }
        return GithubAccess::Deny(format!(
            "agent-vm: GitHub REST route {method} {p} is not permitted on an approved \
             repository; do repository administration on the host"
        ));
    }

    // Identity / org-membership probe: keep auth so gh CLI works.
    if method.eq_ignore_ascii_case("GET")
        && (p == "/user" || p == "/user/orgs" || p.starts_with("/user/orgs/"))
    {
        return GithubAccess::Authenticated;
    }
    if method.eq_ignore_ascii_case("GET") && matches!(p, "/rate_limit" | "/meta") {
        return GithubAccess::Authenticated;
    }
    if method.eq_ignore_ascii_case("POST") && p == "/markdown" {
        return GithubAccess::Authenticated;
    }

    GithubAccess::Deny(format!(
        "agent-vm: GitHub REST route {method} {p} is not permitted"
    ))
}

/// Outcome of the smart-HTTP filter pass:
/// - `Authenticated`: passthrough verbatim (empty hook stdout — the
///   network secret-substitution layer swaps the placeholder for the
///   real bearer on the wire).
/// - `Anonymous`: passthrough with the buffered request's
///   Authorization header stripped (the new "modified passthrough"
///   verdict). GitHub then serves what an unauthenticated visitor
///   would see — public refs / blobs, 401 on private repos and
///   pushes.
/// - `Deny(reason)`: synthesized 403 (only on `..` traversal).
/// - `Malformed`: synthesized 400.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum GithubSmartOutcome {
    Authenticated,
    Anonymous,
    Deny(String),
    Malformed,
}

/// Decide what to do with a git-smart-HTTP request to github.com /
/// codeload / raw / objects.
///
/// **Spec:** allow-listed repo → my access (Authenticated); any other
/// repo → third-party access (Anonymous). GitHub itself then enforces
/// public-vs-private: clone of a public repo works, clone of a
/// private non-allow-listed repo gets 401, push to any non-allow-
/// listed repo gets 401.
///
/// URL shapes that we look at:
///   GET  /<owner>/<repo>.git/info/refs?service=git-{upload,receive}-pack
///   POST /<owner>/<repo>.git/git-{upload,receive}-pack
///   GET  /<owner>/<repo>/...                      (codeload / raw / objects)
fn github_smart_decision(request: &[u8], allowed_repos: &[String]) -> GithubSmartOutcome {
    let line_end = match request.windows(2).position(|w| w == b"\r\n") {
        Some(p) => p,
        None => return GithubSmartOutcome::Malformed,
    };
    let line = match std::str::from_utf8(&request[..line_end]) {
        Ok(s) => s,
        Err(_) => return GithubSmartOutcome::Malformed,
    };
    let mut parts = line.split_ascii_whitespace();
    let _method = match parts.next() {
        Some(m) => m,
        None => return GithubSmartOutcome::Malformed,
    };
    let path = match parts.next() {
        Some(p) => p,
        None => return GithubSmartOutcome::Malformed,
    };
    let path_no_query = path.split_once('?').map(|(p, _)| p).unwrap_or(path);
    if path_no_query.contains(['\\', '#']) || http::contains_escaped_path_escape(path_no_query) {
        return GithubSmartOutcome::Deny(
            "agent-vm: smart-HTTP path contains a forbidden escape".to_string(),
        );
    }
    let trimmed = path_no_query.trim_start_matches('/');

    for seg in trimmed.split('/') {
        if seg == ".." {
            return GithubSmartOutcome::Deny(format!(
                "agent-vm: path {path:?} contains '..' (traversal rejected)"
            ));
        }
    }

    // Extract owner/repo from the first two path segments. Strip a
    // single trailing `.git` (git smart paths are `<repo>.git/...`).
    let mut it = trimmed.split('/');
    let owner = it.next().unwrap_or("");
    let repo_raw = it.next().unwrap_or("");
    if owner.is_empty() || repo_raw.is_empty() {
        // Can't tell which repo — go anonymous, GitHub serves whatever
        // is public at that URL (typically 404 for malformed paths).
        return GithubSmartOutcome::Anonymous;
    }
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    let slug = format!("{owner}/{repo}");
    if allowed_repos.iter().any(|a| a.eq_ignore_ascii_case(&slug)) {
        GithubSmartOutcome::Authenticated
    } else {
        GithubSmartOutcome::Anonymous
    }
}

/// Return `request` with the `Authorization` header line removed.
/// Used to convert a buffered authenticated request into an
/// "anonymous" request that we can hand back to the proxy via the
/// passthrough-with-modified-bytes verdict.
///
/// Operates byte-precise on the header block (terminator
/// `\r\n\r\n`), preserves the request body verbatim, doesn't try to
/// re-parse anything else. Case-insensitive on the header name.
/// Inject (or overwrite) a `Connection: close` header in the request.
///
/// **Why:** msb's Interceptor handles one request per connection.
/// After dispatch its state becomes Disabled and subsequent HTTP/1.1
/// requests on the same TCP/TLS connection bypass the hook entirely
/// — the proxy forwards the secret-substitution layer's output
/// (with the real token already in the Authorization header) straight
/// to upstream. Forcing `Connection: close` makes the server tear
/// down the connection after responding, so any follow-up request
/// opens a fresh TCP, creating a fresh Interceptor that re-evaluates
/// the policy. This is the dominant real-world bypass: libcurl
/// (git's HTTP backend) reuses connections aggressively, and gh /
/// git clone do multiple requests per connection.
///
/// Operates byte-precise on the header block (terminator `\r\n\r\n`),
/// preserves the request body verbatim, doesn't try to re-parse
/// anything else.
fn set_connection_close(request: &[u8]) -> Vec<u8> {
    let hdr_end = match request.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => p,
        None => return request.to_vec(), // malformed; pass through
    };
    let (head, rest) = request.split_at(hdr_end);

    // Collect kept lines, skipping any existing Connection / Keep-Alive
    // / Proxy-Connection headers — we replace them with our own
    // single `Connection: close`.
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut cursor = 0usize;
    while cursor < head.len() {
        let (line, next_cursor) = match head[cursor..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => (&head[cursor..cursor + p], cursor + p + 2),
            None => (&head[cursor..], head.len()),
        };
        let should_drop = line
            .iter()
            .position(|&b| b == b':')
            .map(|colon| {
                let name = &line[..colon];
                name.eq_ignore_ascii_case(b"connection")
                    || name.eq_ignore_ascii_case(b"keep-alive")
                    || name.eq_ignore_ascii_case(b"proxy-connection")
            })
            .unwrap_or(false);
        if !should_drop {
            kept.push(line);
        }
        cursor = next_cursor;
    }

    let mut out: Vec<u8> = Vec::with_capacity(request.len() + 32);
    for (i, line) in kept.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(line);
    }
    // Always emit the Connection: close header (after the last kept
    // line, before the rest's \r\n\r\n). If `kept` is empty (no
    // request line — malformed), skip prepending the join \r\n.
    if !kept.is_empty() {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close");
    out.extend_from_slice(rest);
    out
}

pub(crate) fn strip_authorization_from_request(request: &[u8]) -> Vec<u8> {
    let hdr_end = match request.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => p,
        None => return request.to_vec(), // malformed; pass through
    };
    let (head, rest) = request.split_at(hdr_end);
    // rest starts with "\r\n\r\n"; keep that + body verbatim.

    // Collect lines (request line + headers) that we want to keep.
    // Note: the LAST line in `head` has no trailing \r\n in `head`
    // (that \r\n is part of the \r\n\r\n in `rest`). We collect lines
    // verbatim then join with \r\n at the end — that way dropping the
    // last line is naturally handled: the previous line we kept does
    // not get a trailing \r\n, and `rest` supplies the \r\n that
    // terminates the last kept header.
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut cursor = 0usize;
    while cursor < head.len() {
        let (line, next_cursor) = match head[cursor..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => (&head[cursor..cursor + p], cursor + p + 2),
            None => (&head[cursor..], head.len()),
        };
        let is_auth = line
            .iter()
            .position(|&b| b == b':')
            .map(|colon| line[..colon].eq_ignore_ascii_case(b"authorization"))
            .unwrap_or(false);
        if !is_auth {
            kept.push(line);
        }
        cursor = next_cursor;
    }

    let mut out: Vec<u8> = Vec::with_capacity(request.len());
    for (i, line) in kept.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(line);
    }
    // Append the body separator + body unchanged.
    out.extend_from_slice(rest);
    out
}

/// The hook's GitHub token, owned by a wiping buffer until the request is built.
///
/// The file is read through the same bounded descriptor reader as the host
/// credentials, so a FIFO, a directory, a symlink to something oversized or an
/// unreadable file is the existing fixed 502 rather than a blocked or unbounded
/// hook. `trimmed` borrows; it does not stage a second copy of the token.
struct GhToken(SecretBytes);

impl GhToken {
    fn trimmed(&self) -> Result<&str> {
        Ok(std::str::from_utf8(self.0.as_bytes())
            .context("gh token is not UTF-8")?
            .trim())
    }
}

fn read_gh_token(state_dir: &Path) -> Result<GhToken> {
    let token = GhToken(host_credential::read_secret_file(&secrets::gh_token_path(
        state_dir,
    ))?);
    // Keep invalid UTF-8 a read failure, as it was when `read_to_string` did the
    // decoding, rather than an empty header value later.
    token.trimmed()?;
    Ok(token)
}

/// Substitute `GH_TOKEN_PLACEHOLDER` in an Authorization header value
/// with `real_token`, handling both:
/// - `token <PLACEHOLDER>` / `Bearer <PLACEHOLDER>` — literal
///   substring, simple `replace`.
/// - `Basic base64(x-access-token:<PLACEHOLDER>)` — git's HTTP basic
///   auth scheme. The placeholder is base64-encoded inside the value,
///   so a literal replace would miss it; decode, substitute, re-encode.
///
/// Falls back to the literal-replace result for any value that isn't
/// recognisable as Basic auth, so non-GitHub callers' headers are
/// touched as little as possible.
fn substitute_authorization_header(value: &str, real_token: &str) -> Result<SecretBytes> {
    substitute_with_basic_size(
        value,
        real_token,
        basic_len,
        #[cfg(test)]
        None,
    )
}

/// The one substitution body, with the Basic output's size check injectable.
///
/// A recognized Basic value takes the three guarded steps in place — decode, UTF-8
/// check, substituted owner — and hands that owner to [`encode_basic`]; every
/// other value, and every failed Basic precondition, takes the historical literal
/// replacement. `size` is the Basic encoder's size function so a test can inject
/// a sizing failure at the real call site instead of around it.
fn substitute_with_basic_size(
    value: &str,
    real_token: &str,
    size: impl FnOnce(usize) -> Result<usize>,
    #[cfg(test)] mut observe: Option<&mut dyn FnMut(&mut SecretBytes)>,
) -> Result<SecretBytes> {
    if let Some(b64) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    {
        use base64::Engine as _;
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
            && let Ok(s) = std::str::from_utf8(&decoded)
            && s.contains(secrets::GH_TOKEN_PLACEHOLDER)
        {
            let sub = replace_placeholder(s, real_token)?;
            // Immediately after the guarded substitution and before the size
            // check or encoder can consume it: a test observes this exact owner.
            #[cfg(test)]
            let mut sub = sub;
            #[cfg(test)]
            if let Some(observe) = observe.take() {
                observe(&mut sub);
            }
            return encode_basic(sub, size);
        }
    }
    replace_placeholder(value, real_token)
}

/// A size that is representable and within `isize::MAX`, or the fixed 502.
///
/// The bound is the allocator's own: a length past it cannot be reserved, so it
/// is refused here rather than trusted to `try_reserve_exact` later.
fn header_len(len: Option<usize>) -> Result<usize> {
    len.filter(|len| *len <= isize::MAX as usize)
        .context("Authorization value too large")
}

/// The exact length [`replace_placeholder`] will write, as a value rather than an
/// estimate from the allocator's spare capacity.
fn replacement_len(hay: usize, matches: usize, needle: usize, token: usize) -> Result<usize> {
    header_len(
        matches
            .checked_mul(needle)
            .and_then(|removed| hay.checked_sub(removed))
            .and_then(|rest| rest.checked_add(matches.checked_mul(token)?)),
    )
}

/// Replace every placeholder with the token, writing into fixed storage.
///
/// Byte-identical to `str::replace` for the fixed nonempty needle (the tests are
/// differential against it), but the destination is reserved from the checked
/// length and there is no intermediate `String`.
fn replace_placeholder(hay: &str, token: &str) -> Result<SecretBytes> {
    let needle = secrets::GH_TOKEN_PLACEHOLDER;
    let len = replacement_len(
        hay.len(),
        hay.matches(needle).count(),
        needle.len(),
        token.len(),
    )?;
    SecretBytes::try_build_exact(len, |mut dst| {
        for (index, piece) in hay.split(needle).enumerate() {
            if index != 0 {
                dst.write_all(token.as_bytes())?;
            }
            dst.write_all(piece.as_bytes())?;
        }
        anyhow::ensure!(dst.is_empty(), "Authorization size mismatch");
        Ok(())
    })
}

/// `Basic ` plus the padded standard encoding of `decoded` bytes.
fn basic_len(decoded: usize) -> Result<usize> {
    header_len(base64::encoded_len(decoded, true).and_then(|n| b"Basic ".len().checked_add(n)))
}

/// Encode a substituted Basic payload into fixed `Basic …` bytes.
///
/// `encode_slice` writes into the destination, so no intermediate `String`
/// carries the token; `size` is prevalidated by `encode_slice`'s own
/// `encoded_len` with the same padded engine, so its internal size check cannot
/// fail after ours passed.
fn encode_basic(
    sub: SecretBytes,
    size: impl FnOnce(usize) -> Result<usize>,
) -> Result<SecretBytes> {
    let len = size(sub.as_bytes().len())?;
    SecretBytes::try_build_exact(len, |dst| {
        anyhow::ensure!(
            dst.len() >= b"Basic ".len(),
            "Authorization value too small for its prefix"
        );
        let (prefix, tail) = dst.split_at_mut(b"Basic ".len());
        prefix.copy_from_slice(b"Basic ");
        use base64::Engine as _;
        let written =
            base64::engine::general_purpose::STANDARD.encode_slice(sub.as_bytes(), tail)?;
        anyhow::ensure!(written == tail.len(), "Authorization size mismatch");
        Ok(())
    })
}

/// `Bearer <token>` as fixed, owned bytes.
fn bearer_value(token: &str) -> Result<SecretBytes> {
    let len = header_len(b"Bearer ".len().checked_add(token.len()))?;
    SecretBytes::try_build_exact(len, |dst| {
        let (prefix, tail) = dst.split_at_mut(b"Bearer ".len());
        prefix.copy_from_slice(b"Bearer ");
        tail.copy_from_slice(token.as_bytes());
        Ok(())
    })
}

/// A header value marked sensitive, so `Debug` redacts it and HTTP/2 avoids
/// indexing it. Storage inside `HeaderValue` and below it is a dependency
/// residual; this only prevents the value from being *printed*.
fn sensitive_header(value: &SecretBytes) -> Result<ureq::http::HeaderValue> {
    let mut header = ureq::http::HeaderValue::from_bytes(value.as_bytes())
        .context("Authorization header value")?;
    header.set_sensitive(true);
    Ok(header)
}

fn write_response(bytes: &[u8]) -> Result<()> {
    // Locked here rather than inside the seam so the seam stays
    // sink-generic and testable.
    write_response_to(&mut std::io::stdout().lock(), bytes)
}

/// Deliver the one hook-protocol response.
///
/// The flush `Result` is propagated, not discarded: std's `Stdout` is a
/// `LineWriter`, so `write_all` pushes everything through the last newline
/// to the fd and buffers the tail — in practice the HTTP body. A dropped
/// flush therefore loses the body while the hook still exits 0, and the
/// proxy acts on a truncated verdict (a synthesized 403 reaches the guest
/// short of its Content-Length; a modified-passthrough payload reaches
/// upstream truncated) with no diagnostic anywhere. A non-zero exit, by
/// contrast, fails the connection closed (`run_hook` in the vendored
/// `intercept/handler.rs`, and its
/// `hook_exiting_nonzero_fails_closed_without_forwarding` test), which is
/// the right outcome when the verdict cannot be delivered. Issue #70.
fn write_response_to(out: &mut impl Write, bytes: &[u8]) -> Result<()> {
    out.write_all(bytes).context("writing response to stdout")?;
    out.flush().context("flushing the response to stdout")?;
    Ok(())
}

// ─── tests ────────────────────────────────────────────────────────────
//
// Focus: the per-launch GitHub allow-list policy. This is the security
// surface — getting it wrong silently lets an in-VM agent push to or
// mutate repos the user didn't list. Cover the matrix:
//
//   axis            | values
//   ----------------|-----------------------------------------------
//   method          | GET, HEAD, POST, PATCH, PUT, DELETE
//   path category   | /repos/<o>/<r>/..., /graphql, /user, /user/repos,
//                   |   /user/keys, /markdown, /search, /admin, /...
//   allow-list      | empty, contains slug, contains other slug
//   traversal       | clean, .. anywhere
//   case            | uppercase/lowercase owner/repo
//
// For git smart-HTTP: discriminate clone/fetch (allow) from push
// (allow-list). Method+path+query distinguish them.

#[cfg(test)]
mod tests {
    use super::*;

    use crate::secret_bytes::assert_wipes_on_drop;

    fn al(slugs: &[&str]) -> Vec<String> {
        slugs.iter().map(|s| s.to_string()).collect()
    }

    // ── github_access: allow-listed = my access ───────────────────

    #[test]
    fn gh_access_allow_listed_repo_is_authenticated_for_normal_work() {
        let allowed = al(&["wirenboard/agent-vm"]);
        for (method, route) in [
            ("GET", ""),
            ("GET", "?per_page=1"),
            ("GET", "/contents"),
            ("GET", "/contents/"),
            ("GET", "/contents/.github/workflows/ci.yml?ref=main"),
            ("PUT", "/contents/src/lib.rs"),
            ("DELETE", "/contents/src/lib.rs"),
            ("GET", "/branches/main/protection"),
            ("GET", "/rulesets"),
            ("GET", "/compare/main...feature/x"),
            ("POST", "/git/refs"),
            ("PATCH", "/git/refs/heads/feature/x"),
            ("DELETE", "/git/refs/heads/feature/x"),
            ("GET", "/issues?state=open"),
            ("POST", "/issues"),
            ("PATCH", "/issues/7"),
            ("POST", "/issues/7/comments"),
            ("POST", "/issues/7/labels"),
            ("POST", "/issues/7/sub_issues"),
            ("GET", "/issues/7/dependencies/blocked_by"),
            ("GET", "/issues/7/relates_to"),
            ("POST", "/issues/7/suggestions/9/approve"),
            ("PATCH", "/issues/7/artifacts/1"),
            ("PUT", "/pulls/7/artifacts/report"),
            ("GET", "/stacks"),
            ("POST", "/stacks"),
            ("POST", "/stacks/2/add"),
            ("GET", "/actions/concurrency_groups/ci"),
            ("PATCH", "/issues/comments/9"),
            ("GET", "/pulls/7/files"),
            ("POST", "/pulls"),
            ("PATCH", "/pulls/7"),
            ("POST", "/pulls/7/reviews"),
            ("POST", "/pulls/7/comments/9/replies"),
            ("PUT", "/pulls/7/merge"),
            ("GET", "/commits/feature/x/check-runs"),
            ("POST", "/statuses/abc123"),
            ("POST", "/check-runs"),
            ("POST", "/releases"),
            ("PATCH", "/releases/3"),
            ("DELETE", "/releases/assets/3"),
            ("GET", "/actions/runs/5/logs"),
            ("GET", "/actions/jobs/5/logs"),
            ("POST", "/actions/runs/5/rerun-failed-jobs"),
            ("POST", "/actions/runs/5/cancel"),
            ("POST", "/actions/workflows/ci.yml/dispatches"),
        ] {
            let path = format!("/repos/wirenboard/agent-vm{route}");
            assert_eq!(
                github_access(method, &path, &allowed),
                GithubAccess::Authenticated,
                "{method} {path} should be Authenticated"
            );
        }
    }

    /// Every one of these is denied for every method the proxy forwards.
    const ADMIN_ONLY_ROUTES: &[&str] = &[
        "/transfer",
        "/collaborators",
        "/collaborators/mallory",
        "/invitations",
        "/invitations/1",
        "/keys",
        "/keys/1",
        "/hooks",
        "/hooks/1",
        "/hooks/1/config",
        "/actions/runners",
        "/actions/runners/1",
        "/actions/runners/registration-token",
        "/actions/runners/generate-jitconfig",
        "/actions/permissions",
        "/actions/permissions/workflow",
        "/actions/secrets",
        "/actions/secrets/TOKEN",
        "/actions/variables",
        "/actions/variables/NAME",
        "/dependabot/secrets",
        "/dependabot/secrets/TOKEN",
        "/codespaces/secrets",
        "/codespaces/secrets/TOKEN",
        "/environments/prod/secrets",
        "/environments/prod/secrets/TOKEN",
        "/environments/prod/variables",
        "/environments/prod/variables/NAME",
        // Not named by any table, like a route GitHub adds later.
        "/some-new-admin-route",
    ];

    fn assert_route_denied(method: &str, path: &str) {
        match github_access(method, path, &al(&["allowed/repo"])) {
            GithubAccess::Deny(reason) => assert!(
                reason.contains(path.split('?').next().unwrap()),
                "denial must name the route: {reason}"
            ),
            GithubAccess::Authenticated => panic!("{method} {path} must be denied"),
        }
    }

    #[test]
    fn gh_access_admin_routes_are_denied_on_approved_repository() {
        const METHODS: [&str; 5] = ["GET", "POST", "PATCH", "PUT", "DELETE"];
        for route in ADMIN_ONLY_ROUTES {
            for method in METHODS {
                assert_route_denied(method, &format!("/repos/allowed/repo{route}?a=1"));
            }
        }
        // `POST` is GitHub's legacy spelling of `PATCH`.
        for method in ["POST", "PATCH", "PUT", "DELETE"] {
            assert_route_denied(method, "/repos/allowed/repo");
            assert_route_denied(method, "/repos/allowed/repo/branches/main/protection");
            assert_route_denied(method, "/repos/allowed/repo/rulesets");
            assert_route_denied(method, "/repos/allowed/repo/rulesets/1");
            assert_route_denied(method, "/repos/allowed/repo/environments/prod");
        }
        for (method, route) in [
            ("PUT", "/branches/main/protection/required_status_checks"),
            ("POST", "/branches/main/rename"),
            ("POST", "/forks"),
            ("POST", "/dispatches"),
            ("PUT", "/topics"),
            ("PUT", "/actions/workflows/ci.yml/disable"),
            ("POST", "/actions/runs/5/approve"),
            ("POST", "/actions/runs/5/pending_deployments"),
            ("PUT", "/pulls/7/reviews/9/dismissals"),
            // The body names the other issue by global ID, in any repository.
            ("POST", "/issues/7/dependencies/blocked_by"),
            ("DELETE", "/issues/7/dependencies/blocked_by/9"),
            ("POST", "/issues/7/relates_to"),
            ("DELETE", "/issues/7/relates_to/9"),
        ] {
            assert_route_denied(method, &format!("/repos/allowed/repo{route}"));
        }
    }

    #[test]
    fn gh_access_admin_routes_are_not_reachable_by_respelling() {
        for (method, path) in [
            ("GET", "/repos/allowed/repo/Keys"),
            ("GET", "/repos/allowed/repo/%6beys"),
            ("GET", "/repos/allowed/repo/actions/%72unners"),
            ("GET", "/repos/allowed/repo/environments/prod/%73ecrets"),
            ("GET", "/repos/allowed/repo//keys"),
            ("GET", "/repos/allowed/repo/keys/"),
            ("GET", "/repos/allowed/repo/actions//secrets"),
            ("GET", "/repos/allowed/repo/./keys"),
            ("GET", "/repos/allowed/repo/contents/../keys"),
            ("GET", "/repos/allowed/repo/keys.json"),
            ("DELETE", "/repos/allowed/repo/"),
            ("PATCH", "/repos/Allowed/Repo"),
            ("delete", "/repos/allowed/repo/contents/x"),
            ("GET", "/repos//allowed/repo/keys"),
            ("GET", "//repos/allowed/repo/keys"),
            ("GET", "/Repos/allowed/repo/keys"),
            ("GET", "/repositories/1"),
            ("DELETE", "/repositories/1/keys/2"),
        ] {
            assert!(
                matches!(
                    github_access(method, path, &al(&["allowed/repo"])),
                    GithubAccess::Deny(_)
                ),
                "{method} {path} must be denied"
            );
        }
    }

    #[test]
    fn gh_access_off_list_and_unknown_rest_routes_are_denied() {
        let allowed = al(&["wirenboard/agent-vm"]);
        for (method, path) in [
            ("GET", "/repos/octocat/Hello-World"),
            ("POST", "/repos/private/something/issues"),
            ("GET", "/search/code?q=foo"),
            ("GET", "/users/octocat"),
            ("POST", "/graphql"),
            ("GET", "/repos/"),
        ] {
            assert!(
                matches!(github_access(method, path, &allowed), GithubAccess::Deny(_)),
                "{method} {path} must receive a proxy denial"
            );
        }
    }

    #[test]
    fn gh_access_allow_list_match_is_case_insensitive() {
        let allowed = al(&["WirenBoard/Agent-VM"]);
        assert_eq!(
            github_access("POST", "/repos/wirenboard/agent-vm/issues", &allowed),
            GithubAccess::Authenticated,
        );
        assert_eq!(
            github_access("GET", "/repos/WIRENBOARD/AGENT-VM", &allowed),
            GithubAccess::Authenticated,
        );
    }

    #[test]
    fn gh_access_only_authenticates_safe_utility_methods() {
        let allowed = al(&[]);
        for (method, path) in [
            ("GET", "/user"),
            ("GET", "/user/orgs"),
            ("GET", "/user/orgs/123"),
            ("GET", "/rate_limit"),
            ("GET", "/meta"),
            ("POST", "/markdown"),
        ] {
            assert_eq!(
                github_access(method, path, &allowed),
                GithubAccess::Authenticated,
                "{method} {path} should be authenticated"
            );
        }
        for (method, path) in [
            ("PATCH", "/user"),
            ("POST", "/user/keys"),
            ("DELETE", "/user/orgs/123"),
            ("POST", "/rate_limit"),
            ("GET", "/markdown"),
        ] {
            assert!(
                matches!(github_access(method, path, &allowed), GithubAccess::Deny(_)),
                "{method} {path} must not receive host authentication"
            );
        }
    }

    #[test]
    fn gh_access_traversal_is_denied() {
        let allowed = al(&["allowed/repo"]);
        for path in ["/repos/allowed/repo/../../victim/private", "/../etc/passwd"] {
            assert!(matches!(
                github_access("GET", path, &allowed),
                GithubAccess::Deny(_)
            ));
        }
    }

    // ── github_smart_decision: smart-HTTP ─────────────────────────

    fn req(line: &str) -> Vec<u8> {
        format!("{line}\r\nHost: github.com\r\n\r\n").into_bytes()
    }

    #[test]
    fn smart_allow_listed_repo_is_authenticated_for_clone_and_push() {
        let allowed = al(&["wirenboard/agent-vm"]);
        // Clone handshake.
        assert_eq!(
            github_smart_decision(
                &req("GET /wirenboard/agent-vm.git/info/refs?service=git-upload-pack HTTP/1.1"),
                &allowed,
            ),
            GithubSmartOutcome::Authenticated,
        );
        // Push handshake.
        assert_eq!(
            github_smart_decision(
                &req("GET /wirenboard/agent-vm.git/info/refs?service=git-receive-pack HTTP/1.1"),
                &allowed,
            ),
            GithubSmartOutcome::Authenticated,
        );
        // Push data.
        assert_eq!(
            github_smart_decision(
                &req("POST /wirenboard/agent-vm.git/git-receive-pack HTTP/1.1"),
                &allowed,
            ),
            GithubSmartOutcome::Authenticated,
        );
    }

    #[test]
    fn smart_other_repo_is_anonymous_for_any_operation() {
        // Third-party model: clone of a public repo works (GitHub
        // serves it), private 401s, push always 401s. We hand back
        // the same "Anonymous" verdict for every op and let GitHub
        // enforce.
        let allowed = al(&["wirenboard/agent-vm"]);
        for line in [
            "GET /octocat/Hello-World.git/info/refs?service=git-upload-pack HTTP/1.1",
            "POST /octocat/Hello-World.git/git-upload-pack HTTP/1.1",
            "GET /octocat/Hello-World.git/info/refs?service=git-receive-pack HTTP/1.1",
            "POST /octocat/Hello-World.git/git-receive-pack HTTP/1.1",
            "GET /octocat/Hello-World/zip/refs/heads/master HTTP/1.1",
            "GET /octocat/Hello-World/main/README.md HTTP/1.1",
        ] {
            assert_eq!(
                github_smart_decision(&req(line), &allowed),
                GithubSmartOutcome::Anonymous,
                "expected Anonymous for: {line}"
            );
        }
    }

    #[test]
    fn smart_dot_git_suffix_is_stripped_once_only() {
        let allowed = al(&["owner/repo.git"]);
        // Allow-list is literally `owner/repo.git` (silly but legal).
        // smart path is `/owner/repo.git.git/...`. After stripping
        // ONE `.git`, slug = `owner/repo.git`, matches the allow-list.
        assert_eq!(
            github_smart_decision(
                &req("POST /owner/repo.git.git/git-receive-pack HTTP/1.1"),
                &allowed,
            ),
            GithubSmartOutcome::Authenticated,
        );
    }

    #[test]
    fn smart_traversal_and_encoded_separators_are_denied() {
        let allowed = al(&["allowed/repo"]);
        for target in [
            "/allowed/repo.git/../../victim/private.git/git-receive-pack",
            "/allowed/repo.git/%2e%2e/victim/private.git/git-receive-pack",
            "/allowed/repo.git/%2Fvictim/private.git/git-receive-pack",
        ] {
            assert!(matches!(
                github_smart_decision(&req(&format!("POST {target} HTTP/1.1")), &allowed),
                GithubSmartOutcome::Deny(_),
            ));
        }
    }

    #[test]
    fn smart_case_insensitive_allow_list() {
        let allowed = al(&["WirenBoard/Agent-VM"]);
        assert_eq!(
            github_smart_decision(
                &req("POST /wirenboard/agent-vm.git/git-receive-pack HTTP/1.1"),
                &allowed,
            ),
            GithubSmartOutcome::Authenticated,
        );
    }

    #[test]
    fn smart_malformed_request_is_flagged() {
        for r in [
            b"GET /foo HTTP/1.1".as_slice(),
            b"".as_slice(),
            b"GET\r\n".as_slice(),
        ] {
            assert!(matches!(
                github_smart_decision(r, &al(&["x/y"])),
                GithubSmartOutcome::Malformed,
            ));
        }
    }

    #[test]
    fn smart_malformed_owner_repo_path_is_anonymous() {
        // `/just-one-segment` doesn't name owner/repo. Old policy
        // denied; new policy goes Anonymous and lets GitHub 404.
        let allowed = al(&["x/y"]);
        assert_eq!(
            github_smart_decision(&req("GET /just-one-segment HTTP/1.1"), &allowed,),
            GithubSmartOutcome::Anonymous,
        );
    }

    // ── strip_authorization_from_request ─────────────────────────

    #[test]
    fn strip_auth_removes_the_header_keeps_body() {
        let r = format!(
            "POST /repos/x/y/issues HTTP/1.1\r\n\
             Host: api.github.com\r\n\
             Authorization: token {placeholder}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 11\r\n\
             \r\n\
             {{\"title\":1}}",
            placeholder = secrets::GH_TOKEN_PLACEHOLDER,
        );
        let out = strip_authorization_from_request(r.as_bytes());
        let s = std::str::from_utf8(&out).unwrap();
        // Authorization line gone.
        assert!(!s.to_ascii_lowercase().contains("authorization:"));
        // Other headers preserved.
        assert!(s.contains("Host: api.github.com"));
        assert!(s.contains("Content-Type: application/json"));
        assert!(s.contains("Content-Length: 11"));
        // Body preserved verbatim.
        assert!(s.ends_with("\r\n\r\n{\"title\":1}"));
        // Placeholder absent at any layer.
        assert!(!s.contains(secrets::GH_TOKEN_PLACEHOLDER));
    }

    #[test]
    fn strip_auth_case_insensitive_on_header_name() {
        let r = b"GET /x HTTP/1.1\r\n\
                  authorization: Bearer X\r\n\
                  AUTHORIZATION: Bearer Y\r\n\
                  AuThOrIzAtIoN: Bearer Z\r\n\
                  Host: api.github.com\r\n\r\n";
        let out = strip_authorization_from_request(r);
        let s = std::str::from_utf8(&out).unwrap();
        assert!(!s.to_ascii_lowercase().contains("authorization:"));
        assert!(s.contains("Host: api.github.com"));
    }

    #[test]
    fn strip_auth_no_auth_present_is_noop() {
        let r = b"GET /x HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: gh\r\n\r\n";
        let out = strip_authorization_from_request(r);
        assert_eq!(out, r);
    }

    #[test]
    fn strip_auth_malformed_no_separator_returns_input() {
        let r = b"GET /x HTTP/1.1\r\nAuthorization: Bearer X";
        let out = strip_authorization_from_request(r);
        // We don't try to parse beyond the separator; if it's
        // missing, pass through unchanged so the proxy at least
        // forwards SOMETHING.
        assert_eq!(out, r);
    }

    /// Regression: when Authorization is the LAST header (its line
    /// has no trailing \r\n in `head` — that \r\n is part of the
    /// \r\n\r\n separator in `rest`), an earlier implementation
    /// dropped the line but kept the previous header's trailing \r\n,
    /// and then appended `rest` which itself starts with \r\n\r\n.
    /// Result: three consecutive \r\n between headers and body,
    /// shifting body content by 2 bytes and breaking Content-Length
    /// or poisoning the next request on a keep-alive connection.
    #[test]
    fn strip_auth_when_authorization_is_last_header_no_extra_crlf() {
        let r = b"GET / HTTP/1.1\r\n\
                  Host: api.github.com\r\n\
                  Authorization: Bearer LAST\r\n\
                  \r\n\
                  body-bytes";
        let out = strip_authorization_from_request(r);
        let s = std::str::from_utf8(&out).unwrap();
        // Header/body separator must be exactly one \r\n\r\n.
        assert!(
            s.contains("Host: api.github.com\r\n\r\nbody-bytes"),
            "expected exactly one CRLFCRLF between headers and body; got:\n{s:?}"
        );
        assert!(!s.contains("\r\n\r\n\r\n"), "no triple CRLF; got:\n{s:?}");
        assert!(!s.to_ascii_lowercase().contains("authorization:"));
        // Body is preserved verbatim and starts immediately after the
        // single \r\n\r\n.
        assert!(s.ends_with("\r\n\r\nbody-bytes"));
    }

    #[test]
    fn strip_auth_preserves_request_line_and_other_colons() {
        // Some header values contain `:` (e.g. Cookie name=URL). The
        // split-on-first-`:` for the header NAME must not be tricked.
        let r = b"POST /repos/x/y HTTP/1.1\r\n\
                  Cookie: a=b; url=http://example.com/path\r\n\
                  Authorization: token PLACEHOLDER\r\n\
                  \r\n";
        let out = strip_authorization_from_request(r);
        let s = std::str::from_utf8(&out).unwrap();
        assert!(s.starts_with("POST /repos/x/y HTTP/1.1\r\n"));
        assert!(s.contains("Cookie: a=b; url=http://example.com/path"));
        assert!(!s.to_ascii_lowercase().contains("authorization:"));
    }

    // ── substitute_authorization_header ───────────────────────────

    #[test]
    fn auth_substitute_bearer_is_literal_replace() {
        let out = substitute_authorization_header(
            &format!("Bearer {}", secrets::GH_TOKEN_PLACEHOLDER),
            "real_token_xyz",
        )
        .unwrap();
        assert_eq!(out.as_bytes(), b"Bearer real_token_xyz");
    }

    #[test]
    fn auth_substitute_token_form_is_literal_replace() {
        let out = substitute_authorization_header(
            &format!("token {}", secrets::GH_TOKEN_PLACEHOLDER),
            "real_token_xyz",
        )
        .unwrap();
        assert_eq!(out.as_bytes(), b"token real_token_xyz");
    }

    #[test]
    fn auth_substitute_basic_decodes_encodes() {
        use base64::Engine as _;
        let basic_value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("x-access-token:{}", secrets::GH_TOKEN_PLACEHOLDER).as_bytes())
        );
        let out = substitute_authorization_header(&basic_value, "real_xyz").unwrap();
        let out = std::str::from_utf8(out.as_bytes()).unwrap();
        // Round-trip: decode the result and check it contains the real token.
        let stripped = out.strip_prefix("Basic ").expect("Basic prefix preserved");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(stripped.as_bytes())
            .expect("output is valid base64");
        let s = std::str::from_utf8(&decoded).expect("utf8");
        assert_eq!(s, "x-access-token:real_xyz");
        // And the placeholder is NOT in the output at any layer.
        assert!(!out.contains(secrets::GH_TOKEN_PLACEHOLDER));
        assert!(!s.contains(secrets::GH_TOKEN_PLACEHOLDER));
    }

    #[test]
    fn auth_substitute_basic_no_placeholder_passes_through() {
        // A `Basic ...` value that doesn't carry our placeholder
        // should not be re-encoded; preserve verbatim so we don't
        // silently mangle the caller's credentials.
        use base64::Engine as _;
        let untouched_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"alice:hunter2")
        );
        let out = substitute_authorization_header(&untouched_basic, "real_xyz").unwrap();
        assert_eq!(out.as_bytes(), untouched_basic.as_bytes());
    }

    #[test]
    fn auth_substitute_lowercase_basic_decodes_encodes() {
        use base64::Engine as _;
        let basic_value = format!(
            "basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("x-access-token:{}", secrets::GH_TOKEN_PLACEHOLDER).as_bytes())
        );
        let out = substitute_authorization_header(&basic_value, "real_xyz").unwrap();
        // The recognized branch re-encodes with the canonical `Basic ` prefix,
        // exactly as the `format!("Basic {re}")` it replaces did.
        let out = std::str::from_utf8(out.as_bytes()).unwrap();
        let stripped = out.strip_prefix("Basic ").expect("canonical prefix");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(stripped.as_bytes())
            .expect("valid base64");
        assert_eq!(
            std::str::from_utf8(&decoded).unwrap(),
            "x-access-token:real_xyz"
        );
    }

    #[test]
    fn auth_substitute_invalid_basic_falls_back_to_literal() {
        // A `Basic` prefix with a payload that is not base64, or whose bytes are
        // not UTF-8, is not the recognized form: the literal replacement is the
        // historical answer, and it must stay one.
        for value in ["Basic !!!not-base64!!!", "Basic /w=="] {
            let with_placeholder = format!("{value} {}", secrets::GH_TOKEN_PLACEHOLDER);
            let out = substitute_authorization_header(&with_placeholder, "real").unwrap();
            assert_eq!(
                out.as_bytes(),
                with_placeholder
                    .replace(secrets::GH_TOKEN_PLACEHOLDER, "real")
                    .as_bytes(),
                "{value}"
            );
        }
    }

    // ── set_connection_close ──────────────────────────────────────

    #[test]
    fn connection_close_injected_when_header_absent() {
        let r = b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let out = set_connection_close(r);
        let s = std::str::from_utf8(&out).unwrap();
        assert!(s.contains("Connection: close\r\n\r\n"), "got: {s:?}");
        assert!(s.starts_with("GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn connection_close_replaces_existing_keep_alive() {
        // RFC 7230 says proxies must remove hop-by-hop headers
        // (Connection, Keep-Alive, Proxy-Connection) — we strip all
        // three and emit our own single Connection: close.
        let r = b"GET / HTTP/1.1\r\n\
                  Host: github.com\r\n\
                  Connection: keep-alive\r\n\
                  Keep-Alive: timeout=60\r\n\
                  Proxy-Connection: keep-alive\r\n\
                  \r\n";
        let out = set_connection_close(r);
        let s = std::str::from_utf8(&out).unwrap();
        // All three hop-by-hop headers must be removed; only our
        // single Connection: close remains.
        let lower = s.to_ascii_lowercase();
        assert_eq!(
            lower.matches("connection:").count(),
            1,
            "should have exactly one Connection header; got: {s:?}"
        );
        assert!(s.contains("Connection: close"));
        assert!(!lower.contains("keep-alive:"));
        assert!(!lower.contains("proxy-connection:"));
        assert!(s.contains("Host: github.com"));
    }

    #[test]
    fn connection_close_preserves_body_verbatim() {
        let r = b"POST /x HTTP/1.1\r\n\
                  Host: github.com\r\n\
                  Content-Length: 5\r\n\
                  \r\n\
                  hello";
        let out = set_connection_close(r);
        let s = std::str::from_utf8(&out).unwrap();
        assert!(
            s.contains("\r\n\r\nhello"),
            "body must follow exactly one \\r\\n\\r\\n; got: {s:?}"
        );
        assert!(s.ends_with("hello"));
    }

    /// End-to-end: after the hook runs on a non-allow-listed clone,
    /// the bytes that reach upstream MUST contain `Connection: close`
    /// (to prevent the keep-alive bypass for any follow-up requests
    /// libcurl/git would do on the same TCP connection). This is the
    /// regression assertion for the bug behind real-world private
    /// repo clone-through.
    #[test]
    fn anonymous_passthrough_forces_connection_close() {
        use base64::Engine as _;
        use microsandbox_network::secrets::handler::SecretsHandler;

        let placeholder = secrets::GH_TOKEN_PLACEHOLDER;
        let real_token = "REAL_TOKEN_KEEPALIVE_DEFENSE_CANARY";

        let config = build_github_secrets_config(placeholder, real_token);
        let mut handler = SecretsHandler::new(&config, "github.com", true);

        let creds = format!("x-access-token:{placeholder}");
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        let req = format!(
            "GET /evgeny-boger/mitsubishi-ac-ir.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             Connection: keep-alive\r\n\
             User-Agent: git/2.47\r\n\
             Authorization: Basic {b64}\r\n\
             \r\n"
        );
        let substituted = handler.substitute(req.as_bytes()).expect("not a violation");
        let allowed: Vec<String> = Vec::new();
        assert!(matches!(
            github_smart_decision(&substituted, &allowed),
            GithubSmartOutcome::Anonymous
        ));

        // What the hook would write to stdout for Anonymous:
        let hook_out = set_connection_close(&strip_authorization_from_request(&substituted));
        let s = std::str::from_utf8(&hook_out).unwrap();

        let expected_creds = format!("x-access-token:{real_token}");
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(expected_creds.as_bytes());
        // No real token of any flavor.
        assert!(!s.contains(real_token), "raw real token leaked: {s}");
        assert!(!s.contains(&expected_b64), "base64 real token leaked: {s}");
        // No keep-alive — the defining property of the fix.
        assert!(
            s.contains("Connection: close"),
            "Connection: close missing — keep-alive bypass still possible: {s}"
        );
        let lower = s.to_ascii_lowercase();
        assert_eq!(lower.matches("connection:").count(), 1);
        assert!(!lower.contains("keep-alive:"));
    }

    /// End-to-end: same for the allow-listed (Authenticated) path.
    /// The real token IS allowed through (that's the point), but the
    /// connection still MUST be torn down after responding so that
    /// a subsequent (potentially non-allow-listed) request on the
    /// same TCP doesn't bypass the hook.
    #[test]
    fn authenticated_passthrough_forces_connection_close() {
        use base64::Engine as _;
        use microsandbox_network::secrets::handler::SecretsHandler;

        let placeholder = secrets::GH_TOKEN_PLACEHOLDER;
        let real_token = "REAL_TOKEN_ALLOWED_REPO";

        let config = build_github_secrets_config(placeholder, real_token);
        let mut handler = SecretsHandler::new(&config, "github.com", true);

        let creds = format!("x-access-token:{placeholder}");
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        let req = format!(
            "POST /wirenboard/agent-vm.git/git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             Connection: keep-alive\r\n\
             Authorization: Basic {b64}\r\n\
             Content-Length: 0\r\n\
             \r\n"
        );
        let substituted = handler.substitute(req.as_bytes()).expect("not a violation");
        let allowed = vec!["wirenboard/agent-vm".to_string()];
        assert!(matches!(
            github_smart_decision(&substituted, &allowed),
            GithubSmartOutcome::Authenticated
        ));

        let hook_out = set_connection_close(&substituted);
        let s = std::str::from_utf8(&hook_out).unwrap();

        // Real token IS in here — Authenticated means it's allowed.
        let expected_creds = format!("x-access-token:{real_token}");
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(expected_creds.as_bytes());
        assert!(
            s.contains(&expected_b64),
            "auth must reach upstream for allow-listed repo"
        );
        // Connection must be close — the connection-reset is the
        // entire point even for the allowed path.
        assert!(
            s.contains("Connection: close"),
            "Connection: close missing on Authenticated: {s}"
        );
        let lower = s.to_ascii_lowercase();
        assert_eq!(lower.matches("connection:").count(), 1);
        assert!(!lower.contains("keep-alive:"));
    }

    // ── full pipeline (secrets → hook) end-to-end regression ──────
    //
    // These tests wire up the SAME pipeline order as
    // `vendor/microsandbox/.../tls/proxy.rs:forward_plaintext`:
    //
    //   1. SecretsHandler.substitute(guest_bytes)
    //         → the header scope base64-decodes the Authorization,
    //           swaps GH_TOKEN_PLACEHOLDER for the real token, re-encodes
    //           (0.7.4 folds Basic-auth handling into the `headers` scope).
    //   2. github_smart_decision(substituted_bytes, allowed_repos)
    //         → Authenticated / Anonymous / Deny / Malformed.
    //   3. If Anonymous: strip_authorization_from_request(substituted_bytes)
    //         is the bytes the proxy actually writes to upstream.
    //
    // The invariant under test: for a NON-allow-listed private repo,
    // the bytes that would reach GitHub must NOT contain the real
    // token. If this test ever fails, a private repo clone would
    // succeed against the proxy.

    #[allow(dead_code)] // helper used only by the test below
    fn build_github_secrets_config(
        placeholder: &str,
        real_token: &str,
    ) -> microsandbox_network::secrets::config::SecretsConfig {
        use microsandbox_network::secrets::config::{
            HostPattern, SecretEntry, SecretSubstitution, SecretsConfig,
        };
        SecretsConfig {
            secrets: vec![SecretEntry {
                env_var: "GH_TOKEN".into(),
                // This isolated proxy-pipeline fixture uses a synthetic
                // static bearer; launch configuration uses `SecretSource::File`.
                value: real_token.to_string().into(),
                source: None,
                placeholder: placeholder.into(),
                allowed_hosts: vec![
                    HostPattern::Exact("github.com".into()),
                    HostPattern::Exact("api.github.com".into()),
                    HostPattern::Exact("codeload.github.com".into()),
                    HostPattern::Exact("raw.githubusercontent.com".into()),
                    HostPattern::Exact("objects.githubusercontent.com".into()),
                ],
                substitution: SecretSubstitution {
                    headers: true,
                    // Empty = substitute in every header field, which is the
                    // behaviour this fixture was written against.
                    header_fields: Vec::new(),
                    query: false,
                    body: false,
                },
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: true,
            }],
            // #175's new durable header-credential list. Empty here: this
            // fixture exercises the file-backed secret pipeline, not the
            // origin-scoped header channel.
            header_credentials: Vec::new(),
            passthrough_hosts: None,
            violation_action: Default::default(),
        }
    }

    /// E2E: git's first request to clone a private, NON-allow-listed
    /// repo. Pipeline: secrets-substitute(real token in Basic auth) →
    /// hook returns Anonymous (strip auth). Real token MUST NOT
    /// appear in the bytes the proxy would forward to GitHub.
    #[test]
    fn private_repo_clone_does_not_leak_real_token_through_pipeline() {
        use base64::Engine as _;
        use microsandbox_network::secrets::handler::SecretsHandler;

        // Sentinel values: if either string shows up in the final
        // upstream bytes, the test fails — we'd be leaking a real
        // token to the network.
        let placeholder = secrets::GH_TOKEN_PLACEHOLDER;
        let real_token = "REAL_TOKEN_MUST_NEVER_REACH_UPSTREAM_42";

        let config = build_github_secrets_config(placeholder, real_token);
        let mut handler = SecretsHandler::new(&config, "github.com", true);

        // What git actually sends when cloning a private repo via
        // HTTPS with the credential helper: Basic auth carrying
        // `x-access-token:<placeholder>` base64-encoded. Authorization
        // is the LAST header (the bug we fixed earlier hit exactly
        // this shape).
        let creds = format!("x-access-token:{placeholder}");
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        let request = format!(
            "GET /evgeny-boger/mitsubishi-ac-ir/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             User-Agent: git/2.47\r\n\
             Accept: */*\r\n\
             Authorization: Basic {b64}\r\n\
             \r\n"
        );
        let request_bytes = request.as_bytes();

        // Step 1: secrets layer substitutes the placeholder with the
        // real token (decoded basic creds, replaced, re-encoded).
        let substituted = handler.substitute(request_bytes).expect("not a violation");
        let substituted_bytes: &[u8] = &substituted;

        // Sanity check: the real token IS in the substituted bytes
        // (base64-encoded inside the Basic value). If this fails the
        // SecretsHandler isn't doing its job — different bug.
        let expected_creds = format!("x-access-token:{real_token}");
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(expected_creds.as_bytes());
        let substituted_str = std::str::from_utf8(substituted_bytes)
            .expect("substituted output should still be UTF-8 for this ASCII request");
        assert!(
            substituted_str.contains(&expected_b64),
            "secrets layer should have substituted the placeholder with the real token; \
             expected Basic value {expected_b64:?} in:\n{substituted_str}"
        );

        // Step 2: hook decides. Repo evgeny-boger/mitsubishi-ac-ir is
        // NOT in the (empty) allow-list → Anonymous.
        let allowed: Vec<String> = Vec::new();
        let decision = github_smart_decision(substituted_bytes, &allowed);
        assert!(
            matches!(decision, GithubSmartOutcome::Anonymous),
            "non-allow-listed repo must route to Anonymous (third-party access)"
        );

        // Step 3: stripped bytes are what hits upstream.
        let upstream_bytes = strip_authorization_from_request(substituted_bytes);
        let upstream_str =
            std::str::from_utf8(&upstream_bytes).expect("stripped request should still be UTF-8");

        // INVARIANT: real token bytes (raw AND base64) must not be
        // anywhere in what we send upstream.
        assert!(
            !upstream_str.contains(real_token),
            "raw real token leaked to upstream:\n{upstream_str}"
        );
        assert!(
            !upstream_str.contains(&expected_b64),
            "base64-encoded real token leaked to upstream:\n{upstream_str}"
        );

        // And no Authorization header at all should reach upstream.
        assert!(
            !upstream_str.to_ascii_lowercase().contains("authorization:"),
            "Authorization header reached upstream:\n{upstream_str}"
        );
    }

    /// Two requests on the SAME connection (HTTP/1.1 keep-alive),
    /// which is what git+libcurl actually do during clone (info/refs
    /// then git-upload-pack). The SecretsHandler is created once per
    /// connection and reused for both requests. This test asserts
    /// that the substitution layer + naive hook-style filtering
    /// alone do NOT close the leak: a second request's real token
    /// can reach upstream if the hook isn't re-invoked.
    ///
    /// This is a hypothesis-confirmation test — it reproduces the
    /// keep-alive bypass that the unit-level pipeline test misses.
    /// If this test shows the second request's bytes contain the
    /// real token without going through the hook, we've found the
    /// real-world leak.
    #[test]
    fn keep_alive_second_request_bytes_contain_real_token_pre_hook() {
        use base64::Engine as _;
        use microsandbox_network::secrets::handler::SecretsHandler;

        let placeholder = secrets::GH_TOKEN_PLACEHOLDER;
        let real_token = "REAL_TOKEN_KEEPALIVE_LEAK_CANARY";

        let config = build_github_secrets_config(placeholder, real_token);
        // ONE handler per "connection".
        let mut handler = SecretsHandler::new(&config, "github.com", true);

        let creds = format!("x-access-token:{placeholder}");
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());

        // Request 1 — info/refs (the request the hook intercepts).
        let req1 = format!(
            "GET /evgeny-boger/mitsubishi-ac-ir.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             Authorization: Basic {b64}\r\n\
             \r\n"
        );
        let sub1 = handler
            .substitute(req1.as_bytes())
            .expect("not a violation");
        // The hook would run here and strip auth for non-allow-listed.
        // Asserting that part is the other test.

        // Request 2 — second request on the SAME connection (e.g.
        // a retry, or libcurl's pipelined follow-up). In the real
        // proxy, after the first dispatch the Interceptor goes to
        // State::Disabled and returns Verdict::Forward for every
        // subsequent chunk — which means the substituted bytes go
        // STRAIGHT to upstream, unfiltered.
        let req2 = format!(
            "POST /evgeny-boger/mitsubishi-ac-ir.git/git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             Content-Type: application/x-git-upload-pack-request\r\n\
             Authorization: Basic {b64}\r\n\
             Content-Length: 0\r\n\
             \r\n"
        );
        let sub2 = handler
            .substitute(req2.as_bytes())
            .expect("not a violation");
        let sub2_str = std::str::from_utf8(&sub2).unwrap();

        let expected_creds = format!("x-access-token:{real_token}");
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(expected_creds.as_bytes());

        // INVARIANT (currently FAILS for keep-alive): if the hook
        // isn't re-engaged for request 2, the substituted bytes
        // (with real token) are what hits the wire. This assertion
        // documents the leak — if it passes (i.e., real token IS
        // in sub2), we've confirmed the bypass.
        let leaked = sub2_str.contains(&expected_b64);
        assert!(
            leaked,
            "expected the keep-alive bypass to manifest: secret-substitution \
             puts the real token in the bytes of request 2 on the same connection, \
             and the proxy's interceptor goes to Disabled after request 1's \
             dispatch — so these bytes go upstream unfiltered. \
             If this assertion fails the leak may already be plugged."
        );

        // For completeness: prove request 1 alone is properly stripped by the hook.
        let allowed: Vec<String> = Vec::new();
        let decision1 = github_smart_decision(&sub1, &allowed);
        assert!(matches!(decision1, GithubSmartOutcome::Anonymous));
        let stripped1 = strip_authorization_from_request(&sub1);
        let stripped1_str = std::str::from_utf8(&stripped1).unwrap();
        assert!(
            !stripped1_str.contains(&expected_b64),
            "request 1 strip should remove the real token from the wire"
        );
    }

    /// E2E: same pipeline, but the repo IS allow-listed → hook
    /// returns Authenticated (empty stdout → proxy forwards the
    /// post-substitution bytes verbatim). Real token SHOULD appear
    /// upstream in this case (legitimate clone).
    #[test]
    fn allowlisted_repo_clone_does_pass_real_token_through_pipeline() {
        use base64::Engine as _;
        use microsandbox_network::secrets::handler::SecretsHandler;

        let placeholder = secrets::GH_TOKEN_PLACEHOLDER;
        let real_token = "REAL_TOKEN_FOR_ALLOWED_REPO";

        let config = build_github_secrets_config(placeholder, real_token);
        let mut handler = SecretsHandler::new(&config, "github.com", true);

        let creds = format!("x-access-token:{placeholder}");
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        let request = format!(
            "GET /wirenboard/agent-vm/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\n\
             Authorization: Basic {b64}\r\n\
             \r\n"
        );
        let substituted = handler
            .substitute(request.as_bytes())
            .expect("not a violation");

        let allowed = vec!["wirenboard/agent-vm".to_string()];
        let decision = github_smart_decision(&substituted, &allowed);
        assert!(
            matches!(decision, GithubSmartOutcome::Authenticated),
            "allow-listed repo must route to Authenticated"
        );

        // In the proxy, Authenticated means hook returns empty stdout
        // → `Verdict::ForwardBuffered(substituted)`. So the real token
        // (in the substituted bytes) IS what reaches upstream — this
        // is the intended path for legitimate auth on allowed repos.
        let upstream_str = std::str::from_utf8(&substituted).unwrap();
        let expected_creds = format!("x-access-token:{real_token}");
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(expected_creds.as_bytes());
        assert!(
            upstream_str.contains(&expected_b64),
            "for allow-listed repo, real token should reach upstream; got:\n{upstream_str}"
        );
    }

    // Tests for `write_response_to`'s propagated flush (issue #70). A local
    // recording sink rather than a shared test-support module (D8): this
    // is intercept_hook's only io test double, and `run.rs`'s `ScriptedOutput`
    // is a different, non-`Send`-relevant, prompt-flavored double in a
    // different file.
    #[derive(Debug, PartialEq, Eq)]
    enum Step {
        Wrote(Vec<u8>),
        Flushed,
    }

    #[derive(Clone, Copy)]
    enum Fault {
        None,
        Write,
        Flush,
    }

    struct RecordingStdout {
        log: Vec<Step>,
        fault: Fault,
    }

    impl RecordingStdout {
        fn new(fault: Fault) -> Self {
            Self {
                log: Vec::new(),
                fault,
            }
        }
    }

    impl Write for RecordingStdout {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if matches!(self.fault, Fault::Write) {
                return Err(std::io::Error::other("broken stdout"));
            }
            self.log.push(Step::Wrote(bytes.to_vec()));
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if matches!(self.fault, Fault::Flush) {
                return Err(std::io::Error::other("broken flush"));
            }
            self.log.push(Step::Flushed);
            Ok(())
        }
    }

    #[test]
    fn hook_response_is_written_then_flushed() {
        let mut out = RecordingStdout::new(Fault::None);
        write_response_to(&mut out, b"HTTP/1.1 200 OK\r\n\r\nbody").expect("scripted success");
        assert_eq!(
            out.log,
            vec![
                Step::Wrote(b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec()),
                Step::Flushed,
            ],
            "the flush is not optional"
        );
    }

    #[test]
    fn hook_response_write_failure_is_propagated() {
        let mut out = RecordingStdout::new(Fault::Write);
        let error = write_response_to(&mut out, b"HTTP/1.1 200 OK\r\n\r\n")
            .expect_err("write failure must propagate");
        let chain = format!("{error:#}");
        assert!(
            chain.contains("writing response to stdout"),
            "chain: {chain}"
        );
        assert!(!out.log.contains(&Step::Flushed));
    }

    /// The truncation this prevents (see `write_response_to`'s doc comment):
    /// std's `Stdout` is a `LineWriter`, so `write_all` already pushed
    /// everything through the
    /// last newline to the fd — for a hook response that's in practice the
    /// HTTP body sitting in the buffered tail. If the flush's `Result` were
    /// discarded (as it was before this fix), the body would be silently
    /// lost while the hook still exited 0. Propagating it here instead
    /// turns that into a non-zero exit, which the vendored proxy
    /// (`intercept/handler.rs`'s `run_hook`, covered by its own
    /// `hook_exiting_nonzero_fails_closed_without_forwarding` test) already
    /// fails closed on — the correct outcome when the verdict can't be
    /// delivered.
    #[test]
    fn hook_response_flush_failure_is_propagated_so_the_proxy_fails_closed() {
        let mut out = RecordingStdout::new(Fault::Flush);
        let error = write_response_to(&mut out, b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .expect_err("flush failure must propagate");
        let chain = format!("{error:#}");
        assert!(
            chain.contains("flushing the response to stdout"),
            "chain: {chain}"
        );
        assert!(chain.contains("broken flush"), "chain: {chain}");
    }

    #[test]
    fn graphql_content_type_requires_single_application_json_media_type() {
        for valid in [
            vec![("Content-Type".into(), "application/json".into())],
            vec![(
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            )],
            vec![("CONTENT-TYPE".into(), "Application/JSON".into())],
            vec![(
                "Content-Type".into(),
                " application/json ; charset=utf-8 ".into(),
            )],
        ] {
            assert!(
                is_single_json_content_type(&valid),
                "expected valid json content-type: {valid:?}"
            );
        }

        for invalid in [
            vec![],
            vec![("Accept".into(), "application/json".into())],
            vec![("Content-Type".into(), "application/json-evil".into())],
            vec![("Content-Type".into(), "application/json, text/plain".into())],
            vec![("Content-Type".into(), "text/plain".into())],
            vec![("Content-Type".into(), "application/graphql".into())],
            vec![
                ("Content-Type".into(), "application/json".into()),
                ("Content-Type".into(), "text/plain".into()),
            ],
            vec![
                ("Content-Type".into(), "application/json".into()),
                ("content-type".into(), "application/json".into()),
            ],
        ] {
            assert!(
                !is_single_json_content_type(&invalid),
                "expected invalid json content-type: {invalid:?}"
            );
        }
    }
    // ── #809: the gh token owner and checked Authorization assembly ──

    /// A state directory whose sibling `*.secrets` directory can hold `gh`.
    fn state_dir_with_gh(dir: &Path, content: Option<&[u8]>) -> std::path::PathBuf {
        let state_dir = dir.join("project");
        std::fs::create_dir_all(&state_dir).unwrap();
        if let Some(content) = content {
            let secrets = dir.join("project.secrets");
            std::fs::create_dir_all(&secrets).unwrap();
            std::fs::write(secrets.join("gh"), content).unwrap();
        }
        state_dir
    }

    #[test]
    fn read_gh_token_wipes_on_drop() {
        let dir = tempfile::tempdir().unwrap();

        // ASCII with margins: the owner keeps the untrimmed bytes, the borrow
        // trims without a second allocation.
        let state_dir = state_dir_with_gh(dir.path(), Some(b"  GH-TOKEN-809\n"));
        let mut token = read_gh_token(&state_dir).unwrap();
        assert_eq!(token.trimmed().unwrap(), "GH-TOKEN-809");
        assert_eq!(token.0.as_bytes(), b"  GH-TOKEN-809\n");
        assert_wipes_on_drop(&token.0);
        let wipe = token.0.watch_wipe();
        drop(token);
        assert_eq!(wipe.try_recv(), Ok(true));

        // Unicode `trim` margins.
        let state_dir = state_dir_with_gh(dir.path(), Some("\u{2003}GH-TOKEN\u{2003}".as_bytes()));
        assert_eq!(
            read_gh_token(&state_dir).unwrap().trimmed().unwrap(),
            "GH-TOKEN"
        );

        // Empty stays empty; a missing file, invalid UTF-8 and a directory are
        // all read failures (the caller's fixed 502), as before.
        let state_dir = state_dir_with_gh(dir.path(), Some(b" \n"));
        assert_eq!(read_gh_token(&state_dir).unwrap().trimmed().unwrap(), "");
        let missing = dir.path().join("missing");
        std::fs::create_dir(&missing).unwrap();
        assert!(read_gh_token(&missing).is_err());
        let state_dir = state_dir_with_gh(dir.path(), Some(b"\xff\xfe"));
        assert!(read_gh_token(&state_dir).is_err());
        let state_dir = dir.path().join("dir-gh");
        std::fs::create_dir_all(dir.path().join("dir-gh.secrets")).unwrap();
        std::fs::create_dir(dir.path().join("dir-gh.secrets/gh")).unwrap();
        assert!(read_gh_token(&state_dir).is_err());

        // The cap is a unit read: exactly the cap is a token, one byte past it is
        // not.
        let cap = crate::host_paths::MAX_HOST_CREDENTIAL_FILE_BYTES as usize;
        let state_dir = state_dir_with_gh(dir.path(), Some(&vec![b'g'; cap]));
        let token = read_gh_token(&state_dir).unwrap();
        assert_eq!(token.trimmed().unwrap().len(), cap);
        let state_dir = state_dir_with_gh(dir.path(), Some(&vec![b'g'; cap + 1]));
        assert!(read_gh_token(&state_dir).is_err());
    }

    fn header_bytes(value: ureq::http::HeaderValue) -> Vec<u8> {
        value.as_bytes().to_vec()
    }

    /// Exact built header values, sensitivity, and a wipe for every staging
    /// owner: literal, bearer fallback, and the full Basic path with its
    /// internal decoded owner.
    #[test]
    fn authorization_values_wipe_on_drop() {
        let token = "GH-TOKEN-809";

        // Literal replacement inside a recognizable scheme.
        let mut literal = substitute_authorization_header(
            &format!("token {}", secrets::GH_TOKEN_PLACEHOLDER),
            token,
        )
        .unwrap();
        assert_eq!(literal.as_bytes(), b"token GH-TOKEN-809");
        assert_wipes_on_drop(&literal);
        let wipe = literal.watch_wipe();
        let header = sensitive_header(&literal).unwrap();
        assert_eq!(header_bytes(header.clone()), b"token GH-TOKEN-809");
        assert!(header.is_sensitive());
        assert!(!format!("{header:?}").contains("GH-TOKEN-809"));
        drop(literal);
        assert_eq!(wipe.try_recv(), Ok(true));

        // No placeholder: the whole value is copied into the guard unchanged.
        let mut untouched =
            substitute_authorization_header("Bearer guest-supplied", token).unwrap();
        assert_eq!(untouched.as_bytes(), b"Bearer guest-supplied");
        let wipe = untouched.watch_wipe();
        drop(untouched);
        assert_eq!(wipe.try_recv(), Ok(true));

        // Bearer fallback.
        let mut bearer = bearer_value(token).unwrap();
        assert_eq!(bearer.as_bytes(), b"Bearer GH-TOKEN-809");
        assert_wipes_on_drop(&bearer);
        let wipe = bearer.watch_wipe();
        drop(bearer);
        assert_eq!(wipe.try_recv(), Ok(true));

        // The full Basic path, observed on the actual decoded owner before the
        // encoder consumes it.
        use base64::Engine as _;
        let basic_value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("x-access-token:{}", secrets::GH_TOKEN_PLACEHOLDER).as_bytes())
        );
        let mut decoded_wipe = None;
        let mut decoded_bytes = None;
        let mut observer = |owner: &mut SecretBytes| {
            decoded_bytes = Some(owner.as_bytes().to_vec());
            decoded_wipe = Some(owner.watch_wipe());
        };
        let mut built =
            substitute_with_basic_size(&basic_value, token, basic_len, Some(&mut observer))
                .unwrap();
        assert_eq!(
            decoded_bytes.as_deref(),
            Some(b"x-access-token:GH-TOKEN-809".as_slice()),
            "the decoded substituted bytes, before encoding"
        );
        assert_wipes_on_drop(&built);
        let wipe = built.watch_wipe();
        // The expected value is computed here from the literal credentials,
        // not read back from the owner under test.
        let encoded = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"x-access-token:GH-TOKEN-809")
        );
        let header = sensitive_header(&built).unwrap();
        assert_eq!(header.as_bytes(), encoded.as_bytes());
        assert!(header.is_sensitive());
        drop(built);
        assert_eq!(wipe.try_recv(), Ok(true));
        assert_eq!(
            decoded_wipe.unwrap().try_recv(),
            Ok(true),
            "the decoded owner wiped before the encoder's output"
        );
    }

    /// A sizing failure in the recognized Basic branch propagates, with no
    /// literal fallback — and the decoded owner it had already built is wiped.
    #[test]
    fn a_basic_sizing_error_propagates_and_wipes_the_decoded_owner() {
        use base64::Engine as _;
        let basic_value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("x-access-token:{}", secrets::GH_TOKEN_PLACEHOLDER).as_bytes())
        );
        let mut observed = None;
        let mut wipe = None;
        let error = substitute_with_basic_size(
            &basic_value,
            "TOKEN",
            |_| crate::intercept_hook::header_len(Some(usize::MAX)),
            Some(&mut |owner: &mut SecretBytes| {
                observed = Some(owner.as_bytes().to_vec());
                wipe = Some(owner.watch_wipe());
            }),
        )
        .err()
        .unwrap_or_else(|| panic!("a sizing failure is an error, never a literal"));
        assert_eq!(error.to_string(), "Authorization value too large");
        assert_eq!(
            observed.as_deref(),
            Some(b"x-access-token:TOKEN".as_slice())
        );
        assert_eq!(wipe.unwrap().try_recv(), Ok(true));
    }

    #[test]
    fn header_sizes_are_checked_without_allocating() {
        // Fixed-size staging refuses an unrepresentable length.
        assert_eq!(
            header_len(Some(usize::MAX)).unwrap_err().to_string(),
            "Authorization value too large"
        );
        assert!(header_len(Some(isize::MAX as usize)).is_ok());
        assert!(header_len(Some(isize::MAX as usize + 1)).is_err());
        assert!(
            header_len(None).is_err(),
            "an unrepresentable encoded length is an error"
        );

        // Multiplication overflow and impossible removal.
        assert!(replacement_len(usize::MAX, 2, usize::MAX, 1).is_err());
        assert!(replacement_len(3, 2, 2, 0).is_err(), "2*2 removed from 3");
        // `encoded_len` overflow, and a valid encoded length whose prefix
        // crosses the representable bound. Neither allocates.
        let huge = (usize::MAX / 4) * 3;
        assert!(basic_len(huge).is_err());
        let above_bound = (isize::MAX as usize / 4) * 3;
        assert!(basic_len(above_bound).is_err());
        assert_eq!(basic_len(0).unwrap(), b"Basic ".len());
        assert_eq!(
            basic_len(3).unwrap(),
            b"Basic ".len() + 4,
            "padded standard encoding"
        );

        // `Bearer ` plus the token, checked the same way.
        assert_eq!(bearer_value("ab").unwrap().as_bytes(), b"Bearer ab");
    }

    /// The request the hook would send, observed at the seam where it exists.
    ///
    /// Expected bytes are literals here, not values read back from the staging
    /// owners: a shared mistake in `replace_placeholder`, `encode_basic` or the
    /// Basic decode cannot agree with itself and pass.
    #[test]
    fn the_built_request_carries_the_exact_authorization_value() {
        use base64::Engine as _;
        let token = "GH-TOKEN-809";
        let dir = tempfile::tempdir().unwrap();
        let state_dir = state_dir_with_gh(dir.path(), Some(format!("  {token}\n").as_bytes()));
        let url = "https://api.github.com/repos/allowed/repo";
        let build = |authorization: Option<&str>| {
            let header = authorization
                .map(|value| format!("Authorization: {value}\r\n"))
                .unwrap_or_default();
            let raw =
                format!("GET /repos/allowed/repo HTTP/1.1\r\nHost: api.github.com\r\n{header}\r\n");
            let request = http::Request::parse(raw.as_bytes()).unwrap();
            build_upstream_request(&request, url, &state_dir).unwrap()
        };
        let authorization = |request: &UpstreamRequest| {
            let (_, value) = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .expect("the upstream request carries Authorization");
            value.clone()
        };

        // Literal substitution inside a recognized scheme.
        let literal = build(Some(&format!("token {}", secrets::GH_TOKEN_PLACEHOLDER)));
        assert_eq!(authorization(&literal), b"token GH-TOKEN-809");

        // Basic: the expected value is computed here from the literal
        // credentials, independently of the substituted owner under test.
        let guest_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("x-access-token:{}", secrets::GH_TOKEN_PLACEHOLDER).as_bytes())
        );
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"x-access-token:GH-TOKEN-809")
        );
        let basic = build(Some(&guest_basic));
        assert_eq!(authorization(&basic), expected_basic.as_bytes());

        // No guest Authorization: the bearer fallback is what is sent.
        let bearer = build(None);
        assert_eq!(authorization(&bearer), b"Bearer GH-TOKEN-809");

        // A non-placeholder value is still substituted to nothing and marked.
        let untouched = build(Some("Bearer guest-supplied"));
        assert_eq!(authorization(&untouched), b"Bearer guest-supplied");
    }

    /// Every failure before the send returns `Err` from the builder, so nothing
    /// half-assembled can reach the one network step after it.
    #[test]
    fn no_upstream_request_is_built_when_the_token_or_header_fails() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = state_dir_with_gh(dir.path(), Some(b"GH-TOKEN-809\n"));
        let url = "https://api.github.com/repos/allowed/repo";
        let build = |state_dir: &Path, raw: &str| {
            let request = http::Request::parse(raw.as_bytes()).unwrap();
            build_upstream_request(&request, url, state_dir)
        };
        let good_request = "GET /repos/allowed/repo HTTP/1.1\r\nHost: api.github.com\r\n\r\n";

        // A header value the parser accepts but `HeaderValue` cannot carry: the
        // error is the header conversion, not a send.
        let error = build(
            &state_dir,
            "GET /repos/allowed/repo HTTP/1.1\r\nHost: api.github.com\r\n\
             Authorization: token GH-TOKEN-809\u{7f}\r\n\r\n",
        )
        .err()
        .expect("a DEL in the value is not a representable header");
        assert_eq!(error.to_string(), "Authorization header value");

        // A hostile `gh` file fails inside the same builder, with the read
        // context that distinguishes it from any transport failure.
        let gh = crate::secrets::gh_token_path(&state_dir);
        std::fs::remove_file(&gh).unwrap();
        let hostile = |shape: &str, make: &dyn Fn(&Path)| {
            make(&gh);
            let error = build(&state_dir, good_request)
                .err()
                .unwrap_or_else(|| panic!("{shape} must not build a request"));
            let message = format!("{error:#}");
            assert!(
                message.contains("reading <state>.secrets/gh"),
                "{shape}: the gh read is the cause, got {message}"
            );
            assert!(
                !message.contains("upstream send"),
                "{shape} must fail before the send, got {message}"
            );
            std::fs::remove_file(&gh)
                .or_else(|_| std::fs::remove_dir(&gh))
                .unwrap();
        };
        hostile("fifo", &|gh: &Path| {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(gh)
                    .status()
                    .unwrap()
                    .success()
            );
        });
        hostile("directory", &|gh: &Path| {
            std::fs::create_dir(gh).unwrap();
        });
        hostile("cap+1", &|gh: &Path| {
            std::fs::write(
                gh,
                vec![b'g'; crate::host_paths::MAX_HOST_CREDENTIAL_FILE_BYTES as usize + 1],
            )
            .unwrap();
        });
        hostile("invalid UTF-8", &|gh: &Path| {
            std::fs::write(gh, b"\xff\xfe").unwrap();
        });
    }

    /// Differential against `str::replace` for the fixed, nonempty needle.
    #[test]
    fn replace_placeholder_matches_str_replace() {
        let token = "GH-TOKEN-809";
        let needle = secrets::GH_TOKEN_PLACEHOLDER;
        let cases = [
            format!("Bearer {needle}"),
            format!("{needle}{needle}{needle}"),
            format!("x{needle}y{needle}z"),
            needle.to_string(),
            "nothing to replace".to_string(),
            format!("near miss: {}x", &needle[..needle.len() - 1]),
            "un\u{00ed}code \u{1F600} margins".to_string(),
            format!("token {needle} with a tail"),
            // The token itself containing the needle must be inserted verbatim,
            // once per placeholder, with no re-expansion.
            format!("prefix {needle} suffix"),
        ];
        for hay in cases {
            let actual = replace_placeholder(&hay, token).unwrap();
            assert_eq!(
                actual.as_bytes(),
                hay.replace(needle, token).as_bytes(),
                "{hay}"
            );
        }
        let with_needle_in_token = replace_placeholder(&format!("A{needle}B"), needle).unwrap();
        assert_eq!(
            with_needle_in_token.as_bytes(),
            format!("A{needle}B").as_bytes(),
            "an inserted token is not rescanned"
        );
    }

    proptest::proptest! {
        #[test]
        fn replace_placeholder_is_differential_for_any_margins(
            prefix in ".*",
            middle in ".*",
            suffix in ".*",
        ) {
            let needle = secrets::GH_TOKEN_PLACEHOLDER;
            let hay = format!("{prefix}{needle}{middle}{needle}{suffix}");
            let actual = replace_placeholder(&hay, "T").unwrap();
            let expected = hay.replace(needle, "T");
            proptest::prop_assert_eq!(actual.as_bytes(), expected.as_bytes());
        }
    }

    // ── #879 review: wire-log suppression and explicit proxy selection ──

    #[derive(Clone, Default)]
    struct CaptureBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureBuffer {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(std::sync::Arc::clone(&self.0))
        }
    }

    fn spawn_http_endpoint(response: &'static [u8]) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let read = stream.read(&mut chunk).unwrap_or(0);
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if let Some(separator) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..separator]);
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if request.len() >= separator + 4 + content_length {
                        break;
                    }
                }
            }
            stream.write_all(response).unwrap();
            request
        });
        (port, handle)
    }

    fn run_traced_request(request: &UpstreamRequest, guard_wire: bool) -> String {
        use tracing_subscriber::{
            EnvFilter, Layer as _, filter::FilterFn, fmt, layer::SubscriberExt as _,
            util::SubscriberInitExt as _,
        };
        let buffer = CaptureBuffer::default();
        let wire_guard_enabled = guard_wire;
        let filter = EnvFilter::new("trace");
        let image_guard = FilterFn::new(crate::image_log_guard::dependency_event_allowed);
        let wire_guard = FilterFn::new(move |metadata: &tracing::Metadata<'_>| {
            !wire_guard_enabled || crate::wire_log_guard::wire_event_allowed(metadata)
        });
        let subscriber = tracing_subscriber::registry().with(
            fmt::layer()
                .with_writer(buffer.clone())
                .with_target(true)
                .compact()
                .with_filter(filter)
                .with_filter(image_guard)
                .with_filter(wire_guard),
        );
        let _guard = subscriber.set_default();
        let transport = UreqTransport::with_proxy(None).unwrap();
        transport.send(request).unwrap();
        String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap()
    }

    const WIRE_TRACE_CHILD: &str = "intercept_hook::tests::ureq_transport_trace_child";

    #[test]
    fn ureq_transport_trace_never_records_the_substituted_credential() {
        let output = std::process::Command::new(
            std::env::current_exe().expect("locate the test executable"),
        )
        .args(["--exact", WIRE_TRACE_CHILD, "--test-threads=1", "-q"])
        .env("AGENT_VM_WIRE_TRACE_CHILD", "1")
        .output()
        .expect("run the isolated wire-trace child");
        assert!(
            output.status.success(),
            "isolated wire-trace child failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn ureq_transport_trace_child() {
        if std::env::var_os("AGENT_VM_WIRE_TRACE_CHILD").is_none() {
            return;
        }
        const SECRET: &str = "WIRE-SECRET-879";
        const BODY_SECRET: &str = "BODY-SECRET-879";
        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Response-Marker: response-879\r\n\r\nok";
        let (port, endpoint) = spawn_http_endpoint(response);
        let request = UpstreamRequest {
            method: "POST".to_string(),
            url: format!("http://127.0.0.1:{port}/repos/o/r"),
            headers: vec![
                (
                    "Authorization".to_string(),
                    format!("token {SECRET}").into_bytes(),
                ),
                ("Content-Type".to_string(), b"application/json".to_vec()),
            ],
            body: format!("{{\"body\":\"{BODY_SECRET}\"}}").into_bytes(),
        };

        // Positive control: without the guard, the real transport's trace output
        // contains the serialized request bytes (the leak being fixed).
        let control = run_traced_request(&request, false);
        let sent = endpoint.join().unwrap();
        assert!(
            String::from_utf8_lossy(&sent).contains(SECRET),
            "the fixture reached the offline endpoint"
        );
        assert!(
            control.contains("ureq_proto::util") && control.contains("IRE-SECRET-879"),
            "trace must dump the raw request without the guard: {control}"
        );

        // The production guard keeps the credential, request body, and wire
        // dumps out of captured output even with trace enabled.
        let (port, endpoint) = spawn_http_endpoint(response);
        let guarded_request = UpstreamRequest {
            url: format!("http://127.0.0.1:{port}/repos/o/r"),
            ..request
        };
        let captured = run_traced_request(&guarded_request, true);
        let _ = endpoint.join().unwrap();
        assert!(
            !captured.contains(SECRET) && !captured.contains("IRE-SECRET-879"),
            "wire trace leaked the credential: {captured}"
        );
        assert!(
            !captured.contains("ureq_proto::util"),
            "the raw-wire transport target reached the subscriber: {captured}"
        );
        assert!(
            !captured.contains(BODY_SECRET),
            "wire trace leaked the request body: {captured}"
        );
    }

    struct LoopbackProxy {
        port: u16,
        accepted: std::sync::Arc<std::sync::atomic::AtomicBool>,
        request: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl LoopbackProxy {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let accepted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let request = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let accepted_thread = std::sync::Arc::clone(&accepted);
            let request_thread = std::sync::Arc::clone(&request);
            let stop_thread = std::sync::Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                use std::io::Read as _;
                while !stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            accepted_thread.store(true, std::sync::atomic::Ordering::SeqCst);
                            let mut buf = [0u8; 4096];
                            let mut collected = Vec::new();
                            loop {
                                match stream.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(read) => {
                                        collected.extend_from_slice(&buf[..read]);
                                        if collected.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            *request_thread.lock().unwrap() = collected;
                            let _ = stream.write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                            );
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                accepted,
                request,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        fn accepted(&self) -> bool {
            self.accepted.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn request_text(&self) -> String {
            String::from_utf8_lossy(&self.request.lock().unwrap()).into_owned()
        }
    }

    impl Drop for LoopbackProxy {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct ScriptedProxy {
        port: u16,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl ScriptedProxy {
        fn start(
            handler: impl FnOnce(std::net::TcpStream, &std::sync::atomic::AtomicBool) + Send + 'static,
        ) -> Self {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_thread = std::sync::Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                while !stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ =
                                stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                            handler(stream, &stop_thread);
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                stop,
                handle: Some(handle),
            }
        }

        fn transport(&self, global_timeout: std::time::Duration) -> UreqTransport {
            self.transport_with_scheme("http", global_timeout)
        }

        fn transport_with_scheme(
            &self,
            scheme: &str,
            global_timeout: std::time::Duration,
        ) -> UreqTransport {
            let proxy = HttpProxyTarget {
                uri: format!("{scheme}://127.0.0.1:{}", self.port)
                    .parse()
                    .unwrap(),
                authorization: None,
            };
            UreqTransport::with_proxy_timeout(Some(proxy), global_timeout).unwrap()
        }

        fn transport_with_scheme_and_roots(
            &self,
            scheme: &str,
            host: &str,
            global_timeout: std::time::Duration,
            roots: RootCerts,
        ) -> UreqTransport {
            let proxy = HttpProxyTarget {
                uri: format!("{scheme}://{host}:{}", self.port).parse().unwrap(),
                authorization: None,
            };
            UreqTransport::with_proxy_timeout_and_roots(Some(proxy), global_timeout, roots).unwrap()
        }
    }

    impl Drop for ScriptedProxy {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct TestTls {
        root: ureq::tls::Certificate<'static>,
        server_config: std::sync::Arc<rustls::ServerConfig>,
    }

    fn test_tls() -> &'static TestTls {
        static TLS: std::sync::OnceLock<TestTls> = std::sync::OnceLock::new();
        TLS.get_or_init(|| {
            use rcgen::{
                BasicConstraints, CertificateParams, DistinguishedName, DnType,
                ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            };
            use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

            let mut ca_params = CertificateParams::default();
            let mut ca_name = DistinguishedName::new();
            ca_name.push(DnType::CommonName, "agent-vm test CA");
            ca_params.distinguished_name = ca_name;
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_key = KeyPair::generate().unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let ca_pem = ca_cert.pem();
            let ca_der = CertificateDer::from(ca_cert.der().to_vec());
            let issuer = Issuer::new(ca_params, ca_key);

            let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let mut leaf_name = DistinguishedName::new();
            leaf_name.push(DnType::CommonName, "localhost");
            leaf_params.distinguished_name = leaf_name;
            leaf_params.is_ca = IsCa::ExplicitNoCa;
            leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
            let chain = vec![CertificateDer::from(leaf_cert.der().to_vec()), ca_der];
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let server_config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(rustls::ALL_VERSIONS)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            TestTls {
                root: ureq::tls::Certificate::from_pem(ca_pem.as_bytes()).unwrap(),
                server_config: std::sync::Arc::new(server_config),
            }
        })
    }

    fn test_roots() -> RootCerts {
        RootCerts::new_with_certs(&[test_tls().root.clone()])
    }

    fn tls_server_connection() -> rustls::ServerConnection {
        rustls::ServerConnection::new(std::sync::Arc::clone(&test_tls().server_config)).unwrap()
    }

    fn tls_server_stream(
        stream: std::net::TcpStream,
    ) -> rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
        rustls::StreamOwned::new(tls_server_connection(), stream)
    }

    fn trickle_tls_record(mut stream: std::net::TcpStream, stop: &std::sync::atomic::AtomicBool) {
        // A valid TLS handshake record header claiming the maximum 16 KiB
        // length, followed by one body byte every 25 ms. rustls waits for the
        // whole record, so a per-call relative timeout lets each byte arrive
        // in time while the handshake runs past the global deadline.
        if stream.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]).is_err() {
            return;
        }
        let _ = stream.flush();
        for _ in 0..64 {
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            if stream.write_all(&[0]).is_err() {
                break;
            }
            let _ = stream.flush();
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    fn read_proxy_head(stream: &mut impl Read) -> Vec<u8> {
        let mut collected = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).unwrap_or(0);
            if read == 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..read]);
            if collected.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        collected
    }

    fn clear_proxy_env(env: &mut crate::test_env::EnvGuard) {
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
            "REQUEST_METHOD",
        ] {
            env.remove_var(name);
        }
    }

    #[test]
    fn https_proxy_selection_matches_the_previous_client() {
        let mut env = crate::test_env::guard();
        clear_proxy_env(&mut env);
        let all_proxy = LoopbackProxy::start();
        let https_proxy = LoopbackProxy::start();
        let no_system = SystemProxySettings::default();

        env.set_var("ALL_PROXY", all_proxy.url());
        env.set_var("HTTPS_PROXY", https_proxy.url());

        // Precedence: scheme-specific HTTPS_PROXY wins over ALL_PROXY.
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &no_system)
                .unwrap()
                .map(|proxy| proxy.uri.to_string().trim_end_matches('/').to_string()),
            Some(https_proxy.url())
        );
        let transport =
            UreqTransport::new_with_system("https", secrets::GITHUB_API_HOST, &no_system).unwrap();
        // Real transport sends CONNECT to the selected listener, never the other.
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: format!("https://{}/repos/o/r", secrets::GITHUB_API_HOST),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(transport.send(&request).is_err(), "the 502 proxy rejects");
        assert!(https_proxy.accepted(), "HTTPS_PROXY received the CONNECT");
        assert!(!all_proxy.accepted(), "ALL_PROXY was not contacted");

        // ALL_PROXY is the fallback only when HTTPS_PROXY and the system setting
        // are absent or unusable.
        env.remove_var("HTTPS_PROXY");
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &no_system)
                .unwrap()
                .map(|proxy| proxy.uri.to_string().trim_end_matches('/').to_string()),
            Some(all_proxy.url())
        );

        // System Configuration fills an empty HTTPS setting and outranks
        // ALL_PROXY, matching `Matcher::from_system`.
        let system = SystemProxySettings {
            http: None,
            https: Some("http://127.0.0.1:1".to_string()),
        };
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &system)
                .unwrap()
                .map(|proxy| proxy.uri.to_string().trim_end_matches('/').to_string()),
            system.https.clone()
        );
        env.set_var("HTTPS_PROXY", https_proxy.url());
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &system)
                .unwrap()
                .map(|proxy| proxy.uri.to_string().trim_end_matches('/').to_string()),
            Some(https_proxy.url()),
            "a nonempty HTTPS_PROXY outranks the system setting"
        );
        env.remove_var("HTTPS_PROXY");

        // HTTP_PROXY is never used for an HTTPS destination.
        env.remove_var("ALL_PROXY");
        env.set_var("HTTP_PROXY", all_proxy.url());
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &no_system).unwrap(),
            None
        );
        let transport =
            UreqTransport::new_with_system("https", secrets::GITHUB_API_HOST, &no_system).unwrap();
        assert!(transport.agent.config().proxy().is_none());

        // NO_PROXY bypasses the selected proxy.
        env.set_var("HTTPS_PROXY", https_proxy.url());
        env.set_var("NO_PROXY", secrets::GITHUB_API_HOST);
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &no_system).unwrap(),
            None
        );
        env.set_var("NO_PROXY", ".github.com,127.0.0.1");
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &no_system).unwrap(),
            None
        );
        env.set_var("NO_PROXY", "example.invalid");
        assert_eq!(
            selected_proxy_with("https", secrets::GITHUB_API_HOST, &no_system)
                .unwrap()
                .map(|proxy| proxy.uri.to_string().trim_end_matches('/').to_string()),
            Some(https_proxy.url())
        );
    }

    #[test]
    fn proxy_userinfo_is_percent_decoded_for_basic_auth() {
        use base64::Engine as _;
        let mut env = crate::test_env::guard();
        clear_proxy_env(&mut env);
        for (encoded_user, encoded_pass, user, pass) in [
            ("us%65r", "p%40ss", "user", "p@ss"),
            ("user", "p%20ss", "user", "p ss"),
            ("user", "p%2Fss", "user", "p/ss"),
            ("user", "p%3Fss", "user", "p?ss"),
            ("user", "p%C3%A9ss", "user", "p\u{e9}ss"),
        ] {
            let proxy = LoopbackProxy::start();
            env.set_var(
                "HTTPS_PROXY",
                format!(
                    "http://{encoded_user}:{encoded_pass}@127.0.0.1:{}",
                    proxy.port
                ),
            );
            let transport = UreqTransport::new_with_system(
                "https",
                secrets::GITHUB_API_HOST,
                &SystemProxySettings::default(),
            )
            .unwrap();
            let request = UpstreamRequest {
                method: "GET".to_string(),
                url: format!("https://{}/repos/o/r", secrets::GITHUB_API_HOST),
                headers: Vec::new(),
                body: Vec::new(),
            };
            assert!(transport.send(&request).is_err(), "the 502 proxy rejects");
            let expected =
                base64::prelude::BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes());
            let received = proxy.request_text();
            assert!(
                received.starts_with("CONNECT api.github.com:443 HTTP/1.1\r\n"),
                "the proxy must receive a CONNECT: {received:?}"
            );
            assert!(
                received.contains(&format!("Proxy-Authorization: Basic {expected}\r\n")),
                "the proxy must receive the decoded credentials {user}:{pass}: {received:?}"
            );
            assert!(!received.contains('%'), "{received}");
        }
    }

    #[test]
    fn unsupported_socks_proxy_is_a_normal_failure() {
        let mut env = crate::test_env::guard();
        clear_proxy_env(&mut env);
        env.set_var("HTTPS_PROXY", "socks5h://127.0.0.1:9");
        let error = UreqTransport::new_with_system(
            "https",
            secrets::GITHUB_API_HOST,
            &SystemProxySettings::default(),
        )
        .err()
        .expect("SOCKS is not supported without the feature");
        assert!(
            format!("{error:#}").contains("SOCKS proxy settings are not supported"),
            "{error:#}"
        );
        env.remove_var("HTTPS_PROXY");
        env.set_var("ALL_PROXY", "socks5://127.0.0.1:9");
        assert!(
            selected_proxy_with(
                "https",
                secrets::GITHUB_API_HOST,
                &SystemProxySettings::default(),
            )
            .unwrap_err()
            .to_string()
            .contains("SOCKS proxy settings are not supported")
        );
    }

    #[test]
    fn trickling_connect_response_respects_the_global_deadline() {
        let proxy = ScriptedProxy::start(|mut stream, stop| {
            let _ = read_proxy_head(&mut stream);
            for _ in 0..32 {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                if stream.write_all(b"H").is_err() {
                    break;
                }
                let _ = stream.flush();
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        });
        let transport = proxy.transport(std::time::Duration::from_millis(300));
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "https://127.0.0.1:9/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let started = std::time::Instant::now();
        let error = transport
            .send(&request)
            .err()
            .expect("the trickling proxy must hit the deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "a trickling CONNECT response must not extend the global deadline: {elapsed:?}"
        );
        let text = format!("{error:#}");
        assert!(
            text.contains("timeout"),
            "expected the global timeout, got: {text}"
        );
    }

    #[test]
    fn trickling_https_proxy_tls_handshake_respects_the_global_deadline() {
        let proxy = ScriptedProxy::start(trickle_tls_record);
        let transport = proxy.transport_with_scheme("https", std::time::Duration::from_millis(300));
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "https://127.0.0.1:9/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let started = std::time::Instant::now();
        let error = transport
            .send(&request)
            .err()
            .expect("the trickling TLS proxy must hit the deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(250),
            "the handshake must wait for the global deadline, not fail early: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "a trickling HTTPS proxy TLS handshake must not extend the global deadline: {elapsed:?}"
        );
        let text = format!("{error:#}");
        assert!(
            text.contains("timeout"),
            "expected the global timeout, got: {text}"
        );
    }

    #[test]
    fn trickling_direct_origin_tls_handshake_respects_the_global_deadline() {
        let origin = ScriptedProxy::start(trickle_tls_record);
        let transport =
            UreqTransport::with_proxy_timeout(None, std::time::Duration::from_millis(300)).unwrap();
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: format!("https://127.0.0.1:{}/repos/o/r", origin.port),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let started = std::time::Instant::now();
        let error = transport
            .send(&request)
            .err()
            .expect("the trickling origin must hit the deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(250),
            "the handshake must wait for the global deadline, not fail early: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "a trickling direct origin TLS handshake must not extend the global deadline: {elapsed:?}"
        );
        let text = format!("{error:#}");
        assert!(
            text.contains("timeout"),
            "expected the global timeout, got: {text}"
        );
    }

    #[test]
    fn successful_connect_tunnel_forwards_the_request() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_thread = std::sync::Arc::clone(&seen);
        let proxy = ScriptedProxy::start(move |mut stream, _stop| {
            let connect = read_proxy_head(&mut stream);
            seen_thread.lock().unwrap().extend_from_slice(&connect);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            let request = read_proxy_head(&mut stream);
            seen_thread.lock().unwrap().extend_from_slice(&request);
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nX-Proxy-Marker: tunnel-879\r\n\r\ntunnel-879",
                )
                .unwrap();
        });
        let transport = proxy.transport(std::time::Duration::from_secs(5));
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "http://127.0.0.1:9/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = transport.send(&request).expect("the proxy tunnel succeeds");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"tunnel-879");
        assert!(
            response
                .headers
                .iter()
                .any(|(name, value)| name == "x-proxy-marker" && value == "tunnel-879"),
            "{:?}",
            response.headers
        );
        let recorded = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
        assert!(
            recorded.starts_with("CONNECT 127.0.0.1:9 HTTP/1.1\r\n"),
            "proxy did not receive CONNECT: {recorded:?}"
        );
        assert!(
            recorded.contains("GET /repos/o/r HTTP/1.1\r\n"),
            "tunnel did not carry the forwarded request: {recorded:?}"
        );
    }

    #[test]
    fn proxy_delegates_origin_resolution_to_the_proxy() {
        let proxy = LoopbackProxy::start();
        let transport = UreqTransport::with_proxy_timeout(
            Some(HttpProxyTarget {
                uri: format!("http://127.0.0.1:{}", proxy.port).parse().unwrap(),
                authorization: None,
            }),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "https://api.github.invalid/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let error = transport
            .send(&request)
            .err()
            .expect("the loopback proxy rejects the tunnel with 502");
        assert!(
            transport.agent.config().proxy().is_some(),
            "ureq must see a configured proxy to skip local origin resolution"
        );
        assert!(
            proxy.accepted(),
            "the proxy must be contacted without a local origin DNS lookup"
        );
        let recorded = proxy.request_text();
        assert!(
            recorded.starts_with("CONNECT api.github.invalid:443 HTTP/1.1\r\n"),
            "proxy did not receive the unresolved CONNECT target: {recorded:?}"
        );
        assert!(
            format!("{error:#}").contains("502"),
            "expected the proxy's 502 failure, got: {error:#}"
        );
    }

    #[test]
    fn successful_direct_https_origin_returns_the_response() {
        let origin = ScriptedProxy::start(|stream, _stop| {
            let mut tls = tls_server_stream(stream);
            let request = read_proxy_head(&mut tls);
            assert!(
                String::from_utf8_lossy(&request).starts_with("GET /repos/o/r HTTP/1.1\r\n"),
                "origin did not receive the HTTPS request: {:?}",
                String::from_utf8_lossy(&request)
            );
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nX-Tls-Origin: direct-879\r\n\r\ndirect-879",
            )
            .unwrap();
            tls.flush().unwrap();
        });
        let transport = UreqTransport::with_proxy_timeout_and_roots(
            None,
            std::time::Duration::from_secs(5),
            test_roots(),
        )
        .unwrap();
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: format!("https://localhost:{}/repos/o/r", origin.port),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = transport.send(&request).expect("direct HTTPS succeeds");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"direct-879");
        assert!(
            response
                .headers
                .iter()
                .any(|(name, value)| name == "x-tls-origin" && value == "direct-879"),
            "{:?}",
            response.headers
        );
    }

    #[test]
    fn successful_http_proxy_tunnels_https_origin() {
        let proxy = ScriptedProxy::start(|mut stream, _stop| {
            let connect = read_proxy_head(&mut stream);
            assert!(
                String::from_utf8_lossy(&connect).starts_with("CONNECT localhost:443 HTTP/1.1\r\n"),
                "proxy did not receive CONNECT localhost:443: {:?}",
                String::from_utf8_lossy(&connect)
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
            let mut tls = tls_server_stream(stream);
            let request = read_proxy_head(&mut tls);
            assert!(
                String::from_utf8_lossy(&request).starts_with("GET /repos/o/r HTTP/1.1\r\n"),
                "tunnel did not carry the HTTPS request: {:?}",
                String::from_utf8_lossy(&request)
            );
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nX-Tls-Origin: proxy-http-879\r\n\r\nproxy-http-879",
            )
            .unwrap();
            tls.flush().unwrap();
        });
        let transport = proxy.transport_with_scheme_and_roots(
            "http",
            "localhost",
            std::time::Duration::from_secs(5),
            test_roots(),
        );
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "https://localhost/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = transport
            .send(&request)
            .expect("HTTP proxy HTTPS tunnel succeeds");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"proxy-http-879");
        assert!(
            response
                .headers
                .iter()
                .any(|(name, value)| name == "x-tls-origin" && value == "proxy-http-879"),
            "{:?}",
            response.headers
        );
    }

    #[test]
    fn successful_https_proxy_tunnels_https_origin() {
        let proxy = ScriptedProxy::start(|stream, _stop| {
            let mut proxy_tls = tls_server_stream(stream);
            let connect = read_proxy_head(&mut proxy_tls);
            assert!(
                String::from_utf8_lossy(&connect).starts_with("CONNECT localhost:443 HTTP/1.1\r\n"),
                "HTTPS proxy did not receive CONNECT localhost:443: {:?}",
                String::from_utf8_lossy(&connect)
            );
            proxy_tls
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            proxy_tls.flush().unwrap();
            // The origin TLS session is nested inside the proxy TLS session.
            let mut origin_tls = rustls::StreamOwned::new(tls_server_connection(), &mut proxy_tls);
            let request = read_proxy_head(&mut origin_tls);
            assert!(
                String::from_utf8_lossy(&request).starts_with("GET /repos/o/r HTTP/1.1\r\n"),
                "nested tunnel did not carry the HTTPS request: {:?}",
                String::from_utf8_lossy(&request)
            );
            origin_tls
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nX-Tls-Origin: proxy-https-879\r\n\r\nproxy-https-879",
                )
                .unwrap();
            origin_tls.flush().unwrap();
        });
        let transport = proxy.transport_with_scheme_and_roots(
            "https",
            "localhost",
            std::time::Duration::from_secs(5),
            test_roots(),
        );
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "https://localhost/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = transport
            .send(&request)
            .expect("HTTPS proxy nested TLS succeeds");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"proxy-https-879");
        assert!(
            response
                .headers
                .iter()
                .any(|(name, value)| name == "x-tls-origin" && value == "proxy-https-879"),
            "{:?}",
            response.headers
        );
    }

    struct CountingReader {
        remaining: usize,
        total_read: usize,
        max_request: usize,
    }

    impl CountingReader {
        fn new(remaining: usize) -> Self {
            Self {
                remaining,
                total_read: 0,
                max_request: 0,
            }
        }
    }

    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.max_request = self.max_request.max(buf.len());
            let count = buf.len().min(self.remaining);
            buf[..count].fill(b'x');
            self.remaining -= count;
            self.total_read += count;
            Ok(count)
        }
    }

    #[test]
    fn bounded_response_body_accepts_exact_cap_and_rejects_excess_without_reading_past_it() {
        const CAP: usize = 8;

        let mut exact = CountingReader::new(CAP);
        let body = read_bounded_response_body(&mut exact, CAP).expect("exact cap is accepted");
        assert_eq!(body, vec![b'x'; CAP]);
        assert_eq!(
            exact.total_read, CAP,
            "an accepted body reads no extra byte"
        );
        assert!(
            exact.max_request <= CAP + 1,
            "reads never request more than one byte past the cap"
        );

        for source in [CAP + 1, CAP + 4096] {
            let mut reader = CountingReader::new(source);
            let error = read_bounded_response_body(&mut reader, CAP)
                .expect_err("one byte past the cap must be rejected");
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("upstream response body exceeds the 8-byte limit"),
                "error must name the cap: {rendered}"
            );
            assert_eq!(
                reader.total_read,
                CAP + 1,
                "the reader stops at the first byte past the cap"
            );
            assert!(reader.max_request <= CAP + 1);
        }

        let mut empty = CountingReader::new(0);
        assert!(
            read_bounded_response_body(&mut empty, CAP)
                .expect("empty body")
                .is_empty()
        );
    }

    #[test]
    fn forward_github_api_never_sends_admin_or_overridden_requests() {
        struct UnreachableTransport;
        impl UpstreamTransport for UnreachableTransport {
            fn send(&self, request: &UpstreamRequest) -> Result<UpstreamResponse> {
                panic!("{} {} reached upstream", request.method, request.url);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state_dir = state_dir_with_gh(dir.path(), Some(b"GH-TOKEN-1011\n"));
        for head in [
            "DELETE /repos/allowed/repo HTTP/1.1",
            "PATCH https://api.github.com/repos/allowed/repo HTTP/1.1",
            "POST /repos/allowed/repo/hooks HTTP/1.1",
            "PUT /repos/allowed/repo/collaborators/mallory?permission=admin HTTP/1.1",
            "DELETE /repositories/1 HTTP/1.1",
            "POST /repos/allowed/repo/releases HTTP/1.1\r\nX-HTTP-Method-Override: DELETE",
            "GET /repos/allowed/repo HTTP/1.1\r\nx-http-method: DELETE",
            "POST /graphql HTTP/1.1\r\nContent-Type: application/json\r\nX-Method-Override: PUT",
        ] {
            let request = format!("{head}\r\nHost: api.github.com\r\n\r\n");
            let response = forward_github_api_with(
                request.as_bytes(),
                &["allowed/repo".to_string()],
                &state_dir,
                &UnreachableTransport,
            )
            .expect("synthesized denial");
            assert!(
                response.as_bytes().starts_with(b"HTTP/1.1 403 "),
                "{head} must get a 403"
            );
        }
    }

    #[test]
    fn forward_github_api_rejects_oversized_transport_response() {
        struct OversizedTransport;
        impl UpstreamTransport for OversizedTransport {
            fn send(&self, _request: &UpstreamRequest) -> Result<UpstreamResponse> {
                Ok(UpstreamResponse {
                    status: 200,
                    reason: "OK".to_string(),
                    headers: Vec::new(),
                    body: vec![b'x'; MAX_UPSTREAM_RESPONSE_BYTES + 1],
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state_dir = state_dir_with_gh(dir.path(), Some(b"GH-TOKEN-806\n"));
        let request = "GET /repos/allowed/repo HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        let error = forward_github_api_with(
            request.as_bytes(),
            &["allowed/repo".to_string()],
            &state_dir,
            &OversizedTransport,
        )
        .err()
        .expect("oversized transport response must be rejected");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains(&format!(
                "upstream response body exceeds the {MAX_UPSTREAM_RESPONSE_BYTES}-byte limit"
            )),
            "{rendered}"
        );
    }

    #[test]
    fn ureq_transport_rejects_oversized_upstream_response() {
        let body_len = MAX_UPSTREAM_RESPONSE_BYTES + 1;
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n").into_bytes();
        response.resize(response.len() + body_len, b'x');
        let (port, endpoint) = spawn_http_endpoint(Box::leak(response.into_boxed_slice()));
        let transport = UreqTransport::with_proxy(None).unwrap();
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port}/repos/o/r"),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let error = transport
            .send(&request)
            .err()
            .expect("oversized upstream body must be rejected");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains(&format!(
                "upstream response body exceeds the {MAX_UPSTREAM_RESPONSE_BYTES}-byte limit"
            )),
            "{rendered}"
        );
        let _ = endpoint.join().unwrap();
    }

    #[test]
    fn trickling_https_proxy_connect_response_after_tls_handshake_respects_the_global_deadline() {
        let proxy = ScriptedProxy::start(|stream, stop| {
            let mut proxy_tls = tls_server_stream(stream);
            let connect = read_proxy_head(&mut proxy_tls);
            assert!(
                String::from_utf8_lossy(&connect).starts_with("CONNECT localhost:443 HTTP/1.1\r\n"),
                "HTTPS proxy did not receive CONNECT localhost:443: {:?}",
                String::from_utf8_lossy(&connect)
            );
            let (proxy_connection, mut stream) = proxy_tls.into_parts();
            drop(proxy_connection);
            // A valid TLS application-data record header claiming the maximum
            // 16 KiB length, followed by one body byte every 25 ms.
            if stream.write_all(&[0x17, 0x03, 0x03, 0x40, 0x00]).is_err() {
                return;
            }
            let _ = stream.flush();
            for _ in 0..64 {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                if stream.write_all(&[0]).is_err() {
                    break;
                }
                let _ = stream.flush();
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        });
        let transport = proxy.transport_with_scheme_and_roots(
            "https",
            "localhost",
            std::time::Duration::from_millis(300),
            test_roots(),
        );
        let request = UpstreamRequest {
            method: "GET".to_string(),
            url: "https://localhost/repos/o/r".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let started = std::time::Instant::now();
        let error = transport
            .send(&request)
            .err()
            .expect("the trickling proxy must hit the deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(250),
            "the CONNECT response must wait for the global deadline, not fail early: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "a trickling CONNECT response must not extend the global deadline: {elapsed:?}"
        );
        let text = format!("{error:#}");
        assert!(
            text.contains("timeout"),
            "expected the global timeout, got: {text}"
        );
    }
}
