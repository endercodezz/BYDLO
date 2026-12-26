//! Safe subset of OpenVPN client configurations (ADR-0013).
//!
//! Every directive is allow-listed. Scripts, plugins, the management interface and every
//! reference to an external file are refused, and key material is accepted only as inline
//! blocks. The untrusted source is never forwarded: [`Config::render`] writes normalized lines
//! only, and secrets stay in [`Secret`] so nothing here can reach a log by accident.
//!
//! The same parser runs again in the privileged helper on the text it receives, so state on disk
//! cannot widen what reaches the engine.
use crate::{
    import::host,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret},
};
use std::{fmt::Write as _, net::IpAddr, num::NonZeroU16};
use thiserror::Error;
use zeroize::Zeroizing;

/// Largest accepted configuration, including inline key material.
pub use crate::limits::OPENVPN_BYTES as MAX_INPUT;
const MAX_LOGIN: usize = 512;
const MAX_REMOTES: usize = 64;
const MAX_OPTIONS: usize = 256;

/// Why a configuration was refused. Carries line numbers only, never configuration text.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("the configuration is too large")]
    TooLarge,
    #[error("line {0}: scripts, plugins and control interfaces are not allowed")]
    Forbidden(usize),
    #[error("line {0}: files are not allowed; embed keys and certificates inline")]
    ExternalFile(usize),
    #[error("line {0}: unsupported or malformed directive")]
    Unsupported(usize),
    #[error("line {0}: malformed inline block")]
    Block(usize),
    #[error("required directive missing: {0}")]
    Missing(&'static str),
    #[error("conflicting directives: {0}")]
    Conflict(&'static str),
}

/// Transport of one remote or of the whole configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Udp,
    Udp4,
    Udp6,
    Tcp,
    Tcp4,
    Tcp6,
}
impl Proto {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "udp" => Self::Udp,
            "udp4" => Self::Udp4,
            "udp6" => Self::Udp6,
            "tcp" | "tcp-client" => Self::Tcp,
            "tcp4" | "tcp4-client" => Self::Tcp4,
            "tcp6" | "tcp6-client" => Self::Tcp6,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Udp4 => "udp4",
            Self::Udp6 => "udp6",
            Self::Tcp => "tcp-client",
            Self::Tcp4 => "tcp4-client",
            Self::Tcp6 => "tcp6-client",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Remote {
    pub host: String,
    pub port: NonZeroU16,
    pub proto: Option<Proto>,
}

/// Inline material. Each block keeps only its PEM or static-key body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Block {
    Ca,
    Cert,
    ExtraCerts,
    Key,
    TlsAuth,
    TlsCrypt,
    TlsCryptV2,
}
impl Block {
    const ALL: [Self; 7] = [
        Self::Ca,
        Self::Cert,
        Self::ExtraCerts,
        Self::Key,
        Self::TlsAuth,
        Self::TlsCrypt,
        Self::TlsCryptV2,
    ];
    pub fn tag(self) -> &'static str {
        match self {
            Self::Ca => "ca",
            Self::Cert => "cert",
            Self::ExtraCerts => "extra-certs",
            Self::Key => "key",
            Self::TlsAuth => "tls-auth",
            Self::TlsCrypt => "tls-crypt",
            Self::TlsCryptV2 => "tls-crypt-v2",
        }
    }
    /// PEM labels accepted inside the block. Encrypted keys would need a passphrase file.
    fn labels(self) -> &'static [&'static str] {
        match self {
            Self::Ca | Self::Cert | Self::ExtraCerts => &["CERTIFICATE"],
            Self::Key => &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
            Self::TlsAuth | Self::TlsCrypt => &["OpenVPN Static key V1"],
            Self::TlsCryptV2 => &["OpenVPN tls-crypt-v2 client key"],
        }
    }
}

/// Non-secret part of a configuration.
#[cfg(test)]
#[derive(Debug)]
struct Summary {
    remotes: Vec<Remote>,
    proto: Proto,
    login: bool,
    client_certificate: bool,
}

/// A validated configuration. Holds key material, so it has no `Debug` output.
#[allow(missing_debug_implementations)] // ADR-0005
pub struct Config {
    remotes: Vec<Remote>,
    proto: Proto,
    remote_random: bool,
    /// Normalized allow-listed directives, one per entry.
    options: Vec<String>,
    login: bool,
    blocks: Vec<(Block, Secret<String>)>,
    credentials: Option<(Secret<String>, Secret<String>)>,
}

/// Directives that would run code, open control channels or touch the local system.
const FORBIDDEN: &[&str] = &[
    "auth-user-pass-verify",
    "cd",
    "chroot",
    "client-connect",
    "client-disconnect",
    "config",
    "daemon",
    "dev-node",
    "down",
    "down-pre",
    "group",
    "ipchange",
    "iproute",
    "learn-address",
    "log",
    "log-append",
    "management",
    "plugin",
    "route-pre-down",
    "route-up",
    "script-security",
    "setenv",
    "setenv-safe",
    "status",
    "tls-export-cert",
    "tls-verify",
    "tmp-dir",
    "up",
    "user",
    "windows-driver",
    "writepid",
];

/// Directives whose argument names a file. Their inline form is the only accepted one.
const FILES: &[&str] = &[
    "askpass",
    "auth-user-pass",
    "ca",
    "capath",
    "cert",
    "crl-verify",
    "dh",
    "extra-certs",
    "http-proxy-user-pass",
    "key",
    "pkcs12",
    "secret",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
];

const CIPHERS: &[&str] = &[
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
];

fn number(s: &str, max: u32) -> bool {
    s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|n| n <= max)
}
fn ciphers(s: &str) -> bool {
    !s.is_empty() && s.split(':').all(|c| CIPHERS.contains(&c))
}
/// Plain tokens for TLS cipher strings, X.509 names and similar values.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:+=@,*".contains(&b))
}
fn ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}
fn gateway(s: &str) -> bool {
    ipv4(s) || matches!(s, "vpn_gateway" | "net_gateway" | "remote_host" | "default")
}
fn ipv6_network(s: &str) -> bool {
    match s.split_once('/') {
        Some((ip, bits)) => ip.parse::<std::net::Ipv6Addr>().is_ok() && number(bits, 128),
        None => s.parse::<std::net::Ipv6Addr>().is_ok(),
    }
}

/// Validate one directive outside a block. `Ok(None)` drops a directive BYDLO sets itself.
fn directive(args: &[&str], line: usize) -> Result<Option<String>, Error> {
    let unsupported = Err(Error::Unsupported(line));
    let Some((&name, rest)) = args.split_first() else {
        return unsupported;
    };
    if FORBIDDEN.contains(&name) || name.starts_with("management-") {
        return Err(Error::Forbidden(line));
    }
    if FILES.contains(&name) && !(name == "auth-user-pass" && rest.is_empty()) {
        return Err(Error::ExternalFile(line));
    }
    let ok = match (name, rest) {
        // Logging is fixed by BYDLO and passes through the redactor.
        ("verb" | "mute", [n]) if number(n, 11) => return Ok(None),
        // Installers add it for older clients. An unknown directive is still refused here.
        ("ignore-unknown-option", [_, ..]) => return Ok(None),
        // VPN services still write these. OpenVPN 2.7 ignores the first two, the third changes
        // nothing for a client with a remote, and the last one is a buffer reserve for TAP.
        ("fast-io" | "tun-ipv6" | "ping-timer-rem", []) => return Ok(None),
        // Windows only: a refresh of the DNS cache and the way to add routes. The default way works.
        ("register-dns", []) | ("route-method", ["adaptive" | "ipapi" | "exe"]) => return Ok(None),
        ("tun-mtu-extra", [n]) if number(n, 65_535) => return Ok(None),
        (
            "persist-key"
            | "persist-tun"
            | "nobind"
            | "float"
            | "auth-nocache"
            | "pull"
            | "tls-client"
            | "mute-replay-warnings"
            | "block-outside-dns"
            | "route-nopull"
            | "push-peer-info"
            | "allow-recursive-routing",
            [],
        ) => true,
        ("explicit-exit-notify", []) => true,
        ("explicit-exit-notify", [n]) => number(n, 10),
        ("remote-cert-tls", ["server"]) => true,
        ("resolv-retry", ["infinite"]) => true,
        (
            "resolv-retry"
            | "connect-retry-max"
            | "connect-timeout"
            | "server-poll-timeout"
            | "ping"
            | "ping-restart"
            | "reneg-sec"
            | "reneg-bytes"
            | "reneg-pkts"
            | "hand-window"
            | "tran-window"
            | "tls-timeout"
            | "route-delay"
            | "route-metric"
            | "sndbuf"
            | "rcvbuf"
            | "txqueuelen",
            [n],
        ) => number(n, 1 << 30),
        ("connect-retry", [a]) => number(a, 86_400),
        ("connect-retry", [a, b]) => number(a, 86_400) && number(b, 86_400),
        ("keepalive", [a, b]) => number(a, 86_400) && number(b, 86_400),
        ("tun-mtu", [n]) => number(n, 65_535),
        ("mssfix", []) => true,
        ("mssfix", [n]) => number(n, 65_535),
        ("mssfix", [n, "mtu" | "fixed"]) => number(n, 65_535),
        ("key-direction", ["0" | "1"]) => true,
        ("tls-version-min", ["1.2" | "1.3"]) => true,
        ("tls-version-min", ["1.2" | "1.3", "or-highest"]) => true,
        ("tls-version-max", ["1.2" | "1.3"]) => true,
        ("cipher" | "data-ciphers" | "data-ciphers-fallback", [list]) => ciphers(list),
        ("auth", ["SHA1" | "SHA256" | "SHA384" | "SHA512"]) => true,
        ("tls-cipher" | "tls-ciphersuites" | "tls-groups" | "ecdh-curve", [v]) => plain(v),
        ("remote-cert-ku", values) => {
            !values.is_empty()
                && values.len() <= 8
                && values
                    .iter()
                    .all(|v| v.len() <= 4 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        ("remote-cert-eku", [v]) => plain(v),
        ("verify-x509-name", [v]) => plain(v),
        ("verify-x509-name", [v, "subject" | "name" | "name-prefix"]) => plain(v),
        ("auth-retry", ["none" | "nointeract"]) => return Ok(None),
        ("comp-lzo", [] | ["no" | "yes" | "adaptive"]) => true,
        ("compress", [] | ["lz4" | "lz4-v2" | "lzo" | "stub" | "stub-v2"]) => true,
        ("allow-compression", ["no" | "asym"]) => true,
        ("redirect-gateway" | "redirect-private", flags) => {
            flags.len() <= 8
                && flags.iter().all(|f| {
                    matches!(
                        *f,
                        "def1"
                            | "bypass-dhcp"
                            | "bypass-dns"
                            | "local"
                            | "autolocal"
                            | "block-local"
                            | "ipv6"
                            | "!ipv4"
                    )
                })
        }
        ("route", [net]) => ipv4(net),
        ("route", [net, mask]) => ipv4(net) && ipv4(mask),
        ("route", [net, mask, gw]) => ipv4(net) && ipv4(mask) && gateway(gw),
        ("route", [net, mask, gw, metric]) => {
            ipv4(net) && ipv4(mask) && gateway(gw) && number(metric, 65_535)
        }
        ("route-ipv6", [net]) => ipv6_network(net),
        ("route-ipv6", [net, gw]) => ipv6_network(net) && gw.parse::<std::net::Ipv6Addr>().is_ok(),
        ("dhcp-option", ["DNS" | "DNS6", ip]) => ip.parse::<IpAddr>().is_ok(),
        ("dhcp-option", ["DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", name]) => {
            host(name).is_ok()
        }
        _ => false,
    };
    if ok {
        Ok(Some(args.join(" ")))
    } else {
        unsupported
    }
}

/// Body of one inline block: armored sections only. Text outside the armor is dropped.
fn armored(block: Block, lines: &[&str], line: usize) -> Result<Secret<String>, Error> {
    let err = Error::Block(line);
    // Large enough for the whole body: a growing buffer would leave copies behind.
    let size = lines.iter().map(|l| l.len() + 1).sum();
    let mut out = Zeroizing::new(String::with_capacity(size));
    let mut open: Option<&str> = None;
    for raw in lines {
        let l = raw.trim();
        match open {
            None => {
                if let Some(label) = l
                    .strip_prefix("-----BEGIN ")
                    .and_then(|s| s.strip_suffix("-----"))
                {
                    if !block.labels().contains(&label) {
                        return Err(err);
                    }
                    open = Some(label);
                    out.push_str(l);
                    out.push('\n');
                } else if l.starts_with("-----") || l.starts_with('<') {
                    return Err(err);
                }
            }
            Some(label) => {
                if l.strip_prefix("-----END ")
                    .and_then(|s| s.strip_suffix("-----"))
                    == Some(label)
                {
                    open = None;
                } else if l.is_empty()
                    || l.len() > 128
                    || !l
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                {
                    // Also refuses PEM headers such as Proc-Type of an encrypted key.
                    return Err(err);
                }
                out.push_str(l);
                out.push('\n');
            }
        }
    }
    if open.is_some() || out.is_empty() {
        return Err(err);
    }
    Ok(Secret::new(std::mem::take(&mut *out)))
}

/// The line without its comment, which starts with `#` or `;` at the beginning of a word.
fn without_comment(line: &str) -> &str {
    let mut start = true;
    for (i, byte) in line.bytes().enumerate() {
        if start && matches!(byte, b'#' | b';') {
            return &line[..i];
        }
        start = byte.is_ascii_whitespace();
    }
    line
}

fn login_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LOGIN
        && s == s.trim()
        && !s.starts_with('<')
        && !s.chars().any(char::is_control)
}

/// Parse and validate an untrusted `.ovpn` file.
pub fn parse(input: &str) -> Result<Config, Error> {
    if input.len() > MAX_INPUT {
        return Err(Error::TooLarge);
    }
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let lines: Vec<&str> = input.lines().collect();
    let mut config = Config {
        remotes: Vec::new(),
        proto: Proto::Udp,
        remote_random: false,
        options: Vec::new(),
        login: false,
        blocks: Vec::new(),
        credentials: None,
    };
    let (mut client, mut tls_client, mut pull, mut tun) = (false, false, false, false);
    let mut port: Option<NonZeroU16> = None;
    let mut remotes = Vec::new();
    let mut proto_set = false;
    let mut i = 0;
    while i < lines.len() {
        let line = i + 1;
        let raw = lines[i];
        i += 1;
        let text = without_comment(raw);
        if raw.chars().any(|c| c.is_control() && c != '\t') || !text.is_ascii() {
            return Err(Error::Unsupported(line));
        }
        let mut args = Vec::new();
        for token in text.split_ascii_whitespace() {
            if token.contains(['"', '\'', '\\']) {
                return Err(Error::Unsupported(line));
            }
            args.push(token);
        }
        let Some(&first) = args.first() else {
            continue;
        };
        if let Some(tag) = first.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
            if args.len() != 1 {
                return Err(Error::Block(line));
            }
            let close = format!("</{tag}>");
            let start = i;
            let end = lines[start..]
                .iter()
                .position(|l| l.trim() == close)
                .map(|p| start + p)
                .ok_or(Error::Block(line))?;
            let body = &lines[start..end];
            i = end + 1;
            if tag == "auth-user-pass" {
                let values: Vec<&str> = body.iter().copied().filter(|l| !l.is_empty()).collect();
                let [user, pass] = values.as_slice() else {
                    return Err(Error::Block(line));
                };
                if config.credentials.is_some() || !login_value(user) || !login_value(pass) {
                    return Err(Error::Block(line));
                }
                config.credentials = Some((
                    Secret::new((*user).to_owned()),
                    Secret::new((*pass).to_owned()),
                ));
                config.login = true;
                continue;
            }
            if body
                .iter()
                .any(|l| !l.is_ascii() || l.chars().any(|c| c.is_control() && c != '\t'))
            {
                return Err(Error::Block(line));
            }
            let block = Block::ALL
                .into_iter()
                .find(|b| b.tag() == tag)
                .ok_or(Error::Unsupported(line))?;
            if config.blocks.iter().any(|(b, _)| *b == block) {
                return Err(Error::Block(line));
            }
            config.blocks.push((block, armored(block, body, line)?));
            continue;
        }
        // `setenv opt X` is the directive X that older clients may skip: the same rules apply.
        // Every other variable is refused, except one that only OpenVPN itself reads and a hint
        // for graphical clients that the server needs no client certificate.
        let args = match args.as_slice() {
            ["setenv", "FORWARD_COMPATIBLE" | "CLIENT_CERT", "0" | "1"] => continue,
            ["setenv", "opt", args @ ..] if !args.is_empty() => args,
            args => args,
        };
        if args.iter().take(1).any(|a| a.starts_with(['<', '-'])) {
            return Err(Error::Unsupported(line));
        }
        match args {
            ["client"] => client = true,
            ["tls-client"] => tls_client = true,
            ["pull"] => pull = true,
            ["dev", "tun"] | ["dev-type", "tun"] => tun = true,
            ["dev", ..] | ["dev-type", ..] => return Err(Error::Unsupported(line)),
            ["remote-random"] => config.remote_random = true,
            ["auth-user-pass"] => config.login = true,
            ["proto", p] if !proto_set => {
                config.proto = Proto::parse(p).ok_or(Error::Unsupported(line))?;
                proto_set = true;
            }
            ["port" | "rport", p] if port.is_none() => {
                port = Some(p.parse().map_err(|_| Error::Unsupported(line))?);
            }
            ["remote", server, rest @ ..] if rest.len() <= 2 => {
                let host = host(server).map_err(|_| Error::Unsupported(line))?;
                let port = match rest.first() {
                    Some(p) => Some(p.parse().map_err(|_| Error::Unsupported(line))?),
                    None => None,
                };
                let proto = match rest.get(1) {
                    Some(p) => Some(Proto::parse(p).ok_or(Error::Unsupported(line))?),
                    None => None,
                };
                if remotes.len() == MAX_REMOTES {
                    return Err(Error::Unsupported(line));
                }
                remotes.push((host, port, proto));
            }
            _ => {
                if let Some(option) = directive(args, line)? {
                    if config.options.len() == MAX_OPTIONS {
                        return Err(Error::Unsupported(line));
                    }
                    config.options.push(option);
                }
            }
        }
    }
    let default = port.unwrap_or(NonZeroU16::new(1194).ok_or(Error::Missing("remote"))?);
    config.remotes = remotes
        .into_iter()
        .map(|(host, port, proto)| Remote {
            host,
            port: port.unwrap_or(default),
            proto,
        })
        .collect();
    if !(client || tls_client && pull) {
        return Err(Error::Missing("client"));
    }
    if !tun {
        return Err(Error::Missing("dev tun"));
    }
    if config.remotes.is_empty() {
        return Err(Error::Missing("remote"));
    }
    config.check()?;
    Ok(config)
}

impl Config {
    fn has(&self, block: Block) -> bool {
        self.blocks.iter().any(|(b, _)| *b == block)
    }
    fn check(&self) -> Result<(), Error> {
        if !self.has(Block::Ca) {
            return Err(Error::Missing("<ca>"));
        }
        if self.has(Block::Cert) != self.has(Block::Key) {
            return Err(Error::Conflict("<cert> and <key> must be used together"));
        }
        if !self.has(Block::Cert) && !self.login {
            return Err(Error::Missing("<cert> and <key> or auth-user-pass"));
        }
        let wrappers = [Block::TlsAuth, Block::TlsCrypt, Block::TlsCryptV2]
            .into_iter()
            .filter(|b| self.has(*b))
            .count();
        if wrappers > 1 {
            return Err(Error::Conflict(
                "only one of tls-auth, tls-crypt, tls-crypt-v2",
            ));
        }
        Ok(())
    }
    #[cfg(test)]
    fn summary(&self) -> Summary {
        Summary {
            remotes: self.remotes.clone(),
            proto: self.proto,
            login: self.login,
            client_certificate: self.has(Block::Cert),
        }
    }
    /// True when the server expects a login that the configuration does not contain.
    pub fn needs_credentials(&self) -> bool {
        self.login && self.credentials.is_none()
    }
    /// Attach a login entered by the user. Refused for values the inline block cannot hold.
    pub fn set_credentials(&mut self, user: &str, password: &str) -> Result<(), Error> {
        if !self.login || !login_value(user) || !login_value(password) {
            return Err(Error::Block(0));
        }
        self.credentials = Some((
            Secret::new(user.to_owned()),
            Secret::new(password.to_owned()),
        ));
        Ok(())
    }

    /// Profile for storage: only the first remote is public, everything else stays secret.
    pub fn into_profile(self, name: Option<String>) -> Result<ImportedProfile, Error> {
        let first = self.remotes.first().ok_or(Error::Missing("remote"))?;
        let profile = Profile {
            name,
            host: first.host.clone(),
            port: first.port,
            protocol: Protocol::OpenVpn,
            transport: Some(first.proto.unwrap_or(self.proto).as_str().to_owned()),
            security: None,
            server_name: None,
        };
        Ok(ImportedProfile {
            profile,
            credentials: Credentials::OpenVpn(self.render()),
            options: Secret::new(Vec::new()),
        })
    }

    /// Canonical text: allow-listed directives and inline blocks only. [`parse`] accepts it again.
    pub fn render(&self) -> Secret<String> {
        self.render_profile(false)
    }

    /// An explicit request to keep the system defaults.
    pub fn split_routes(&self) -> bool {
        self.options.iter().any(|option| option == "route-nopull")
    }

    fn render_profile(&self, windows_full: bool) -> Secret<String> {
        // Allocate once. Growing would leave copies of the keys in freed memory.
        let size = 512
            + self
                .remotes
                .iter()
                .map(|r| r.host.len() + 32)
                .sum::<usize>()
            + self.options.iter().map(|o| o.len() + 1).sum::<usize>()
            + self
                .blocks
                .iter()
                .map(|(_, b)| b.expose().len() + 40)
                .sum::<usize>()
            + self
                .credentials
                .iter()
                .map(|(user, password)| user.expose().len() + password.expose().len() + 40)
                .sum::<usize>();
        let mut out = String::with_capacity(size);
        out.push_str("client\ndev tun\n");
        let _ = writeln!(out, "proto {}", self.proto.as_str());
        for remote in &self.remotes {
            let _ = write!(out, "remote {} {}", remote.host, remote.port);
            if let Some(proto) = remote.proto {
                let _ = write!(out, " {}", proto.as_str());
            }
            out.push('\n');
        }
        if self.remote_random {
            out.push_str("remote-random\n");
        }
        for option in &self.options {
            if windows_full && option.starts_with("redirect-") {
                continue;
            }
            out.push_str(option);
            out.push('\n');
        }
        if windows_full {
            // A pushed ifconfig-ipv6 replaces the fallback. Without a server
            // address DCO still needs a local IPv6 endpoint for redirect routes.
            out.push_str("ifconfig-ipv6 fdfe:dcba:9876::2/64 fdfe:dcba:9876::1\n");
            out.push_str("pull-filter ignore redirect-\nredirect-gateway def1 ipv6");
            for flag in [
                "local",
                "autolocal",
                "bypass-dhcp",
                "bypass-dns",
                "block-local",
            ] {
                if self.options.iter().any(|option| {
                    option.starts_with("redirect-")
                        && option.split_ascii_whitespace().any(|s| s == flag)
                }) {
                    out.push(' ');
                    out.push_str(flag);
                }
            }
            out.push('\n');
        }
        if self.needs_credentials() {
            out.push_str("auth-user-pass\n");
        }
        let mut blocks: Vec<_> = self.blocks.iter().collect();
        blocks.sort_by_key(|(b, _)| *b);
        for (block, body) in blocks {
            let _ = write!(out, "<{0}>\n{1}</{0}>\n", block.tag(), body.expose());
        }
        if let Some((user, password)) = &self.credentials {
            let _ = write!(
                out,
                "<auth-user-pass>\n{}\n{}\n</auth-user-pass>\n",
                user.expose(),
                password.expose()
            );
        }
        Secret::new(out)
    }

    /// OpenVPN gives a silent server up to two minutes, longer than a whole start may take.
    /// With several servers the next one has to get its turn. The last value counts.
    fn next_server(&self) -> &'static str {
        if self.remotes.len() > 1 {
            "connect-timeout 5\n"
        } else {
            ""
        }
    }

    /// Configuration for the privileged helper on Linux and macOS. The helper passes its own
    /// settings as arguments.
    pub fn render_unix(&self) -> Secret<String> {
        let base = self.render();
        let next = self.next_server();
        let mut out = String::with_capacity(base.expose().len() + next.len());
        out.push_str(base.expose());
        out.push_str(next);
        Secret::new(out)
    }

    /// Configuration for the privileged helper on Windows. Adds the fixed settings BYDLO
    /// owns: the DCO driver, a dedicated adapter, no external programs and a bounded log.
    pub fn render_windows(&self, adapter: &str) -> Result<Secret<String>, Error> {
        if adapter.is_empty()
            || adapter.len() > 64
            || !adapter
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::Unsupported(0));
        }
        if self.needs_credentials() {
            return Err(Error::Missing("login"));
        }
        let base = self.render_profile(!self.split_routes());
        let mut out = String::with_capacity(base.expose().len() + adapter.len() + 128);
        out.push_str(base.expose());
        let _ = write!(
            out,
            "windows-driver ovpn-dco\ndev-node {adapter}\nscript-security 1\nverb 3\n\
             auth-retry none\n{}",
            self.next_server()
        );
        Ok(Secret::new(out))
    }
}

mod sing_box;

#[cfg(test)]
mod tests;
