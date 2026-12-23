//! User-selected transport and listener options. No background refresh by default.
use super::{Error, Result};
use crate::{
    network::{Client, RequestError, Transport, Trigger},
    storage::Settings,
};
use bydlo_core::profile::Secret;
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

#[derive(Clone, Debug)]
pub struct Config {
    pub port: u16,
    /// A specific private interface. Wildcard and public addresses are rejected.
    pub listen: Ipv4Addr,
    /// Require PROXY v1 from this peer only. The header never grants access.
    pub trusted_proxy: Option<Ipv4Addr>,
    pub dc_ips: BTreeMap<u16, Ipv4Addr>,
    pub force_test_dc: bool,
    pub tcp_fallback: bool,
    pub pool_size: usize,
    pub buffer_size: usize,
    pub cf_domains: Vec<String>,
    pub worker_domains: Vec<String>,
    pub refresh_domains: bool,
    pub http2_media: bool,
    /// Explicit opt-in for unencrypted CF WebSockets.
    pub plain_cf: bool,
    pub fake_tls_domain: Option<String>,
}

/// Own CF and Worker domains together.
pub(super) const MAX_DOMAINS: usize = 128;

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 1443,
            listen: Ipv4Addr::LOCALHOST,
            trusted_proxy: None,
            dc_ips: BTreeMap::new(),
            force_test_dc: false,
            tcp_fallback: true,
            pool_size: 0,
            buffer_size: 256 * 1024,
            cf_domains: Vec::new(),
            worker_domains: Vec::new(),
            refresh_domains: false,
            http2_media: true,
            plain_cf: false,
            fake_tls_domain: None,
        }
    }
}

pub(super) fn local(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

pub(super) fn domain(name: &str) -> bool {
    name.len() <= 245
        && name.contains('.')
        && bydlo_core::valid_domain(name)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|t| t.len() > 1 && t.bytes().all(|b| b.is_ascii_alphabetic()))
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if (1..1024).contains(&self.port) {
            return Err(Error::Port);
        }
        if !local(self.listen)
            || self.trusted_proxy.is_some_and(|ip| !local(ip))
            || self.pool_size > 16
            || !(4096..=1024 * 1024).contains(&self.buffer_size)
            || self.cf_domains.len() + self.worker_domains.len() > MAX_DOMAINS
            || self.dc_ips.iter().any(|(&id, ip)| {
                !matches!(id, 1..=5 | 203)
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
            })
            || self
                .cf_domains
                .iter()
                .chain(&self.worker_domains)
                .chain(&self.fake_tls_domain)
                .any(|s| !domain(s))
        {
            return Err(Error::Config);
        }
        Ok(())
    }
}

pub(super) fn check_peer(config: &Config, peer: Ipv4Addr) -> Result<()> {
    if !local(peer) || config.trusted_proxy.is_some_and(|ip| ip != peer) {
        return Err(Error::Peer);
    }
    Ok(())
}

pub(super) async fn proxy_header(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<()> {
    let mut line = Vec::new();
    while line.len() < 108 {
        let buf = reader.fill_buf().await?;
        let byte = *buf.first().ok_or(Error::Peer)?;
        reader.consume(1);
        line.push(byte);
        if byte == b'\n' {
            break;
        }
    }
    let text = std::str::from_utf8(&line)
        .map_err(|_| Error::Peer)?
        .strip_suffix("\r\n")
        .ok_or(Error::Peer)?;
    let parts: Vec<_> = text.split(' ').collect();
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(()),
        ["PROXY", family, from, to, src, dst]
            if [from, to].iter().all(|ip| match *family {
                "TCP4" => ip.parse::<Ipv4Addr>().is_ok(),
                "TCP6" => ip.parse::<std::net::Ipv6Addr>().is_ok(),
                _ => false,
            }) && src.parse::<u16>().is_ok()
                && dst.parse::<u16>().is_ok() =>
        {
            Ok(())
        }
        _ => Err(Error::Peer),
    }
}

// Flowseal v1.12.0 publishes its domain list in a rotated alphabet.
pub(super) fn parse_list(text: &str) -> Result<Vec<String>> {
    let mut list = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.starts_with('#') && domain(s))
    {
        let name = line.to_ascii_lowercase();
        let decoded = if let Some(base) = name.strip_suffix(".com") {
            let n = (base.bytes().filter(u8::is_ascii_alphabetic).count() % 26) as u8;
            let prefix: String = base
                .bytes()
                .map(|b| {
                    if b.is_ascii_lowercase() {
                        (b'a' + (b - b'a' + 26 - n) % 26) as char
                    } else {
                        b as char
                    }
                })
                .collect();
            format!("{prefix}.co.uk")
        } else {
            name
        };
        if domain(&decoded) && !list.contains(&decoded) {
            list.push(decoded)
        }
        if list.len() == 64 {
            break;
        }
    }
    if list.len() < 3 {
        return Err(Error::Domains);
    }
    Ok(list)
}

/// Flowseal's published CF domain list (ADR-0009).
pub const DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";
const DOMAINS_LIMIT: usize = 64 * 1024;

/// Fetches the domain list. Built by [`domain_source`] so the request goes through the
/// application's network client and its request journal (ADR-0005).
pub type DomainSource =
    Arc<dyn Fn() -> std::result::Result<Secret<Vec<u8>>, RequestError> + Send + Sync>;

/// Wrap the shared network client. The opt-in is [`Config::refresh_domains`]; `Settings`
/// only gates scheduled subscriptions and does not affect this trigger.
pub fn domain_source<T: Transport + Send + 'static>(client: Arc<Mutex<Client<T>>>) -> DomainSource {
    Arc::new(move || {
        client.lock().map_err(|_| RequestError::Failed)?.request(
            Trigger::ScheduledProxyDomains,
            &Settings::default(),
            DOMAINS_URL,
            DOMAINS_LIMIT,
        )
    })
}

pub(super) async fn refresh(source: DomainSource) -> Result<Vec<String>> {
    let bytes = tokio::task::spawn_blocking(move || source())
        .await
        .map_err(|_| Error::Domains)?
        .map_err(|_| Error::Domains)?;
    let bytes = bytes.expose();
    if bytes.len() > DOMAINS_LIMIT {
        return Err(Error::Domains);
    }
    parse_list(std::str::from_utf8(bytes).map_err(|_| Error::Domains)?)
}
