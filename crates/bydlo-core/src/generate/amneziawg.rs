//! AmneziaWG device plans for the upstream `amneziawg-go` daemon (ADR-0011).
//!
//! The app sends the canonical `.conf` from [`amneziawg_conf`] to the helper. The helper parses it
//! again with the same importer and derives the UAPI text and the interface plan with
//! [`amneziawg`], so the untrusted client never supplies UAPI lines directly.
use super::{Error, Result};
use crate::{profile::Secret, tunnel_import::WireGuard};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// An address or route prefix with host bits kept as written for addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    pub ip: IpAddr,
    pub bits: u8,
}
impl Prefix {
    fn parse(text: &str) -> Result<Self> {
        let (ip, bits) = text.trim().split_once('/').ok_or(Error::Option)?;
        let ip: IpAddr = ip.parse().map_err(|_| Error::Option)?;
        let bits: u8 = bits.parse().map_err(|_| Error::Option)?;
        if bits > max_bits(ip) {
            return Err(Error::Option);
        }
        Ok(Self { ip, bits })
    }
    /// The same prefix with host bits cleared, as a route destination.
    pub fn network(self) -> Self {
        let ip = match self.ip {
            IpAddr::V4(ip) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
            }
            IpAddr::V6(ip) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.bits))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
            }
        };
        Self {
            ip,
            bits: self.bits,
        }
    }
    /// Host route to one address.
    pub fn host(ip: IpAddr) -> Self {
        Self {
            ip,
            bits: max_bits(ip),
        }
    }
}
impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.bits)
    }
}
fn max_bits(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// Everything the helper applies for one session. Holds the private key: no `Debug`.
#[allow(missing_debug_implementations)]
pub struct Device {
    /// UAPI `set=1` body without the leading `set=1` line and the final blank line.
    pub uapi: Secret<String>,
    /// Interface addresses, as written in `Address`.
    pub addresses: Vec<Prefix>,
    /// Routes through the tunnel. A default route is split into two halves so the
    /// existing default route of the system is never replaced.
    pub routes: Vec<Prefix>,
    /// Peer endpoints. Each needs a host route outside the tunnel when it is routed inside.
    pub endpoints: Vec<SocketAddr>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u16>,
}

fn endpoint(host: &str, port: u16) -> Result<SocketAddr> {
    // UAPI takes literal addresses only. Name resolution belongs to the app, after a user action.
    let ip: IpAddr = host.parse().map_err(|_| Error::Option)?;
    Ok(SocketAddr::new(ip, port))
}
fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// UAPI text and interface plan. Every peer endpoint must already be an IP literal.
pub fn amneziawg(wg: &WireGuard) -> Result<Device> {
    let mut uapi = format!(
        "private_key={}\nreplace_peers=true\n",
        hex(wg.private_key.expose())
    );
    // The importer accepts only known parameters and rebuilds their values; UAPI names are
    // lower case.
    for (key, value) in &wg.awg {
        let _ = writeln!(uapi, "{}={value}", key.to_ascii_lowercase());
    }
    let mut routes = Vec::new();
    let mut endpoints = Vec::new();
    for peer in &wg.peers {
        let address = endpoint(&peer.endpoint.0, peer.endpoint.1.get())?;
        endpoints.push(address);
        let _ = writeln!(uapi, "public_key={}", hex(&peer.public_key));
        if let Some(key) = &peer.preshared_key {
            let _ = writeln!(uapi, "preshared_key={}", hex(key.expose()));
        }
        let _ = writeln!(uapi, "endpoint={address}");
        if let Some(interval) = peer.keepalive {
            let _ = writeln!(uapi, "persistent_keepalive_interval={interval}");
        }
        uapi.push_str("replace_allowed_ips=true\n");
        for net in &peer.allowed_ips {
            let prefix = Prefix::parse(net)?.network();
            let _ = writeln!(uapi, "allowed_ip={prefix}");
            if prefix.bits == 0 {
                let half = if prefix.ip.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0))
                } else {
                    IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0))
                };
                routes.push(Prefix {
                    ip: prefix.ip,
                    bits: 1,
                });
                routes.push(Prefix { ip: half, bits: 1 });
            } else {
                routes.push(prefix);
            }
        }
    }
    routes.sort();
    routes.dedup();
    let addresses = wg
        .addresses
        .iter()
        .map(|a| Prefix::parse(a))
        .collect::<Result<Vec<_>>>()?;
    Ok(Device {
        uapi: Secret::new(uapi),
        addresses,
        routes,
        endpoints,
        dns: wg.dns.clone(),
        mtu: wg.mtu,
    })
}

/// Canonical `.conf` accepted by [`crate::tunnel_import::wireguard`]. Never forwards source text.
pub fn amneziawg_conf(wg: &WireGuard) -> Secret<String> {
    let mut out = format!(
        "[Interface]\nPrivateKey={}\nAddress={}\n",
        STANDARD.encode(wg.private_key.expose()),
        wg.addresses.join(",")
    );
    if !wg.dns.is_empty() {
        let dns: Vec<_> = wg.dns.iter().map(IpAddr::to_string).collect();
        let _ = writeln!(out, "DNS={}", dns.join(","));
    }
    if let Some(mtu) = wg.mtu {
        let _ = writeln!(out, "MTU={mtu}");
    }
    for (key, value) in &wg.awg {
        let _ = writeln!(out, "{key}={value}");
    }
    for peer in &wg.peers {
        let host = &peer.endpoint.0;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let _ = write!(
            out,
            "[Peer]\nPublicKey={}\nEndpoint={host}:{}\nAllowedIPs={}\n",
            STANDARD.encode(peer.public_key),
            peer.endpoint.1,
            peer.allowed_ips.join(",")
        );
        if let Some(key) = &peer.preshared_key {
            let _ = writeln!(out, "PresharedKey={}", STANDARD.encode(key.expose()));
        }
        if let Some(interval) = peer.keepalive {
            let _ = writeln!(out, "PersistentKeepalive={interval}");
        }
    }
    Secret::new(out)
}
