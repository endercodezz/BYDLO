use bydlo_core::{generate::Prefix, profile::Secret};
use bydlo_ipc::Refusal;
use std::{
    io::{self, BufRead, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Debug)]
pub struct Plan {
    pub addresses: Vec<Prefix>,
    pub routes: Vec<Prefix>,
    pub dns: Vec<IpAddr>,
    pub peer: Option<IpAddr>,
    pub device: Option<String>,
    pub mtu: Option<u16>,
}
/// Only canonical, self-contained profiles may reach a privileged child.
pub fn validate(text: &str) -> Result<Secret<String>, Refusal> {
    let profile = bydlo_core::openvpn::parse(text).map_err(|_| Refusal::InvalidConfig)?;
    if profile.needs_credentials() {
        return Err(Refusal::InvalidConfig);
    }
    Ok(profile.render())
}

const BAD: io::ErrorKind = io::ErrorKind::InvalidData;

/// Parse a management-client transcript from the authenticated child. Ignore
/// unrelated environment variables (including credentials); never log input.
pub fn management(input: &mut impl BufRead, full: bool) -> io::Result<Plan> {
    let mut mtu = None;
    let mut device = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut routes = std::collections::BTreeMap::new();
    let mut masks = std::collections::BTreeMap::new();
    let mut v6_routes = Vec::new();
    let mut up = false;
    let mut done = false;
    let mut line = Vec::new();
    for _ in 0..1024 {
        line.clear();
        input.by_ref().take(8192).read_until(b'\n', &mut line)?;
        let bytes = line.strip_suffix(b"\n").ok_or(BAD)?;
        let line = std::str::from_utf8(bytes)
            .map_err(|_| BAD)?
            .trim_end_matches('\r');
        if [">PASSWORD:", ">FATAL:", "ERROR:", ">UPDOWN:DOWN"]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if line == ">UPDOWN:UP" {
            if up {
                return Err(BAD.into());
            }
            up = true;
        } else if let Some(value) = line.strip_prefix(">UPDOWN:ENV,") {
            if !up || done {
                return Err(BAD.into());
            }
            if value == "END" {
                done = true;
                continue;
            }
            let (key, value) = value.split_once('=').ok_or(BAD)?;
            if key == "tun_mtu" {
                mtu = Some(value.parse().map_err(|_| BAD)?);
            } else if key == "dev" {
                if device.replace(value.to_owned()).is_some() {
                    return Err(BAD.into());
                }
            } else if key == "ifconfig_local" {
                addresses.push(Prefix::host(IpAddr::V4(value.parse().map_err(|_| BAD)?)));
            } else if key == "ifconfig_ipv6_local" {
                addresses.push(Prefix::host(IpAddr::V6(value.parse().map_err(|_| BAD)?)));
            } else if key.starts_with("foreign_option_") {
                let fields: Vec<_> = value.split_ascii_whitespace().collect();
                if let ["dhcp-option", "DNS" | "DNS6", ip] = fields.as_slice() {
                    let ip = ip.parse::<IpAddr>().map_err(|_| BAD)?;
                    if !dns.contains(&ip) {
                        dns.push(ip);
                    }
                }
            } else if let Some(i) = key.strip_prefix("route_network_") {
                routes.insert(i.to_owned(), value.parse::<Ipv4Addr>().map_err(|_| BAD)?);
            } else if let Some(i) = key.strip_prefix("route_netmask_") {
                masks.insert(i.to_owned(), value.parse::<Ipv4Addr>().map_err(|_| BAD)?);
            } else if key.starts_with("route_ipv6_network_") {
                let (ip, bits) = value.split_once('/').ok_or(BAD)?;
                let bits = bits.parse::<u8>().map_err(|_| BAD)?;
                if bits > 128 {
                    return Err(BAD.into());
                }
                v6_routes.push(Prefix {
                    ip: IpAddr::V6(ip.parse().map_err(|_| BAD)?),
                    bits,
                });
            }
        } else if let Some(state) = line.strip_prefix(">STATE:") {
            let mut fields = state.split(',');
            fields.next().ok_or(BAD)?.parse::<u64>().map_err(|_| BAD)?;
            match (fields.next(), fields.next()) {
                (Some("EXITING" | "RECONNECTING"), _) => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                (Some("CONNECTED"), Some("SUCCESS")) if done => {
                    let mut destinations = v6_routes;
                    for (index, ip) in routes {
                        let mask = u32::from(*masks.get(&index).ok_or(BAD)?);
                        let bits = mask.leading_ones();
                        if mask.count_ones() != bits {
                            return Err(BAD.into());
                        }
                        destinations.push(Prefix {
                            ip: ip.into(),
                            bits: bits as u8,
                        });
                    }
                    if full {
                        // Route both families to the disposable link even if the
                        // peer only assigned one. No fallback to the ISP's default.
                        for ip in [
                            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                        ] {
                            let default = Prefix { ip, bits: 0 };
                            if !destinations.contains(&default) {
                                destinations.push(default);
                            }
                        }
                    }
                    if destinations.len() > 256 || dns.len() > 16 || addresses.len() > 2 {
                        return Err(BAD.into());
                    }
                    let peer = fields.nth(1).and_then(|v| v.parse().ok());
                    return Ok(Plan {
                        addresses,
                        routes: destinations,
                        dns,
                        peer,
                        device,
                        mtu,
                    });
                }
                _ => {}
            }
        }
    }
    Err(BAD.into())
}

pub fn monitor(mut input: impl BufRead) {
    // Never reuse a previous lease after reconnect or renegotiated addresses.
    let mut line = Vec::new();
    loop {
        line.clear();
        if input
            .by_ref()
            .take(8192)
            .read_until(b'\n', &mut line)
            .is_err()
            || !line.ends_with(b"\n")
            || line.starts_with(b">UPDOWN:")
            || line.starts_with(b">STATE:")
            || line.starts_with(b">FATAL:")
        {
            return;
        }
    }
}
