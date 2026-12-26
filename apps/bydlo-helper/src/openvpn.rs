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
    Ok(profile.render_unix())
}

/// What the helper has to know about a validated profile.
#[derive(Debug, Clone, Copy)]
pub struct Kind {
    /// The whole device uses the tunnel.
    pub full: bool,
    /// OpenVPN goes on with the next server when one fails.
    pub several: bool,
}
impl Kind {
    /// `config` is the text from [`validate`]: every inline block follows the options.
    pub fn of(config: &Secret<String>) -> Self {
        let options = || {
            config
                .expose()
                .lines()
                .take_while(|line| !line.starts_with('<'))
        };
        Self {
            full: !options().any(|line| line == "route-nopull"),
            several: options().filter(|line| line.starts_with("remote ")).count() > 1,
        }
    }
}

const BAD: io::ErrorKind = io::ErrorKind::InvalidData;

/// Parse a management-client transcript from the authenticated child. Ignore
/// unrelated environment variables (including credentials); never log input.
pub fn management(input: &mut impl BufRead, kind: Kind) -> io::Result<Plan> {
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
                // One server failed before the tunnel was set up. A refused login is final.
                (Some("RECONNECTING"), reason)
                    if kind.several && !up && reason != Some("auth-failure") => {}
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
                    if kind.full {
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

/// Follow the state and start. Without `hold off` OpenVPN would wait again before every
/// further server.
pub const RELEASE: &[u8] = b"state on\nhold off\nhold release\n";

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_server_leaves_the_turn_to_the_next_one() {
        const UP: &str = ">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_local=10.8.0.2\n>UPDOWN:ENV,END\n";
        const CONNECTED: &str = ">STATE:9,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1\n";
        let connects = |text: String, several| {
            let kind = Kind {
                full: true,
                several,
            };
            management(&mut text.as_bytes(), kind).is_ok()
        };
        for reason in ["server_poll", "tls-error", "connection-failed"] {
            let text =
                format!(">STATE:1,WAIT,,,\n>STATE:2,RECONNECTING,{reason},,\n{UP}{CONNECTED}");
            assert!(connects(text.clone(), true), "{reason}");
            assert!(!connects(text, false), "{reason}");
        }
        for text in [
            format!(">STATE:2,RECONNECTING,auth-failure,,\n{UP}{CONNECTED}"),
            format!(">STATE:2,EXITING,tls-error,,\n{UP}{CONNECTED}"),
            // The settings of a tunnel that is gone again must not be used.
            format!("{UP}>STATE:2,RECONNECTING,ping-restart,,\n{CONNECTED}"),
        ] {
            assert!(!connects(text.clone(), true), "{text}");
        }
    }

    #[test]
    fn servers_and_routes_are_read_from_the_options_only() {
        let profile = |options: &str| {
            let text = format!(
                "client\ndev tun\nremote vpn.example.org 1194\n{options}\
                 <ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n\
                 <cert>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</cert>\n\
                 <key>\n-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n</key>\n"
            );
            let kind = Kind::of(&validate(&text).unwrap());
            (kind.full, kind.several)
        };
        assert_eq!(profile(""), (true, false));
        assert_eq!(profile("remote-random\n"), (true, false));
        assert_eq!(profile("remote 192.0.2.1 443 tcp\n"), (true, true));
        assert_eq!(profile("route-nopull\n"), (false, false));
    }
}
