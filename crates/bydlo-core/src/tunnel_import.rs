//! File import only. No path resolution, process starts or platform operations.
use crate::{import::host, profile::Secret};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    borrow::Cow,
    collections::{BTreeMap, btree_map::Entry},
    net::IpAddr,
    num::NonZeroU16,
};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid or unsupported tunnel configuration at line {0}")]
pub struct Invalid(pub usize);

#[allow(missing_debug_implementations)]
pub struct WireGuard {
    pub private_key: Secret<[u8; 32]>,
    pub addresses: Vec<String>,
    pub dns: Vec<IpAddr>,
    /// Interface MTU. Without it every platform uses its own default.
    pub mtu: Option<u16>,
    /// AmneziaWG parameters, checked and in canonical form: they go to the engine as they are.
    pub awg: BTreeMap<String, String>,
    pub peers: Vec<Peer>,
}
#[allow(missing_debug_implementations)]
pub struct Peer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<Secret<[u8; 32]>>,
    pub endpoint: (String, NonZeroU16),
    pub allowed_ips: Vec<String>,
    pub keepalive: Option<u16>,
}
type Fields<'a> = BTreeMap<&'a str, Cow<'a, str>>;
fn key(s: &str) -> Option<[u8; 32]> {
    STANDARD.decode(s).ok()?.try_into().ok()
}
fn networks(s: &str) -> Option<Vec<String>> {
    s.split(',')
        .map(|net| {
            let net = net.trim();
            let (ip, bits) = net.split_once('/').unwrap_or((net, ""));
            let max = if ip.parse::<IpAddr>().ok()?.is_ipv4() {
                32
            } else {
                128
            };
            // Like `wg`: an address without a prefix is that one address.
            if ip == net {
                return Some(format!("{ip}/{max}"));
            }
            (bits.parse::<u8>().ok()? <= max).then(|| net.to_owned())
        })
        .collect()
}
/// The usual spelling of a field name: `wg` ignores its case.
fn field(name: &str) -> &str {
    const NAMES: &[&str] = &[
        "PrivateKey",
        "Address",
        "DNS",
        "MTU",
        "ListenPort",
        "FwMark",
        "SaveConfig",
        "PublicKey",
        "PresharedKey",
        "Endpoint",
        "AllowedIPs",
        "PersistentKeepalive",
        "Jc",
        "Jmin",
        "Jmax",
        "S1",
        "S2",
        "S3",
        "S4",
        "H1",
        "H2",
        "H3",
        "H4",
        "I1",
        "I2",
        "I3",
        "I4",
        "I5",
    ];
    NAMES
        .iter()
        .find(|known| known.eq_ignore_ascii_case(name))
        .copied()
        .unwrap_or(name)
}

/// `n` or a range `a-b`, as AmneziaWG 2.0 allows for the message headers.
fn header(s: &str) -> Option<String> {
    let number = |s: &str| s.trim().parse::<u32>().ok();
    Some(match s.split_once('-') {
        None => number(s)?.to_string(),
        Some((from, to)) => {
            let (from, to) = (number(from)?, number(to)?);
            if from > to {
                return None;
            }
            format!("{from}-{to}")
        }
    })
}

/// The signature packet of one `I` parameter: the documented tags and nothing between them.
/// The text becomes a line of the engine's protocol, so it is rebuilt instead of copied.
fn signature(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut size = 0usize;
    let mut rest = s.trim();
    while !rest.is_empty() {
        let (tag, tail) = rest.strip_prefix('<')?.split_once('>')?;
        let mut words = tag.split_whitespace();
        let (name, value) = (words.next()?, words.next());
        if words.next().is_some() {
            return None;
        }
        let (length, value) = match (name, value) {
            ("t", None) => (4, None),
            ("b", Some(hex)) => {
                let hex = hex.strip_prefix("0x")?;
                if hex.is_empty()
                    || hex.len() % 2 != 0
                    || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                (hex.len() / 2, Some(format!("0x{hex}")))
            }
            ("r" | "rc" | "rd", Some(n)) => {
                let n: u16 = n.parse().ok()?;
                (n.into(), Some(n.to_string()))
            }
            _ => return None,
        };
        size += length;
        if size > crate::limits::SIGNATURE_BYTES {
            return None;
        }
        match value {
            Some(value) => out.push_str(&format!("<{name} {value}>")),
            None => out.push_str(&format!("<{name}>")),
        }
        rest = tail.trim_start();
    }
    Some(out)
}

/// The value ranges are those of the engine's own parser.
fn awg_parameter(key: &str, value: &str) -> Option<String> {
    match key {
        "Jc" | "Jmin" | "Jmax" => Some(value.parse::<u32>().ok()?.to_string()),
        "S1" | "S2" | "S3" | "S4" => Some(value.parse::<u16>().ok()?.to_string()),
        "H1" | "H2" | "H3" | "H4" => header(value),
        "I1" | "I2" | "I3" | "I4" | "I5" => signature(value),
        _ => None,
    }
}

/// Add one line. `wg` and `wg-quick` join repeated lists; any other repeated field is an error.
fn insert<'a>(fields: &mut Fields<'a>, name: &'a str, value: &'a str) -> bool {
    match fields.entry(name) {
        Entry::Vacant(field) => {
            field.insert(value.into());
            true
        }
        Entry::Occupied(mut field) if matches!(name, "Address" | "DNS" | "AllowedIPs") => {
            let list = field.get_mut().to_mut();
            list.push(',');
            list.push_str(value);
            true
        }
        Entry::Occupied(_) => false,
    }
}

fn peer(mut fields: Fields<'_>) -> Option<Peer> {
    let endpoint = fields.remove("Endpoint")?;
    let (server, port) = endpoint.rsplit_once(':')?;
    let endpoint = (host(server).ok()?, port.parse().ok()?);
    let public_key = key(&fields.remove("PublicKey")?)?;
    let preshared_key = match fields.remove("PresharedKey") {
        Some(v) => Some(Secret::new(key(&v)?)),
        None => None,
    };
    let keepalive = match fields.remove("PersistentKeepalive") {
        Some(v) if v.eq_ignore_ascii_case("off") => None,
        Some(v) => Some(v.parse().ok()?),
        None => None,
    };
    let allowed_ips = networks(&fields.remove("AllowedIPs")?)?;
    fields.is_empty().then_some(Peer {
        public_key,
        preshared_key,
        endpoint,
        allowed_ips,
        keepalive,
    })
}

pub fn wireguard(input: &str) -> Result<WireGuard, Invalid> {
    if input.len() > crate::limits::WIREGUARD_BYTES {
        return Err(Invalid(1));
    }
    let mut interface = Fields::new();
    let mut peers = vec![];
    let mut current = None;
    let mut started = false;
    for (i, line) in input.lines().enumerate() {
        let err = Invalid(i + 1);
        let line = line.split_once('#').map_or(line, |(s, _)| s).trim();
        match line {
            "" => continue,
            _ if !started && line.eq_ignore_ascii_case("[Interface]") => {
                started = true;
                continue;
            }
            _ if started && line.eq_ignore_ascii_case("[Peer]") => {
                if let Some(fields) = current.replace(Fields::new()) {
                    peers.push(peer(fields).ok_or(err)?)
                }
                continue;
            }
            _ if !started => return Err(err),
            _ => {}
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(err);
        };
        let k = field(k.trim());
        // The AmneziaVPN app writes unused signature packets as empty values.
        let optional = current.is_none() && matches!(k, "I1" | "I2" | "I3" | "I4" | "I5");
        if (v.trim().is_empty() && !optional)
            || !insert(current.as_mut().unwrap_or(&mut interface), k, v.trim())
        {
            return Err(err);
        }
    }
    let end = input.lines().count().max(1);
    peers.push(current.and_then(peer).ok_or(Invalid(end))?);
    let private_key = Secret::new(
        interface
            .remove("PrivateKey")
            .and_then(|v| key(&v))
            .ok_or(Invalid(1))?,
    );
    let addresses = interface
        .remove("Address")
        .and_then(|v| networks(&v))
        .ok_or(Invalid(1))?;
    let mut dns = vec![];
    if let Some(list) = interface.remove("DNS") {
        for item in list.split(',').map(str::trim) {
            match item.parse() {
                Ok(ip) => dns.push(ip),
                // A search domain, as in `wg-quick`. A short address such as `10.8.0` is an
                // error: `host` completes it to an IP.
                Err(_) if host(item).is_ok_and(|name| name.parse::<IpAddr>().is_err()) => (),
                Err(_) => return Err(Invalid(1)),
            }
        }
    }
    // `wg-quick save` writes these. BYDLO chooses the port and the routes itself and never
    // changes the file.
    for name in ["ListenPort", "FwMark", "SaveConfig"] {
        interface.remove(name);
    }
    let mtu = match interface.remove("MTU") {
        Some(v) => Some(v.parse::<u16>().map_err(|_| Invalid(1))?),
        None => None,
    };
    // Systems refuse IPv6 on an interface below its minimum MTU.
    let ipv6 = addresses
        .iter()
        .chain(peers.iter().flat_map(|p| &p.allowed_ips))
        .any(|net| net.contains(':'));
    let lowest = if ipv6 { 1280 } else { 576 };
    if mtu.is_some_and(|n| !(lowest..=9000).contains(&n)) {
        return Err(Invalid(1));
    }
    let number = |key: &str| interface.get(key).and_then(|v| v.parse::<u32>().ok());
    if matches!((number("Jmin"), number("Jmax")), (Some(a), Some(b)) if a > b) {
        return Err(Invalid(1));
    }
    let mut awg = BTreeMap::new();
    for (k, v) in interface {
        let value = awg_parameter(k, &v).ok_or(Invalid(1))?;
        if !value.is_empty() {
            awg.insert(k.to_owned(), value);
        }
    }
    Ok(WireGuard {
        private_key,
        addresses,
        dns,
        mtu,
        awg,
        peers,
    })
}

/// Explicit WireGuard URI dialect. Reuse the same key and network validation as .conf.
pub fn wireguard_link(input: &str) -> Result<WireGuard, Invalid> {
    let url = url::Url::parse(input).map_err(|_| Invalid(0))?;
    if url.scheme() != "wireguard" || url.password().is_some() || !matches!(url.path(), "" | "/") {
        return Err(Invalid(0));
    }
    let private = crate::import::decode(url.username()).map_err(|_| Invalid(0))?;
    let server = url.host_str().ok_or(Invalid(0))?;
    let port = url.port().ok_or(Invalid(0))?;
    let mut interface = format!("[Interface]\nPrivateKey={private}\n");
    let mut peer = format!("[Peer]\nEndpoint={server}:{port}\n");
    let mut allowed = false;
    for param in url.query().unwrap_or_default().split('&') {
        let (name, value) = param.split_once('=').ok_or(Invalid(0))?;
        let value = crate::import::decode(value).map_err(|_| Invalid(0))?;
        let (section, field) = match name {
            "address" => (&mut interface, "Address"),
            "dns" => (&mut interface, "DNS"),
            "publickey" | "publicKey" => (&mut peer, "PublicKey"),
            "presharedkey" | "preSharedKey" => (&mut peer, "PresharedKey"),
            "allowedips" | "allowedIPs" => {
                allowed = true;
                (&mut peer, "AllowedIPs")
            }
            "keepalive" => (&mut peer, "PersistentKeepalive"),
            "mtu" => (&mut interface, "MTU"),
            // The engine cannot set these bytes. Zeros are what it sends anyway.
            "reserved" if value.split(',').all(|n| matches!(n.trim(), "" | "0")) => continue,
            _ => return Err(Invalid(0)),
        };
        section.push_str(&format!("{field}={value}\n"));
    }
    if !allowed {
        peer.push_str("AllowedIPs=0.0.0.0/0,::/0\n")
    }
    wireguard(&(interface + &peer))
}
