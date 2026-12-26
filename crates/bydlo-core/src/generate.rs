//! Pure engine configuration. No engine execution or system routing here.
mod amneziawg;
mod device;
mod rules;
use crate::{
    engine::Engine,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret},
};
pub use amneziawg::{Device as AmneziaWg, Prefix, amneziawg, amneziawg_conf};
pub(crate) use device::bind_android;
pub use device::{
    DEVICE_DNS, android_openvpn, android_proxy, android_tun, android_vpn, android_xray, device_dns,
    linux_tun, mac_tun, windows_tun, windows_xray, without_ipv6,
};
pub use rules::{Rules, parse_apps, parse_dns, parse_domains, parse_packages};
use serde_json::{Value, json};
use std::num::NonZeroU16;
use thiserror::Error;

#[derive(Debug, Clone, Copy)]
pub enum Mode {
    Proxy(NonZeroU16),
    Tun,
}
#[derive(Debug, Clone, Copy)]
pub enum Routing<'a> {
    All,
    /// Bare domain suffixes supplied by the offline rules bundle.
    ExceptRussian(&'a [&'a str]),
    /// The user's own exclusions and DNS server, with or without the preset.
    Custom(&'a Rules),
}
impl Routing<'static> {
    /// Offline suffixes for .ru, .su and .рф. No GeoIP lookup or network access.
    pub const EXCEPT_RUSSIAN: Self = Self::ExceptRussian(&["ru", "su", "xn--p1ai"]);
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported component schema")]
    Schema,
    #[error("protocol unavailable for this engine")]
    Protocol,
    #[error("credentials do not match profile")]
    Credentials,
    #[error("unsupported transport or protocol option")]
    Option,
    #[error("missing or invalid offline domain list")]
    Rules,
    /// Xray refuses VLESS without TLS, REALITY or VLESS encryption to a public server (#709).
    #[error("Xray refuses VLESS without TLS to a public server")]
    PlainVless,
}
type Result<T> = std::result::Result<T, Error>;

const LOCAL: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];
pub(crate) fn base(engine: Engine, mode: Mode, routing: Routing<'_>) -> Result<Value> {
    let mut doc = match engine {
        Engine::SingBox => {
            let inbound = match mode {
                Mode::Proxy(port) => {
                    json!({"type":"mixed","listen":"127.0.0.1","listen_port":port})
                }
                Mode::Tun => {
                    json!({"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":false})
                }
            };
            json!({"dns":{"servers":[{"type":"local","tag":"local"}]},"log":{"disabled":true},"inbounds":[inbound],"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"default_domain_resolver":"local","final":"proxy","rules":[{"ip_cidr":LOCAL,"action":"route","outbound":"direct"}]}})
        }
        Engine::Xray => {
            let inbound = match mode {
                Mode::Proxy(port) => {
                    json!({"protocol":"mixed","listen":"127.0.0.1","port":port,"settings":{"udp":true}})
                }
                Mode::Tun => json!({"protocol":"tun","settings":{"mtu":1500}}),
            };
            json!({"log":{"loglevel":"none"},"inbounds":[inbound],"outbounds":[{"protocol":"freedom","tag":"direct"}],
            "routing":{"rules":[{"type":"field","ip":LOCAL,"outboundTag":"direct"}]}})
        }
    };
    let preset;
    let rules = match routing {
        Routing::All => return Ok(doc),
        Routing::ExceptRussian([]) => return Err(Error::Rules),
        Routing::ExceptRussian(domains) => {
            preset = Rules {
                domains: domains.iter().map(|d| d.to_ascii_lowercase()).collect(),
                ..Rules::default()
            };
            &preset
        }
        Routing::Custom(rules) => rules,
    };
    if !rules.valid() {
        return Err(Error::Rules);
    }
    apply(&mut doc, engine, matches!(mode, Mode::Tun), rules)?;
    Ok(doc)
}

/// The only additions to the base document. The helper rebuilds them from checked values.
fn apply(doc: &mut Value, engine: Engine, tun: bool, rules: &Rules) -> Result<()> {
    if let Some(dns) = rules.dns.filter(|_| tun) {
        let dns = dns.to_string();
        doc["dns"] = match engine {
            Engine::SingBox => json!({"servers":[{"type":"udp","tag":"local","server":dns}]}),
            Engine::Xray => json!({"servers":[dns],"tag":"bootstrap"}),
        };
    }
    let mut added = Vec::new();
    if !rules.apps.is_empty() {
        // The local proxy does not know which program connects to it.
        if engine != Engine::SingBox || !tun {
            return Err(Error::Option);
        }
        added.push(json!({"process_name":rules.apps,"action":"route","outbound":"direct"}));
    }
    if !rules.domains.is_empty() {
        // TUN supplies destination IPs. Use visible names only for routing, keeping
        // the original destination and the proxy fallback for unknown names.
        if tun {
            let protocols = ["http", "tls", "quic"];
            match engine {
                Engine::SingBox => added.push(json!({"action":"sniff","sniffer":protocols})),
                Engine::Xray => {
                    doc["inbounds"][0]["sniffing"] =
                        json!({"enabled":true,"destOverride":protocols,"routeOnly":true})
                }
            }
        }
        added.push(match engine {
            Engine::SingBox => {
                json!({"domain_suffix":rules.domains,"action":"route","outbound":"direct"})
            }
            Engine::Xray => {
                let names = rules
                    .domains
                    .iter()
                    .map(|d| format!("domain:{d}"))
                    .collect::<Vec<_>>();
                json!({"type":"field","domain":names,"outboundTag":"direct"})
            }
        });
    }
    let section = match engine {
        Engine::SingBox => "route",
        Engine::Xray => "routing",
    };
    doc[section]["rules"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .extend(added);
    Ok(())
}

pub fn generate(
    engine: Engine,
    input: &ImportedProfile,
    mode: Mode,
    routing: Routing<'_>,
) -> Result<Secret<String>> {
    if let (Protocol::Custom { engine: own }, Credentials::Custom(text)) =
        (&input.profile.protocol, &input.credentials)
    {
        // The document has its own routing, so the user's rules do not apply (ADR-0017).
        return match mode {
            Mode::Proxy(port) if *own == engine => {
                crate::custom::config(engine, text.expose(), port).map_err(|_| Error::Option)
            }
            _ => Err(Error::Protocol),
        };
    }
    let mut doc = base(engine, mode, routing)?;
    let (kind, mut auth) = credentials(engine, input)?;
    let stream = stream_settings(engine, input, kind, &mut auth)?;
    let outbound = match engine {
        Engine::SingBox => sing_box_outbound(&input.profile, kind, auth, stream),
        Engine::Xray => xray_outbound(&input.profile, kind, auth, stream),
    };
    doc["outbounds"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .insert(0, outbound);
    Ok(Secret::new(doc.to_string()))
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Socks,
    Http,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
}

fn credentials(engine: Engine, input: &ImportedProfile) -> Result<(Kind, Value)> {
    let p = &input.profile;
    let sing = engine == Engine::SingBox;
    Ok(match (&p.protocol, &input.credentials) {
        // OpenVPN is a separate engine and never becomes a proxy outbound.
        (Protocol::OpenVpn | Protocol::AmneziaWg | Protocol::Custom { .. }, _) => {
            return Err(Error::Protocol);
        }
        (Protocol::Socks | Protocol::Http, credentials) => {
            let kind = if matches!(p.protocol, Protocol::Socks) {
                Kind::Socks
            } else {
                Kind::Http
            };
            let auth = match credentials {
                Credentials::Anonymous => json!({}),
                Credentials::Login { username, password } if sing => {
                    json!({"username":username.expose(),"password":password.expose()})
                }
                Credentials::Login { username, password } => {
                    json!({"users":[{"user":username.expose(),"pass":password.expose()}]})
                }
                _ => return Err(Error::Credentials),
            };
            (kind, auth)
        }
        (Protocol::Vless, Credentials::Uuid(id)) => (
            Kind::Vless,
            if sing {
                json!({"uuid":id.expose().to_string()})
            } else {
                json!({"id":id.expose().to_string(),"encryption":"none"})
            },
        ),
        (Protocol::Vmess { alter_id, cipher }, Credentials::Uuid(id)) => (
            Kind::Vmess,
            if sing {
                json!({"uuid":id.expose().to_string(),"alter_id":alter_id,"security":cipher.as_deref().unwrap_or("auto")})
            } else {
                json!({"id":id.expose().to_string(),"alterId":alter_id,"security":cipher.as_deref().unwrap_or("auto")})
            },
        ),
        (Protocol::Trojan, Credentials::Password(password)) => {
            (Kind::Trojan, json!({"password":password.expose()}))
        }
        (Protocol::Shadowsocks { method }, Credentials::Password(password)) => (
            Kind::Shadowsocks,
            json!({"method":method,"password":password.expose()}),
        ),
        (Protocol::Hysteria2, Credentials::Password(password)) => {
            (Kind::Hysteria2, json!({"password":password.expose()}))
        }
        (Protocol::Tuic, Credentials::Tuic { uuid, password }) => (
            Kind::Tuic,
            json!({"uuid":uuid.expose().to_string(),"password":password.expose()}),
        ),
        _ => return Err(Error::Credentials),
    })
}

/// Use the same checks as generation without serializing an entire configuration.
pub(crate) fn supports_link(input: &ImportedProfile) -> bool {
    [Engine::SingBox, Engine::Xray].into_iter().any(|engine| {
        let Ok((kind, mut auth)) = credentials(engine, input) else {
            return false;
        };
        stream_settings(engine, input, kind, &mut auth).is_ok()
    })
}

/// The only Hysteria 2 obfuscation of sing-box.
const SALAMANDER: &str = "salamander";

/// TUIC options have the same names and values in links and in sing-box.
fn valid_tuic(key: &str, value: &str) -> bool {
    match key {
        "congestion_control" => matches!(value, "cubic" | "new_reno" | "bbr"),
        "udp_relay_mode" => matches!(value, "native" | "quic"),
        _ => false,
    }
}

/// Both engines know only Vision. In sing-box it never blocks UDP 443, so the separate Xray
/// value for that has no other name there.
fn flow(value: &str, sing: bool) -> Result<&str> {
    const VISION: &str = "xtls-rprx-vision";
    match value {
        VISION => Ok(VISION),
        "xtls-rprx-vision-udp443" => Ok(if sing { VISION } else { value }),
        _ => Err(Error::Option),
    }
}

/// The domain name in a `Host` header, without a port. An IP address is no name for TLS.
fn domain(header: &str) -> Option<&str> {
    let name = match header.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        _ => header,
    };
    let host = crate::import::host(name).ok()?;
    host.parse::<std::net::IpAddr>().is_err().then_some(name)
}

struct Stream<'a> {
    security: &'a str,
    tls: Value,
    websocket: Option<Value>,
}

fn stream_settings<'a>(
    engine: Engine,
    input: &'a ImportedProfile,
    kind: Kind,
    auth: &mut Value,
) -> Result<Stream<'a>> {
    let p = &input.profile;
    let sing = engine == Engine::SingBox;
    let quic = matches!(kind, Kind::Hysteria2 | Kind::Tuic);
    if quic && !sing {
        return Err(Error::Protocol);
    }
    let ws = match p.transport.as_deref() {
        None | Some("tcp" | "raw") => false,
        Some("ws") if matches!(kind, Kind::Vless | Kind::Vmess | Kind::Trojan) => true,
        _ => return Err(Error::Option),
    };
    let required = quic || kind == Kind::Trojan;
    let security = p
        .security
        .as_deref()
        .unwrap_or(if required { "tls" } else { "none" });
    let reality = security == "reality" && kind == Kind::Vless;
    match security {
        "none" if !required => (),
        "tls" if kind != Kind::Shadowsocks => (),
        _ if reality => (),
        _ => return Err(Error::Option),
    }
    if !sing && kind == Kind::Vless && security == "none" && xray_requires_security(&p.host) {
        return Err(Error::PlainVless);
    }
    let mut websocket = json!({});
    let mut options = TlsOptions {
        server_name: p.server_name.as_deref(),
        ..TlsOptions::default()
    };
    let mut ws_host = None;
    let (mut obfs, mut obfs_password) = (None, None);
    for (key, value) in input.options.expose() {
        match key.as_str() {
            "allowInsecure" | "insecure" | "allow_insecure" | "disable_sni"
                if matches!(value.as_str(), "" | "0" | "false") => {}
            "headerType" if value == "none" => (),
            // Panels write every field of their form. An empty one says nothing.
            "alpn" | "encryption" | "flow" | "fp" | "headerType" | "host" | "mode" | "path"
            | "serviceName" | "sid" | "spx"
                if value.is_empty() => {}
            // REALITY crawler path is optional and has no sing-box equivalent.
            "spx" if reality && value.starts_with('/') && !value.chars().any(char::is_control) => {}
            "pbk" if !reality && value.is_empty() => (),
            "encryption" if kind == Kind::Vless && value == "none" => (),
            "flow" if kind == Kind::Vless => auth["flow"] = json!(flow(value, sing)?),
            "path" | "host" if ws && value.chars().any(char::is_control) => {
                return Err(Error::Option);
            }
            "path" if ws => websocket["path"] = json!(value),
            "host" if ws => ws_host = Some(value.as_str()),
            "serviceName" | "path" | "host" | "type"
                if kind == Kind::Vmess && (value.is_empty() || value == "none") => {}
            // WebSocket runs over HTTP/1.1. Without a list both engines offer exactly that; with
            // `h2` in it the server may choose HTTP/2, and the handshake fails.
            "alpn" if ws && security != "none" => (),
            "fp" if security != "none" => options.fingerprint = Some(value),
            "pbk" if reality && !value.is_empty() => options.public_key = Some(value),
            "sid" if reality => options.short_id = value,
            "alpn" if security != "none" => options.alpn = Some(value),
            "obfs" if kind == Kind::Hysteria2 => obfs = Some(value).filter(|v| !v.is_empty()),
            "obfs-password" if kind == Kind::Hysteria2 => {
                obfs_password = Some(value).filter(|v| !v.is_empty())
            }
            key if kind == Kind::Tuic && valid_tuic(key, value) => auth[key] = json!(value),
            _ => return Err(Error::Option),
        }
    }
    match (obfs, obfs_password) {
        (None, None) => (),
        (Some(kind), Some(password)) if kind == SALAMANDER => {
            auth["obfs"] = json!({"type":SALAMANDER,"password":password})
        }
        _ => return Err(Error::Option),
    }
    if ws && security == "tls" {
        // A server behind a CDN often has only one of the two names. Like other clients, take
        // the missing one from the other: the address may be an IP or a foreign domain.
        options.server_name = options.server_name.or(ws_host.and_then(domain));
        ws_host = ws_host.or(options.server_name);
    }
    if let Some(host) = ws_host {
        if sing {
            websocket["headers"] = json!({"Host":host})
        } else {
            websocket["host"] = json!(host)
        }
    }
    let tls = if security == "none" {
        Value::Null
    } else {
        tls_settings(engine, reality, options)?
    };
    Ok(Stream {
        security,
        tls,
        websocket: ws.then_some(websocket),
    })
}

/// Xray 26.x `requiresTransportSecurity` (infra/conf/xray.go): plain VLESS is allowed only to
/// private, loopback or link-local IPs (Go's `net.IP` rules, IPv4-mapped included) and to
/// private domains: `lan`, `localdomain`, `example`, `invalid`, `localhost`, `test`, `local`,
/// `home.arpa`, `internal` with their subdomains, and single-label names.
pub fn xray_requires_security(host: &str) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    let v4_local = |ip: Ipv4Addr| ip.is_private() || ip.is_loopback() || ip.is_link_local();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return !match ip {
            IpAddr::V4(ip) => v4_local(ip),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(v4) => v4_local(v4),
                None => {
                    let first = ip.segments()[0];
                    ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
                }
            },
        };
    }
    let domain = host.trim_end_matches('.').to_ascii_lowercase();
    const PRIVATE: &[&str] = &[
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    let private = PRIVATE.iter().any(|suffix| {
        domain == *suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|rest| rest.ends_with('.'))
    });
    // ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$
    let b = domain.as_bytes();
    let dotless = (1..=63).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[b.len() - 1] != b'-';
    !(private || dotless)
}

#[derive(Default)]
struct TlsOptions<'a> {
    server_name: Option<&'a str>,
    fingerprint: Option<&'a str>,
    public_key: Option<&'a str>,
    short_id: &'a str,
    alpn: Option<&'a str>,
}

fn tls_settings(engine: Engine, reality: bool, options: TlsOptions<'_>) -> Result<Value> {
    let TlsOptions {
        server_name,
        mut fingerprint,
        public_key,
        short_id,
        alpn,
    } = options;
    let sing = engine == Engine::SingBox;
    let mut tls = json!({});
    if let Some(alpn) = alpn {
        tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
    }
    if let Some(name) = server_name {
        tls[if sing { "server_name" } else { "serverName" }] = json!(name)
    }
    if reality {
        let key = public_key.ok_or(Error::Option)?;
        if sing {
            tls["reality"] = json!({"enabled":true,"public_key":key,"short_id":short_id})
        } else {
            tls["password"] = json!(key);
            tls["shortId"] = json!(short_id)
        }
        fingerprint.get_or_insert("chrome");
    }
    if !sing && !reality {
        // Xray verifies against its bundled roots unless told otherwise; use
        // the system store like sing-box, so user-installed CAs are trusted.
        tls["useSystemCA"] = json!(true)
    }
    if let Some(fp) = fingerprint {
        if sing {
            tls["utls"] = json!({"enabled":true,"fingerprint":fp})
        } else {
            tls["fingerprint"] = json!(fp)
        }
    }
    Ok(tls)
}

fn sing_box_outbound(p: &Profile, kind: Kind, mut auth: Value, stream: Stream<'_>) -> Value {
    let Stream {
        mut tls, websocket, ..
    } = stream;
    auth["type"] = json!(kind);
    auth["tag"] = json!("proxy");
    auth["server"] = json!(p.host);
    auth["server_port"] = json!(p.port);
    if !tls.is_null() {
        tls["enabled"] = json!(true);
        auth["tls"] = tls
    }
    if let Some(mut websocket) = websocket {
        websocket["type"] = json!("ws");
        auth["transport"] = websocket
    }
    auth
}

fn xray_outbound(p: &Profile, kind: Kind, mut auth: Value, stream: Stream<'_>) -> Value {
    let Stream {
        security,
        tls,
        websocket,
    } = stream;
    let settings = if matches!(kind, Kind::Vless | Kind::Vmess) {
        json!({"vnext":[{"address":p.host,"port":p.port,"users":[auth]}]})
    } else {
        auth["address"] = json!(p.host);
        auth["port"] = json!(p.port);
        json!({"servers":[auth]})
    };
    let mut stream = json!({"network":if websocket.is_some(){"ws"}else{"raw"},"security":security});
    if let Some(websocket) = websocket {
        stream["wsSettings"] = websocket
    }
    if !tls.is_null() {
        stream[if security == "reality" {
            "realitySettings"
        } else {
            "tlsSettings"
        }] = tls
    }
    json!({"protocol":kind,"tag":"proxy","settings":settings,"streamSettings":stream})
}
