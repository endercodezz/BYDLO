//! Clash proxy lists. Never run imported data.
use crate::{
    import::host,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret, UserId},
};
use serde_json::{Map, Value};
use thiserror::Error;

mod yaml;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("invalid or oversized proxy list")]
    List,
    #[error("no supported proxies in the list")]
    NoProfiles,
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Warning {
    #[error("unsupported top-level fields were ignored")]
    ExtraSections,
    #[error("proxy {0}: unsupported options were ignored")]
    Options(usize),
    #[error("proxy {0}: invalid or unsupported entry was skipped")]
    Skipped(usize),
}
#[allow(missing_debug_implementations)]
pub struct Clash {
    pub profiles: Vec<ImportedProfile>,
    pub warnings: Vec<Warning>,
}

pub fn clash(input: &str) -> Result<Clash, ConfigError> {
    if input.len() > crate::limits::CONFIG_BYTES {
        return Err(ConfigError::List);
    }
    let doc = yaml::parse(input).ok_or(ConfigError::List)?;
    let proxies = doc["proxies"].as_array().ok_or(ConfigError::List)?;
    let mut list = Clash {
        profiles: vec![],
        warnings: vec![],
    };
    if doc.as_object().is_some_and(|m| m.len() > 1) {
        list.warnings.push(Warning::ExtraSections)
    }
    for (i, p) in proxies.iter().enumerate() {
        if let Some((profile, extra)) = proxy(p)
            && crate::generate::supports_link(&profile)
        {
            list.profiles.push(profile);
            if extra {
                list.warnings.push(Warning::Options(i + 1))
            }
        } else {
            list.warnings.push(Warning::Skipped(i + 1))
        }
    }
    if list.profiles.is_empty() {
        return Err(ConfigError::NoProfiles);
    }
    Ok(list)
}

// Keep paths and headers out of the serializable profile. Unconsumed keys
// remain visible to the caller as a single options warning.
fn websocket_options(ws: &mut Value) -> Option<Options> {
    let fields = ws.as_object_mut()?;
    let mut options = Vec::new();
    if let Some(path) = fields.remove("path") {
        let path = path.as_str()?;
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            return None;
        }
        options.push(("path".into(), path.to_owned()));
    }
    if let Some(headers) = fields.get_mut("headers") {
        let headers = headers.as_object_mut()?;
        let mut hosts = headers
            .keys()
            .filter(|key| key.eq_ignore_ascii_case("host"));
        if let Some(key) = hosts.next().cloned() {
            if hosts.next().is_some() {
                return None;
            }
            let value = headers.remove(&key)?;
            let host = value.as_str()?;
            if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return None;
            }
            options.push(("host".into(), host.to_owned()));
        }
        if headers.is_empty() {
            fields.remove("headers");
        }
    }
    Some(options)
}

type Options = Vec<(String, String)>;

/// A whole number in its usual form: no sign and no leading zero.
fn number(value: Value) -> Option<u32> {
    let text = value.as_str()?;
    let number = text.parse::<u32>().ok()?;
    (number.to_string() == text).then_some(number)
}

/// Take an optional text field. `None` means a value of another type.
fn take(fields: &mut Map<String, Value>, key: &str) -> Option<Option<String>> {
    match fields.remove(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(text)) => Some(Some(text).filter(|t| !t.trim().is_empty())),
        Some(_) => None,
    }
}

/// `None` when the entry cannot work without what it asks for: a REALITY server saved with
/// plain TLS would never connect.
fn reality_options(fields: &mut Map<String, Value>) -> Option<Options> {
    let Value::Object(mut reality) = fields.remove("reality-opts")? else {
        return None;
    };
    let mut options = vec![("pbk".into(), take(&mut reality, "public-key")??)];
    let short_id = match reality.remove("short-id") {
        Some(Value::String(text)) => text,
        None | Some(Value::Null) => String::new(),
        Some(_) => return None,
    };
    if short_id.len() > 16
        || short_id.len() % 2 != 0
        || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    if !short_id.is_empty() {
        options.push(("sid".into(), short_id));
    }
    if !reality.is_empty() {
        fields.insert("reality-opts".into(), reality.into());
    }
    Some(options)
}

/// Fields that links have too, under the names used there. The generators check the values.
fn link_options(
    fields: &mut Map<String, Value>,
    protocol: &Protocol,
    tls: bool,
    websocket: bool,
) -> Option<Options> {
    let mut options = Options::new();
    let quic = matches!(protocol, Protocol::Hysteria2 | Protocol::Tuic);
    let tls = tls || quic || *protocol == Protocol::Trojan;
    let names: &[(&str, &str)] = match protocol {
        Protocol::Vless => &[("flow", "flow")],
        Protocol::Hysteria2 => &[("obfs", "obfs"), ("obfs-password", "obfs-password")],
        Protocol::Tuic => &[
            ("congestion-controller", "congestion_control"),
            ("udp-relay-mode", "udp_relay_mode"),
        ],
        _ => &[],
    };
    for (field, option) in names {
        if let Some(value) = take(fields, field)? {
            options.push(((*option).into(), value));
        }
    }
    if tls && !quic && matches!(fields.get("client-fingerprint"), Some(Value::String(_))) {
        let value = take(fields, "client-fingerprint")?;
        options.extend(value.filter(|v| v != "none").map(|v| ("fp".into(), v)));
    }
    // Mihomo itself replaces the list for WebSocket.
    if tls
        && !websocket
        && let Some(list) = fields.get("alpn").and_then(Value::as_array)
        && let Some(names) = list.iter().map(Value::as_str).collect::<Option<Vec<_>>>()
        && !names.iter().any(|n| n.is_empty() || n.contains(','))
    {
        let names = names.join(",");
        fields.remove("alpn");
        if !names.is_empty() {
            options.push(("alpn".into(), names));
        }
    }
    // These values describe what BYDLO does anyway.
    for (field, usual) in [("udp", true), ("skip-cert-verify", false)] {
        if fields.get(field) == Some(&Value::Bool(usual)) {
            fields.remove(field);
        }
    }
    Some(options)
}

fn proxy(p: &Value) -> Option<(ImportedProfile, bool)> {
    let mut fields = p.as_object()?.clone();
    let mut text = |key: &str| {
        // Leave malformed optional fields for the per-profile options warning.
        let value = fields.get(key)?.as_str()?.to_owned();
        if value.trim().is_empty() {
            return None;
        }
        fields.remove(key);
        Some(value)
    };
    let ty = text("type")?;
    let host = host(&text("server")?).ok()?;
    let name = text("name");
    let server_name = text("servername").or_else(|| text("sni"));
    let transport = text("network");
    let (protocol, credentials) = match ty.as_str() {
        "vless" | "vmess" => {
            let id: UserId = text("uuid")?.parse().ok()?;
            let protocol = if ty == "vless" {
                Protocol::Vless
            } else {
                let cipher = text("cipher");
                let alter_id = match fields.remove("alterId") {
                    None => 0,
                    Some(n) => number(n)?,
                };
                Protocol::Vmess { alter_id, cipher }
            };
            (protocol, Credentials::Uuid(Secret::new(id)))
        }
        // Without its plugin (obfs, v2ray-plugin) the server would never answer.
        "ss" if text("plugin").is_some() => return None,
        "ss" | "trojan" | "hysteria2" | "hy2" => {
            let protocol = match ty.as_str() {
                "ss" => Protocol::Shadowsocks {
                    method: text("cipher")?,
                },
                "trojan" => Protocol::Trojan,
                _ => Protocol::Hysteria2,
            };
            (
                protocol,
                Credentials::Password(Secret::new(text("password")?)),
            )
        }
        "tuic" => (
            Protocol::Tuic,
            Credentials::Tuic {
                uuid: Secret::new(text("uuid")?.parse().ok()?),
                password: Secret::new(text("password")?),
            },
        ),
        _ => return None,
    };
    if ty == "ss" {
        match fields.remove("plugin") {
            None => (),
            // Options of a plugin that is switched off.
            Some(Value::Null | Value::String(_)) => drop(fields.remove("plugin-opts")),
            Some(_) => return None,
        }
    }
    let port = number(fields.remove("port")?)?
        .try_into()
        .ok()
        .and_then(std::num::NonZeroU16::new)?;
    let tls = match fields.remove("tls") {
        Some(Value::Bool(tls)) => tls,
        None => false,
        _ => return None,
    };
    let websocket = transport.as_deref() == Some("ws");
    let mut options = link_options(&mut fields, &protocol, tls, websocket)?;
    let security = if fields.contains_key("reality-opts") {
        if !tls || protocol != Protocol::Vless {
            return None;
        }
        options.extend(reality_options(&mut fields)?);
        Some("reality".into())
    } else {
        tls.then(|| "tls".into())
    };
    if websocket
        && matches!(
            protocol,
            Protocol::Vless | Protocol::Vmess { .. } | Protocol::Trojan
        )
        && let Some(ws) = fields.get_mut("ws-opts")
    {
        options.extend(websocket_options(ws)?);
        if ws.as_object()?.is_empty() {
            fields.remove("ws-opts");
        }
    }
    let profile = Profile {
        name,
        host,
        port,
        protocol,
        transport,
        security,
        server_name,
    };
    Some((
        ImportedProfile {
            profile,
            credentials,
            options: Secret::new(options),
        },
        !fields.is_empty(),
    ))
}
