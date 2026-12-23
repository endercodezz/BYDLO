//! Clash proxy lists and opaque, engine-specific JSON. Never run imported data.
use crate::{
    engine::Engine,
    import::host,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret, UserId},
};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("invalid or oversized proxy list")]
    List,
    #[error("expected a non-empty outbounds array for the selected engine")]
    Outbounds,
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
    let doc: Value = serde_saphyr::from_str(input).map_err(|_| ConfigError::List)?;
    let proxies = doc["proxies"].as_array().ok_or(ConfigError::List)?;
    let mut list = Clash {
        profiles: vec![],
        warnings: vec![],
    };
    if doc.as_object().is_some_and(|m| m.len() > 1) {
        list.warnings.push(Warning::ExtraSections)
    }
    for (i, p) in proxies.iter().enumerate() {
        if let Some((profile, extra)) = proxy(p) {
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
fn websocket_options(ws: &mut Value) -> Option<Vec<(String, String)>> {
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
                    Some(n) => n.as_u64()?.try_into().ok()?,
                };
                Protocol::Vmess { alter_id, cipher }
            };
            (protocol, Credentials::Uuid(Secret::new(id)))
        }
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
    let port = fields
        .remove("port")?
        .as_u64()?
        .try_into()
        .ok()
        .and_then(std::num::NonZeroU16::new)?;
    let security = match fields.remove("tls") {
        Some(Value::Bool(true)) => Some("tls".into()),
        None | Some(Value::Bool(false)) => None,
        _ => return None,
    };
    let mut options = Vec::new();
    if transport.as_deref() == Some("ws")
        && matches!(
            protocol,
            Protocol::Vless | Protocol::Vmess { .. } | Protocol::Trojan
        )
        && let Some(ws) = fields.get_mut("ws-opts")
    {
        options = websocket_options(ws)?;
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

/// Structural validation only. An opaque config is not authorization to start an engine.
pub fn custom_json(engine: Engine, input: &str) -> Result<Secret<String>, ConfigError> {
    let key = match engine {
        Engine::SingBox => "type",
        Engine::Xray => "protocol",
    };
    if input.len() > crate::limits::CONFIG_BYTES {
        return Err(ConfigError::Outbounds);
    }
    let doc: Value = serde_json::from_str(input).map_err(|_| ConfigError::Outbounds)?;
    let entries = doc["outbounds"].as_array().ok_or(ConfigError::Outbounds)?;
    if entries.is_empty()
        || entries
            .iter()
            .any(|e| e[key].as_str().is_none_or(|s| s.trim().is_empty()))
        || doc.get("inbounds").is_some_and(|v| !v.is_array())
    {
        return Err(ConfigError::Outbounds);
    }
    Ok(Secret::new(input.to_owned()))
}
