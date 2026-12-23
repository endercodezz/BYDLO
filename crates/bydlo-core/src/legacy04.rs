//! BYDLO 0.4 data mapped onto 0.9 profiles. Pure: the caller reads `profiles.json`,
//! `settings.json` and decrypts the per-profile secrets.
//!
//! Each 0.4 profile is turned back into a standard share link and parsed by
//! [`crate::import::parse_link`], so migrated profiles pass exactly the validation of a
//! fresh import. Anything 0.9 does not support is reported, never silently dropped.
use crate::{
    engine::Engine,
    generate::{self, Mode, Routing},
    import::parse_link,
    profile::{ImportedProfile, Secret},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// The newest `profiles.json` schema 0.4 wrote.
pub const DOCUMENT_VERSION: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DocumentError {
    #[error("0.4 profiles file is damaged")]
    Damaged,
    #[error("0.4 profiles file has a newer schema")]
    NewerVersion,
}

/// Why one profile was not migrated. Never carries credentials.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SkipReason {
    #[error("protocol {0} is not supported in 0.9")]
    Protocol(String),
    #[error("XHTTP headers are not supported in 0.9")]
    XhttpHeaders,
    #[error("connection options are not supported in 0.9")]
    Options,
    #[error("credentials are missing or unreadable")]
    Secrets,
    #[error("profile data is invalid")]
    Invalid,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LegacyProfile {
    pub id: Uuid,
    #[serde(default)]
    pub name: String,
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: i64,
    #[serde(default)]
    options: BTreeMap<String, String>,
    #[serde(default)]
    pub subscription_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawDocument {
    #[serde(default = "first_version")]
    version: i64,
    #[serde(default)]
    profiles: Vec<serde_json::Value>,
    #[serde(default)]
    subscriptions: Vec<serde_json::Value>,
    #[serde(default)]
    chains: Vec<serde_json::Value>,
}

fn first_version() -> i64 {
    1
}

/// What `profiles.json` holds. Unreadable profile entries are counted, not fatal.
#[derive(Debug)]
pub struct Document {
    pub profiles: Vec<LegacyProfile>,
    pub damaged_profiles: usize,
    pub subscriptions: usize,
    pub chains: usize,
}

fn without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

pub fn parse_document(bytes: &[u8]) -> Result<Document, DocumentError> {
    let bytes = without_bom(bytes);
    let raw: RawDocument = serde_json::from_slice(bytes).map_err(|_| DocumentError::Damaged)?;
    if raw.version > DOCUMENT_VERSION {
        return Err(DocumentError::NewerVersion);
    }
    let mut profiles = Vec::new();
    let mut damaged_profiles = 0;
    for value in raw.profiles {
        match serde_json::from_value(value) {
            Ok(profile) => profiles.push(profile),
            Err(_) => damaged_profiles += 1,
        }
    }
    Ok(Document {
        profiles,
        damaged_profiles,
        subscriptions: raw.subscriptions.len(),
        chains: raw.chains.len(),
    })
}

/// The interface language chosen in 0.4, if it is one 0.9 has.
pub fn language(settings: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Settings {
        language: Option<String>,
    }
    let language = serde_json::from_slice::<Settings>(without_bom(settings))
        .ok()?
        .language?;
    matches!(language.as_str(), "ru" | "en").then_some(language)
}

/// Everything outside unreserved URL characters is escaped.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The text can be a credential, so the buffer has room for the longest escape and is zeroized.
fn enc(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len() * 3));
    out.extend(utf8_percent_encode(text, COMPONENT));
    out
}

/// Case-insensitive lookup, as in 0.4.
fn get<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    map.iter()
        .find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.trim().is_empty())
        .map(|(_, v)| v.as_str())
}

impl LegacyProfile {
    fn valid_port(&self) -> Result<u16, SkipReason> {
        u16::try_from(self.port)
            .ok()
            .filter(|p| *p != 0)
            .ok_or(SkipReason::Invalid)
    }

    fn endpoint(&self) -> Result<String, SkipReason> {
        let port = self.valid_port()?;
        let host = self.host.trim();
        if host.is_empty() {
            return Err(SkipReason::Invalid);
        }
        Ok(if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        })
    }

    /// Non-secret options as a query string, in a stable order.
    fn query(&self, skip: &[&str]) -> String {
        let mut pairs: Vec<(String, &str)> = self
            .options
            .iter()
            .filter(|(k, v)| {
                !v.trim().is_empty() && !skip.iter().any(|s| k.eq_ignore_ascii_case(s))
            })
            .map(|(k, v)| (k.clone(), v.as_str()))
            .collect();
        pairs.sort();
        pairs.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
        pairs
            .iter()
            .map(|(k, v)| format!("{}={}", *enc(k), *enc(v)))
            .collect::<Vec<_>>()
            .join("&")
    }

    fn fragment(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() {
            String::new()
        } else {
            format!("#{}", *enc(name))
        }
    }

    fn vmess_link(&self, secrets: &BTreeMap<String, String>) -> Result<String, SkipReason> {
        let id = get(secrets, "uuid").ok_or(SkipReason::Secrets)?;
        let port = self.valid_port()?;
        let mut json = serde_json::Map::new();
        let mut put = |key: &str, value: Option<&str>| {
            if let Some(value) = value {
                json.insert(key.into(), value.into());
            }
        };
        put("v", Some("2"));
        put("ps", Some(self.name.trim()).filter(|n| !n.is_empty()));
        put("add", Some(self.host.trim()));
        put("id", Some(id));
        put("scy", get(&self.options, "method"));
        put("net", get(&self.options, "type"));
        put("type", get(&self.options, "headerType"));
        put("tls", get(&self.options, "security"));
        put("sni", get(&self.options, "sni"));
        for key in ["host", "path", "alpn", "fp", "serviceName", "mode", "seed"] {
            put(key, get(&self.options, key));
        }
        json.insert("port".into(), port.into());
        if let Some(aid) = get(&self.options, "aid").and_then(|a| a.parse::<u32>().ok()) {
            json.insert("aid".into(), aid.into());
        }
        let text = crate::secret_json::to_vec(&json);
        if let Some(serde_json::Value::String(id)) = json.get_mut("id") {
            id.zeroize();
        }
        let encoded = Zeroizing::new(STANDARD.encode(&*text.map_err(|_| SkipReason::Invalid)?));
        Ok(format!("vmess://{}", *encoded))
    }

    /// The equivalent share link. It contains credentials.
    pub fn link(&self, secrets: &BTreeMap<String, String>) -> Result<Secret<String>, SkipReason> {
        if get(secrets, "xhttp-headers").is_some() {
            return Err(SkipReason::XhttpHeaders);
        }
        let secret = |key| get(secrets, key).ok_or(SkipReason::Secrets);
        let endpoint = self.endpoint();
        let link = match self.protocol.as_str() {
            "Vmess" => self.vmess_link(secrets)?,
            "Vless" => format!(
                "vless://{}@{}?{}{}",
                *enc(secret("uuid")?),
                endpoint?,
                self.query(&[]),
                self.fragment()
            ),
            "Trojan" => format!(
                "trojan://{}@{}?{}{}",
                *enc(secret("password")?),
                endpoint?,
                self.query(&[]),
                self.fragment()
            ),
            "Shadowsocks" => {
                let method = get(&self.options, "method").ok_or(SkipReason::Invalid)?;
                let user = Zeroizing::new(format!("{method}:{}", secret("password")?));
                format!(
                    "ss://{}@{}?{}{}",
                    *enc(&user),
                    endpoint?,
                    self.query(&["method"]),
                    self.fragment()
                )
            }
            "Hysteria2" => {
                let mut query = Zeroizing::new(self.query(&[]));
                if let Some(obfs) = get(secrets, "obfs-password") {
                    if !query.is_empty() {
                        query.push('&');
                    }
                    let obfs = Zeroizing::new(format!("obfs-password={}", *enc(obfs)));
                    query = Zeroizing::new([query.as_str(), &obfs].concat());
                }
                format!(
                    "hysteria2://{}@{}?{}{}",
                    *enc(secret("password")?),
                    endpoint?,
                    *query,
                    self.fragment()
                )
            }
            "Tuic" => format!(
                "tuic://{}:{}@{}?{}{}",
                *enc(secret("uuid")?),
                *enc(secret("password")?),
                endpoint?,
                self.query(&[]),
                self.fragment()
            ),
            "Socks5" | "Http" => {
                let tls = get(&self.options, "security").is_some_and(|s| s == "tls")
                    || get(&self.options, "tls").is_some_and(|s| s == "true");
                let scheme = match (self.protocol.as_str(), tls) {
                    ("Socks5", _) => "socks",
                    (_, true) => "https",
                    _ => "http",
                };
                let user = match (get(&self.options, "username"), get(secrets, "password")) {
                    (Some(user), Some(password)) => {
                        Zeroizing::new(format!("{}:{}@", *enc(user), *enc(password)))
                    }
                    (None, None) => Zeroizing::new(String::new()),
                    _ => return Err(SkipReason::Secrets),
                };
                format!(
                    "{scheme}://{}{}?{}{}",
                    *user,
                    endpoint?,
                    self.query(&["username", "security", "tls"]),
                    self.fragment()
                )
            }
            other => return Err(SkipReason::Protocol(other.to_owned())),
        };
        Ok(Secret::new(link))
    }

    /// Convert with the same validation as a fresh import.
    pub fn convert(
        &self,
        secrets: &BTreeMap<String, String>,
    ) -> Result<ImportedProfile, SkipReason> {
        let link = self.link(secrets)?;
        let imported = parse_link(link.expose()).map_err(|_| SkipReason::Invalid)?;
        // A profile that no engine can run would only fail later, on connect.
        let port = std::num::NonZeroU16::MIN;
        let runnable = [Engine::SingBox, Engine::Xray].into_iter().any(|engine| {
            generate::generate(engine, &imported, Mode::Proxy(port), Routing::All).is_ok()
        });
        if runnable {
            Ok(imported)
        } else {
            Err(SkipReason::Options)
        }
    }
}

#[cfg(test)]
mod tests;
