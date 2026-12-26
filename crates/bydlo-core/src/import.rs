//! Pure text import. Errors never include the input or underlying decoder messages.
use crate::profile::{Credentials, ImportedProfile, Profile, Protocol, Secret, UserId};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::percent_decode_str;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde_json::{Map, Value};
use std::num::NonZeroU16;
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ImportError {
    #[error("expected a PNG or JPEG with one readable QR code")]
    Qr,
    #[error("empty input")]
    Empty,
    #[error("unsupported scheme")]
    UnknownScheme,
    #[error("invalid base64")]
    Base64,
    #[error("invalid UTF-8")]
    Encoding,
    #[error("unsupported link options")]
    UnsupportedOptions,
    #[error("invalid link")]
    Link,
    #[error("invalid host or port")]
    Endpoint,
    #[error("invalid credentials")]
    Credentials,
    #[error("invalid VMess JSON")]
    Json,
    #[error("line {number}: {source}")]
    Line {
        number: usize,
        source: Box<ImportError>,
    },
}
use ImportError as E;
type Result<T> = std::result::Result<T, E>;

fn base64(s: &str) -> Result<String> {
    if s.is_empty() {
        return Err(E::Empty);
    }
    let bytes = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(s).ok())
        .ok_or(E::Base64)?;
    String::from_utf8(bytes).map_err(|_| E::Encoding)
}

pub(crate) fn decode(s: &str) -> Result<String> {
    if s.split('%').skip(1).any(|part| {
        !part
            .get(..2)
            .is_some_and(|p| p.bytes().all(|c| c.is_ascii_hexdigit()))
    }) {
        return Err(E::Encoding);
    }
    let value = percent_decode_str(s)
        .decode_utf8()
        .map_err(|_| E::Encoding)?;
    if value.chars().any(char::is_control) {
        return Err(E::Encoding);
    }
    Ok(value.into_owned())
}

/// The name after `#` in a link. It has no effect on the connection, so a stray `%` stays as
/// written.
pub fn label(s: &str) -> String {
    percent_decode_str(s)
        .decode_utf8()
        .unwrap_or(s.into())
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

fn uuid(s: &str) -> Result<Secret<UserId>> {
    s.parse().map(Secret::new).map_err(|_| E::Credentials)
}
fn password(s: &str) -> Result<Secret<String>> {
    if s.is_empty() {
        return Err(E::Credentials);
    }
    Ok(Secret::new(s.to_owned()))
}
pub(crate) fn host(s: &str) -> Result<String> {
    if s.is_empty() || s.contains(['@', '/', '?', '#', '\\']) || s.chars().any(char::is_whitespace)
    {
        return Err(E::Endpoint);
    }
    if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
        return Ok(ip.to_string());
    }
    match Host::parse(s).map_err(|_| E::Endpoint)? {
        Host::Ipv6(ip) => Ok(ip.to_string()),
        other => Ok(other.to_string()),
    }
}

/// The object of a VMess link. `Value` keeps only the last of repeated keys, so a second
/// `tls` or `add` could silently change the connection. Here a repeated key is an error.
struct VmessFields(Map<String, Value>);

impl<'de> Deserialize<'de> for VmessFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = VmessFields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<VmessFields, A::Error> {
                let mut fields = Map::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if fields.insert(key, value).is_some() {
                        return Err(A::Error::custom("repeated key"));
                    }
                }
                Ok(VmessFields(fields))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}

fn vmess(body: &str) -> Result<ImportedProfile> {
    let VmessFields(fields) = serde_json::from_str(&base64(body)?).map_err(|_| E::Json)?;
    let string = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    // A value of another type is an error: without `tls` or `net` the profile would silently
    // describe another connection.
    let option = |key: &str| match fields.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone()).filter(|t| !t.is_empty())),
        Some(_) => Err(E::Json),
    };
    let number = |key: &str| {
        fields
            .get(key)
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
    };
    let port = number("port")
        .and_then(|n| u16::try_from(n).ok())
        .and_then(NonZeroU16::new)
        .ok_or(E::Endpoint)?;
    let alter_id = match fields.get("aid") {
        None => 0,
        Some(Value::String(text)) if text.is_empty() => 0,
        Some(_) => number("aid")
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(E::Json)?,
    };
    let profile = Profile {
        name: string("ps").map(str::to_owned),
        host: host(string("add").ok_or(E::Endpoint)?)?,
        port,
        protocol: Protocol::Vmess {
            alter_id,
            cipher: option("scy")?,
        },
        transport: option("net")?,
        security: option("tls")?,
        server_name: option("sni")?,
    };
    let credentials = Credentials::Uuid(uuid(string("id").ok_or(E::Credentials)?)?);
    let options = fields
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "id" | "add" | "port" | "aid" | "ps" | "scy" | "net" | "tls" | "sni" | "v"
            )
        })
        .map(|(k, v)| {
            (
                k.clone(),
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string()),
            )
        })
        .collect();
    Ok(ImportedProfile {
        profile,
        credentials,
        options: Secret::new(options),
    })
}

fn auth(scheme: &str, raw: &str, legacy: bool) -> Result<(Protocol, Credentials)> {
    match scheme {
        "socks" | "http" | "https" => {
            let protocol = if scheme == "socks" {
                Protocol::Socks
            } else {
                Protocol::Http
            };
            let credentials = if raw.is_empty() {
                Credentials::Anonymous
            } else {
                let (username, pw) = match raw.split_once(':') {
                    Some((username, pw)) => (decode(username)?, decode(pw)?),
                    // v2rayN writes `user:password` of SOCKS in base64.
                    None if scheme == "socks" => {
                        let login = base64(&decode(raw)?)?;
                        let (username, pw) = login.split_once(':').ok_or(E::Credentials)?;
                        (username.to_owned(), pw.to_owned())
                    }
                    None => return Err(E::Credentials),
                };
                Credentials::Login {
                    username: password(&username)?,
                    password: password(&pw)?,
                }
            };
            Ok((protocol, credentials))
        }
        "vless" => Ok((Protocol::Vless, Credentials::Uuid(uuid(&decode(raw)?)?))),
        "trojan" => Ok((
            Protocol::Trojan,
            Credentials::Password(password(&decode(raw)?)?),
        )),
        "hy2" | "hysteria2" => Ok((
            Protocol::Hysteria2,
            Credentials::Password(password(&decode(raw)?)?),
        )),
        "tuic" => {
            let (id, pw) = raw.split_once(':').ok_or(E::Credentials)?;
            Ok((
                Protocol::Tuic,
                Credentials::Tuic {
                    uuid: uuid(&decode(id)?)?,
                    password: password(&decode(pw)?)?,
                },
            ))
        }
        "ss" => {
            let user = if legacy {
                raw.to_owned()
            } else {
                let decoded = decode(raw)?;
                if decoded.contains(':') {
                    decoded
                } else {
                    base64(&decoded)?
                }
            };
            let (method, pw) = user.split_once(':').ok_or(E::Credentials)?;
            if method.is_empty()
                || !method
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                return Err(E::Credentials);
            }
            Ok((
                Protocol::Shadowsocks {
                    method: method.to_owned(),
                },
                Credentials::Password(password(pw)?),
            ))
        }
        _ => Err(E::UnknownScheme),
    }
}

fn without_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// Parse a single share link without fetching anything.
pub fn parse_link(input: &str) -> Result<ImportedProfile> {
    let input = without_bom(input).trim();
    if input.is_empty() {
        return Err(E::Empty);
    }
    if input.chars().any(char::is_control) {
        return Err(E::Link);
    }
    let (scheme, body) = input.split_once("://").ok_or(E::Link)?;
    let mut scheme = scheme.to_ascii_lowercase();
    if scheme == "socks5" {
        scheme = "socks".into();
    }
    let (body, name) = body
        .split_once('#')
        .map_or((body, None), |(b, n)| (b, Some(n)));
    match scheme.as_str() {
        "vmess" => {
            let mut result = vmess(body)?;
            if let Some(name) = name {
                result.profile.name = Some(label(name))
            }
            return Ok(result);
        }
        "socks" | "http" | "https" | "ss" | "vless" | "trojan" | "tuic" | "hysteria2" | "hy2" => {}
        _ => return Err(E::UnknownScheme),
    }
    let (authority, query) = body.split_once('?').unwrap_or((body, ""));
    let legacy = scheme == "ss" && !authority.contains('@');
    let expanded;
    let authority = if legacy {
        expanded = base64(authority)?;
        expanded.as_str()
    } else {
        authority
    };
    let (user, server) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err(E::Credentials),
        Some(parts) => parts,
        None if matches!(scheme.as_str(), "socks" | "http" | "https") => ("", authority),
        None => return Err(E::Credentials),
    };
    let (protocol, credentials) = auth(&scheme, user, legacy)?;
    if server.chars().any(char::is_whitespace)
        || server.trim_end_matches('/').contains('/')
        || server.ends_with("//")
    {
        return Err(E::Endpoint);
    }
    let url = Url::parse(&format!("profile://{server}")).map_err(|_| E::Endpoint)?;
    let port = match url.port() {
        // The port is optional in the Hysteria 2 link format.
        None if protocol == Protocol::Hysteria2 => Some(443),
        port => port,
    };
    let port = port.and_then(NonZeroU16::new).ok_or(E::Endpoint)?;
    let mut profile = Profile {
        name: name.map(label),
        host: host(url.host_str().ok_or(E::Endpoint)?)?,
        port,
        protocol,
        transport: None,
        security: (scheme == "https").then(|| "tls".into()),
        server_name: None,
    };
    let mut options = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode(k)?;
        if !seen.insert(key.clone()) {
            return Err(E::Link);
        }
        let value = decode(v)?;
        match key.as_str() {
            "type" | "security" | "sni" if value.is_empty() => (),
            "type" => profile.transport = Some(value),
            "security" if scheme == "https" && value != "tls" => return Err(E::Link),
            "security" => profile.security = Some(value),
            "sni" => profile.server_name = Some(value),
            _ => options.push((key, value)),
        }
    }
    Ok(ImportedProfile {
        profile,
        credentials,
        options: Secret::new(options),
    })
}

/// A failed link without its potentially sensitive input.
#[derive(Debug, PartialEq, Eq)]
pub struct SkippedLine {
    /// One-based position in the decoded body, including blank lines.
    pub number: usize,
    pub error: ImportError,
}

/// Successful imports contain at least one profile. Both lists preserve input order.
#[allow(missing_debug_implementations)] // Imported profiles contain secrets.
pub struct Subscription {
    pub profiles: Vec<ImportedProfile>,
    pub skipped: Vec<SkippedLine>,
    /// Clash warnings refer to proxy positions rather than physical lines.
    pub clash_warnings: Vec<crate::config_import::Warning>,
}

/// `#` and `;` never occur in base64. A line of base64 may start with `//`, but it has no
/// spaces or colons.
fn comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with(['#', ';']) || (line.starts_with("//") && line.contains([' ', ':']))
}

/// Import plain or base64 text. Comments, such as `#profile-title: …`, are not entries.
/// If every link fails, report the first failure.
pub fn parse_subscription(input: &str) -> Result<Subscription> {
    let input = without_bom(input);
    let decoded;
    let entries = input.lines().filter(|line| !comment(line));
    let body = if entries.clone().any(|line| line.contains("://")) {
        input
    } else {
        let text: String = entries.flat_map(str::split_whitespace).collect();
        decoded = base64(&text)?;
        without_bom(&decoded)
    };
    let mut profiles = Vec::new();
    let mut skipped = Vec::new();
    for (i, line) in body.lines().enumerate() {
        if line.trim().is_empty() || comment(line) {
            continue;
        }
        match parse_link(line) {
            Ok(profile) if !crate::generate::supports_link(&profile) => skipped.push(SkippedLine {
                number: i + 1,
                error: E::UnsupportedOptions,
            }),
            Ok(profile) => profiles.push(profile),
            Err(error) => skipped.push(SkippedLine {
                number: i + 1,
                error,
            }),
        }
    }
    if profiles.is_empty() {
        let first = skipped.into_iter().next().ok_or(E::Empty)?;
        return Err(E::Line {
            number: first.number,
            source: Box::new(first.error),
        });
    }
    Ok(Subscription {
        profiles,
        skipped,
        clash_warnings: Vec::new(),
    })
}

/// Bound both the compressed input and the decoded raster before QR detection.
pub fn parse_qr_image(bytes: &[u8]) -> Result<Subscription> {
    use image::{ImageFormat, ImageReader, Limits};
    if bytes.len() > crate::limits::IMPORT_BYTES {
        return Err(E::Qr);
    }
    let format = image::guess_format(bytes).map_err(|_| E::Qr)?;
    if !matches!(format, ImageFormat::Png | ImageFormat::Jpeg) {
        return Err(E::Qr);
    }
    let mut reader = ImageReader::with_format(std::io::Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(crate::limits::QR_DIMENSION);
    limits.max_image_height = Some(crate::limits::QR_DIMENSION);
    limits.max_alloc = Some(crate::limits::QR_ALLOC_BYTES);
    reader.limits(limits);
    let pixels = reader.decode().map_err(|_| E::Qr)?.into_luma8();
    let mut decoder = quircs::Quirc::default();
    let mut codes = decoder.identify(pixels.width() as usize, pixels.height() as usize, &pixels);
    let code = codes.next().ok_or(E::Qr)?.map_err(|_| E::Qr)?;
    if codes.next().is_some() {
        return Err(E::Qr);
    }
    let data = code.decode().map_err(|_| E::Qr)?;
    parse_subscription(std::str::from_utf8(&data.payload).map_err(|_| E::Encoding)?)
}
