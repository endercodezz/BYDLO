//! A link and a QR code for one saved profile (#778). Both contain the access key: callers show
//! them only after a warning and never log them.
use crate::{
    import::parse_link,
    profile::{Credentials, ImportedProfile, Protocol, Secret},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::json;
use zeroize::Zeroizing;

/// Unreserved characters of RFC 3986 stay readable.
const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn enc(text: &str) -> String {
    utf8_percent_encode(text, ESCAPED).to_string()
}

/// `None` for profiles without a link format and for the rare ones that a link cannot express
/// exactly. The result is parsed again here, so a link never loses an option silently.
pub fn link(input: &ImportedProfile) -> Option<Secret<String>> {
    let text = Secret::new(match &input.profile.protocol {
        Protocol::OpenVpn | Protocol::AmneziaWg | Protocol::Custom { .. } => return None,
        Protocol::Vmess { alter_id, cipher } => vmess(input, *alter_id, cipher.as_deref())?,
        _ => url(input)?,
    });
    let parsed = parse_link(text.expose()).ok()?;
    same(&parsed, input).then_some(text)
}

/// The order of options has no meaning, and VMess JSON does not keep it.
fn same(a: &ImportedProfile, b: &ImportedProfile) -> bool {
    let sorted = |input: &ImportedProfile| {
        let mut options = input.options.expose().clone();
        options.sort();
        Secret::new(options)
    };
    a.profile == b.profile && a.credentials == b.credentials && sorted(a) == sorted(b)
}

fn vmess(input: &ImportedProfile, alter_id: u32, cipher: Option<&str>) -> Option<String> {
    let Credentials::Uuid(id) = &input.credentials else {
        return None;
    };
    let p = &input.profile;
    // Other clients expect every field, numbers as text included.
    let mut fields = json!({
        "v": "2",
        "ps": p.name.as_deref().unwrap_or_default(),
        "add": p.host,
        "port": p.port.to_string(),
        "id": id.expose().to_string(),
        "aid": alter_id.to_string(),
        "scy": cipher.unwrap_or_default(),
        "net": p.transport.as_deref().unwrap_or_default(),
        "tls": p.security.as_deref().unwrap_or_default(),
        "sni": p.server_name.as_deref().unwrap_or_default(),
    });
    for (key, value) in input.options.expose() {
        if fields.get(key).is_some() {
            return None;
        }
        fields[key.as_str()] = json!(value);
    }
    let text = Zeroizing::new(fields.to_string());
    Some(format!("vmess://{}", STANDARD.encode(text.as_bytes())))
}

fn url(input: &ImportedProfile) -> Option<String> {
    let p = &input.profile;
    let https = matches!(p.protocol, Protocol::Http) && p.security.as_deref() == Some("tls");
    let (scheme, user) = match (&p.protocol, &input.credentials) {
        (Protocol::Socks, _) => ("socks", login(&input.credentials)?),
        (Protocol::Http, _) if https => ("https", login(&input.credentials)?),
        (Protocol::Http, _) => ("http", login(&input.credentials)?),
        (Protocol::Vless, Credentials::Uuid(id)) => ("vless", id.expose().to_string()),
        (Protocol::Trojan, Credentials::Password(pw)) => ("trojan", enc(pw.expose())),
        (Protocol::Hysteria2, Credentials::Password(pw)) => ("hysteria2", enc(pw.expose())),
        (Protocol::Tuic, Credentials::Tuic { uuid, password }) => (
            "tuic",
            format!("{}:{}", uuid.expose(), enc(password.expose())),
        ),
        (Protocol::Shadowsocks { method }, Credentials::Password(pw)) => (
            "ss",
            // SIP002: only the 2022 ciphers are written as plain text.
            if method.starts_with("2022-") {
                format!("{method}:{}", enc(pw.expose()))
            } else {
                let user = Zeroizing::new(format!("{method}:{}", pw.expose()));
                URL_SAFE_NO_PAD.encode(user.as_bytes())
            },
        ),
        _ => return None,
    };
    let at = if user.is_empty() { "" } else { "@" };
    let host = if p.host.contains(':') {
        format!("[{}]", p.host)
    } else {
        p.host.clone()
    };
    let mut query = Vec::new();
    for (key, value) in [
        ("type", &p.transport),
        ("security", if https { &None } else { &p.security }),
        ("sni", &p.server_name),
    ] {
        if let Some(value) = value {
            query.push(format!("{key}={}", enc(value)));
        }
    }
    for (key, value) in input.options.expose() {
        query.push(format!("{}={}", enc(key), enc(value)));
    }
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{}", query.join("&"))
    };
    let name = p.name.as_deref().map(|name| format!("#{}", enc(name)));
    Some(format!(
        "{scheme}://{user}{at}{host}:{}{query}{}",
        p.port,
        name.unwrap_or_default()
    ))
}

fn login(credentials: &Credentials) -> Option<String> {
    match credentials {
        Credentials::Anonymous => Some(String::new()),
        Credentials::Login { username, password } => Some(format!(
            "{}:{}",
            enc(username.expose()),
            enc(password.expose())
        )),
        _ => None,
    }
}

/// Dark modules of a square QR code, row by row, without the quiet zone.
#[allow(missing_debug_implementations)] // The picture is the secret link.
pub struct Qr {
    pub width: usize,
    pub dark: Secret<Vec<bool>>,
}

/// `None` when the link is too long for a QR code.
pub fn qr(link: &Secret<String>) -> Option<Qr> {
    let code =
        qrcode::QrCode::with_error_correction_level(link.expose(), qrcode::EcLevel::L).ok()?;
    Some(Qr {
        width: code.width(),
        dark: Secret::new(
            code.into_colors()
                .into_iter()
                .map(|color| color == qrcode::Color::Dark)
                .collect(),
        ),
    })
}
