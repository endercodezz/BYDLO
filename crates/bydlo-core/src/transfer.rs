//! `.bydlo` transfer files (ADR-0014): every profile with its secrets, the subscriptions with their
//! addresses, the exclusions and optionally the appearance, sealed with a key derived from the user's password. No I/O: randomness comes from the caller.
//!
//! Layout: `BYDLO-transfer` · format version (u8) · Argon2id memory KiB, iterations,
//! lanes (u32 LE each) · salt (16) · nonce (24) · XChaCha20-Poly1305 ciphertext of the JSON body.
//! The whole header is the AEAD associated data.
use crate::{
    generate::{Rules, parse_packages},
    limits::IMPORT_BYTES,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret},
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8] = b"BYDLO-transfer";
/// Envelope and body format written by this release. Version 1 has neither subscriptions nor
/// exclusions and is still read.
pub const FORMAT: u8 = 2;
const OLDEST: u8 = 1;
pub const SALT: usize = 16;
pub const NONCE: usize = 24;
const HEADER: usize = MAGIC.len() + 1 + 12 + SALT + NONCE;
/// Shorter passwords are refused on export.
pub const MIN_PASSWORD: usize = 8;
/// Upper bounds accepted on import, so a foreign file cannot exhaust memory or time.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_ITERATIONS: u32 = 10;
const MAX_LANES: u32 = 4;
const MAX_PROFILES: usize = 4096;
const MAX_NAME: usize = 80;
const MAX_ADDRESS: usize = 8192;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("not a BYDLO transfer file")]
    NotTransfer,
    #[error("the file was made by a newer BYDLO; update BYDLO")]
    Future,
    #[error("unsupported key derivation parameters")]
    Params,
    #[error("wrong password or damaged file")]
    Password,
    #[error("damaged or invalid transfer contents")]
    Damaged,
    #[error("file too large")]
    TooLarge,
    #[error("password too short")]
    WeakPassword,
}

/// Argon2id cost. The default runs on a weak Android device in a few seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}
impl Default for Cost {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            lanes: 1,
        }
    }
}

/// Theme, accent and surface palette as the desktop stores them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Appearance {
    /// `system`, `light` or `dark`.
    pub theme: String,
    /// `#rrggbb` or a preset name.
    pub accent: String,
    pub tinted: bool,
}

/// A subscription with the servers of its last download.
#[allow(missing_debug_implementations)] // The address often holds an access key.
pub struct Feed {
    pub name: String,
    pub address: Secret<Zeroizing<String>>,
    pub profiles: Vec<ImportedProfile>,
}

/// The rules for a subscription that the user adds or a file brings.
pub fn valid_feed(name: &str, address: &str) -> bool {
    !name.trim().is_empty()
        && name.trim() == name
        && name.chars().count() <= MAX_NAME
        && !name.chars().any(char::is_control)
        && !name.contains("://")
        && address.len() <= MAX_ADDRESS
        && !address.chars().any(char::is_whitespace)
        && url::Url::parse(address).is_ok_and(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

/// Traffic outside the VPN. Program names and Android packages do not fit the other platform,
/// so each has its own list.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Exclusions {
    pub domains: BTreeSet<String>,
    pub apps: BTreeSet<String>,
    pub packages: BTreeSet<String>,
}
impl Exclusions {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn valid(&self) -> bool {
        let rules = Rules {
            domains: self.domains.clone(),
            apps: self.apps.clone(),
            dns: None,
        };
        let packages: Vec<_> = self.packages.iter().map(String::as_str).collect();
        rules.valid() && parse_packages(&packages.join(",")).as_ref() == Some(&self.packages)
    }
}

#[allow(missing_debug_implementations)] // ADR-0005: holds secrets.
#[derive(Default)]
pub struct Contents {
    /// Profiles outside subscriptions.
    pub profiles: Vec<ImportedProfile>,
    pub feeds: Vec<Feed>,
    pub exclusions: Exclusions,
    pub appearance: Option<Appearance>,
}

/// What an import shows before anything is written: names and protocols only. A subscription
/// has its name and the number of servers, never the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub profiles: Vec<(String, &'static str)>,
    pub feeds: Vec<(String, usize)>,
    pub exclusions: Exclusions,
    pub appearance: bool,
}
impl Contents {
    /// Every profile, those of subscriptions included.
    pub fn count(&self) -> usize {
        self.profiles.len() + self.feeds.iter().map(|f| f.profiles.len()).sum::<usize>()
    }

    /// ADR-0017: desktop JSON is never imported on Android, including from subscriptions.
    /// The caller displays the skipped count before the user accepts the rest.
    pub fn remove_desktop_profiles(&mut self) -> usize {
        let before = self.count();
        let supported =
            |item: &ImportedProfile| !matches!(item.profile.protocol, Protocol::Custom { .. });
        self.profiles.retain(supported);
        self.feeds.retain_mut(|feed| {
            feed.profiles.retain(supported);
            !feed.profiles.is_empty()
        });
        before - self.count()
    }

    pub fn preview(&self) -> Preview {
        Preview {
            feeds: self
                .feeds
                .iter()
                .map(|feed| (feed.name.clone(), feed.profiles.len()))
                .collect(),
            exclusions: self.exclusions.clone(),
            profiles: self
                .profiles
                .iter()
                .map(|p| {
                    let profile = &p.profile;
                    let name = profile
                        .name
                        .as_deref()
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or(&profile.host)
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(MAX_NAME)
                        .collect();
                    (name, protocol_label(&profile.protocol))
                })
                .collect(),
            appearance: self.appearance.is_some(),
        }
    }
}

pub fn protocol_label(protocol: &Protocol) -> &'static str {
    match protocol {
        Protocol::Socks => "SOCKS",
        Protocol::Http => "HTTP",
        Protocol::Vless => "VLESS",
        Protocol::Vmess { .. } => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks { .. } => "Shadowsocks",
        Protocol::Hysteria2 => "Hysteria 2",
        Protocol::Tuic => "TUIC",
        Protocol::OpenVpn => "OpenVPN",
        Protocol::AmneziaWg => "AmneziaWG",
        Protocol::Custom { engine } => match engine {
            crate::engine::Engine::SingBox => "sing-box JSON",
            crate::engine::Engine::Xray => "Xray JSON",
        },
    }
}

// Private wire format. Secret values never get serde implementations of their own.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u8,
    profiles: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subscriptions: Vec<FeedEntry>,
    #[serde(default, skip_serializing_if = "Exclusions::is_empty")]
    exclusions: Exclusions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    appearance: Option<Appearance>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedEntry {
    name: String,
    address: String,
    profiles: Vec<Entry>,
}
impl Drop for FeedEntry {
    fn drop(&mut self) {
        self.address.zeroize();
    }
}
impl FeedEntry {
    fn into_feed(mut self) -> Result<Feed, Error> {
        // A subscription is identified by its servers, so an empty one cannot exist.
        if self.profiles.is_empty() || !valid_feed(&self.name, &self.address) {
            return Err(Error::Damaged);
        }
        Ok(Feed {
            name: std::mem::take(&mut self.name),
            address: Secret::new(Zeroizing::new(std::mem::take(&mut self.address))),
            profiles: profiles(std::mem::take(&mut self.profiles))?,
        })
    }
}
fn profiles(entries: Vec<Entry>) -> Result<Vec<ImportedProfile>, Error> {
    entries.into_iter().map(Entry::into_profile).collect()
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    profile: Profile,
    credentials: Wire,
    options: Vec<(String, String)>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Wire {
    Anonymous,
    Login { username: String, password: String },
    Uuid(String),
    Password(String),
    Tuic { uuid: String, password: String },
    OpenVpn(String),
    AmneziaWg(String),
    Custom(String),
}
impl Drop for Entry {
    fn drop(&mut self) {
        match &mut self.credentials {
            Wire::Anonymous => (),
            Wire::Login { username, password } => {
                username.zeroize();
                password.zeroize();
            }
            Wire::Tuic { uuid, password } => {
                uuid.zeroize();
                password.zeroize();
            }
            Wire::Uuid(s)
            | Wire::Password(s)
            | Wire::OpenVpn(s)
            | Wire::AmneziaWg(s)
            | Wire::Custom(s) => s.zeroize(),
        }
        for (k, v) in &mut self.options {
            k.zeroize();
            v.zeroize();
        }
    }
}
impl Entry {
    fn new(input: &ImportedProfile) -> Self {
        let credentials = match &input.credentials {
            Credentials::Anonymous => Wire::Anonymous,
            Credentials::Login { username, password } => Wire::Login {
                username: username.expose().clone(),
                password: password.expose().clone(),
            },
            Credentials::Uuid(id) => Wire::Uuid(id.expose().to_string()),
            Credentials::Password(s) => Wire::Password(s.expose().clone()),
            Credentials::Tuic { uuid, password } => Wire::Tuic {
                uuid: uuid.expose().to_string(),
                password: password.expose().clone(),
            },
            Credentials::OpenVpn(s) => Wire::OpenVpn(s.expose().clone()),
            Credentials::AmneziaWg(s) => Wire::AmneziaWg(s.expose().clone()),
            Credentials::Custom(s) => Wire::Custom(s.expose().clone()),
        };
        Self {
            profile: input.profile.clone(),
            credentials,
            options: input.options.expose().clone(),
        }
    }
    /// Validate like a fresh import: a modified file must not smuggle in what import refuses.
    fn into_profile(self) -> Result<ImportedProfile, Error> {
        let profile = &self.profile;
        if crate::import::host(&profile.host).ok().as_deref() != Some(profile.host.as_str()) {
            return Err(Error::Damaged);
        }
        let uuid = |s: &str| s.parse().map(Secret::new).map_err(|_| Error::Damaged);
        let credentials = match (&profile.protocol, &self.credentials) {
            (Protocol::OpenVpn, Wire::OpenVpn(text)) => {
                crate::openvpn::parse(text).map_err(|_| Error::Damaged)?;
                Credentials::OpenVpn(Secret::new(text.clone()))
            }
            (Protocol::AmneziaWg, Wire::AmneziaWg(text)) => {
                crate::tunnel_import::wireguard(text).map_err(|_| Error::Damaged)?;
                Credentials::AmneziaWg(Secret::new(text.clone()))
            }
            (Protocol::Custom { engine }, Wire::Custom(text)) => {
                crate::custom::check(*engine, text).map_err(|_| Error::Damaged)?;
                Credentials::Custom(Secret::new(text.clone()))
            }
            (Protocol::OpenVpn | Protocol::AmneziaWg | Protocol::Custom { .. }, _)
            | (_, Wire::OpenVpn(_) | Wire::AmneziaWg(_) | Wire::Custom(_)) => {
                return Err(Error::Damaged);
            }
            (_, Wire::Anonymous) => Credentials::Anonymous,
            (_, Wire::Login { username, password }) => Credentials::Login {
                username: Secret::new(username.clone()),
                password: Secret::new(password.clone()),
            },
            (_, Wire::Uuid(id)) => Credentials::Uuid(uuid(id)?),
            (_, Wire::Password(s)) => Credentials::Password(Secret::new(s.clone())),
            (_, Wire::Tuic { uuid: id, password }) => Credentials::Tuic {
                uuid: uuid(id)?,
                password: Secret::new(password.clone()),
            },
        };
        Ok(ImportedProfile {
            profile: self.profile.clone(),
            credentials,
            options: Secret::new(self.options.clone()),
        })
    }
}

fn header(version: u8, cost: Cost, salt: &[u8; SALT], nonce: &[u8; NONCE]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    out.extend_from_slice(MAGIC);
    out.push(version);
    for value in [cost.memory_kib, cost.iterations, cost.lanes] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out
}

fn cipher(password: &Secret<String>, cost: Cost, salt: &[u8]) -> Result<XChaCha20Poly1305, Error> {
    let params = Params::new(cost.memory_kib, cost.iterations, cost.lanes, Some(32))
        .map_err(|_| Error::Params)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.expose().as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::Params)?;
    XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Params)
}

/// Seal `contents`. `salt` and `nonce` must be fresh random bytes from the caller.
pub fn seal(
    contents: &Contents,
    password: &Secret<String>,
    cost: Cost,
    salt: [u8; SALT],
    nonce: [u8; NONCE],
) -> Result<Vec<u8>, Error> {
    if password.expose().chars().count() < MIN_PASSWORD {
        return Err(Error::WeakPassword);
    }
    let body = Body {
        version: FORMAT,
        profiles: contents.profiles.iter().map(Entry::new).collect(),
        subscriptions: contents
            .feeds
            .iter()
            .map(|feed| FeedEntry {
                name: feed.name.clone(),
                address: feed.address.expose().to_string(),
                profiles: feed.profiles.iter().map(Entry::new).collect(),
            })
            .collect(),
        exclusions: contents.exclusions.clone(),
        appearance: contents.appearance.clone(),
    };
    let json = crate::secret_json::to_vec(&body).map_err(|_| Error::Damaged)?;
    // Validate the exact body before an export can replace an existing file.
    into_contents(body, FORMAT)?;
    validate_cost(cost)?;
    let aad = header(FORMAT, cost, &salt, &nonce);
    let sealed = cipher(password, cost, &salt)?
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &json,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Damaged)?;
    let out = [aad, sealed].concat();
    if out.len() > IMPORT_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Check the header without the password: fails fast on other files and newer formats.
pub fn check(bytes: &[u8]) -> Result<(), Error> {
    parse_header(bytes).map(drop)
}

/// Parts of a file after a valid header; `aad` is the header itself.
struct Parsed<'a> {
    version: u8,
    cost: Cost,
    salt: &'a [u8],
    nonce: &'a [u8],
    sealed: &'a [u8],
    aad: &'a [u8],
}

fn validate_cost(cost: Cost) -> Result<(), Error> {
    if cost.memory_kib > MAX_MEMORY_KIB
        || cost.iterations > MAX_ITERATIONS
        || !(1..=MAX_LANES).contains(&cost.lanes)
    {
        return Err(Error::Params);
    }
    Ok(())
}

fn parse_header(bytes: &[u8]) -> Result<Parsed<'_>, Error> {
    if bytes.len() > IMPORT_BYTES {
        return Err(Error::TooLarge);
    }
    let rest = bytes.strip_prefix(MAGIC).ok_or(Error::NotTransfer)?;
    let (&version, rest) = rest.split_first().ok_or(Error::NotTransfer)?;
    if version > FORMAT {
        return Err(Error::Future);
    }
    if version < OLDEST {
        return Err(Error::NotTransfer);
    }
    let (numbers, rest) = rest.split_at_checked(12).ok_or(Error::Damaged)?;
    let number = |i: usize| {
        let mut b = [0u8; 4];
        b.copy_from_slice(&numbers[i * 4..i * 4 + 4]);
        u32::from_le_bytes(b)
    };
    let cost = Cost {
        memory_kib: number(0),
        iterations: number(1),
        lanes: number(2),
    };
    validate_cost(cost)?;
    let (salt, rest) = rest.split_at_checked(SALT).ok_or(Error::Damaged)?;
    let (nonce, sealed) = rest.split_at_checked(NONCE).ok_or(Error::Damaged)?;
    Ok(Parsed {
        version,
        cost,
        salt,
        nonce,
        sealed,
        aad: &bytes[..HEADER],
    })
}

/// Authenticate and validate a transfer file. Nothing is returned on any error.
pub fn open(bytes: &[u8], password: &Secret<String>) -> Result<Contents, Error> {
    let Parsed {
        version,
        cost,
        salt,
        nonce,
        sealed,
        aad,
    } = parse_header(bytes)?;
    let json = Zeroizing::new(
        cipher(password, cost, salt)?
            .decrypt(
                nonce.try_into().map_err(|_| Error::Damaged)?,
                Payload { msg: sealed, aad },
            )
            .map_err(|_| Error::Password)?,
    );
    let body: Body = serde_json::from_slice(&json).map_err(|_| Error::Damaged)?;
    into_contents(body, version)
}

fn into_contents(body: Body, version: u8) -> Result<Contents, Error> {
    if body.version > FORMAT {
        return Err(Error::Future);
    }
    // Every accepted subscription has at least one profile. The total profile
    // limit therefore bounds both subscriptions and individual servers.
    let count = body.subscriptions.iter().map(|f| f.profiles.len());
    if body.version != version
        || body.profiles.len() + count.sum::<usize>() > MAX_PROFILES
        || !body.exclusions.valid()
        || (version == 1 && !(body.subscriptions.is_empty() && body.exclusions.is_empty()))
    {
        return Err(Error::Damaged);
    }
    if let Some(appearance) = &body.appearance
        && !matches!(appearance.theme.as_str(), "system" | "light" | "dark")
    {
        return Err(Error::Damaged);
    }
    Ok(Contents {
        profiles: profiles(body.profiles)?,
        feeds: body
            .subscriptions
            .into_iter()
            .map(FeedEntry::into_feed)
            .collect::<Result<_, _>>()?,
        exclusions: body.exclusions,
        appearance: body.appearance,
    })
}

#[cfg(test)]
mod tests;
