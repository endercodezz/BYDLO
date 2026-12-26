//! One import path for text from the clipboard, files, QR images and other apps. Shared by the
//! desktop app and Android.
use crate::{
    profiles::{ProfileError, Profiles},
    storage::Store,
};
use bydlo_core::{
    config_import::{Warning, clash},
    custom,
    generate::amneziawg_conf,
    import::SkippedLine,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret},
    tunnel_import::{Invalid, WireGuard, wireguard, wireguard_link},
};
pub use bydlo_core::{
    generate::Error as ConfigError,
    import::{ImportError, Subscription, parse_qr_image, parse_subscription},
    openvpn,
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("no supported links or subscription")]
    Links,
    #[error("unsupported profile options")]
    UnsupportedOptions,
    #[error("invalid or unsupported AmneziaWG configuration")]
    AmneziaWg,
    #[error("OpenVPN file refused")]
    OpenVpn,
    #[error("own JSON refused: {0}")]
    Custom(#[from] bydlo_core::custom::Refused),
}

#[allow(missing_debug_implementations)] // Holds credentials (ADR-0005).
pub enum Parsed {
    Ready(Subscription),
    /// An OpenVPN file that still needs a login, with its profile name.
    Login(Box<openvpn::Config>, Option<String>),
}

pub fn unsupported_options(error: &ImportError) -> bool {
    matches!(error, ImportError::UnsupportedOptions)
        || matches!(error, ImportError::Line { source, .. } if **source == ImportError::UnsupportedOptions)
}

/// Recognize tunnel files before link parsing. `name` is the file name without extension.
pub fn parse_text(text: &str, name: Option<String>) -> Result<Parsed, Error> {
    let config = text.trim_start_matches('\u{feff}');
    let trimmed = config.trim();
    if !trimmed.contains(['\n', '\r'])
        && trimmed
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("wireguard"))
    {
        // The name in the link describes the server better than the name of its file.
        let name = trimmed
            .split_once('#')
            .map(|(_, name)| bydlo_core::import::label(name))
            .filter(|label| !label.trim().is_empty())
            .or(name);
        return wireguard_link(trimmed)
            .and_then(|wg| device_profile(wg, name))
            .map(Parsed::Ready)
            .map_err(|_| Error::AmneziaWg);
    }
    if let Some(engine) = custom::detect(config) {
        return Ok(Parsed::Ready(Subscription {
            profiles: vec![custom::profile(engine, config, name)?],
            skipped: Vec::new(),
            clash_warnings: Vec::new(),
        }));
    }
    // Look for a mapping key, not a URL containing "proxies" or a file extension.
    if config.lines().any(|line| {
        let line = line.trim_start().trim_start_matches('{').trim_start();
        line.split_once(':')
            .is_some_and(|(key, _)| matches!(key.trim(), "proxies" | "\"proxies\"" | "'proxies'"))
    }) {
        let list = clash(config).map_err(|_| Error::Links)?;
        return Ok(Parsed::Ready(Subscription {
            profiles: list.profiles,
            skipped: Vec::new(),
            clash_warnings: list.warnings,
        }));
    }
    if config.lines().any(|line| {
        line.split('#')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("[Interface]"))
    }) {
        return amneziawg_import(config, name)
            .map(Parsed::Ready)
            .map_err(|_| Error::AmneziaWg);
    }
    if !is_openvpn(config) {
        return parse_subscription(text)
            .map(Parsed::Ready)
            .map_err(|error| {
                if unsupported_options(&error) {
                    Error::UnsupportedOptions
                } else {
                    Error::Links
                }
            });
    }
    let config = openvpn::parse(config).map_err(|_| Error::OpenVpn)?;
    if config.needs_credentials() {
        return Ok(Parsed::Login(Box::new(config), name));
    }
    openvpn_import(config, name)
        .map(Parsed::Ready)
        .map_err(|_| Error::OpenVpn)
}

/// Counts only. Never pass profile fields or parser input to a notice.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub invalid: usize,
    pub duplicates: usize,
    pub ignored_options: usize,
    pub extra_sections: bool,
}

impl ImportReport {
    /// Without duplicates: only the saved list tells how many there were.
    pub fn of(data: &Subscription) -> Self {
        let mut report = Self {
            invalid: data.skipped.len(),
            ..Self::default()
        };
        for warning in &data.clash_warnings {
            match warning {
                Warning::Skipped(_) => report.invalid += 1,
                Warning::Options(_) => report.ignored_options += 1,
                Warning::ExtraSections => report.extra_sections = true,
            }
        }
        report
    }

    /// Whether a subscription lost something. Every Clash file has other sections, and
    /// repeated servers are no loss.
    pub fn incomplete(&self) -> bool {
        self.invalid > 0 || self.ignored_options > 0
    }
}

/// Outcome of [`add`].
#[allow(missing_debug_implementations)]
pub struct Added {
    pub profiles: Profiles,
    /// The profile to select: the first new one, or `active`.
    pub index: usize,
    pub report: ImportReport,
}

/// Add `data` to `profiles`, in memory only without a `store`. `active` keeps the selected
/// profile of a running connection.
pub fn add(
    mut profiles: Profiles,
    store: Option<&Store>,
    data: Subscription,
    active: Option<usize>,
) -> Result<Added, ProfileError> {
    let mut report = ImportReport::of(&data);
    let count = data.profiles.len();
    let first = if let Some(store) = store {
        let (saved, index) = profiles.import(store, data, active)?;
        profiles = saved;
        index
    } else {
        profiles.append(data)?
    };
    report.duplicates = count.saturating_sub(profiles.labels().len() - first);
    Ok(Added {
        report,
        index: active.unwrap_or(first),
        profiles,
    })
}

/// Several files as one import. A file without a usable profile counts as a skipped entry. If
/// there is no profile at all, the first error is the result, or `empty` without any.
pub fn merge<E>(
    files: impl IntoIterator<Item = Result<Subscription, E>>,
    empty: E,
) -> Result<Subscription, E> {
    let mut all = Subscription {
        profiles: Vec::new(),
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    };
    let mut first = None;
    for (index, file) in files.into_iter().enumerate() {
        match file {
            Ok(data) => {
                all.profiles.extend(data.profiles);
                all.skipped.extend(data.skipped);
                all.clash_warnings.extend(data.clash_warnings);
            }
            Err(error) => {
                first = first.or(Some(error));
                all.skipped.push(SkippedLine {
                    number: index + 1,
                    error: ImportError::Link,
                });
            }
        }
    }
    if all.profiles.is_empty() {
        return Err(first.unwrap_or(empty));
    }
    Ok(all)
}

/// Import a device profile without resolving peer names or exposing keys in metadata.
pub fn amneziawg_import(text: &str, name: Option<String>) -> Result<Subscription, Invalid> {
    device_profile(wireguard(text)?, name)
}

fn device_profile(wg: WireGuard, name: Option<String>) -> Result<Subscription, Invalid> {
    let (host, port) = wg.peers.first().ok_or(Invalid(1))?.endpoint.clone();
    Ok(Subscription {
        profiles: vec![ImportedProfile {
            profile: Profile {
                name,
                host,
                port,
                protocol: Protocol::AmneziaWg,
                transport: None,
                security: None,
                server_name: None,
            },
            credentials: Credentials::AmneziaWg(amneziawg_conf(&wg)),
            options: Secret::new(Vec::new()),
        }],
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    })
}

/// True when the text looks like an OpenVPN file rather than links or a subscription.
fn is_openvpn(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line == "client" || line == "tls-client" || line.starts_with("remote ")
    })
}

/// One OpenVPN profile as an import batch. The caller attaches a login first if needed.
pub fn openvpn_import(
    config: openvpn::Config,
    name: Option<String>,
) -> Result<Subscription, openvpn::Error> {
    if config.needs_credentials() {
        return Err(openvpn::Error::Missing("login"));
    }
    Ok(Subscription {
        profiles: vec![config.into_profile(name)?],
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    })
}
