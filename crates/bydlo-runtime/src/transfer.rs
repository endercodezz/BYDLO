//! `.bydlo` export and import (ADR-0014). The format and its cryptography live in
//! `bydlo_core::transfer`; this module reads the stores, writes the file atomically and adds
//! imported profiles through the regular import path. No network, no logging of paths,
//! passwords or contents.
use crate::{
    profiles::{ProfileError, Profiles},
    storage::{Accent, AndroidOptions, Settings, Store, Theme, atomic},
};
use bydlo_core::{
    generate,
    import::Subscription,
    limits::IMPORT_BYTES,
    transfer::{self, Cost, NONCE, SALT},
};
pub use bydlo_core::{
    profile::Secret,
    transfer::{
        Appearance, Contents, Error as FormatError, Exclusions, MAGIC, MIN_PASSWORD, Preview,
    },
};
/// Android: files, images and text through the activity.
pub use bydlo_platform::documents;
use bydlo_platform::{KeyStore, OsKeyring};
use std::{collections::BTreeSet, fs::File, io::Read, path::Path};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Format(#[from] FormatError),
    /// A secret could not be read: an incomplete file is worse than none (lesson of 0.4 #344).
    #[error("cannot read every saved profile")]
    Profiles(#[from] ProfileError),
    #[error("cannot read or write the file")]
    File,
    #[error("secure randomness unavailable")]
    Random,
    /// The list is free text on Android. It must not be left out of a file silently.
    #[error("invalid list of excluded Android apps")]
    Packages,
}

/// Seal every saved profile, subscription and exclusion (and optionally the appearance) into `path`. The previous file
/// survives any failure: the bytes go to a temporary file first (lesson of 0.4 #334).
pub fn export(
    store: &Store,
    path: &Path,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<usize, Error> {
    export_with(store, OsKeyring, path, password, with_appearance)
}
pub(crate) fn export_with(
    store: &Store,
    keys: impl KeyStore,
    path: &Path,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<usize, Error> {
    let (bytes, count) = seal_with(store, keys, password, with_appearance)?;
    atomic(path, &bytes).map_err(|_| Error::File)?;
    Ok(count)
}

/// Seal every saved profile into the bytes of a `.bydlo` file and count the profiles. For
/// platforms that write through a document provider instead of a path (Android).
pub fn seal(
    store: &Store,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<(Vec<u8>, usize), Error> {
    seal_with(store, OsKeyring, password, with_appearance)
}
fn seal_with(
    store: &Store,
    keys: impl KeyStore,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<(Vec<u8>, usize), Error> {
    if password.expose().chars().count() < MIN_PASSWORD {
        return Err(FormatError::WeakPassword.into());
    }
    let settings = store
        .settings()
        .map_err(|e| Error::Profiles(ProfileError::Store(e)))?;
    let exclusions = exclusions(&settings)?;
    let (profiles, feeds) = Profiles::export_with(store, keys)?;
    let contents = Contents {
        profiles,
        feeds,
        exclusions,
        appearance: with_appearance.then(|| appearance(&settings)),
    };
    let mut salt = [0; SALT];
    let mut nonce = [0; NONCE];
    getrandom::fill(&mut salt).map_err(|_| Error::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let bytes = transfer::seal(&contents, password, Cost::default(), salt, nonce)?;
    Ok((bytes, contents.count()))
}

/// Read and authenticate a file. Nothing is written until [`apply`].
pub fn open(path: &Path, password: &Secret<String>) -> Result<Contents, Error> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| Error::File)?;
    open_bytes(&zeroize::Zeroizing::new(bytes), password)
}

/// Authenticate and validate the bytes of a `.bydlo` file read from a document provider.
pub fn open_bytes(bytes: &[u8], password: &Secret<String>) -> Result<Contents, Error> {
    Ok(transfer::open(bytes, password)?)
}

/// Outcome of [`apply`].
#[allow(missing_debug_implementations)]
pub struct Applied {
    pub profiles: Profiles,
    /// Index of the first added profile.
    pub first: usize,
    /// Profiles that were added; identical ones are skipped.
    pub added: usize,
}

/// Add the profiles and subscriptions of `contents`; existing ones are never replaced or removed.
/// `active` pins the selected profile like a regular import.
pub fn apply(
    store: &Store,
    current: &Profiles,
    contents: Contents,
    active: Option<usize>,
) -> Result<Applied, Error> {
    apply_with(store, OsKeyring, current, contents, active)
}
pub(crate) fn apply_with(
    store: &Store,
    keys: impl KeyStore,
    current: &Profiles,
    contents: Contents,
    active: Option<usize>,
) -> Result<Applied, Error> {
    // Reject an unfiltered import if a future Android caller skips the preview.
    #[cfg(target_os = "android")]
    let contents = {
        let mut contents = contents;
        if contents.remove_desktop_profiles() != 0 {
            return Err(FormatError::Damaged.into());
        }
        contents
    };
    let before = current.items().count();
    if contents.count() == 0 {
        return Ok(Applied {
            profiles: current.clone(),
            first: before,
            added: 0,
        });
    }
    let data = Subscription {
        profiles: contents.profiles,
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    };
    match current.import_transfer(store, keys, data, contents.feeds, active) {
        Ok((profiles, first)) => {
            let added = profiles.items().count() - first;
            Ok(Applied {
                profiles,
                first,
                added,
            })
        }
        Err(ProfileError::Duplicate) => Ok(Applied {
            profiles: current.clone(),
            first: before,
            added: 0,
        }),
        Err(e) => Err(e.into()),
    }
}

/// Apply a transferred appearance to `settings`; invalid values keep the current ones.
pub fn apply_appearance(settings: &mut Settings, appearance: &Appearance) {
    settings.theme = match appearance.theme.as_str() {
        "light" => Theme::Light,
        "dark" => Theme::Dark,
        _ => Theme::System,
    };
    if let Some(accent) = Accent::from_name(&appearance.accent) {
        settings.accent = accent;
    }
    settings.tinted = appearance.tinted;
}

/// Lists for this platform: program names mean nothing on Android, packages nothing elsewhere.
pub fn usable(exclusions: &Exclusions, android: bool) -> Exclusions {
    let mut usable = exclusions.clone();
    if android {
        usable.apps.clear();
    } else {
        usable.packages.clear();
    }
    usable
}

/// Add transferred exclusions to the user's own. False, with nothing changed, when the result
/// would be longer than BYDLO accepts.
#[must_use]
pub fn add_exclusions(settings: &mut Settings, exclusions: &Exclusions, android: bool) -> bool {
    let new = usable(exclusions, android);
    let network = &settings.network;
    let join = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
        a.union(b).cloned().collect::<Vec<_>>().join(",")
    };
    let options = settings.android.clone().unwrap_or_default();
    let (Some(domains), Some(apps), Some(old)) = (
        generate::parse_domains(&join(&network.domains, &new.domains)),
        generate::parse_apps(&join(&network.apps, &new.apps)),
        generate::parse_packages(&options.excluded_apps),
    ) else {
        return false;
    };
    let packages = old
        .union(&new.packages)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if generate::parse_packages(&packages).is_none() {
        return false;
    }
    settings.network.domains = domains;
    settings.network.apps = apps;
    if !new.packages.is_empty() {
        settings.android = Some(AndroidOptions {
            excluded_apps: packages,
            ..options
        });
    }
    true
}

fn exclusions(settings: &Settings) -> Result<Exclusions, Error> {
    let packages = settings.android.as_ref().map(|a| a.excluded_apps.as_str());
    Ok(Exclusions {
        domains: settings.network.domains.clone(),
        apps: settings.network.apps.clone(),
        packages: generate::parse_packages(packages.unwrap_or_default()).ok_or(Error::Packages)?,
    })
}

fn appearance(settings: &Settings) -> Appearance {
    Appearance {
        theme: match settings.theme {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
        .into(),
        accent: settings.accent.0.to_string(),
        tinted: settings.tinted,
    }
}

#[cfg(test)]
mod tests;
