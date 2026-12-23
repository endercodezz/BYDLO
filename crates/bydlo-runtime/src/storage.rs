//! Versioned public state. Recovery is explicit and preserves the damaged original.
use bydlo_core::{
    color::{self, Rgb},
    generate::{self, Rules},
    profile::Profile,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Ru,
    En,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

/// Any accent colour, saved as `#rrggbb`. The names of the first three
/// presets from earlier versions are still read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accent(pub Rgb);

impl Accent {
    pub const IRIS: Self = Self(color::PRESETS[0].0);
    pub const JADE: Self = Self(color::PRESETS[1].0);
    pub const COPPER: Self = Self(color::PRESETS[2].0);

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "iris" => Some(Self::IRIS),
            "jade" => Some(Self::JADE),
            "copper" => Some(Self::COPPER),
            hex => Rgb::parse(hex).map(Self),
        }
    }
}
impl Default for Accent {
    fn default() -> Self {
        Self::JADE
    }
}
impl Serialize for Accent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}
impl<'de> Deserialize<'de> for Accent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_name(&text).ok_or_else(|| serde::de::Error::custom("invalid accent"))
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// None keeps the default distinct from an explicit choice before 0.4 migration.
    pub language: Option<Language>,
    pub auto_update_subscriptions: bool,
    /// Local Linux consent, set only while holding the profile writer lock.
    #[serde(default)]
    pub linux_key_file: bool,
    pub theme: Theme,
    pub accent: Accent,
    pub tinted: bool,
    #[serde(default)]
    pub reduce_motion: bool,
    pub tray: bool,
    pub retry: bool,
    pub bypass: bool,
    pub system_proxy: bool,
    /// "Whole device" (TUN through the helper) for sing-box and Xray profiles (#702).
    #[serde(default)]
    pub device_mode: bool,
    /// Stable ID of the profile the user chose last. Cleared together with that profile, so
    /// nothing connects to a server that nobody chose (#772).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    #[serde(default)]
    pub connect_at_start: bool,
    /// Settings → Advanced. Absent while everything has its default value.
    #[serde(default, skip_serializing_if = "Network::is_default")]
    pub network: Network,
    /// Settings → Advanced: engine files that the user chose instead of the bundled ones.
    #[serde(default, skip_serializing_if = "EnginePaths::is_default")]
    pub engine_paths: EnginePaths,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_port: Option<u16>,
    /// Tools → TgWsProxy → Advanced. Absent while everything has its default value.
    #[serde(default, skip_serializing_if = "TelegramOptions::is_default")]
    pub telegram: TelegramOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<AndroidOptions>,
    /// Stable ID of the last successful Android device connection. No credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_android_vpn: Option<String>,
}

/// Absent in older settings: whole device with all engines enabled.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AndroidOptions {
    pub proxy: bool,
    pub disable_sing_box: bool,
    pub disable_xray: bool,
    pub disable_awg: bool,
    pub excluded_apps: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<NonZeroU16>,
}

/// TgWsProxy choices (ADR-0009). Everything is off by default: loopback only, no downloads.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelegramOptions {
    /// A private address of this device for clients in the local network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<Ipv4Addr>,
    /// Require PROXY v1 from this node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_proxy: Option<Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_tls_domain: Option<String>,
    /// In the order of the attempts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub worker_domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cf_domains: Vec<String>,
    /// Permission to download the CF domain list.
    pub refresh_domains: bool,
    pub no_tcp: bool,
}
impl TelegramOptions {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Desktop only (ADR-0013). Text, because the state file cannot hold other paths.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnginePaths {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sing_box: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xray: Option<String>,
}
impl EnginePaths {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// User choices for the local proxy, DNS and exclusions (#773, #785).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<NonZeroU16>,
    /// DNS server of "whole device" mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Ipv4Addr>,
    /// Domain suffixes outside the VPN.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub domains: BTreeSet<String>,
    /// Program file names outside the VPN, device mode with sing-box only.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub apps: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum NetworkError {
    #[error("invalid local port")]
    Port,
    #[error("invalid DNS server")]
    Dns,
    #[error("invalid domain list")]
    Domains,
    #[error("invalid program list")]
    Apps,
}

impl Network {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Text typed by the user. An empty field means the default value.
    pub fn parse(port: &str, dns: &str, domains: &str, apps: &str) -> Result<Self, NetworkError> {
        let port = port.trim();
        let proxy_port = if port.is_empty() {
            None
        } else {
            let digits = port.bytes().all(|b| b.is_ascii_digit());
            let number = port.parse::<NonZeroU16>().ok();
            Some(
                number
                    .filter(|p| digits && p.get() >= 1024)
                    .ok_or(NetworkError::Port)?,
            )
        };
        Ok(Self {
            proxy_port,
            dns: generate::parse_dns(dns).ok_or(NetworkError::Dns)?,
            domains: generate::parse_domains(domains).ok_or(NetworkError::Domains)?,
            apps: generate::parse_apps(apps).ok_or(NetworkError::Apps)?,
        })
    }

    /// Port, DNS, domains and programs in the form that [`Self::parse`] reads.
    pub fn texts(&self) -> [String; 4] {
        let list = |items: &BTreeSet<String>| {
            let items: Vec<_> = items.iter().map(String::as_str).collect();
            items.join(", ")
        };
        [
            self.proxy_port.map(|p| p.to_string()).unwrap_or_default(),
            self.dns.map(|ip| ip.to_string()).unwrap_or_default(),
            list(&self.domains),
            list(&self.apps),
        ]
    }
}

/// The local proxy never listens on another address.
pub fn local_proxy(port: Option<NonZeroU16>, android: bool) -> SocketAddrV4 {
    let default = if android { 1080 } else { 10808 };
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.map_or(default, NonZeroU16::get))
}

impl Settings {
    /// Rules for the generated document. Programs are known only in device mode.
    pub fn rules(&self, device: bool) -> Rules {
        let rules = Rules {
            domains: self.network.domains.clone(),
            apps: if device {
                self.network.apps.clone()
            } else {
                BTreeSet::new()
            },
            dns: self.network.dns,
        };
        if self.bypass {
            rules.except_russian()
        } else {
            rules
        }
    }

    fn import_desktop(&mut self, bytes: &[u8]) {
        // Read fields independently so a bad index cannot discard other choices.
        let Ok(old) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return;
        };
        self.language = old["language"]
            .as_str()
            .and_then(Language::from_code)
            .or_else(|| {
                old["english"]
                    .as_bool()
                    .map(|en| if en { Language::En } else { Language::Ru })
            })
            .or(self.language);
        self.theme = match old["theme"].as_u64() {
            Some(1) => Theme::Light,
            Some(2) => Theme::Dark,
            _ => Theme::System,
        };
        self.accent = match old["accent"].as_u64() {
            Some(1) => Accent::JADE,
            Some(2) => Accent::COPPER,
            _ => Accent::IRIS,
        };
        self.tinted = old["tinted"].as_bool().unwrap_or_default();
        self.tray = old["tray"].as_bool().unwrap_or_default();
        self.retry = old["retry"].as_bool().unwrap_or_default();
        self.bypass = old["bypass"].as_bool().unwrap_or_default();
        self.system_proxy = old["system_proxy"].as_bool().unwrap_or_default();
    }
}

impl Language {
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        match code {
            "ru" => Some(Self::Ru),
            "en" => Some(Self::En),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedProfile {
    pub id: String,
    pub profile: Profile,
}
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub settings: Settings,
    pub profiles: Vec<SavedProfile>,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("data directory unavailable")]
    Directory,
    #[error("cannot access local data")]
    Io(#[from] io::Error),
    #[error("state file damaged; original preserved")]
    Damaged,
    #[error("unknown schema version {0}")]
    Version(u64),
}
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    #[cfg(test)]
    pub(crate) interrupt_after_backup: bool,
}
#[derive(Debug)]
pub enum Loaded {
    Current(State),
    Recovered(State),
}

/// Serialize read-modify-replace operations, including initial key creation.
/// Every holder is short, so a second writer waits a moment instead of failing.
pub(crate) fn writer_lock(dir: &Path) -> io::Result<fs::File> {
    let mut attempts = 50;
    loop {
        match exclusive_lock(dir, "writer.lock") {
            Err(fs::TryLockError::WouldBlock) if attempts > 0 => {
                attempts -= 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return Ok(result?),
        }
    }
}

pub(crate) fn exclusive_lock(dir: &Path, name: &str) -> Result<fs::File, fs::TryLockError> {
    fs::create_dir_all(dir).map_err(fs::TryLockError::Error)?;
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(name))
        .map_err(fs::TryLockError::Error)?;
    file.try_lock()?;
    Ok(file)
}

pub fn atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document<T> {
    version: u64,
    state: T,
}

const CURRENT_VERSION: u64 = 3;

enum Snapshot {
    Ready(Loaded),
    Upgrade(State),
}

fn decode(bytes: &[u8]) -> Result<Document<State>, StoreError> {
    let doc: Document<serde_json::Value> = serde_json::from_slice(bytes).map_err(|_| {
        // A future schema may change the envelope itself. Check its version
        // before offering recovery, keeping known schemas strict.
        #[derive(Deserialize)]
        struct Header {
            version: u64,
        }
        match serde_json::from_slice::<Header>(bytes) {
            Ok(header) if header.version > CURRENT_VERSION => StoreError::Version(header.version),
            _ => StoreError::Damaged,
        }
    })?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V1 {
        language: Option<String>,
        profiles: Vec<SavedProfile>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V2 {
        settings: V2Settings,
        profiles: Vec<SavedProfile>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V2Settings {
        language: Option<String>,
        auto_update_subscriptions: bool,
    }
    let (language, auto_update_subscriptions, profiles) = match doc.version {
        1 => {
            let old: V1 = serde_json::from_value(doc.state).map_err(|_| StoreError::Damaged)?;
            (old.language, false, old.profiles)
        }
        2 => {
            let old: V2 = serde_json::from_value(doc.state).map_err(|_| StoreError::Damaged)?;
            (
                old.settings.language,
                old.settings.auto_update_subscriptions,
                old.profiles,
            )
        }
        CURRENT_VERSION => {
            return serde_json::from_value(doc.state)
                .map(|state| Document {
                    version: doc.version,
                    state,
                })
                .map_err(|_| StoreError::Damaged);
        }
        v => return Err(StoreError::Version(v)),
    };
    Ok(Document {
        version: doc.version,
        state: State {
            settings: Settings {
                language: language.as_deref().and_then(Language::from_code),
                auto_update_subscriptions,
                ..Settings::default()
            },
            profiles,
        },
    })
}
impl Store {
    pub fn local() -> Result<Self, StoreError> {
        Ok(Self::at(
            bydlo_platform::data_directory().ok_or(StoreError::Directory)?,
        ))
    }
    pub fn at(dir: PathBuf) -> Self {
        Self {
            dir,
            #[cfg(test)]
            interrupt_after_backup: false,
        }
    }
    pub fn directory(&self) -> &Path {
        &self.dir
    }
    fn path(&self) -> PathBuf {
        self.dir.join("state.json")
    }
    fn backup(&self) -> PathBuf {
        self.dir.join("state.bak")
    }
    #[cfg(not(target_os = "android"))]
    fn migration_intent(&self) -> PathBuf {
        self.dir.join("migration-0.4.pending")
    }

    pub fn load(&self) -> Result<Loaded, StoreError> {
        match self.snapshot()? {
            #[cfg(not(target_os = "android"))]
            Snapshot::Ready(Loaded::Recovered(_)) if self.migration_intent().exists() => {
                let _lock = writer_lock(&self.dir)?;
                self.load_locked()
            }
            Snapshot::Ready(loaded) => Ok(loaded),
            Snapshot::Upgrade(_) => {
                // Re-read under the lock in case another writer upgraded first.
                let _lock = writer_lock(&self.dir)?;
                self.load_locked()
            }
        }
    }

    fn snapshot(&self) -> Result<Snapshot, StoreError> {
        match fs::read(self.path()) {
            Ok(bytes) => match decode(&bytes) {
                Ok(doc) if doc.version == CURRENT_VERSION => {
                    return Ok(Snapshot::Ready(Loaded::Current(doc.state)));
                }
                Ok(doc) => return Ok(Snapshot::Upgrade(doc.state)),
                Err(StoreError::Damaged) => {}
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !self.backup().try_exists()? {
                    return if self.dir.join("desktop.json").try_exists()? {
                        Ok(Snapshot::Upgrade(State::default()))
                    } else {
                        Ok(Snapshot::Ready(Loaded::Current(State::default())))
                    };
                }
            }
            Err(e) => return Err(e.into()),
        }
        let bytes = fs::read(self.backup()).map_err(|_| StoreError::Damaged)?;
        Ok(Snapshot::Ready(Loaded::Recovered(decode(&bytes)?.state)))
    }

    pub(crate) fn load_locked(&self) -> Result<Loaded, StoreError> {
        let mut state = match self.snapshot()? {
            #[cfg(not(target_os = "android"))]
            Snapshot::Ready(Loaded::Recovered(state)) if !self.path().try_exists()? => {
                // Finish only an interrupted first migration. A missing primary
                // alone is never permission to publish an arbitrary backup.
                if let Ok(intent) = fs::read(self.migration_intent()) {
                    use sha2::{Digest, Sha256};
                    let backup = fs::read(self.backup())?;
                    if intent == Sha256::digest(&backup).as_slice() {
                        atomic(&self.path(), &backup)?;
                        fs::remove_file(self.migration_intent())?;
                        return Ok(Loaded::Current(state));
                    }
                }
                return Ok(Loaded::Recovered(state));
            }
            Snapshot::Ready(loaded) => return Ok(loaded),
            Snapshot::Upgrade(state) => state,
        };
        // Publishing v3 marks the import complete. Leave the original file untouched.
        match fs::read(self.dir.join("desktop.json")) {
            Ok(bytes) => state.settings.import_desktop(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.save_locked(&state)?;
        Ok(Loaded::Current(state))
    }

    pub fn settings(&self) -> Result<Settings, StoreError> {
        match self.load()? {
            Loaded::Current(state) => Ok(state.settings),
            Loaded::Recovered(_) => Err(StoreError::Damaged),
        }
    }

    /// Keep profiles and other values written after the window opened.
    pub fn save_desktop(&self, mut settings: Settings) -> Result<(), StoreError> {
        let _lock = writer_lock(&self.dir)?;
        let Loaded::Current(mut state) = self.load_locked()? else {
            return Err(StoreError::Damaged);
        };
        settings.selected.clone_from(&state.settings.selected);
        // The proxy settings are committed separately by the Apply action.
        settings.telegram_port = state.settings.telegram_port;
        settings.telegram.clone_from(&state.settings.telegram);
        settings
            .last_android_vpn
            .clone_from(&state.settings.last_android_vpn);
        settings.linux_key_file = state.settings.linux_key_file;
        if state.settings.language.is_none() && settings.language == Some(Language::Ru) {
            settings.language = None;
        }
        if state.settings != settings {
            state.settings = settings;
            self.save_locked(&state)?;
        }
        Ok(())
    }

    pub fn save(&self, state: &State) -> Result<(), StoreError> {
        let _lock = writer_lock(&self.dir)?;
        self.save_locked(state)
    }
    /// Caller holds writer_lock for the entire read/modify/publish transaction.
    pub(crate) fn save_locked(&self, state: &State) -> Result<(), StoreError> {
        self.publish_locked(state, false)
    }

    #[cfg(not(target_os = "android"))]
    pub(crate) fn save_migration_locked(&self, state: &State) -> Result<(), StoreError> {
        self.publish_locked(state, true)
    }

    fn publish_locked(&self, state: &State, migration: bool) -> Result<(), StoreError> {
        #[cfg(target_os = "android")]
        let _ = migration;
        let bytes = serde_json::to_vec(&Document {
            version: CURRENT_VERSION,
            state,
        })
        .map_err(|_| StoreError::Damaged)?;
        match fs::read(self.path()) {
            Ok(old) => {
                decode(&old)?;
                atomic(&self.backup(), &old)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if self.backup().try_exists()? {
                    return Err(StoreError::Damaged);
                }
                #[cfg(not(target_os = "android"))]
                if migration {
                    use sha2::{Digest, Sha256};
                    atomic(&self.migration_intent(), &Sha256::digest(&bytes))?;
                }
                atomic(&self.backup(), &bytes)?;
                #[cfg(test)]
                if self.interrupt_after_backup {
                    return Err(StoreError::Io(io::Error::other("interrupted")));
                }
            }
            Err(e) => return Err(e.into()),
        }
        atomic(&self.path(), &bytes)?;
        #[cfg(not(target_os = "android"))]
        if migration && self.migration_intent().try_exists()? {
            fs::remove_file(self.migration_intent())?;
        }
        Ok(())
    }
    /// Before retiring a secret, make recovery point to the committed list too.
    pub(crate) fn refresh_backup_locked(&self) -> Result<(), StoreError> {
        atomic(&self.backup(), &fs::read(self.path())?)?;
        Ok(())
    }

    /// Call after the user accepts recovery. Never overwrite an unknown newer schema.
    pub fn restore_backup(&self) -> Result<(), StoreError> {
        let _lock = writer_lock(&self.dir)?;
        if !matches!(self.snapshot()?, Snapshot::Ready(Loaded::Recovered(_))) {
            return Err(StoreError::Damaged);
        }
        let bytes = fs::read(self.backup())?;
        decode(&bytes)?;
        if self.path().try_exists()? {
            let mut damaged = tempfile::Builder::new()
                .prefix("state-damaged-")
                .tempfile_in(&self.dir)?;
            damaged.write_all(&fs::read(self.path())?)?;
            damaged.as_file().sync_all()?;
            damaged.keep().map_err(|e| e.error)?;
        }
        atomic(&self.path(), &bytes)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_choices_are_checked_saved_and_read_back() {
        let network =
            Network::parse(" 2080 ", "9.9.9.9", "b.org, пример.рф", "Google Chrome").unwrap();
        let [port, dns, domains, apps] = network.texts();
        assert_eq!(domains, "b.org, xn--e1afmkfd.xn--p1ai");
        assert_eq!(
            Network::parse(&port, &dns, &domains, &apps).unwrap(),
            network
        );
        assert_eq!(
            local_proxy(network.proxy_port, false).to_string(),
            "127.0.0.1:2080"
        );
        assert_eq!(local_proxy(None, false).port(), 10808);
        assert_eq!(local_proxy(None, true).port(), 1080);
        assert_eq!(Network::parse("", "", "", "").unwrap(), Network::default());
        for (fields, error) in [
            (["80", "", "", ""], NetworkError::Port),
            (["+2080", "", "", ""], NetworkError::Port),
            (["65536", "", "", ""], NetworkError::Port),
            (["", "127.0.0.1", "", ""], NetworkError::Dns),
            (["", "", "a b_c", ""], NetworkError::Domains),
            (["", "", "", "/bin/sh"], NetworkError::Apps),
        ] {
            let [port, dns, domains, apps] = fields;
            assert_eq!(Network::parse(port, dns, domains, apps), Err(error));
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_owned());
        let plain = Settings {
            bypass: true,
            ..Settings::default()
        };
        store.save_desktop(plain).unwrap();
        let text = fs::read_to_string(dir.path().join("state.json")).unwrap();
        assert!(!text.contains("network"));
        let settings = Settings {
            network,
            bypass: true,
            ..Settings::default()
        };
        store.save_desktop(settings.clone()).unwrap();
        let saved = store.settings().unwrap();
        assert_eq!(saved.network, settings.network);
        assert!(saved.rules(true).domains.contains("ru"));
        assert!(saved.rules(true).domains.contains("b.org"));
    }
}
