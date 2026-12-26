//! Authenticated envelope. The operating system only stores the 32-byte key.
use crate::storage::{SavedProfile, Store, atomic};
use bydlo_core::profile::{Credentials, ImportedProfile, Profile, Secret};
use bydlo_platform::{KeyStore, OsKeyring};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8] = b"BYDLO-vault-1";
const NONCE: usize = 24;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("OS keyring unavailable; unlock or configure the system keyring")]
    Keyring,
    #[error("missing or invalid key for existing vault")]
    MissingKey,
    #[error("cannot authenticate vault")]
    Invalid,
    #[error("cannot access vault")]
    Io,
    #[error("secure randomness unavailable")]
    Random,
}
#[allow(missing_debug_implementations)]
pub struct Vault<K = OsKeyring> {
    path: PathBuf,
    keys: K,
}

impl Vault {
    pub fn system(store: &Store) -> Self {
        Self::new(store, OsKeyring)
    }
}
impl<K: KeyStore> Vault<K> {
    pub fn new(store: &Store, keys: K) -> Self {
        Self {
            path: store.directory().join("secrets.bin"),
            keys,
        }
    }
    fn cipher(&self, create: bool) -> Result<XChaCha20Poly1305, VaultError> {
        let key = match self.keys.load().map_err(|_| VaultError::Keyring)? {
            Some(bytes) => Zeroizing::new(bytes),
            None if create => {
                let mut key = Zeroizing::new(vec![0; 32]);
                getrandom::fill(&mut key).map_err(|_| VaultError::Random)?;
                self.keys.save(&key).map_err(|_| VaultError::Keyring)?;
                key
            }
            None => return Err(VaultError::MissingKey),
        };
        XChaCha20Poly1305::new_from_slice(&key).map_err(|_| VaultError::MissingKey)
    }
    fn decrypt(cipher: &XChaCha20Poly1305, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (nonce, msg) = bytes
            .strip_prefix(MAGIC)
            .and_then(|b| b.split_at_checked(NONCE))
            .ok_or(VaultError::Invalid)?;
        cipher
            .decrypt(
                nonce.try_into().map_err(|_| VaultError::Invalid)?,
                Payload { msg, aad: MAGIC },
            )
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Invalid)
    }
    pub fn read(&self) -> Result<Secret<Zeroizing<Vec<u8>>>, VaultError> {
        let bytes = fs::read(&self.path).map_err(|_| VaultError::Io)?;
        Self::decrypt(&self.cipher(false)?, &bytes).map(Secret::new)
    }
    pub fn write(&self, data: &Secret<impl AsRef<[u8]> + Zeroize>) -> Result<(), VaultError> {
        let _lock = crate::storage::writer_lock(self.path.parent().ok_or(VaultError::Io)?)
            .map_err(|_| VaultError::Io)?;
        self.write_locked(data)
    }
    fn write_locked(&self, data: &Secret<impl AsRef<[u8]> + Zeroize>) -> Result<(), VaultError> {
        let old = match fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(VaultError::Io),
        };
        let cipher = self.cipher(old.is_none())?;
        if let Some(bytes) = old {
            Self::decrypt(&cipher, &bytes)?;
        }
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;
        let encrypted = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: data.expose().as_ref(),
                    aad: MAGIC,
                },
            )
            .map_err(|_| VaultError::Invalid)?;
        atomic(&self.path, &[MAGIC, &nonce, &encrypted].concat()).map_err(|_| VaultError::Io)
    }
}

// Private wire format. Never enable serde on Secret or Credentials themselves.
#[derive(Deserialize, Serialize)]
enum Auth {
    Anonymous,
    Login(String, String),
    Password(String),
    Uuid(String),
    Tuic(String, String),
    OpenVpn(String),
    AmneziaWg(String),
    Custom(String),
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    binding: Profile,
    auth: Auth,
    options: Vec<(String, String)>,
}
impl Drop for Record {
    fn drop(&mut self) {
        match &mut self.auth {
            Auth::Anonymous => (),
            Auth::Login(a, b) | Auth::Tuic(a, b) => {
                a.zeroize();
                b.zeroize()
            }
            Auth::Password(s)
            | Auth::Uuid(s)
            | Auth::OpenVpn(s)
            | Auth::AmneziaWg(s)
            | Auth::Custom(s) => s.zeroize(),
        }
        for (k, v) in &mut self.options {
            k.zeroize();
            v.zeroize()
        }
    }
}
impl Record {
    fn new(input: &ImportedProfile) -> Self {
        let auth = match &input.credentials {
            Credentials::Anonymous => Auth::Anonymous,
            Credentials::Login { username, password } => {
                Auth::Login(username.expose().clone(), password.expose().clone())
            }
            Credentials::Password(s) => Auth::Password(s.expose().clone()),
            Credentials::Uuid(id) => Auth::Uuid(id.expose().to_string()),
            Credentials::Tuic { uuid, password } => {
                Auth::Tuic(uuid.expose().to_string(), password.expose().clone())
            }
            Credentials::AmneziaWg(config) => Auth::AmneziaWg(config.expose().clone()),
            Credentials::OpenVpn(config) => Auth::OpenVpn(config.expose().clone()),
            Credentials::Custom(config) => Auth::Custom(config.expose().clone()),
        };
        let mut binding = input.profile.clone();
        binding.name = None;
        Self {
            binding,
            auth,
            options: input.options.expose().clone(),
        }
    }
    fn unlock(&self, profile: &Profile) -> Result<ImportedProfile, VaultError> {
        // Renaming is harmless. Never send credentials to a modified endpoint.
        let mut binding = profile.clone();
        binding.name = None;
        if binding != self.binding {
            return Err(VaultError::Invalid);
        }
        let credentials = match &self.auth {
            Auth::Anonymous => Credentials::Anonymous,
            Auth::Login(user, pw) => Credentials::Login {
                username: Secret::new(user.clone()),
                password: Secret::new(pw.clone()),
            },
            Auth::Password(pw) => Credentials::Password(Secret::new(pw.clone())),
            Auth::Uuid(id) => {
                Credentials::Uuid(Secret::new(id.parse().map_err(|_| VaultError::Invalid)?))
            }
            Auth::Tuic(id, pw) => Credentials::Tuic {
                uuid: Secret::new(id.parse().map_err(|_| VaultError::Invalid)?),
                password: Secret::new(pw.clone()),
            },
            Auth::AmneziaWg(config) => Credentials::AmneziaWg(Secret::new(config.clone())),
            Auth::OpenVpn(config) => Credentials::OpenVpn(Secret::new(config.clone())),
            Auth::Custom(config) => Credentials::Custom(Secret::new(config.clone())),
        };
        Ok(ImportedProfile {
            profile: profile.clone(),
            credentials,
            options: Secret::new(self.options.clone()),
        })
    }
}
fn new_id() -> Result<String, VaultError> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| VaultError::Random)?;
    Ok(format!("{:032x}", u128::from_le_bytes(id)))
}

// Every revision owns fresh IDs. Restoring state.bak selects its original feeds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Feed {
    name: String,
    members: Vec<String>,
    address: String,
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.address.zeroize();
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    profiles_v1: BTreeMap<String, Record>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    feeds: Vec<Feed>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_telegram_key"
    )]
    telegram: Option<[u8; 16]>,
}

fn read_telegram_key<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<[u8; 16]>, D::Error> {
    // Only an absent field means first use. Reject null and malformed keys.
    <[u8; 16]>::deserialize(d).map(Some)
}

impl Drop for Profiles {
    fn drop(&mut self) {
        self.telegram.zeroize();
    }
}
impl<K: KeyStore> Vault<K> {
    fn profiles(&self) -> Result<Profiles, VaultError> {
        let data = self.read()?;
        serde_json::from_slice(data.expose()).map_err(|_| VaultError::Invalid)
    }
    fn profiles_or_default(&self) -> Result<Profiles, VaultError> {
        if self.path.try_exists().map_err(|_| VaultError::Io)? {
            self.profiles()
        } else {
            Ok(Profiles::default())
        }
    }

    pub(crate) fn telegram_locked(
        &self,
        rotate: bool,
        has_profiles: bool,
    ) -> Result<Secret<Zeroizing<[u8; 16]>>, VaultError> {
        let mut records = if has_profiles {
            self.profiles()?
        } else {
            match self.path.symlink_metadata() {
                Ok(_) => self.profiles()?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Profiles::default(),
                Err(_) => return Err(VaultError::Io),
            }
        };
        if !rotate && let Some(key) = &records.telegram {
            return Ok(Secret::new(Zeroizing::new(*key)));
        }
        let key = crate::tg_ws::TgWsProxy::generate_secret().map_err(|_| VaultError::Random)?;
        records.telegram = Some(**key.expose());
        self.save_records(&records)?;
        Ok(key)
    }

    pub(crate) fn feed_address(&self, id: &str) -> Result<Secret<Zeroizing<String>>, VaultError> {
        let data = self.profiles()?;
        let feed = data
            .feeds
            .iter()
            .find(|f| f.members.first().is_some_and(|s| s == id))
            .ok_or(VaultError::Invalid)?;
        Ok(Secret::new(Zeroizing::new(feed.address.clone())))
    }

    pub(crate) fn unlock_all(
        &self,
        saved: &[SavedProfile],
        feeds: &mut Vec<crate::profiles::Source>,
    ) -> Result<Vec<ImportedProfile>, VaultError> {
        self.unlock_with_feeds(saved, feeds, |_, _| {})
    }

    /// Visit only live subscriptions from the same snapshot as the profiles.
    /// Do not attach their secret addresses to the long-lived UI model.
    pub(crate) fn unlock_with_feeds(
        &self,
        saved: &[SavedProfile],
        feeds: &mut Vec<crate::profiles::Source>,
        mut visit: impl FnMut(&str, &str),
    ) -> Result<Vec<ImportedProfile>, VaultError> {
        if saved.is_empty() {
            return Ok(Vec::new());
        }
        let records = self.profiles()?;
        let ids = saved
            .iter()
            .map(|p| &p.id)
            .collect::<std::collections::HashSet<_>>();
        for feed in &records.feeds {
            if feed.members.iter().any(|id| ids.contains(id)) {
                if !feed.members.iter().all(|id| ids.contains(id)) {
                    return Err(VaultError::Invalid);
                }
                visit(&feed.name, &feed.address);
                feeds.push(crate::profiles::Source {
                    name: feed.name.clone(),
                    members: feed.members.clone(),
                });
            }
        }
        saved
            .iter()
            .map(|item| {
                records
                    .profiles_v1
                    .get(&item.id)
                    .ok_or(VaultError::Invalid)?
                    .unlock(&item.profile)
            })
            .collect()
    }

    /// A failed state publication can leave records with the original 0.4 IDs.
    /// Reuse only an exact match, never replace credentials referenced by a backup.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn migrate_locked(
        &self,
        inputs: Vec<(String, ImportedProfile)>,
        saved: &mut Vec<SavedProfile>,
    ) -> Result<usize, VaultError> {
        if inputs.is_empty() {
            return Ok(0);
        }
        let mut data = if saved.is_empty() {
            self.profiles_or_default()?
        } else {
            self.profiles()?
        };
        let mut ids: std::collections::HashSet<_> = saved.iter().map(|p| p.id.clone()).collect();
        let initial = saved.len();
        let mut changed = false;
        for (id, input) in inputs {
            let publish = ids.insert(id.clone());
            if let Some(record) = data.profiles_v1.get(&id) {
                if record.unlock(&input.profile)? != input {
                    return Err(VaultError::Invalid);
                }
                if publish {
                    saved.push(SavedProfile {
                        id,
                        profile: input.profile,
                    });
                }
            } else if publish {
                saved.push(data.insert(id, &input)?);
                changed = true;
            } else {
                return Err(VaultError::Invalid);
            }
            if saved.len() > crate::profiles::MAX_PROFILES {
                return Err(VaultError::Invalid);
            }
        }
        if changed {
            self.save_records(&data)?;
        }
        Ok(saved.len() - initial)
    }

    /// One new revision of a subscription.
    pub(crate) fn append_feed(
        &self,
        name: &str,
        address: &str,
        inputs: &[ImportedProfile],
    ) -> Result<Vec<SavedProfile>, VaultError> {
        Ok(self.append_all(&[], [(name, address, inputs)])?.0)
    }

    /// Profiles outside subscriptions first, then every subscription with its own.
    /// One encryption for the entire import, under the public state's writer lock.
    pub(crate) fn append_transfer(
        &self,
        loose: &[ImportedProfile],
        feeds: &[bydlo_core::transfer::Feed],
    ) -> Result<(Vec<SavedProfile>, Vec<crate::profiles::Source>), VaultError> {
        let feeds = feeds
            .iter()
            .map(|f| (f.name.as_str(), f.address.expose().as_str(), &*f.profiles));
        self.append_all(loose, feeds)
    }

    fn append_all<'a>(
        &self,
        loose: &[ImportedProfile],
        feeds: impl IntoIterator<Item = (&'a str, &'a str, &'a [ImportedProfile])>,
    ) -> Result<(Vec<SavedProfile>, Vec<crate::profiles::Source>), VaultError> {
        let mut data = self.profiles_or_default()?;
        let mut saved = Vec::new();
        for input in loose {
            saved.push(data.insert(new_id()?, input)?);
        }
        let mut sources = Vec::new();
        for (name, address, inputs) in feeds {
            let mut members = Vec::with_capacity(inputs.len());
            for input in inputs {
                let id = new_id()?;
                members.push(id.clone());
                saved.push(data.insert(id, input)?);
            }
            data.feeds.push(Feed {
                name: name.into(),
                address: address.into(),
                members: members.clone(),
            });
            sources.push(crate::profiles::Source {
                name: name.into(),
                members,
            });
        }
        self.save_records(&data)?;
        Ok((saved, sources))
    }

    pub(crate) fn remove_locked(
        &self,
        ids: &std::collections::HashSet<&str>,
    ) -> Result<(), VaultError> {
        let mut data = self.profiles()?;
        let count = data.profiles_v1.len();
        data.profiles_v1.retain(|id, _| !ids.contains(id.as_str()));
        if data.profiles_v1.len() != count {
            data.feeds.retain_mut(|feed| {
                feed.members.retain(|member| !ids.contains(member.as_str()));
                !feed.members.is_empty()
            });
            self.save_records(&data)?;
        }
        Ok(())
    }

    // Only after state.json and state.bak have both been published.
    pub(crate) fn compact_feeds(
        &self,
        live: &std::collections::HashSet<String>,
    ) -> Result<(), VaultError> {
        let mut data = self.profiles()?;
        let count = data.feeds.len();
        let Profiles {
            feeds, profiles_v1, ..
        } = &mut data;
        feeds.retain(|feed| {
            if feed.members.iter().any(|id| live.contains(id)) {
                return true;
            }
            for id in &feed.members {
                profiles_v1.remove(id);
            }
            false
        });
        if data.feeds.len() != count {
            self.save_records(&data)?;
        }
        Ok(())
    }

    fn save_records(&self, data: &Profiles) -> Result<(), VaultError> {
        let bytes = bydlo_core::secret_json::to_vec(data).map_err(|_| VaultError::Invalid)?;
        self.write_locked(&Secret::new(bytes))
    }

    /// One profile with a chosen ID. The application adds profiles in batches.
    #[cfg(test)]
    pub(crate) fn insert_profile(
        &self,
        id: String,
        input: ImportedProfile,
    ) -> Result<SavedProfile, VaultError> {
        let _lock = crate::storage::writer_lock(self.path.parent().ok_or(VaultError::Io)?)
            .map_err(|_| VaultError::Io)?;
        let mut data = self.profiles_or_default()?;
        let saved = data.insert(id, &input)?;
        self.save_records(&data)?;
        Ok(saved)
    }
    pub fn unlock_profile(&self, saved: &SavedProfile) -> Result<ImportedProfile, VaultError> {
        self.profiles()?
            .profiles_v1
            .get(&saved.id)
            .ok_or(VaultError::Invalid)?
            .unlock(&saved.profile)
    }
}

impl Profiles {
    fn insert(&mut self, id: String, input: &ImportedProfile) -> Result<SavedProfile, VaultError> {
        if id.is_empty() || self.profiles_v1.contains_key(&id) {
            return Err(VaultError::Invalid);
        }
        self.profiles_v1.insert(id.clone(), Record::new(input));
        Ok(SavedProfile {
            id,
            profile: input.profile.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{State, Store};
    use bydlo_core::{import::parse_link, redaction::engine_event};
    use bydlo_platform::KeyringUnavailable;

    struct FixedKey;
    impl KeyStore for FixedKey {
        fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
            Ok(Some(vec![7; 32]))
        }
        fn save(&self, _: &[u8]) -> Result<(), KeyringUnavailable> {
            Err(KeyringUnavailable)
        }
    }

    #[test]
    fn encrypted_profiles_are_bound_to_their_original_destination() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let vault = Vault::new(&store, FixedKey);
        let import = || {
            parse_link("trojan://not-for-logs@example.org:443?type=ws&path=private-path").unwrap()
        };
        let mut saved = vault.insert_profile("a".into(), import()).unwrap();
        let other = vault
            .insert_profile(
                "b".into(),
                parse_link("https://user:other-secret@example.com:443").unwrap(),
            )
            .unwrap();
        assert!(vault.insert_profile("a".into(), import()).is_err());
        saved.profile.name = Some("Renamed".into());
        let restored = vault.unlock_profile(&saved).unwrap();
        let config = bydlo_core::generate::generate(
            bydlo_core::engine::Engine::SingBox,
            &restored,
            bydlo_core::generate::Mode::Tun,
            bydlo_core::generate::Routing::All,
        )
        .unwrap();
        for s in ["not-for-logs", "private-path"] {
            assert!(config.expose().contains(s));
            let mut events = config.expose().lines().map(|line| engine_event(line, &[]));
            assert!(events.all(|event| !format!("{event:?}").contains(s)));
        }
        assert!(vault.unlock_profile(&other).is_ok());
        saved.profile.host = "changed.example.org".into();
        assert!(matches!(
            vault.unlock_profile(&saved),
            Err(VaultError::Invalid)
        ));
        store
            .save(&State {
                profiles: vec![saved, other],
                ..Default::default()
            })
            .unwrap();
        for file in ["secrets.bin", "state.json"] {
            let bytes = fs::read(dir.path().join(file)).unwrap();
            for s in ["not-for-logs", "private-path", "other-secret"] {
                assert!(!String::from_utf8_lossy(&bytes).contains(s))
            }
        }
    }
}
