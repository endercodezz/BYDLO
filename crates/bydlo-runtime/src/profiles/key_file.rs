//! Linux opt-in for a new profile store only. Never replace a key or move an existing vault.
use super::{ProfileError, Profiles};
use crate::storage::{Loaded, Store, StoreError, writer_lock};
use bydlo_platform::{KeyStore, KeyringUnavailable, OwnerKeyFile};
use zeroize::Zeroizing;

const NAME: &str = "vault-key.bin";

pub(crate) enum Backend<K> {
    System(K),
    File(OwnerKeyFile),
}

impl<K: KeyStore> KeyStore for Backend<K> {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        match self {
            Self::System(keys) => keys.load(),
            // Only explicit consent creates a key. Losing it must never generate another.
            Self::File(file) => match file.load()? {
                Some(key) => Ok(Some(key)),
                None => Err(KeyringUnavailable),
            },
        }
    }

    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        match self {
            Self::System(keys) => keys.save(key),
            Self::File(_) => Err(KeyringUnavailable),
        }
    }
}

pub(crate) fn select<K>(store: &Store, keys: K, use_file: bool) -> Backend<K> {
    if use_file {
        Backend::File(OwnerKeyFile(store.directory().join(NAME)))
    } else {
        Backend::System(keys)
    }
}

/// Fail closed on permission errors and broken symlinks, including dangling vault links.
pub(super) fn can_initialize(store: &Store) -> bool {
    [NAME, "secrets.bin"].iter().all(|name| {
        matches!(store.directory().join(name).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    })
}

impl Profiles {
    /// Called only by the explicit confirmation action after a keyring failure.
    pub fn enable_key_file(store: &Store) -> Result<(), ProfileError> {
        let _lock = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(mut state) = store.load_locked()? else {
            return Err(ProfileError::Recovery);
        };
        if state.settings.linux_key_file || !state.profiles.is_empty() || !can_initialize(store) {
            return Err(ProfileError::Changed);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| crate::vault::VaultError::Random)?;
        let file = OwnerKeyFile(store.directory().join(NAME));
        state.settings.linux_key_file = true;
        let saved = file
            .save(&*key)
            .map_err(|_| crate::vault::VaultError::Keyring.into())
            .and_then(|()| store.save_locked(&state).map_err(ProfileError::from));
        // A key that no settings refer to would refuse every later attempt. Keep it when the
        // new settings may have reached the disk: they are useless without the key.
        if saved.is_err()
            && matches!(store.load_locked(), Ok(Loaded::Current(s)) if !s.settings.linux_key_file)
        {
            let _ = std::fs::remove_file(&file.0);
        }
        saved
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bydlo_core::import::parse_subscription;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, symlink},
    };

    struct Locked;
    impl KeyStore for Locked {
        fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
            Err(KeyringUnavailable)
        }
        fn save(&self, _: &[u8]) -> Result<(), KeyringUnavailable> {
            Err(KeyringUnavailable)
        }
    }

    #[test]
    fn consent_is_required_and_survives_preferences_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let path = dir.path().join(NAME);
        let add = || {
            Profiles::default().import_with(
                &store,
                Locked,
                parse_subscription("socks://example.org:1080").unwrap(),
                None,
            )
        };
        assert!(matches!(add(), Err(ProfileError::OfferKeyFile)));
        assert!(!path.exists() && !dir.path().join("secrets.bin").exists());
        Profiles::enable_key_file(&store).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o077, 0);
        add().unwrap();
        store
            .save_desktop(crate::storage::Settings {
                tray: true,
                ..Default::default()
            })
            .unwrap();
        assert!(store.settings().unwrap().linux_key_file);
        assert_eq!(
            Profiles::load_with(&store, Locked).unwrap().labels().len(),
            1
        );
        let original = dir.path().join("original");
        fs::rename(&path, &original).unwrap();
        assert!(Profiles::load_with(&store, Locked).is_err());
        assert!(Profiles::enable_key_file(&store).is_err());
        assert!(!path.exists());
        symlink(&original, &path).unwrap();
        assert!(Profiles::load_with(&store, Locked).is_err());
    }

    #[test]
    fn a_failed_save_leaves_no_key_behind() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        store
            .save_desktop(crate::storage::Settings {
                tray: true,
                ..Default::default()
            })
            .unwrap();
        // The previous settings cannot be backed up, so the new ones are not written.
        let backup = dir.path().join("state.bak");
        fs::remove_file(&backup).unwrap();
        fs::create_dir(&backup).unwrap();
        assert!(Profiles::enable_key_file(&store).is_err());
        assert!(!dir.path().join(NAME).exists());
        assert!(!store.settings().unwrap().linux_key_file);
        fs::remove_dir(&backup).unwrap();
        Profiles::enable_key_file(&store).unwrap();
        assert!(dir.path().join(NAME).exists());
    }

    #[test]
    fn unavailable_service_never_replaces_existing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let vault = dir.path().join("secrets.bin");
        fs::write(&vault, b"existing").unwrap();
        let data = parse_subscription("socks://example.org:1080").unwrap();
        assert!(matches!(
            Profiles::default().import_with(&store, Locked, data, None),
            Err(ProfileError::Vault(_))
        ));
        assert!(Profiles::enable_key_file(&store).is_err());
        assert_eq!(fs::read(&vault).unwrap(), b"existing");
        fs::remove_file(&vault).unwrap();
        symlink(dir.path().join("missing"), &vault).unwrap();
        assert!(Profiles::enable_key_file(&store).is_err());
        assert!(!dir.path().join(NAME).exists());
    }
}
