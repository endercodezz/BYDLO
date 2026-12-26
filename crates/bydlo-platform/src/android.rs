//! Android services (ADR-0012): the data directory from `Context.getFilesDir()` and the
//! secret store key protected by Android Keystore.
//!
//! Android Keystore never exports its keys. A non-exportable AES key there wraps the 32-byte
//! vault key; only the wrapped bytes are written to the app's private files directory. The
//! plain key exists in memory only while the runtime uses it (ADR-0005).
use super::{KeyStore, KeyringUnavailable};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "android")]
pub mod engines;
#[cfg(target_os = "android")]
mod jni_keystore;
#[cfg(target_os = "android")]
pub use jni_keystore::{
    OsKeyring, init, missing_packages, request_local_proxy, request_vpn, service_storage,
    start_proxy, vpn_settings,
};
#[cfg(target_os = "android")]
pub(crate) use jni_keystore::{call, files_directory};

/// Android supplies the TLS trust store. Only the runtime network client calls this transport.
/// Returns the HTTP status and at most `limit + 1` bytes of a successful answer.
#[cfg(target_os = "android")]
pub fn https_get(address: &str, limit: usize) -> io::Result<(u16, Vec<u8>)> {
    let size = i32::try_from(limit).map_err(io::Error::other)?;
    let mut request = size.to_be_bytes().to_vec();
    request.extend_from_slice(address.as_bytes());
    let mut bytes = call(jni::jni_str!("httpsGet"), &request)
        .map_err(|_| io::Error::other("HTTPS request failed"))?;
    let status = match bytes.first_chunk() {
        Some(status) => u16::from_be_bytes(*status),
        None => return Err(io::ErrorKind::UnexpectedEof.into()),
    };
    bytes.drain(..2);
    Ok((status, bytes))
}

/// Name of the wrapped vault key in the files directory.
pub const WRAPPED_KEY: &str = "vault-key.wrapped";

/// Encrypts and decrypts the vault key with a key that stays inside Android Keystore.
pub trait Wrap {
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, KeyringUnavailable>;
    /// Empty if Android Keystore works but has no key.
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyringUnavailable>;
}

/// The vault key, stored only in wrapped form.
#[derive(Debug)]
pub struct WrappedKey<W> {
    path: PathBuf,
    wrap: W,
}

impl<W: Wrap> WrappedKey<W> {
    pub fn new(path: PathBuf, wrap: W) -> Self {
        Self { path, wrap }
    }
}

impl<W: Wrap> KeyStore for WrappedKey<W> {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        let wrapped = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(KeyringUnavailable),
        };
        let mut key = self.wrap.unwrap(&wrapped)?;
        if key.is_empty() {
            return Ok(None);
        }
        if key.len() != 32 {
            key.zeroize();
            return Err(KeyringUnavailable);
        }
        Ok(Some(std::mem::take(&mut *key)))
    }

    /// Never replaces an existing key: that would make the current vault unreadable.
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        // Wrapping would also create a new Keystore key for the old file.
        if key.len() != 32 || self.path.exists() {
            return Err(KeyringUnavailable);
        }
        let wrapped = self.wrap.wrap(key)?;
        persist_new(&self.path, &wrapped).map_err(|_| KeyringUnavailable)
    }
}

fn persist_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|error| error.error)?;
    // Directories cannot be opened for sync on Windows, where only the tests run.
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// `BYDLO_DATA_DIR` wins, as on the desktop; otherwise the app's private files directory.
/// Only absolute paths are accepted: Android gives no meaningful working directory.
pub(crate) fn resolve_data(
    dir: Option<std::ffi::OsString>,
    files: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = dir.filter(|s| !s.is_empty()) {
        let dir = PathBuf::from(dir);
        return dir.is_absolute().then_some(dir);
    }
    files.filter(|path| path.is_absolute()).map(Path::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// XOR stands in for Android Keystore; `broken` simulates a locked or missing Keystore.
    struct FakeKeystore {
        broken: Cell<bool>,
        missing: Cell<bool>,
    }
    impl Wrap for FakeKeystore {
        fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
            if self.broken.get() {
                return Err(KeyringUnavailable);
            }
            self.missing.set(false);
            Ok(key.iter().map(|b| b ^ 0x5a).collect())
        }
        fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyringUnavailable> {
            if self.broken.get() {
                return Err(KeyringUnavailable);
            }
            if self.missing.get() {
                return Ok(Zeroizing::default());
            }
            Ok(Zeroizing::new(wrapped.iter().map(|b| b ^ 0x5a).collect()))
        }
    }
    fn store(dir: &Path) -> WrappedKey<FakeKeystore> {
        WrappedKey::new(
            dir.join(WRAPPED_KEY),
            FakeKeystore {
                broken: Cell::new(false),
                missing: Cell::new(false),
            },
        )
    }

    #[test]
    fn only_the_wrapped_key_reaches_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let keys = store(dir.path());
        assert!(keys.load().unwrap().is_none());
        keys.save(&[7; 32]).unwrap();
        let on_disk = fs::read(dir.path().join(WRAPPED_KEY)).unwrap();
        assert_ne!(on_disk, vec![7; 32]);
        assert_eq!(keys.load().unwrap(), Some(vec![7; 32]));
        // An existing key is never replaced, and invalid keys are never stored.
        assert!(keys.save(&[8; 32]).is_err());
        assert!(
            store(tempfile::tempdir().unwrap().path())
                .save(&[1; 31])
                .is_err()
        );
        assert_eq!(keys.load().unwrap(), Some(vec![7; 32]));
    }

    #[test]
    fn unavailable_keystore_is_an_error_not_a_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys = store(dir.path());
        keys.wrap.broken.set(true);
        assert!(keys.save(&[7; 32]).is_err());
        assert!(!dir.path().join(WRAPPED_KEY).exists());
        keys.wrap.broken.set(false);
        keys.save(&[7; 32]).unwrap();
        keys.wrap.broken.set(true);
        // A locked Keystore must not look like "no key yet": that would create a new vault.
        assert!(keys.load().is_err());
    }

    #[test]
    fn data_from_another_device_has_no_key_and_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let keys = store(dir.path());
        keys.save(&[7; 32]).unwrap();
        let file = || fs::read(dir.path().join(WRAPPED_KEY)).unwrap();
        let before = file();
        keys.wrap.missing.set(true);
        assert!(keys.load().unwrap().is_none());
        assert!(keys.save(&[8; 32]).is_err());
        // No new Keystore key either: the next start must report the same.
        assert!(keys.wrap.missing.get());
        assert_eq!(file(), before);
    }

    #[test]
    fn damaged_wrapped_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let keys = store(dir.path());
        fs::write(dir.path().join(WRAPPED_KEY), [1; 16]).unwrap();
        assert!(keys.load().is_err());
    }

    #[test]
    fn data_directory_prefers_override_and_needs_absolute_paths() {
        let files = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let files = files.path();
        assert_eq!(resolve_data(None, Some(files)), Some(files.to_owned()));
        assert_eq!(
            resolve_data(Some(Default::default()), Some(files)),
            Some(files.to_owned())
        );
        assert_eq!(
            resolve_data(Some(other.path().as_os_str().to_owned()), Some(files)),
            Some(other.path().to_owned())
        );
        assert_eq!(resolve_data(Some("relative".into()), Some(files)), None);
        assert_eq!(resolve_data(None, Some(Path::new("relative"))), None);
        assert_eq!(resolve_data(None, None), None);
    }
}
