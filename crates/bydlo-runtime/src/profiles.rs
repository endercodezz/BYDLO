//! Saved profiles: public fields in `state.json`, secrets in the vault (ADR-0005). Shared by
//! the desktop app and Android.
use crate::{
    storage::{Loaded, Store, StoreError, writer_lock},
    vault::{Vault, VaultError},
};
use bydlo_core::{import::Subscription, profile::ImportedProfile, transfer::Feed};
use std::sync::Arc;

#[cfg(target_os = "linux")]
pub(crate) mod key_file;

pub mod subscriptions;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Source {
    pub(crate) name: String,
    pub(crate) members: Vec<String>,
}

pub const MAX_PROFILES: usize = 2048;
const PENDING_DELETE: &str = "profile-delete.pending";

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[cfg(target_os = "linux")]
    #[error("system keyring unavailable for a new vault")]
    OfferKeyFile,
    #[error("profile limit reached")]
    Limit,
    #[error("profile recovery required")]
    Recovery,
    #[error("all profiles are already present")]
    Duplicate,
    #[error("invalid profile name")]
    InvalidName,
    #[error("cannot delete an active profile")]
    Active,
    #[error("profiles changed on disk")]
    Changed,
}

#[derive(Debug)]
pub enum ProfileEdit {
    Rename(String),
    Delete,
}

#[allow(missing_debug_implementations)]
pub struct EditedProfiles {
    pub profiles: Profiles,
    pub cleanup_pending: bool,
}

// A crash after committing state.json must leave at most an orphaned secret.
// Retry only the recorded deletion, never sweep unrelated vault entries.
fn finish_delete<K: bydlo_platform::KeyStore>(
    store: &Store,
    vault: &Vault<K>,
    state: &crate::storage::State,
) -> Result<(), ProfileError> {
    let path = store.directory().join(PENDING_DELETE);
    // One ID per line: a subscription is deleted with all its servers.
    let ids = match std::fs::read_to_string(&path) {
        Ok(ids) => ids,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::Io(e).into()),
    };
    let live: std::collections::HashSet<_> = state.profiles.iter().map(|p| p.id.clone()).collect();
    if !ids.lines().any(|id| live.contains(id)) {
        store.refresh_backup_locked()?;
        vault.remove_locked(&ids.lines().collect())?;
        // Only the old backup needed earlier revisions of the subscriptions.
        vault.compact_feeds(&live)?;
    }
    std::fs::remove_file(path).map_err(StoreError::Io)?;
    Ok(())
}

#[derive(Default, Clone, PartialEq, Eq)]
#[allow(missing_debug_implementations)]
pub struct Profiles(pub(crate) Vec<Arc<ImportedProfile>>, Vec<Source>);
// Bucket by public fields only. Equality also checks credentials and options.
#[derive(PartialEq, Eq)]
struct Entry<'a>(&'a ImportedProfile);
impl std::hash::Hash for Entry<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.profile.hash(state);
    }
}

fn additions<'a>(
    existing: impl ExactSizeIterator<Item = &'a ImportedProfile>,
    data: Subscription,
) -> Result<Vec<ImportedProfile>, ProfileError> {
    let mut remaining = MAX_PROFILES.saturating_sub(existing.len());
    let mut seen = existing
        .map(Entry)
        .collect::<std::collections::HashSet<_>>();
    let mut keep = Vec::new();
    for profile in &data.profiles {
        let fresh = seen.insert(Entry(profile));
        keep.push(fresh);
        if fresh {
            remaining = remaining.checked_sub(1).ok_or(ProfileError::Limit)?;
        }
    }
    drop(seen);
    let new = data
        .profiles
        .into_iter()
        .zip(keep)
        .filter_map(|(item, keep)| keep.then_some(item))
        .collect::<Vec<_>>();
    if new.is_empty() {
        return Err(ProfileError::Duplicate);
    }
    Ok(new)
}

pub(crate) fn clone_profile(p: &ImportedProfile) -> ImportedProfile {
    use bydlo_core::profile::{Credentials, Secret};
    let s = |v: &Secret<String>| Secret::new(v.expose().clone());
    ImportedProfile {
        profile: p.profile.clone(),
        credentials: match &p.credentials {
            Credentials::Anonymous => Credentials::Anonymous,
            Credentials::Login { username, password } => Credentials::Login {
                username: s(username),
                password: s(password),
            },
            Credentials::Uuid(id) => Credentials::Uuid(Secret::new(id.expose().clone())),
            Credentials::Password(v) => Credentials::Password(s(v)),
            Credentials::Tuic { uuid, password } => Credentials::Tuic {
                uuid: Secret::new(uuid.expose().clone()),
                password: s(password),
            },
            Credentials::OpenVpn(v) => Credentials::OpenVpn(s(v)),
            Credentials::AmneziaWg(v) => Credentials::AmneziaWg(s(v)),
            Credentials::Custom(v) => Credentials::Custom(s(v)),
        },
        options: Secret::new(p.options.expose().clone()),
    }
}

/// A subscription name that is still free: "Name", "Name (2)", …
fn free_name(name: &str, taken: &[String]) -> String {
    let free = |name: &str| !taken.iter().any(|used| used == name);
    if free(name) {
        return name.to_owned();
    }
    let short: String = name.chars().take(70).collect();
    (2..)
        .map(|n| format!("{} ({n})", short.trim_end()))
        .find(|name| free(name))
        .unwrap_or_default()
}

/// What an import adds.
#[derive(Default)]
struct Batch {
    loose: Option<Subscription>,
    feeds: Vec<Feed>,
}

/// Every saved profile, split for a transfer file.
pub(crate) type Export = (Vec<ImportedProfile>, Vec<Feed>);

impl Profiles {
    /// Read everything under one lock, so subscriptions and profiles belong together.
    pub(crate) fn export_with(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
    ) -> Result<Export, ProfileError> {
        let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(state) = store.load_locked()? else {
            return Err(ProfileError::Recovery);
        };
        #[cfg(target_os = "linux")]
        let keys = key_file::select(store, keys, state.settings.linux_key_file);
        let vault = Vault::new(store, keys);
        finish_delete(store, &vault, &state)?;
        let mut sources = Vec::new();
        let mut feeds = Vec::new();
        let items = vault.unlock_with_feeds(&state.profiles, &mut sources, |name, address| {
            feeds.push(Feed {
                name: name.to_owned(),
                address: bydlo_core::profile::Secret::new(zeroize::Zeroizing::new(
                    address.to_owned(),
                )),
                profiles: Vec::new(),
            });
        })?;
        let members: std::collections::HashMap<_, _> = sources
            .iter()
            .enumerate()
            .flat_map(|(index, source)| source.members.iter().map(move |id| (id, index)))
            .collect();
        let mut loose = Vec::new();
        for (saved, item) in state.profiles.iter().zip(items) {
            match members.get(&saved.id).copied() {
                Some(i) => feeds[i].profiles.push(item),
                None => loose.push(item),
            }
        }
        Ok((loose, feeds))
    }

    /// Add the profiles and subscriptions of a transfer file in one commit. Nothing existing
    /// is replaced: a known address is skipped, a taken name gets a number.
    pub(crate) fn import_transfer(
        &self,
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        loose: Subscription,
        feeds: Vec<Feed>,
        active: Option<usize>,
    ) -> Result<(Self, usize), ProfileError> {
        let batch = Batch {
            loose: (!loose.profiles.is_empty()).then_some(loose),
            feeds,
        };
        Self::append_batch(store, keys, batch, self.pinned(active)?)
    }

    fn pinned(
        &self,
        active: Option<usize>,
    ) -> Result<Option<(usize, &ImportedProfile)>, ProfileError> {
        active
            .map(|i| Ok((i, self.0.get(i).ok_or(ProfileError::Changed)?.as_ref())))
            .transpose()
    }

    pub fn load(store: &Store) -> Result<Self, ProfileError> {
        Self::load_with(store, bydlo_platform::OsKeyring)
    }
    pub(crate) fn load_with(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
    ) -> Result<Self, ProfileError> {
        Self::read_or_append(store, keys, None, None).map(|(profiles, _)| profiles)
    }

    pub fn import(
        &self,
        store: &Store,
        data: Subscription,
        active: Option<usize>,
    ) -> Result<(Self, usize), ProfileError> {
        self.import_with(store, bydlo_platform::OsKeyring, data, active)
    }
    pub(crate) fn import_with(
        &self,
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        data: Subscription,
        active: Option<usize>,
    ) -> Result<(Self, usize), ProfileError> {
        Self::read_or_append(store, keys, Some(data), self.pinned(active)?)
    }

    /// Pass no store for in-memory desktop sessions. Indices refer to this snapshot.
    pub fn edit(
        &self,
        store: Option<&Store>,
        index: usize,
        edit: ProfileEdit,
        active: Option<usize>,
    ) -> Result<EditedProfiles, ProfileError> {
        self.edit_with(store, bydlo_platform::OsKeyring, index, edit, active)
    }

    pub(crate) fn edit_with(
        &self,
        store: Option<&Store>,
        keys: impl bydlo_platform::KeyStore,
        index: usize,
        edit: ProfileEdit,
        active: Option<usize>,
    ) -> Result<EditedProfiles, ProfileError> {
        let target = self.0.get(index).ok_or(ProfileError::Changed)?;
        let mut updated = self.clone();
        let deleting = matches!(edit, ProfileEdit::Delete);
        match edit {
            ProfileEdit::Rename(name) => {
                let name = name.trim();
                if name.is_empty()
                    || name.chars().count() > 80
                    || name.chars().any(char::is_control)
                {
                    return Err(ProfileError::InvalidName);
                }
                let mut item = clone_profile(target);
                item.profile.name = Some(name.to_owned());
                updated.0[index] = Arc::new(item);
            }
            ProfileEdit::Delete => {
                if active == Some(index) {
                    return Err(ProfileError::Active);
                }
                updated.0.remove(index);
            }
        }
        let mut result = EditedProfiles {
            profiles: updated,
            cleanup_pending: false,
        };
        let Some(store) = store else {
            return Ok(result);
        };
        let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(mut state) = store.load_locked()? else {
            return Err(ProfileError::Recovery);
        };
        #[cfg(target_os = "linux")]
        let keys = key_file::select(store, keys, state.settings.linux_key_file);
        let vault = Vault::new(store, keys);
        finish_delete(store, &vault, &state)?;
        let mut feeds = Vec::new();
        let items = vault.unlock_all(&state.profiles, &mut feeds)?;
        if feeds != self.1 || !self.items().eq(items.iter()) {
            return Err(ProfileError::Changed);
        }
        if !deleting {
            state.profiles[index]
                .profile
                .name
                .clone_from(&result.profiles.0[index].profile.name);
            store.save_locked(&state)?;
        } else {
            let removed = state.profiles.remove(index);
            for saved in [
                &mut state.settings.last_android_vpn,
                &mut state.settings.selected,
            ] {
                if saved.as_ref() == Some(&removed.id) {
                    *saved = None;
                }
            }
            result.profiles.1.retain_mut(|feed| {
                feed.members.retain(|member| member != &removed.id);
                !feed.members.is_empty()
            });
            crate::storage::atomic(
                &store.directory().join(PENDING_DELETE),
                removed.id.as_bytes(),
            )
            .map_err(StoreError::Io)?;
            store.save_locked(&state)?;
            #[cfg(target_os = "android")]
            crate::vpn::profiles_changed(|old| match old {
                old if old == index => None,
                old if old > index => Some(old - 1),
                old => Some(old),
            });
            result.cleanup_pending = finish_delete(store, &vault, &state).is_err();
        }
        Ok(result)
    }

    pub(crate) fn read_or_append(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        data: Option<Subscription>,
        pinned: Option<(usize, &ImportedProfile)>,
    ) -> Result<(Self, usize), ProfileError> {
        let batch = Batch {
            loose: data,
            feeds: Vec::new(),
        };
        Self::append_batch(store, keys, batch, pinned)
    }

    fn append_batch(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        batch: Batch,
        pinned: Option<(usize, &ImportedProfile)>,
    ) -> Result<(Self, usize), ProfileError> {
        let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(mut state) = store.load_locked()? else {
            return Err(ProfileError::Recovery);
        };
        let index = state.profiles.len();
        if index > MAX_PROFILES {
            return Err(ProfileError::Limit);
        }
        #[cfg(target_os = "linux")]
        let keys = key_file::select(store, keys, state.settings.linux_key_file);
        let vault = Vault::new(store, keys);
        finish_delete(store, &vault, &state)?;
        // Validate the current bindings before publishing any additional record.
        let mut feeds = Vec::new();
        let mut incoming = batch.feeds;
        let mut addresses = Vec::new();
        let mut items = vault.unlock_with_feeds(&state.profiles, &mut feeds, |_, address| {
            if !incoming.is_empty() {
                addresses.push(zeroize::Zeroizing::new(address.to_owned()));
            }
        })?;
        if let Some((i, active)) = pinned
            && items.get(i) != Some(active)
        {
            return Err(ProfileError::Changed);
        }
        if !incoming.is_empty() {
            // Borrow the addresses while deciding which subscriptions to keep.
            let mut known: std::collections::HashSet<_> =
                addresses.iter().map(|address| address.as_str()).collect();
            let keep: Vec<_> = incoming
                .iter()
                .map(|feed| known.insert(feed.address.expose().as_str()))
                .collect();
            drop(known);
            incoming = incoming
                .into_iter()
                .zip(keep)
                .filter_map(|(feed, keep)| keep.then_some(feed))
                .collect();
            if incoming.is_empty() && batch.loose.is_none() {
                return Err(ProfileError::Duplicate);
            }
            let mut taken: Vec<_> = feeds.iter().map(|source| source.name.clone()).collect();
            for feed in &mut incoming {
                feed.name = free_name(&feed.name, &taken);
                taken.push(feed.name.clone());
            }
        }
        let asked = batch.loose.is_some() || !incoming.is_empty();
        let new = match batch.loose.map(|data| additions(items.iter(), data)) {
            Some(Err(ProfileError::Duplicate)) if !incoming.is_empty() => Vec::new(),
            Some(new) => new?,
            None => Vec::new(),
        };
        let added = new.len() + incoming.iter().map(|f| f.profiles.len()).sum::<usize>();
        if index + added > MAX_PROFILES {
            return Err(ProfileError::Limit);
        }
        if asked {
            // A crash between the writes can leave unreferenced encrypted records,
            // never public profiles with missing secrets. Preserve backup bindings.
            let appended = vault.append_transfer(&new, &incoming);
            #[cfg(target_os = "linux")]
            if matches!(appended, Err(VaultError::Keyring))
                && !state.settings.linux_key_file
                && state.profiles.is_empty()
                && key_file::can_initialize(store)
            {
                return Err(ProfileError::OfferKeyFile);
            }
            let (saved, sources) = appended?;
            state.profiles.extend(saved);
            store.save_locked(&state)?;
            items.extend(new);
            items.extend(incoming.into_iter().flat_map(|feed| feed.profiles));
            feeds.extend(sources);
        }
        Ok((
            Self(items.into_iter().map(Arc::new).collect(), feeds),
            index,
        ))
    }

    /// Remember the profile the user chose. Only its ID is written, never credentials.
    pub fn select(&self, store: &Store, index: usize) -> Result<(), ProfileError> {
        self.save_selection(store, Some(index))
    }

    /// Clear a choice if the selected server vanished during a scheduled refresh.
    pub fn save_selection(&self, store: &Store, index: Option<usize>) -> Result<(), ProfileError> {
        let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(mut state) = store.load_locked()? else {
            return Err(ProfileError::Recovery);
        };
        // This snapshot must still describe the saved list, or the index means another server.
        if !self.matches(&state) {
            return Err(ProfileError::Changed);
        }
        let id = match index {
            Some(i) => Some(
                state
                    .profiles
                    .get(i)
                    .ok_or(ProfileError::Changed)?
                    .id
                    .clone(),
            ),
            None => None,
        };
        if state.settings.selected != id {
            state.settings.selected = id;
            store.save_locked(&state)?;
        }
        Ok(())
    }

    /// The remembered profile, if it still exists.
    pub fn selected(&self, store: &Store) -> Option<usize> {
        let Loaded::Current(state) = store.load().ok()? else {
            return None;
        };
        let id = state.settings.selected.as_ref()?;
        let index = state.profiles.iter().position(|p| p.id == *id)?;
        self.matches(&state).then_some(index)
    }

    fn matches(&self, state: &crate::storage::State) -> bool {
        state
            .profiles
            .iter()
            .map(|p| &p.profile)
            .eq(self.0.iter().map(|p| &p.profile))
    }

    pub fn subscription_names(&self) -> impl Iterator<Item = &str> {
        self.1.iter().map(|source| source.name.as_str())
    }

    /// Number of servers in each subscription, in the order of [`Self::subscription_names`].
    pub fn subscription_sizes(&self) -> impl Iterator<Item = usize> {
        self.1.iter().map(|source| source.members.len())
    }

    /// Unlocked profiles for internal runtime operations.
    pub(crate) fn items(&self) -> impl Iterator<Item = &ImportedProfile> {
        self.0.iter().map(Arc::as_ref)
    }

    /// The link of one profile, access key included. The caller warns the user first.
    pub fn share_link(&self, index: usize) -> Option<bydlo_core::profile::Secret<String>> {
        bydlo_core::share::link(self.0.get(index)?)
    }

    /// Keep credentials and free-form transport settings out of UI labels.
    pub fn labels(&self) -> impl ExactSizeIterator<Item = (String, &'static str)> + '_ {
        self.0.iter().map(|entry| {
            let profile = &entry.profile;
            let name = profile
                .name
                .as_deref()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect::<String>();
            let name = if name.trim().is_empty() {
                profile
                    .host
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(80)
                    .collect()
            } else {
                name
            };
            (
                name,
                bydlo_core::transfer::protocol_label(&profile.protocol),
            )
        })
    }
    pub fn append(&mut self, data: Subscription) -> Result<usize, ProfileError> {
        let index = self.0.len();
        let new = additions(self.0.iter().map(Arc::as_ref), data)?;
        self.0.extend(new.into_iter().map(Arc::new));
        Ok(index)
    }
}
