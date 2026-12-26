//! User actions and the opt-in schedule use the same code. No state writer lock during HTTP.
use super::{
    MAX_PROFILES, PENDING_DELETE, ProfileError, Profiles, Source, additions, finish_delete,
};
use crate::{
    IMPORT_BYTES,
    import::{ImportReport, Parsed, parse_text},
    network::{Client, Purpose, RequestError, Transport, Trigger},
    storage::{Loaded, Settings, Store, StoreError, writer_lock},
    vault::Vault,
};
use bydlo_core::{
    profile::{ImportedProfile, Protocol, Secret},
    transfer::valid_feed,
};
use bydlo_platform::{KeyStore, OsKeyring};
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[allow(missing_debug_implementations)]
pub enum Change {
    Add(String, Secret<Zeroizing<String>>),
    Refresh(usize),
    Remove(usize),
    /// Refused unless the user turned the schedule on. With a connection, the index of its
    /// profile: that server is never replaced or removed under a running session.
    Scheduled(usize, Option<usize>),
}

impl Change {
    pub fn add(name: &str, address: &str) -> Self {
        Self::Add(
            name.trim().into(),
            Secret::new(Zeroizing::new(address.trim().into())),
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid or taken name, or not an HTTPS address")]
    Invalid,
    #[error("no connection to the server")]
    Offline,
    #[error("the server answered with HTTP {0}")]
    Status(u16),
    #[error("the answer has no supported servers")]
    NoServers,
    #[error(transparent)]
    Storage(#[from] ProfileError),
}

/// A committed change.
#[allow(missing_debug_implementations)] // Holds credentials (ADR-0005).
pub struct Changed {
    pub profiles: Profiles,
    /// The profile to show.
    pub index: usize,
    /// What the downloaded list had besides the saved servers.
    pub report: ImportReport,
}

impl From<RequestError> for Error {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::InvalidUrl | RequestError::Disabled => Self::Invalid,
            RequestError::Failed => Self::Offline,
            RequestError::Status(code) => Self::Status(code),
            RequestError::TooLarge => Self::NoServers,
        }
    }
}

impl Profiles {
    pub fn change_subscription<T: Transport>(
        &self,
        store: &Store,
        client: Option<&mut Client<T>>,
        change: Change,
    ) -> Result<Changed, Error> {
        self.change_mapped(store, OsKeyring, client, change, &mut [])
    }

    #[cfg(test)]
    fn change_with<T: Transport>(
        &self,
        store: &Store,
        keys: impl KeyStore,
        client: Option<&mut Client<T>>,
        change: Change,
    ) -> Result<(Self, usize), Error> {
        self.change_mapped(store, keys, client, change, &mut [])
            .map(|changed| (changed.profiles, changed.index))
    }

    fn change_mapped<T: Transport>(
        &self,
        store: &Store,
        keys: impl KeyStore,
        client: Option<&mut Client<T>>,
        change: Change,
        positions: &mut [Option<usize>],
    ) -> Result<Changed, Error> {
        // Not held during the download below.
        let guard = writer_lock(store.directory())
            .map_err(StoreError::Io)
            .map_err(ProfileError::from)?;
        let Loaded::Current(snapshot) = store.load_locked().map_err(ProfileError::from)? else {
            return Err(ProfileError::Recovery.into());
        };
        #[cfg(target_os = "linux")]
        let keys = super::key_file::select(store, keys, snapshot.settings.linux_key_file);
        let vault = Vault::new(store, keys);
        // Until then the vault lists a member that state.json no longer has.
        finish_delete(store, &vault, &snapshot)?;
        drop(guard);
        let remove = matches!(change, Change::Remove(_));
        let refresh = matches!(change, Change::Refresh(_) | Change::Scheduled(..));
        let (trigger, active) = match change {
            Change::Scheduled(_, active) => (Trigger::ScheduledSubscription, active),
            _ => (Trigger::User(Purpose::Subscription), None),
        };
        let (name, old, address) = match change {
            Change::Add(name, address) => {
                if !valid_feed(&name, address.expose())
                    || self.subscription_names().any(|n| n == name)
                {
                    return Err(Error::Invalid);
                }
                (name, Vec::new(), Some(address))
            }
            Change::Refresh(i) | Change::Remove(i) | Change::Scheduled(i, _) => {
                let source = self.1.get(i).ok_or(ProfileError::Changed)?;
                let id = source.members.first().ok_or(ProfileError::Changed)?;
                if !snapshot.profiles.iter().any(|p| p.id == *id) {
                    return Err(ProfileError::Changed.into());
                }
                let address = if remove {
                    None
                } else {
                    Some(vault.feed_address(id).map_err(ProfileError::from)?)
                };
                (source.name.clone(), source.members.clone(), address)
            }
        };
        let mut report = ImportReport::default();
        let batch = if let Some(url) = &address {
            if !url
                .expose()
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                || url.expose().chars().any(char::is_whitespace)
            {
                return Err(Error::Invalid);
            }
            let bytes = client.ok_or(Error::Offline)?.request(
                trigger,
                &snapshot.settings,
                url.expose(),
                IMPORT_BYTES,
            )?;
            if bytes.expose().len() > IMPORT_BYTES {
                return Err(Error::NoServers);
            }
            let text = std::str::from_utf8(bytes.expose()).map_err(|_| Error::NoServers)?;
            let Ok(Parsed::Ready(data)) = parse_text(text, None) else {
                return Err(Error::NoServers);
            };
            // Desktop JSON is an explicit local import, never a subscription revision.
            // A list without one usable server is an error and keeps the saved revision.
            if data.profiles.is_empty()
                || data
                    .profiles
                    .iter()
                    .any(|p| matches!(p.profile.protocol, Protocol::Custom { .. }))
            {
                return Err(Error::NoServers);
            }
            report = ImportReport::of(&data);
            // Every full Clash configuration has other sections.
            report.extra_sections = false;
            let count = data.profiles.len();
            let batch = additions(std::iter::empty(), data)?;
            report.duplicates = count.saturating_sub(batch.len());
            batch
        } else {
            Vec::new()
        };

        let _guard = writer_lock(store.directory())
            .map_err(StoreError::Io)
            .map_err(ProfileError::from)?;
        let Loaded::Current(mut state) = store.load_locked().map_err(ProfileError::from)? else {
            return Err(ProfileError::Recovery.into());
        };
        let mut feeds = Vec::new();
        let items = vault
            .unlock_all(&state.profiles, &mut feeds)
            .map_err(ProfileError::from)?;
        if state.profiles != snapshot.profiles || feeds != self.1 || !items.iter().eq(self.items())
        {
            return Err(ProfileError::Changed.into());
        }
        let ids: Vec<_> = state.profiles.iter().map(|p| p.id.clone()).collect();
        let mut live: HashSet<_> = state.profiles.iter().map(|p| p.id.clone()).collect();
        let obsolete: HashSet<_> = old.into_iter().collect();
        feeds.retain(|source| source.name != name);
        let mut updated: Vec<_> = state
            .profiles
            .iter()
            .zip(&self.0)
            .filter(|(p, _)| !obsolete.contains(&p.id))
            .map(|(_, item)| item.clone())
            .collect();
        state.profiles.retain(|p| !obsolete.contains(&p.id));
        let index = updated.len();
        if index + batch.len() > MAX_PROFILES {
            return Err(ProfileError::Limit.into());
        }
        // Follow a server into the new revision by its address and credentials. A profile
        // that is gone has no successor.
        let successor = |old: usize| {
            if obsolete.contains(ids.get(old)?) {
                let before = self.0.get(old)?;
                let same = batch.iter().position(|new| same_server(before, new))?;
                Some(index + same)
            } else {
                let kept = ids[..old].iter().filter(|id| !obsolete.contains(*id));
                Some(kept.count())
            }
        };
        let moved: Vec<_> = (0..ids.len()).map(successor).collect();
        let successor = |old: usize| moved.get(old).copied().flatten();
        let active = match active {
            Some(old) => Some(successor(old).ok_or(ProfileError::Active)?),
            None => None,
        };
        let follow = |saved: &Option<String>| {
            let id = saved.as_ref()?;
            successor(ids.iter().position(|old| old == id)?)
        };
        let selected = follow(&state.settings.selected);
        // Without a successor Android's always-on VPN waits for a new manual connection.
        let always_on = follow(&state.settings.last_android_vpn);
        if let Some(url) = address {
            let saved = vault.append_feed(&name, url.expose(), &batch);
            #[cfg(target_os = "linux")]
            if matches!(saved, Err(crate::vault::VaultError::Keyring))
                && !state.settings.linux_key_file
                && snapshot.profiles.is_empty()
                && super::key_file::can_initialize(store)
            {
                return Err(ProfileError::OfferKeyFile.into());
            }
            let saved = saved.map_err(ProfileError::from)?;
            feeds.push(Source {
                name,
                members: saved.iter().map(|p| p.id.clone()).collect(),
            });
            live.extend(saved.iter().map(|p| p.id.clone()));
            state.profiles.extend(saved);
            updated.extend(batch.into_iter().map(Arc::new));
        }
        let id = |index: Option<usize>| Some(state.profiles.get(index?)?.id.clone());
        let ids = (id(selected), id(always_on));
        (state.settings.selected, state.settings.last_android_vpn) = ids;
        if remove {
            // The next change or start finishes an interrupted deletion.
            let ids: Vec<_> = obsolete.iter().map(String::as_str).collect();
            crate::storage::atomic(
                &store.directory().join(PENDING_DELETE),
                ids.join("\n").as_bytes(),
            )
            .map_err(StoreError::Io)
            .map_err(ProfileError::from)?;
        }
        store.save_locked(&state).map_err(ProfileError::from)?;
        #[cfg(target_os = "android")]
        crate::vpn::profiles_changed(successor);
        // Compose only committed revisions. The user may still be choosing from
        // the original list while subsequent feeds download.
        for position in positions {
            *position = position.and_then(successor);
        }
        // The commit succeeded. Retry optional cleanup on the next change.
        if remove {
            let _ = finish_delete(store, &vault, &state);
        } else {
            // state.bak still refers to the previous revision.
            let _ = vault.compact_feeds(&live);
        }
        let shown = match active.or(selected) {
            Some(i) if refresh || remove => i,
            _ if remove => 0,
            _ => index,
        };
        Ok(Changed {
            profiles: Self(updated, feeds),
            index: shown,
            report,
        })
    }
}

/// Providers often change display names, for example to show the remaining traffic.
fn same_server(a: &ImportedProfile, b: &ImportedProfile) -> bool {
    let mut public = a.profile.clone();
    public.name.clone_from(&b.profile.name);
    public == b.profile && a.credentials == b.credentials && a.options == b.options
}

const FIRST_CHECK: Duration = Duration::from_secs(60);
const PERIOD: Duration = Duration::from_secs(12 * 60 * 60);
const RETRY: Duration = Duration::from_secs(15 * 60);

/// When to refresh every subscription (#777). Without the setting nothing is ever due.
#[derive(Debug, Default)]
pub struct Schedule {
    next: Option<Instant>,
    failures: u32,
}
impl Schedule {
    pub fn due(&mut self, settings: &Settings, now: Instant) -> bool {
        self.due_enabled(settings.auto_update_subscriptions, now)
    }

    pub fn due_enabled(&mut self, enabled: bool, now: Instant) -> bool {
        if !enabled {
            *self = Self::default();
            return false;
        }
        now >= *self.next.get_or_insert(now + FIRST_CHECK)
    }

    /// The pause after an error doubles up to the normal period.
    pub fn finished(&mut self, success: bool, now: Instant) {
        self.failures = if success { 0 } else { self.failures + 1 };
        let pause = match self.failures {
            0 => PERIOD,
            n => (RETRY * 2u32.pow((n - 1).min(6))).min(PERIOD),
        };
        self.next = Some(now + pause);
    }
}

/// The result of one scheduled round.
#[allow(missing_debug_implementations)]
pub struct Round {
    /// The new list and the profile to show, if anything was downloaded.
    pub updated: Option<(Profiles, usize)>,
    /// Original row to final row. None means the server disappeared.
    pub positions: Vec<Option<usize>>,
    pub success: bool,
}

impl Profiles {
    /// Refresh every subscription. An error keeps the servers of that subscription.
    pub fn refresh_scheduled<T: Transport>(
        &self,
        store: &Store,
        client: &mut Client<T>,
        active: Option<usize>,
    ) -> Round {
        self.refresh_with(store, || OsKeyring, client, active)
    }

    fn refresh_with<T: Transport, K: KeyStore>(
        &self,
        store: &Store,
        keys: impl Fn() -> K,
        client: &mut Client<T>,
        mut active: Option<usize>,
    ) -> Round {
        let mut round = Round {
            updated: None,
            positions: (0..self.0.len()).map(Some).collect(),
            success: true,
        };
        let names: Vec<_> = self.subscription_names().map(str::to_owned).collect();
        for name in names {
            let current = round
                .updated
                .as_ref()
                .map_or(self, |(profiles, _)| profiles);
            // A refresh moves its subscription to the end of the list.
            let Some(feed) = current.subscription_names().position(|n| n == name) else {
                continue;
            };
            let change = Change::Scheduled(feed, active);
            match current.change_mapped(store, keys(), Some(client), change, &mut round.positions) {
                Ok(changed) => {
                    active = active.map(|_| changed.index);
                    round.updated = Some((changed.profiles, changed.index));
                }
                // The provider dropped the connected server. The next round tries again.
                Err(_) => round.success = false,
            }
        }
        round
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::parse_subscription;
    use bydlo_platform::KeyringUnavailable;
    use std::{cell::RefCell, fs};

    #[derive(Default)]
    struct Keys(RefCell<Option<Vec<u8>>>);
    impl KeyStore for &Keys {
        fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
            Ok(self.0.borrow().clone())
        }
        fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
            self.0.replace(Some(key.to_vec()));
            Ok(())
        }
    }

    const TOKEN: &str = "private-feed-token";
    const URL: &str = "https://example.org/list?key=private-feed-token";
    const MANUAL: &str = "socks://example.org:1080#Manual";
    const NEW: &str = "socks://example.net:1080#New";

    struct Fake(Option<&'static str>);
    impl Transport for Fake {
        fn get(&mut self, url: &url::Url, limit: usize) -> Result<Vec<u8>, RequestError> {
            assert_eq!(limit, IMPORT_BYTES);
            assert_eq!(url.as_str(), URL);
            self.0
                .map(|s| s.as_bytes().to_vec())
                .ok_or(RequestError::Failed)
        }
    }

    #[test]
    fn deleting_one_member_keeps_the_rest_refreshable() {
        use crate::profiles::ProfileEdit;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let mut client = Client::new(Fake(Some(
            "socks://example.org:1080#One\nsocks://example.net:1080#Two",
        )));
        let (original, _) = Profiles::default()
            .change_with(&store, &keys, Some(&mut client), Change::add("A", URL))
            .unwrap();
        let remaining = original
            .edit_with(Some(&store), &keys, 0, ProfileEdit::Delete, None)
            .unwrap()
            .profiles;
        let loaded = Profiles::load_with(&store, &keys).unwrap();
        assert!(loaded.items().eq(remaining.items()));
        assert_eq!(loaded.labels().len(), 1);
        assert_eq!(loaded.subscription_names().next(), Some("A"));
        assert_eq!(original.subscription_sizes().collect::<Vec<_>>(), [2]);
        assert_eq!(loaded.subscription_sizes().collect::<Vec<_>>(), [1]);
        let mut refresh = Client::new(Fake(Some(NEW)));
        let (updated, _) = remaining
            .change_with(&store, &keys, Some(&mut refresh), Change::Refresh(0))
            .unwrap();
        updated
            .edit_with(Some(&store), &keys, 0, ProfileEdit::Delete, None)
            .unwrap();
        let empty = Profiles::load_with(&store, &keys).unwrap();
        assert_eq!(empty.subscription_names().next(), None);
        assert_eq!(empty.labels().len(), 0);
    }

    #[test]
    fn a_refresh_finishes_an_interrupted_deletion_of_a_member() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let mut client = Client::new(Fake(Some(
            "socks://example.org:1080#One\nsocks://example.net:1080#Two",
        )));
        let (original, _) = Profiles::default()
            .change_with(&store, &keys, Some(&mut client), Change::add("A", URL))
            .unwrap();
        // The deletion of the first member reached state.json, but not the vault.
        let Loaded::Current(mut state) = store.load().unwrap() else {
            panic!()
        };
        let removed = state.profiles.remove(0);
        let pending = dir.path().join(crate::profiles::PENDING_DELETE);
        fs::write(&pending, &removed.id).unwrap();
        store.save(&state).unwrap();
        let remaining = Profiles(
            vec![original.0[1].clone()],
            vec![Source {
                name: "A".into(),
                members: vec![state.profiles[0].id.clone()],
            }],
        );
        let mut refresh = Client::new(Fake(Some(NEW)));
        let (updated, _) = remaining
            .change_with(&store, &keys, Some(&mut refresh), Change::Refresh(0))
            .unwrap();
        assert!(!pending.exists());
        assert_eq!(updated.labels().len(), 1);
        let loaded = Profiles::load_with(&store, &keys).unwrap();
        assert!(loaded.items().eq(updated.items()));
    }

    #[test]
    fn revisions_are_isolated_and_survive_restart_and_backup_restore() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let (manual, _) = Profiles::default()
            .import_with(&store, &keys, parse_subscription(MANUAL).unwrap(), None)
            .unwrap();
        let mut client = Client::new(Fake(Some(MANUAL)));
        let (first, _) = manual
            .change_with(&store, &keys, Some(&mut client), Change::add("A", URL))
            .unwrap();
        first
            .change_with(&store, &keys, Some(&mut client), Change::add("B", URL))
            .unwrap();
        let loaded = Profiles::load_with(&store, &keys).unwrap();
        assert_eq!(loaded.subscription_names().collect::<Vec<_>>(), ["A", "B"]);
        let mut refresh = Client::new(Fake(Some(NEW)));
        let (updated, index) = loaded
            .change_with(&store, &keys, Some(&mut refresh), Change::Refresh(0))
            .unwrap();
        assert_eq!(index, 2);
        assert_eq!(
            updated.labels().map(|(n, _)| n).collect::<Vec<_>>(),
            ["Manual", "Manual", "New"]
        );
        let (remaining, _) = updated
            .change_with(&store, &keys, None::<&mut Client<Fake>>, Change::Remove(1))
            .unwrap();
        assert_eq!(remaining.subscription_names().collect::<Vec<_>>(), ["B"]);
        assert_eq!(remaining.labels().len(), 2);
        let journal = refresh.journal();
        assert_eq!(journal.len(), 1);
        assert_eq!(journal[0].purpose, Purpose::Subscription);
        assert_eq!(journal[0].host, "example.org");
        assert!(!format!("{journal:?}").contains(TOKEN));
        for file in ["state.json", "state.bak", "secrets.bin"] {
            assert!(
                !String::from_utf8_lossy(&fs::read(dir.path().join(file)).unwrap()).contains(TOKEN)
            );
        }
        fs::write(dir.path().join("state.json"), b"broken").unwrap();
        store.restore_backup().unwrap();
        let restored = Profiles::load_with(&store, &keys).unwrap();
        // A removed subscription does not return from the backup.
        assert!(restored.items().eq(remaining.items()));
        assert_eq!(restored.subscription_names().collect::<Vec<_>>(), ["B"]);
    }

    fn members(store: &Store) -> Vec<String> {
        let Loaded::Current(state) = store.load().unwrap() else {
            panic!()
        };
        state.profiles.into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn removing_a_subscription_leaves_nothing_in_the_backup_or_the_vault() {
        for interrupted in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::at(dir.path().into());
            let keys = Keys::default();
            let (manual, _) = Profiles::default()
                .import_with(&store, &keys, parse_subscription(MANUAL).unwrap(), None)
                .unwrap();
            let kept = members(&store);
            let mut client = Client::new(Fake(Some(NEW)));
            let (first, _) = manual
                .change_with(&store, &keys, Some(&mut client), Change::add("A", URL))
                .unwrap();
            let mut old: Vec<_> = members(&store).split_off(1);
            // The refreshed revision keeps the previous one for the backup.
            let (second, _) = first
                .change_with(&store, &keys, Some(&mut client), Change::Refresh(0))
                .unwrap();
            old.extend(members(&store).split_off(1));
            let backup = dir.path().join("state.bak");
            if interrupted {
                // The deletion reached state.json only.
                let Loaded::Current(mut state) = store.load().unwrap() else {
                    panic!()
                };
                let removed = state.profiles.pop().unwrap();
                fs::write(dir.path().join(PENDING_DELETE), &removed.id).unwrap();
                store.save(&state).unwrap();
                assert!(fs::read_to_string(&backup).unwrap().contains(&removed.id));
                // Any later change completes it.
                Profiles::load_with(&store, &keys)
                    .unwrap()
                    .edit_with(
                        Some(&store),
                        &keys,
                        0,
                        crate::profiles::ProfileEdit::Rename("Renamed".into()),
                        None,
                    )
                    .unwrap();
            } else {
                second
                    .change_with(&store, &keys, None::<&mut Client<Fake>>, Change::Remove(0))
                    .unwrap();
            }
            assert!(!dir.path().join(PENDING_DELETE).exists());
            assert_eq!(members(&store), kept);
            let backup = fs::read_to_string(&backup).unwrap();
            let vault = Vault::new(&store, &keys).read().unwrap();
            let vault = std::str::from_utf8(vault.expose()).unwrap();
            assert!(backup.contains(&kept[0]) && vault.contains(&kept[0]));
            assert!(!vault.contains(TOKEN));
            for id in &old {
                assert!(!backup.contains(id) && !vault.contains(id));
            }
        }
    }

    fn enable(store: &Store) {
        let Loaded::Current(state) = store.load().unwrap() else {
            panic!()
        };
        let mut settings = state.settings;
        settings.auto_update_subscriptions = true;
        store.save_desktop(settings).unwrap();
    }

    #[test]
    fn schedule_sends_nothing_until_enabled_and_waits_after_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let (saved, _) = Profiles::default()
            .change_with(
                &store,
                &keys,
                Some(&mut Client::new(Fake(Some(MANUAL)))),
                Change::add("A", URL),
            )
            .unwrap();
        let start = Instant::now();
        let mut schedule = Schedule::default();
        let off = Settings::default();
        assert!(!schedule.due(&off, start + PERIOD * 10));
        // Even a direct call is stopped by the network client.
        let mut client = Client::new(Fake(Some(NEW)));
        let round = saved.refresh_with(&store, || &keys, &mut client, None);
        assert!(!round.success && round.updated.is_none());
        assert!(client.journal().is_empty());

        enable(&store);
        let on = store.settings().unwrap();
        assert!(!schedule.due(&on, start));
        assert!(schedule.due(&on, start + FIRST_CHECK));
        // A failed download keeps the servers and is still in the journal.
        let mut broken = Client::new(Fake(None));
        let round = saved.refresh_with(&store, || &keys, &mut broken, None);
        assert!(!round.success && round.updated.is_none());
        assert_eq!(broken.journal().len(), 1);
        assert!(
            Profiles::load_with(&store, &keys)
                .unwrap()
                .items()
                .eq(saved.items())
        );
        schedule.finished(false, start);
        assert!(!schedule.due(&on, start + RETRY - Duration::from_secs(1)));
        assert!(schedule.due(&on, start + RETRY));
        schedule.finished(false, start);
        assert!(!schedule.due(&on, start + RETRY));
        for _ in 0..50 {
            schedule.finished(false, start);
        }
        assert!(schedule.due(&on, start + PERIOD));

        let round = saved.refresh_with(&store, || &keys, &mut client, None);
        assert!(round.success);
        assert_eq!(client.journal()[0].purpose, Purpose::Subscription);
        schedule.finished(true, start);
        assert!(!schedule.due(&on, start + PERIOD - Duration::from_secs(1)));
        // Turning the setting off forgets the plan.
        assert!(!schedule.due(&off, start + PERIOD));
        assert!(!schedule.due(&on, start + PERIOD));
    }

    #[test]
    fn selection_follows_the_server_and_never_moves_to_another_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let mut client = Client::new(Fake(Some(
            "socks://example.org:1080#One\nsocks://example.net:1080#Two",
        )));
        let (manual, _) = Profiles::default()
            .import_with(&store, &keys, parse_subscription(MANUAL).unwrap(), None)
            .unwrap();
        let (saved, _) = manual
            .change_with(&store, &keys, Some(&mut client), Change::add("A", URL))
            .unwrap();
        assert_eq!(saved.selected(&store), None);
        saved.select(&store, 2).unwrap();
        saved.save_selection(&store, None).unwrap();
        assert_eq!(saved.selected(&store), None);
        saved.select(&store, 2).unwrap();
        // The choice survives a restart and other saved settings.
        enable(&store);
        let Loaded::Current(mut state) = store.load().unwrap() else {
            panic!()
        };
        state.settings.last_android_vpn = state.settings.selected.clone();
        store.save(&state).unwrap();
        let always_on = |store: &Store| {
            let Loaded::Current(state) = store.load().unwrap() else {
                panic!()
            };
            let id = state.settings.last_android_vpn?;
            state.profiles.iter().position(|p| p.id == id)
        };
        let loaded = Profiles::load_with(&store, &keys).unwrap();
        assert_eq!(loaded.selected(&store), Some(2));
        assert!(manual.select(&store, 0).is_err(), "stale list");

        // Same server, new name and position.
        let mut renamed = Client::new(Fake(Some(
            "socks://example.net:1080#Two%205GB\nsocks://example.com:1080#Three",
        )));
        let round = loaded.refresh_with(&store, || &keys, &mut renamed, Some(2));
        assert_eq!(round.positions, [Some(0), None, Some(1)]);
        let (updated, shown) = round.updated.unwrap();
        assert_eq!((shown, updated.selected(&store)), (1, Some(1)));
        assert_eq!(always_on(&store), updated.selected(&store));

        // The provider dropped it: a connection keeps it, otherwise nothing is selected.
        let mut dropped = Client::new(Fake(Some("socks://example.com:1080#Three")));
        let round = updated.refresh_with(&store, || &keys, &mut dropped, Some(1));
        assert!(!round.success && round.updated.is_none());
        assert_eq!(updated.selected(&store), Some(1));
        let round = updated.refresh_with(&store, || &keys, &mut dropped, None);
        let (updated, _) = round.updated.unwrap();
        assert_eq!(updated.selected(&store), None);
        assert_eq!(store.settings().unwrap().selected, None);
        assert_eq!(always_on(&store), None);

        // Deleting the chosen profile clears it, deleting another one does not.
        use crate::profiles::ProfileEdit;
        updated.select(&store, 1).unwrap();
        let updated = updated
            .edit_with(Some(&store), &keys, 0, ProfileEdit::Delete, None)
            .unwrap()
            .profiles;
        assert_eq!(updated.selected(&store), Some(0));
        let updated = updated
            .edit_with(Some(&store), &keys, 0, ProfileEdit::Delete, None)
            .unwrap()
            .profiles;
        assert_eq!(updated.selected(&store), None);
        assert_eq!(store.settings().unwrap().selected, None);
    }

    #[test]
    fn unsupported_entries_are_counted_and_the_rest_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let change = |profiles: &Profiles, body, change| {
            let mut client = Client::new(Fake(Some(body)));
            profiles
                .change_mapped(&store, &keys, Some(&mut client), change, &mut [])
                .unwrap()
        };
        let links = "#profile-title: Fake\n\nsocks://example.net:1080#A\nsocks://example.net:1080#A\n\
                     trojan://sample@example.net:443?type=grpc\ninvalid";
        let added = change(&Profiles::default(), links, Change::add("A", URL));
        assert_eq!(added.profiles.labels().len(), 1);
        assert_eq!((added.report.invalid, added.report.duplicates), (2, 1));
        assert!(added.report.incomplete());

        let clash = r#"mode: rule
proxies:
  - {type: trojan, server: a.example.org, port: 443, password: sample, unknown: true}
  - {type: trojan, server: b.example.org, port: 443, password: sample, network: grpc}"#;
        let updated = change(&added.profiles, clash, Change::Refresh(0));
        assert_eq!(updated.profiles.labels().len(), 1);
        assert_eq!(
            updated.report,
            ImportReport {
                invalid: 1,
                ignored_options: 1,
                ..Default::default()
            }
        );
        let loaded = Profiles::load_with(&store, &keys).unwrap();
        assert!(loaded.items().eq(updated.profiles.items()));

        // The schedule accepts the same lists and follows the connected server.
        enable(&store);
        let mut client = Client::new(Fake(Some(
            "vless://broken\ntrojan://sample@a.example.org:443",
        )));
        let round = loaded.refresh_with(&store, || &keys, &mut client, Some(0));
        assert!(round.success);
        assert_eq!(round.positions, [Some(0)]);
        let clean = change(&round.updated.unwrap().0, NEW, Change::Refresh(0));
        assert!(!clean.report.incomplete());
    }

    #[test]
    fn failed_refresh_preserves_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let mut client = Client::new(Fake(Some(MANUAL)));
        for url in [
            "http://example.org/list",
            "https://user:private-feed-token@example.org/",
        ] {
            let result = Profiles::default().change_with(
                &store,
                &keys,
                Some(&mut client),
                Change::add("A", url),
            );
            assert!(matches!(result, Err(Error::Invalid)));
        }
        assert!(client.journal().is_empty());
        let (saved, _) = Profiles::default()
            .change_with(&store, &keys, Some(&mut client), Change::add("A", URL))
            .unwrap();
        let files =
            || ["state.json", "secrets.bin"].map(|file| fs::read(dir.path().join(file)).unwrap());
        let before = files();
        for body in [
            None,
            Some(""),
            Some("invalid"),
            Some(r#"{"outbounds":[{"type":"direct"}]}"#),
            Some("#profile-title: Fake"),
            Some("trojan://sample@example.net:443?type=grpc\ninvalid"),
            Some(
                r#"proxies:
  - {type: trojan, server: b.example.org, port: 443, password: sample, network: grpc}"#,
            ),
        ] {
            let result = saved.change_with(
                &store,
                &keys,
                Some(&mut Client::new(Fake(body))),
                Change::Refresh(0),
            );
            let Err(error) = result else {
                panic!("unexpected replacement");
            };
            match body {
                None => assert!(matches!(error, Error::Offline)),
                Some(_) => assert!(matches!(error, Error::NoServers)),
            }
            assert!(!format!("{error} {error:?}").contains(TOKEN));
            assert_eq!(files(), before);
        }
        struct Refused(u16);
        impl Transport for Refused {
            fn get(&mut self, _: &url::Url, _: usize) -> Result<Vec<u8>, RequestError> {
                Err(match self.0 {
                    0 => RequestError::TooLarge,
                    code => RequestError::Status(code),
                })
            }
        }
        for code in [0, 302, 404, 503] {
            let mut client = Client::new(Refused(code));
            let result = saved.change_with(&store, &keys, Some(&mut client), Change::Refresh(0));
            match result.err().unwrap() {
                Error::NoServers => assert_eq!(code, 0),
                Error::Status(status) => assert_eq!(status, code),
                error => panic!("{error}"),
            }
            assert_eq!(files(), before);
        }
        // A taken name is found before any request.
        let mut client = Client::new(Fake(Some(MANUAL)));
        let result = saved.change_with(&store, &keys, Some(&mut client), Change::add("A", URL));
        assert!(matches!(result, Err(Error::Invalid)));
        assert!(client.journal().is_empty());
    }
}
