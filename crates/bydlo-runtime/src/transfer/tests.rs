use super::*;
use crate::{
    profiles::ProfileEdit,
    storage::Loaded,
    vault::{Vault, VaultError},
};
use bydlo_core::import::parse_subscription;
use bydlo_platform::KeyringUnavailable;
use std::cell::RefCell;

#[derive(Default)]
struct Keys(RefCell<Option<Vec<u8>>>, std::cell::Cell<usize>);
impl KeyStore for &Keys {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        self.1.set(self.1.get() + 1);
        Ok(self.0.borrow().clone())
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        self.0.replace(Some(key.to_vec()));
        Ok(())
    }
}

const PASSWORD: &str = "transfer-password-1";
const SECRET: &str = "private-password";

fn password(text: &str) -> Secret<String> {
    Secret::new(text.into())
}

fn device(links: &str) -> (tempfile::TempDir, Store, Keys, Profiles) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let keys = Keys::default();
    let empty = Profiles::load_with(&store, &keys).unwrap();
    let profiles = if links.is_empty() {
        empty
    } else {
        empty
            .import_with(&store, &keys, parse_subscription(links).unwrap(), None)
            .unwrap()
            .0
    };
    (dir, store, keys, profiles)
}

#[test]
fn edit_roundtrip_preserves_active_profile_and_exports_new_name() {
    let (dir, store, keys, original) = device(
        "socks://alice:private-password@example.org:1080#Home\nsocks://example.net:1080#Work",
    );
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!()
    };
    let vault = Vault::new(&store, &keys);
    let encrypted = std::fs::read(dir.path().join("secrets.bin")).unwrap();
    let edit = |index, action| original.edit_with(Some(&store), &keys, index, action, Some(1));
    assert!(matches!(
        edit(1, ProfileEdit::Delete),
        Err(ProfileError::Active)
    ));
    for name in ["  ", "two\nlines", &"a".repeat(81)] {
        assert!(matches!(
            edit(0, ProfileEdit::Rename(name.into())),
            Err(ProfileError::InvalidName)
        ));
    }
    let renamed = edit(1, ProfileEdit::Rename("  Офис  ".into()))
        .unwrap()
        .profiles;
    assert_eq!(
        std::fs::read(dir.path().join("secrets.bin")).unwrap(),
        encrypted
    );
    assert!(matches!(
        edit(0, ProfileEdit::Delete),
        Err(ProfileError::Changed)
    ));
    let edited = renamed
        .edit_with(Some(&store), &keys, 0, ProfileEdit::Delete, Some(1))
        .unwrap();
    assert!(!edited.cleanup_pending);
    let loaded = Profiles::load_with(&store, &keys).unwrap();
    assert!(loaded.items().eq(edited.profiles.items()));
    assert_eq!(loaded.labels().len(), 1);
    assert!(matches!(
        vault.unlock_profile(&state.profiles[0]),
        Err(VaultError::Invalid)
    ));
    assert!(vault.unlock_profile(&state.profiles[1]).is_ok());
    let file = dir.path().join("renamed.bydlo");
    export_with(&store, &keys, &file, &password(PASSWORD), false).unwrap();
    let contents = open(&file, &password(PASSWORD)).unwrap();
    assert_eq!(contents.profiles.len(), 1);
    assert_eq!(contents.profiles[0].profile.name.as_deref(), Some("Офис"));
}

#[test]
fn interrupted_delete_follows_the_committed_state_and_repairs_backup() {
    let (dir, store, keys, _) = device("socks://alice:private-password@example.org:1080#Home");
    let Loaded::Current(mut state) = store.load().unwrap() else {
        panic!()
    };
    let removed = state.profiles.remove(0);
    let pending = dir.path().join("profile-delete.pending");
    let vault = Vault::new(&store, &keys);
    // Crash before the public commit: the credential must still work.
    std::fs::write(&pending, &removed.id).unwrap();
    assert_eq!(
        Profiles::load_with(&store, &keys).unwrap().labels().len(),
        1
    );
    assert!(vault.unlock_profile(&removed).is_ok());
    assert!(!pending.exists());

    // Crash after the public commit, before either backup or vault cleanup.
    std::fs::write(&pending, &removed.id).unwrap();
    store.save(&state).unwrap();
    assert!(vault.unlock_profile(&removed).is_ok());
    assert_eq!(
        Profiles::load_with(&store, &keys).unwrap().labels().len(),
        0
    );
    assert!(matches!(
        vault.unlock_profile(&removed),
        Err(VaultError::Invalid)
    ));
    assert!(!pending.exists());
    std::fs::write(dir.path().join("state.json"), b"broken").unwrap();
    store.restore_backup().unwrap();
    assert_eq!(
        Profiles::load_with(&store, &keys).unwrap().labels().len(),
        0
    );
}

#[test]
fn export_then_import_adds_profiles_once_on_another_device() {
    let (dir, store, keys, _) = device(&format!(
        "socks://alice:{SECRET}@example.org:1080#Home\ntrojan://{SECRET}@example.net:443#Work"
    ));
    let file = dir.path().join("all.bydlo");
    assert_eq!(
        export_with(&store, &keys, &file, &password(PASSWORD), true).unwrap(),
        2
    );
    let bytes = std::fs::read(&file).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(SECRET) && !text.contains(PASSWORD) && !text.contains("alice"));

    // The second device already has one identical profile and one of its own.
    let (_other, store2, keys2, current) = device(&format!(
        "trojan://{SECRET}@example.net:443#Work\nsocks://example.com:1080#Mine"
    ));
    let contents = open(&file, &password(PASSWORD)).unwrap();
    let preview = contents.preview();
    assert_eq!(preview.profiles.len(), 2);
    assert!(preview.appearance);
    assert!(!format!("{preview:?}").contains(SECRET));
    let applied = apply_with(&store2, &keys2, &current, contents, None).unwrap();
    assert_eq!((applied.first, applied.added), (2, 1));
    let labels: Vec<_> = applied.profiles.labels().map(|(name, _)| name).collect();
    assert_eq!(labels, ["Work", "Mine", "Home"]);
    // Importing the same file again changes nothing.
    let again = open(&file, &password(PASSWORD)).unwrap();
    let applied = apply_with(&store2, &keys2, &applied.profiles, again, None).unwrap();
    assert_eq!(applied.added, 0);
    assert_eq!(
        Profiles::load_with(&store2, &keys2)
            .unwrap()
            .labels()
            .count(),
        3
    );
}

#[test]
fn wrong_password_or_damage_changes_nothing() {
    let (dir, store, keys, _) = device("socks://example.org:1080#Home");
    let file = dir.path().join("all.bydlo");
    export_with(&store, &keys, &file, &password(PASSWORD), false).unwrap();
    let error = open(&file, &password("wrong password")).err().unwrap();
    assert!(matches!(error, Error::Format(FormatError::Password)));
    assert!(!error.to_string().contains(PASSWORD));
    let mut bytes = std::fs::read(&file).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    assert!(open(&file, &password(PASSWORD)).is_err());
    assert!(matches!(
        open(&dir.path().join("missing.bydlo"), &password(PASSWORD)),
        Err(Error::File)
    ));
}

#[test]
fn unreadable_secrets_abort_the_export_and_keep_the_old_file() {
    let (dir, store, keys, _) = device("socks://example.org:1080#Home");
    let file = dir.path().join("all.bydlo");
    std::fs::write(&file, b"previous export").unwrap();
    let key = keys.0.take();
    assert!(matches!(
        export_with(&store, &keys, &file, &password(PASSWORD), false),
        Err(Error::Profiles(_))
    ));
    keys.0.replace(key);
    assert!(matches!(
        export_with(&store, &keys, &file, &password("short"), false),
        Err(Error::Format(FormatError::WeakPassword))
    ));
    assert_eq!(std::fs::read(&file).unwrap(), b"previous export");
}

#[test]
fn appearance_round_trips_into_settings() {
    let settings = Settings {
        theme: Theme::Dark,
        accent: Accent::JADE,
        tinted: true,
        ..Settings::default()
    };
    let mut target = Settings::default();
    apply_appearance(&mut target, &appearance(&settings));
    assert_eq!(
        (target.theme, target.accent, target.tinted),
        (Theme::Dark, Accent::JADE, true)
    );
}

fn feed(name: &str, address: &str, links: &str) -> transfer::Feed {
    transfer::Feed {
        name: name.into(),
        address: Secret::new(zeroize::Zeroizing::new(address.into())),
        profiles: parse_subscription(links).unwrap().profiles,
    }
}

#[test]
fn subscriptions_move_with_their_addresses_and_replace_nothing() {
    const ADDRESS: &str = "https://example.org/list?token=feed-secret";
    let (dir, store, keys, current) = device("socks://example.org:1080#Home");
    let contents = |feeds| Contents {
        feeds,
        ..Contents::default()
    };
    let servers = "socks://example.com:1080#One\nsocks://example.com:1081#Two";
    let source = contents(vec![feed("Provider", ADDRESS, servers)]);
    let applied = apply_with(&store, &keys, &current, source, None).unwrap();
    assert_eq!((applied.first, applied.added), (1, 2));
    let file = dir.path().join("all.bydlo");
    assert_eq!(
        export_with(&store, &keys, &file, &password(PASSWORD), false).unwrap(),
        3
    );
    for name in ["all.bydlo", "state.json", "secrets.bin"] {
        let bytes = std::fs::read(dir.path().join(name)).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("feed-secret"));
    }
    let opened = || open(&file, &password(PASSWORD)).unwrap();
    assert_eq!(opened().preview().feeds, [("Provider".to_owned(), 2)]);

    // The other device has a different subscription with the same name.
    let (_other, store2, keys2, own) = device("socks://example.org:1080#Home");
    let mine = contents(vec![feed(
        "Provider",
        "https://example.net/mine",
        "socks://example.net:1080#Mine",
    )]);
    let own = apply_with(&store2, &keys2, &own, mine, None)
        .unwrap()
        .profiles;
    let applied = apply_with(&store2, &keys2, &own, opened(), Some(0)).unwrap();
    assert_eq!((applied.first, applied.added), (2, 2));
    let names: Vec<_> = applied.profiles.subscription_names().collect();
    assert_eq!(names, ["Provider", "Provider (2)"]);
    let (loose, feeds) = Profiles::export_with(&store2, &keys2).unwrap();
    assert_eq!(loose.len(), 1);
    let addresses: Vec<_> = feeds.iter().map(|f| f.address.expose().as_str()).collect();
    assert_eq!(addresses, ["https://example.net/mine", ADDRESS]);
    assert_eq!(feeds[1].profiles.len(), 2);
    // The same file again adds nothing, and the saved list equals the one on screen.
    let again = apply_with(&store2, &keys2, &applied.profiles, opened(), None).unwrap();
    assert_eq!(again.added, 0);
    let saved = Profiles::load_with(&store2, &keys2).unwrap();
    assert!(saved.items().eq(again.profiles.items()));
    assert_eq!(saved.subscription_names().count(), 2);
}

#[test]
fn exclusions_are_added_to_the_lists_of_the_platform() {
    let (dir, store, keys, _) = device("");
    let list = |items: &[&str]| {
        items
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<BTreeSet<_>>()
    };
    let mut settings = Settings::default();
    settings.network.domains = list(&["bank.example"]);
    settings.network.apps = list(&["game.exe"]);
    settings.android = Some(AndroidOptions {
        excluded_apps: "org.example.bank".into(),
        ..AndroidOptions::default()
    });
    store.save_desktop(settings.clone()).unwrap();
    let file = dir.path().join("all.bydlo");
    export_with(&store, &keys, &file, &password(PASSWORD), false).unwrap();
    let moved = open(&file, &password(PASSWORD)).unwrap().exclusions;
    assert_eq!(moved.packages, list(&["org.example.bank"]));

    let mut desktop = Settings::default();
    desktop.network.domains = list(&["local.example"]);
    assert!(add_exclusions(&mut desktop, &moved, false));
    assert_eq!(
        desktop.network.domains,
        list(&["bank.example", "local.example"])
    );
    assert_eq!(desktop.network.apps, list(&["game.exe"]));
    assert!(desktop.android.is_none());
    let mut phone = Settings {
        android: Some(AndroidOptions {
            excluded_apps: "com.example.mine".into(),
            proxy: true,
            ..AndroidOptions::default()
        }),
        ..Settings::default()
    };
    assert!(add_exclusions(&mut phone, &moved, true));
    assert!(phone.network.apps.is_empty());
    let options = phone.android.unwrap();
    assert!(options.proxy);
    assert_eq!(options.excluded_apps, "com.example.mine, org.example.bank");

    // Too many entries change nothing.
    let mut full = Settings::default();
    full.network.domains = (0..500).map(|n| format!("d{n}.example")).collect();
    let before = full.clone();
    assert!(!add_exclusions(&mut full, &moved, false));
    assert_eq!(full, before);
    // An unreadable list stops the export instead of leaving the list out.
    settings.android = Some(AndroidOptions {
        excluded_apps: "not a package".into(),
        ..AndroidOptions::default()
    });
    store.save_desktop(settings).unwrap();
    assert!(matches!(
        export_with(&store, &keys, &file, &password(PASSWORD), false),
        Err(Error::Packages)
    ));
}

#[test]
fn merging_and_exporting_many_feeds_reads_one_vault_snapshot() {
    let (dir, store, keys, mut profiles) = device("");
    let batch = |start| Contents {
        feeds: (start..start + 130)
            .map(|i| {
                feed(
                    &format!("Provider {i}"),
                    &format!("https://example.org/feed/{i}"),
                    "socks://example.org:1080",
                )
            })
            .collect(),
        ..Contents::default()
    };
    for start in [0, 130] {
        let applied = apply_with(&store, &keys, &profiles, batch(start), None).unwrap();
        assert_eq!(applied.added, 130);
        profiles = applied.profiles;
    }
    keys.1.set(0);
    let again = apply_with(&store, &keys, &profiles, batch(0), None).unwrap();
    assert_eq!(again.added, 0);
    assert_eq!(keys.1.get(), 1);
    keys.1.set(0);
    let file = dir.path().join("all.bydlo");
    assert_eq!(
        export_with(&store, &keys, &file, &password(PASSWORD), false).unwrap(),
        260
    );
    assert_eq!(keys.1.get(), 1);
    let reopened = open(&file, &password(PASSWORD)).unwrap();
    assert_eq!((reopened.feeds.len(), reopened.count()), (260, 260));
    let previous = std::fs::read(&file).unwrap();
    drop(keys.0.take());
    assert!(export_with(&store, &keys, &file, &password(PASSWORD), false).is_err());
    assert_eq!(std::fs::read(file).unwrap(), previous);
}

#[test]
fn android_preview_excludes_desktop_profiles_from_loose_and_subscribed_servers() {
    let desktop = || {
        bydlo_core::custom::profile(
            bydlo_core::engine::Engine::SingBox,
            r#"{"outbounds":[{"type":"direct"}]}"#,
            None,
        )
        .unwrap()
    };
    let mut mixed = feed(
        "Mixed",
        "https://example.org/list",
        "socks://example.net:1080",
    );
    mixed.profiles.push(desktop());
    let mut only = feed(
        "Desktop",
        "https://example.org/other",
        "socks://example.net:1080",
    );
    only.profiles = vec![desktop()];
    let mut contents = Contents {
        profiles: vec![
            desktop(),
            bydlo_core::import::parse_link("socks://example.org:1080").unwrap(),
        ],
        feeds: vec![mixed, only],
        ..Contents::default()
    };
    assert_eq!(contents.remove_desktop_profiles(), 3);
    assert_eq!(contents.preview().feeds, [("Mixed".to_owned(), 1)]);
    assert_eq!(contents.count(), 2);
    assert_eq!(contents.remove_desktop_profiles(), 0);
    let (_dir, store, keys, current) = device("");
    let applied = apply_with(&store, &keys, &current, contents, None).unwrap();
    assert_eq!(applied.added, 2);
    assert!(
        Profiles::load_with(&store, &keys)
            .unwrap()
            .labels()
            .all(|(_, kind)| kind == "SOCKS")
    );
}
