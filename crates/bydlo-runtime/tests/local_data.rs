use bydlo_core::{
    import::parse_link,
    profile::Secret,
    redaction::{Event, engine_event},
};
use bydlo_platform::{KeyStore, KeyringUnavailable};
use bydlo_runtime::{
    network::{Client, Purpose, RequestError, Transport, Trigger},
    storage::{Accent, Language, Loaded, SavedProfile, Settings, State, Store, StoreError, Theme},
    vault::{Vault, VaultError},
};
use std::{
    cell::{Cell, RefCell},
    fs,
};
use url::Url;

fn events(output: &str, active: &[Secret<String>]) -> String {
    let events = output.lines().map(|line| engine_event(line, active));
    events.map(|event| format!("{event:?}\n")).collect()
}

#[test]
fn migrate_and_recover_without_overwriting_original() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let path = dir.path().join("state.json");
    fs::write(
        &path,
        r#"{"version":1,"state":{"language":"ru","profiles":[]}}"#,
    )
    .unwrap();
    let Loaded::Current(mut state) = store.load().unwrap() else {
        panic!()
    };
    assert_eq!(state.settings.language, Some(Language::Ru));
    assert!(!state.settings.auto_update_subscriptions);
    state.settings.language = Some(Language::En);
    store.save(&state).unwrap();
    assert!(matches!(store.load(),Ok(Loaded::Current(s)) if s==state));
    fs::write(&path, "broken").unwrap();
    assert!(
        matches!(store.load(),Ok(Loaded::Recovered(s)) if s.settings.language==Some(Language::Ru))
    );
    assert!(matches!(store.save(&state), Err(StoreError::Damaged)));
    assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
    store.restore_backup().unwrap();
    assert!(matches!(store.load(), Ok(Loaded::Current(_))));
    assert!(
        fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .any(|e| fs::read(e.path()).unwrap() == b"broken")
    );
}
#[test]
fn desktop_import_without_state_is_one_time_and_keeps_valid_fields() {
    for (flag, language) in [(true, Language::En), (false, Language::Ru)] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let path = dir.path().join("desktop.json");
        fs::write(
            &path,
            format!(r#"{{"english":{flag},"theme":3,"accent":2,"tinted":true}}"#),
        )
        .unwrap();
        let settings = store.settings().unwrap();
        assert_eq!(settings.language, Some(language));
        assert_eq!(settings.theme, Theme::System);
        assert_eq!(settings.accent, Accent::COPPER);
        assert!(settings.tinted);
        fs::write(path, r#"{"theme":1}"#).unwrap();
        assert_eq!(store.settings().unwrap(), settings);
    }
}

#[test]
fn v2_and_desktop_merge_without_losing_profiles_or_subscription_settings() {
    for desktop in [
        r#"{"language":"en","theme":2,"accent":1,"tray":true,"retry":true,"bypass":true,"system_proxy":true}"#,
        "broken",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let path = dir.path().join("state.json");
        let profile = parse_link("socks://example.org:1080").unwrap().profile;
        let old = serde_json::json!({"version":2,"state":{
            "settings":{"language":"ru","auto_update_subscriptions":true},
            "profiles":[{"id":"one","profile":profile}]
        }});
        fs::write(&path, old.to_string()).unwrap();
        fs::write(dir.path().join("desktop.json"), desktop).unwrap();
        let settings = store.settings().unwrap();
        assert!(settings.auto_update_subscriptions);
        if desktop == "broken" {
            assert_eq!(settings.language, Some(Language::Ru));
            assert_eq!(settings.theme, Theme::System);
        } else {
            assert_eq!(settings.language, Some(Language::En));
            assert_eq!(settings.theme, Theme::Dark);
            assert_eq!(settings.accent, Accent::JADE);
            assert!(settings.tray && settings.retry && settings.bypass && settings.system_proxy);
        }
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc["version"], 3);
        assert_eq!(
            fs::read_to_string(dir.path().join("state.bak")).unwrap(),
            old.to_string()
        );
        store
            .save_desktop(Settings {
                theme: Theme::Light,
                auto_update_subscriptions: settings.auto_update_subscriptions,
                ..Settings::default()
            })
            .unwrap();
        let Loaded::Current(state) = store.load().unwrap() else {
            panic!()
        };
        assert_eq!(state.settings.theme, Theme::Light);
        assert!(state.settings.auto_update_subscriptions);
        assert_eq!(
            state.profiles,
            [SavedProfile {
                id: "one".into(),
                profile
            }]
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("desktop.json")).unwrap(),
            desktop
        );
    }
}

#[test]
fn newer_state_with_changed_layout_blocks_recovery_and_save() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let path = dir.path().join("state.json");
    let backup = dir.path().join("state.bak");
    store.save(&State::default()).unwrap();
    let previous = fs::read(&backup).unwrap();
    for future in [
        r#"{"version":99,"state":{},"metadata":{}}"#,
        r#"{"payload":{},"version":99}"#,
    ] {
        fs::write(&path, future).unwrap();
        assert!(matches!(store.load(), Err(StoreError::Version(99))));
        assert!(matches!(
            store.restore_backup(),
            Err(StoreError::Version(99))
        ));
        assert!(matches!(
            store.save(&State::default()),
            Err(StoreError::Version(99))
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), future);
        assert_eq!(fs::read(&backup).unwrap(), previous);
    }
}

#[test]
fn failed_backup_keeps_original_and_newer_schemas_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let path = dir.path().join("state.json");
    let original = r#"{"version":99,"state":{}}"#;
    fs::write(&path, original).unwrap();
    assert!(matches!(
        store.save(&State::default()),
        Err(StoreError::Version(99))
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    fs::write(&path, r#"{"version":1,"state":{"profiles":[]}}"#).unwrap();
    fs::create_dir(dir.path().join("state.bak")).unwrap();
    assert!(store.save(&State::default()).is_err());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        r#"{"version":1,"state":{"profiles":[]}}"#
    );
}
#[test]
fn credentials_stay_out_of_public_state_and_reports() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let imported = parse_link("trojan://not-for-logs@example.org:443?token=hidden-value").unwrap();
    let state = State {
        profiles: vec![SavedProfile {
            id: "one".into(),
            profile: imported.profile,
        }],
        ..State::default()
    };
    store.save(&state).unwrap();
    let active = [Secret::new("not-for-logs".to_owned())];
    let log = "connected\nERROR not-for-logs\nhttps://example.org?token=hidden-value\n12345678-1234-4123-8123-123456789abc\nPrivateKey = somesecret";
    let report = events(log, &active);
    assert_eq!(engine_event("connected", &active), Event::Connected);
    assert_eq!(engine_event("WARN sensitive data", &active), Event::Warning);
    for output in [
        report,
        format!("{state:?}"),
        fs::read_to_string(dir.path().join("state.json")).unwrap(),
    ] {
        for s in ["not-for-logs", "hidden-value", "12345678", "somesecret"] {
            assert!(!output.contains(s))
        }
    }
    assert!(matches!(store.load(),Ok(Loaded::Current(s)) if s==state));
}

#[derive(Default)]
struct Keys {
    key: RefCell<Option<Vec<u8>>>,
    locked: Cell<bool>,
}
impl KeyStore for &Keys {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        if self.locked.get() {
            Err(KeyringUnavailable)
        } else {
            Ok(self.key.borrow().clone())
        }
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        self.key.replace(Some(key.to_vec()));
        Ok(())
    }
}
#[test]
fn authenticated_vault_refuses_tampering_and_missing_keys() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let keys = Keys::default();
    let vault = Vault::new(&store, &keys);
    let path = dir.path().join("secrets.bin");
    let secret = Secret::new(b"private credential".to_vec());
    keys.locked.set(true);
    assert_eq!(vault.write(&secret), Err(VaultError::Keyring));
    assert!(!path.exists());
    keys.locked.set(false);
    vault.write(&secret).unwrap();
    let first = fs::read(&path).unwrap();
    assert!(
        !first
            .windows(secret.expose().len())
            .any(|s| s == secret.expose())
    );
    vault.write(&secret).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    assert_ne!(bytes, first);
    assert_eq!(vault.read().unwrap().expose().as_slice(), secret.expose());
    let old = keys.key.take();
    assert_eq!(vault.write(&secret), Err(VaultError::MissingKey));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    keys.key.replace(old);
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(vault.read(), Err(VaultError::Invalid)));
    assert_eq!(vault.write(&secret), Err(VaultError::Invalid));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

struct Fake<'a>(&'a Cell<usize>);
impl Transport for Fake<'_> {
    fn get(&mut self, url: &Url, _: usize) -> Result<Vec<u8>, RequestError> {
        assert_eq!(url.fragment(), None);
        self.0.set(self.0.get() + 1);
        Err(RequestError::Failed)
    }
}
#[test]
fn journal_records_attempts_only_after_consent_and_excludes_url_secrets() {
    let count = Cell::new(0);
    let mut client = Client::new(Fake(&count));
    let mut settings = Default::default();
    let url = "https://updates.example.org/secret?token=private#fragment";
    assert!(client.journal().is_empty());
    assert!(matches!(
        client.request(Trigger::ScheduledSubscription, &settings, url, 1024),
        Err(RequestError::Disabled)
    ));
    for invalid in [
        "http://example.org",
        "file:///tmp/x",
        "https://user:pass@example.org",
    ] {
        assert!(matches!(
            client.request(Trigger::User(Purpose::Latency), &settings, invalid, 1024),
            Err(RequestError::InvalidUrl)
        ));
    }
    assert_eq!(count.get(), 0);
    assert!(client.journal().is_empty());
    settings.auto_update_subscriptions = true;
    for trigger in [
        Trigger::ScheduledSubscription,
        Trigger::User(Purpose::Latency),
        Trigger::User(Purpose::UpdateCheck),
    ] {
        assert!(matches!(
            client.request(trigger, &settings, url, 1024),
            Err(RequestError::Failed)
        ));
    }
    assert_eq!(count.get(), 3);
    assert_eq!(client.journal()[0].purpose, Purpose::Subscription);
    assert_eq!(client.journal()[2].purpose, Purpose::UpdateCheck);
    assert!(
        client
            .journal()
            .iter()
            .all(|e| e.host == "updates.example.org")
    );
    let log = format!("{:?}", client.journal());
    assert!(!log.contains("secret") && !log.contains("private"));
}

#[test]
fn competing_writer_cannot_replace_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let lock = fs::File::create(dir.path().join("writer.lock")).unwrap();
    lock.try_lock().unwrap();
    assert!(matches!(
        store.save(&State::default()),
        Err(StoreError::Io(_))
    ));
    assert!(!dir.path().join("state.json").exists());
    drop(lock);
    store.save(&State::default()).unwrap();
}

#[test]
fn mock_start_has_no_requests_or_real_transport() {
    use bydlo_runtime::{network::MockTransport, safety::SafetyPolicy};
    let policy = SafetyPolicy::from_sources(|_| None, ["--mock"]);
    assert!(matches!(
        Client::online(policy),
        Err(RequestError::Disabled)
    ));
    let mock = Client::new(MockTransport);
    assert!(mock.journal().is_empty());
}

#[test]
fn encrypted_profiles_are_bound_to_their_original_destination() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let keys = Keys::default();
    let vault = Vault::new(&store, &keys);
    let import =
        || parse_link("trojan://not-for-logs@example.org:443?type=ws&path=private-path").unwrap();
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
        assert!(!events(config.expose(), &[]).contains(s));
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

#[test]
fn journal_redacts_embedded_subscription_ids() {
    let mut client = Client::new(bydlo_runtime::network::MockTransport);
    for id in [
        "12345678-1234-4123-8123-123456789abc",
        "12345678123441238123123456789abc",
    ] {
        client
            .request(
                Trigger::User(Purpose::Subscription),
                &Default::default(),
                &format!("https://sub-{id}-eu.example.org/"),
                1024,
            )
            .unwrap();
        assert_eq!(client.journal().back().unwrap().host, "[redacted]");
    }
}

#[test]
fn journal_redacts_uuid_hosts_and_bounds_history() {
    let mut client = Client::new(bydlo_runtime::network::MockTransport);
    let settings = Default::default();
    for i in 0..256 {
        client
            .request(
                Trigger::User(Purpose::Latency),
                &settings,
                &format!("https://host{i}.example.org/"),
                1024,
            )
            .unwrap();
    }
    client
        .request(
            Trigger::User(Purpose::Subscription),
            &settings,
            "https://12345678-1234-4123-8123-123456789abc.example.org/private",
            1024,
        )
        .unwrap();
    assert_eq!(client.journal().len(), 256);
    assert_eq!(client.journal()[0].host, "host1.example.org");
    assert_eq!(client.journal()[255].host, "[redacted]");
}

#[test]
fn journal_reports_telegram_even_when_history_is_full() {
    let client = Client::new(bydlo_runtime::network::MockTransport);
    let log = client.request_log();
    assert!(log.snapshot_since(0).is_none());
    for _ in 0..256 {
        log.telegram("example.org");
    }
    let (revision, _) = log.snapshot_since(0).unwrap();
    log.telegram("12345678-1234-4123-8123-123456789abc.example.org");
    let (next, requests) = log.snapshot_since(revision).unwrap();
    assert_eq!(requests.len(), 256);
    assert_eq!(requests[255].purpose, Purpose::Telegram);
    assert_eq!(requests[255].host, "[redacted]");
    assert_eq!(requests, client.journal());
    assert!(log.snapshot_since(next).is_none());
}

#[test]
fn any_accent_is_saved_as_hex_and_old_names_still_load() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let own = Accent(bydlo_core::color::Rgb(0x1b, 0x6e, 0xf3));
    store
        .save_desktop(Settings {
            accent: own,
            ..Settings::default()
        })
        .unwrap();
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join("state.json")).unwrap()).unwrap();
    assert_eq!(saved["state"]["settings"]["accent"], "#1b6ef3");
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!()
    };
    assert_eq!(state.settings.accent, own);
    for (name, accent) in [
        ("iris", Accent::IRIS),
        ("jade", Accent::JADE),
        ("copper", Accent::COPPER),
        ("#ABC", Accent(bydlo_core::color::Rgb(0xaa, 0xbb, 0xcc))),
    ] {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "language": null, "auto_update_subscriptions": false, "theme": "system",
            "accent": name, "tinted": false, "tray": false, "retry": false,
            "bypass": false, "system_proxy": false,
        }))
        .unwrap();
        assert_eq!(settings.accent, accent, "{name}");
    }
    assert!(serde_json::from_value::<Accent>(serde_json::json!("teal")).is_err());
}
