//! Desktop session data. Credentials stay in memory and never enter the view model.
#![cfg(not(target_os = "android"))]

use crate::{
    components::Engine as Kind,
    engines::{self, Connection, Engine},
    safety::SafetyPolicy,
    storage::{Settings, Store},
};
pub use crate::{
    import::{
        Subscription, amneziawg_import, openvpn, openvpn_import, parse_qr_image, parse_subscription,
    },
    profiles::{MAX_PROFILES, ProfileError, Profiles},
};
#[cfg(target_os = "macos")]
pub use bydlo_platform::instance::Reopen;
pub use bydlo_platform::{
    instance::{Claim, Instance},
    is_linux_root,
};

/// One application for a user and a data directory. An application that is closing first stops
/// its engine, so it gets some time.
pub fn claim() -> std::io::Result<Claim> {
    let data = bydlo_platform::data_directory().ok_or(std::io::ErrorKind::NotFound)?;
    bydlo_platform::instance::claim(&data, std::time::Duration::from_secs(10))
}

/// For a start without a window. The terminal may be absent.
pub fn notify_running(policy: SafetyPolicy, message: &str) {
    if !policy.is_safe_dev() && policy.engine_mode() != crate::safety::EngineMode::Mock {
        bydlo_platform::notification::show(message);
    }
}

/// Best effort. Notification services may be absent or blocked by user preferences.
pub fn notify_disconnect(message: String) {
    let policy = SafetyPolicy::from_process();
    if !policy.is_safe_dev() && policy.engine_mode() != crate::safety::EngineMode::Mock {
        drop(tokio::task::spawn_blocking(move || {
            bydlo_platform::notification::show(&message)
        }));
    }
}

/// The OS entry is the only source of truth. Never register development sessions.
fn login_entry(policy: SafetyPolicy) -> std::io::Result<impl bydlo_platform::autostart::Autostart> {
    let policy = policy.with_process();
    if policy.is_safe_dev() || policy.engine_mode() == crate::safety::EngineMode::Mock {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    bydlo_platform::autostart::current_user().ok_or(std::io::ErrorKind::Unsupported.into())
}

/// The AppImage file this program runs from. Its mount directory changes with every start, and
/// the image carries no helper: a root service must not run from a user's mount (ADR-0004).
pub fn appimage() -> Option<std::path::PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let mount = std::path::PathBuf::from(std::env::var_os("APPDIR")?);
    appimage_file(
        std::env::var_os("APPIMAGE")?.into(),
        &mount.canonicalize().ok()?,
        &std::env::current_exe().ok()?,
    )
}

/// Programs started from another AppImage inherit its variables, so the running executable
/// has to be inside the mount.
fn appimage_file(
    image: std::path::PathBuf,
    mount: &std::path::Path,
    exe: &std::path::Path,
) -> Option<std::path::PathBuf> {
    (image.has_root() && exe.starts_with(mount)).then_some(image)
}

pub fn autostart_enabled(policy: SafetyPolicy) -> std::io::Result<bool> {
    use bydlo_platform::autostart::Autostart;
    login_entry(policy)?.is_enabled()
}

pub fn set_autostart(policy: SafetyPolicy, enabled: bool) -> std::io::Result<()> {
    use bydlo_platform::autostart::{Autostart, LaunchCommand};
    let entry = login_entry(policy)?;
    if enabled {
        entry.enable(&LaunchCommand {
            program: login_program()?,
            args: Vec::new(),
        })
    } else {
        entry.disable()
    }
}

/// Point the login entry at this copy of the application: an update can move the file.
/// Never turns autostart on.
pub fn refresh_autostart(policy: SafetyPolicy) -> std::io::Result<bool> {
    use bydlo_platform::autostart::Autostart;
    let entry = login_entry(policy)?;
    let program = login_program()?;
    // macOS runs an application that was not moved from Downloads at a random path.
    if program
        .components()
        .any(|c| c.as_os_str() == "AppTranslocation")
    {
        return Ok(false);
    }
    entry.refresh(&program)
}

fn login_program() -> std::io::Result<std::path::PathBuf> {
    if let Some(image) = appimage() {
        return Ok(image);
    }
    let exe = std::env::current_exe()?;
    if !cfg!(target_os = "linux") {
        return Ok(exe);
    }
    let mut links = vec![std::path::PathBuf::from("/run/current-system/sw/bin/bydlo")];
    if let Some(user) = std::env::var_os("USER") {
        let profiles = Path::new("/etc/profiles/per-user");
        links.push(profiles.join(user).join("bin/bydlo"));
    }
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        links.push(home.join(".nix-profile/bin/bydlo"));
        links.push(home.join(".local/state/nix/profile/bin/bydlo"));
    }
    Ok(outside_store(exe, Path::new("/nix/store"), &links))
}

/// A path in the Nix store names one build and disappears with garbage collection. Prefer the
/// link of the profile that has this build, then of any profile with BYDLO.
fn outside_store(
    exe: std::path::PathBuf,
    store: &Path,
    links: &[std::path::PathBuf],
) -> std::path::PathBuf {
    let Ok(inside) = exe.strip_prefix(store) else {
        return exe;
    };
    let build = store.join(
        inside
            .components()
            .next()
            .map_or("".as_ref(), |c| c.as_os_str()),
    );
    let found: Vec<_> = links
        .iter()
        .filter_map(|link| Some((link, link.canonicalize().ok()?)))
        .collect();
    found
        .iter()
        .find(|(_, target)| target.starts_with(&build))
        .or(found.first())
        .map_or(exe, |(link, _)| (*link).clone())
}

use bydlo_core::{
    generate::{Mode, Routing},
    profile::Protocol,
};
use std::{num::NonZeroU16, path::Path};
use tokio::sync::{oneshot, watch};

impl Profiles {
    /// `at_launch`: nobody pressed the button, so wait for the network and the helper.
    pub fn connect(
        &self,
        index: usize,
        policy: SafetyPolicy,
        prefs: Settings,
        store: &Store,
        log: crate::network::RequestLog,
        at_launch: bool,
    ) -> Option<Session> {
        let profile = self.0.get(index)?.clone();
        let data = store.directory().to_owned();
        let options = Options::new(
            &profile.profile.protocol,
            &prefs,
            crate::recovery::system_proxy_available(),
        );
        let split_openvpn = match &profile.credentials {
            bydlo_core::profile::Credentials::OpenVpn(text) => {
                bydlo_core::openvpn::parse(text.expose()).is_ok_and(|config| config.split_routes())
            }
            _ => false,
        };
        let proxy = options.system_proxy;
        let (stop, shutdown) = oneshot::channel();
        let (first_start, connected) = oneshot::channel();
        let (shown, traffic_shown) = watch::channel(true);
        let (engine, meter) = engines::session_with_options(policy, proxy, log, traffic_shown);
        let state = engine.state();
        let events = engine.logs();
        let startup = if at_launch {
            engines::Startup::patient()
        } else {
            engines::Startup::default()
        };
        let waiting = startup.waiting.clone();
        let rules = prefs.rules(options.tun);
        let port = crate::storage::local_proxy(prefs.network.proxy_port, false).port();
        let task = tokio::spawn(async move {
            // The helper gets only bundled engines.
            let own = if options.tun {
                engines::Own::default()
            } else {
                engines::Own {
                    sing_box: prefs.engine_paths.sing_box.as_deref().map(Path::new),
                    xray: prefs.engine_paths.xray.as_deref().map(Path::new),
                }
            };
            let connection = Connection {
                data: &data,
                profile: &profile,
                mode: if options.tun {
                    Mode::Tun
                } else {
                    Mode::Proxy(NonZeroU16::new(port).ok_or(engines::Error::PortUnavailable)?)
                },
                routing: Routing::Custom(&rules),
                selection: options.engine,
                own,
            };
            engines::run_tracked(
                engine,
                &connection,
                if prefs.retry {
                    engines::RECONNECT_ATTEMPTS
                } else {
                    0
                },
                engines::RECONNECT_DELAY,
                shutdown,
                Some(first_start),
                startup,
            )
            .await
        });
        Some(Session {
            split_openvpn,
            events,
            meter,
            shown,
            stop: Some(stop),
            connected,
            waiting,
            state,
            task,
        })
    }
}
/// Whether sing-box and Xray profiles can run in "whole device" mode here: TUN needs the helper,
/// which authenticates the desktop session before starting either engine.
pub const DEVICE_MODE: bool = cfg!(any(windows, target_os = "linux", target_os = "macos"));

/// How one profile connects with the saved preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// TUN through the helper instead of the local proxy.
    pub tun: bool,
    /// System proxy pointed at the local proxy. Never in device mode.
    pub system_proxy: bool,
    /// Engine required by the mode, `None` for any bundled engine.
    pub engine: Option<Kind>,
}
impl Options {
    pub fn new(protocol: &Protocol, prefs: &Settings, system_proxy_available: bool) -> Self {
        // The user's own JSON names its engine and never gets administrator rights (ADR-0017).
        if let Protocol::Custom { engine } = protocol {
            return Self {
                tun: false,
                system_proxy: system_proxy_available
                    && prefs.system_proxy
                    && *engine == Kind::SingBox,
                engine: Some(*engine),
            };
        }
        let tun = protocol.requires_device_mode() || (prefs.device_mode && DEVICE_MODE);
        let system_proxy = !tun && system_proxy_available && prefs.system_proxy;
        // Only sing-box can tell programs apart.
        let by_program = tun && !protocol.requires_device_mode() && !prefs.network.apps.is_empty();
        Self {
            tun,
            system_proxy,
            engine: (system_proxy || by_program).then_some(Kind::SingBox),
        }
    }
}

#[derive(Debug)]
pub struct Session {
    pub split_openvpn: bool,
    events: tokio::sync::broadcast::Receiver<bydlo_core::redaction::Event>,
    meter: watch::Receiver<crate::network::counters::Meter>,
    /// Nobody asks the engine for its counters while this is false.
    shown: watch::Sender<bool>,
    stop: Option<oneshot::Sender<()>>,
    connected: oneshot::Receiver<()>,
    waiting: std::sync::Arc<std::sync::atomic::AtomicBool>,
    state: watch::Receiver<engines::State>,
    pub task: tokio::task::JoinHandle<Result<(), engines::Error>>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub seconds: u64,
    pub bytes: Option<(u64, u64)>,
}

mod diagnostics;
pub use crate::diagnostics::Diagnostics;

impl Session {
    /// Notified about each step of the connection and closed at its end.
    pub fn changes(&self) -> watch::Receiver<engines::State> {
        self.state.clone()
    }

    /// The engine is gone. The result of `task` is ready or a moment away.
    pub fn finished(&self) -> bool {
        self.task.is_finished() || self.state.has_changed().is_err()
    }

    /// The traffic counters are visible. The first ones after a pause come at once.
    pub fn show_traffic(&self, shown: bool) {
        self.shown
            .send_if_modified(|now| std::mem::replace(now, shown) != shown);
    }

    /// Current continuous connection. A reconnect starts a new engine and resets both totals.
    pub fn stats(&self) -> SessionStats {
        let meter = *self.meter.borrow();
        SessionStats {
            seconds: meter.started.map_or(0, |start| start.elapsed().as_secs()),
            bytes: meter
                .traffic
                .map(|traffic| (traffic.received, traffic.sent)),
        }
    }

    /// Connected in device mode, but the helper could not change the system DNS.
    pub fn dns_unchanged(&self) -> bool {
        self.meter.borrow().dns_unchanged
    }

    /// The first start failed for a reason that may pass, and another one follows.
    pub fn waiting(&self) -> bool {
        self.stop.is_some()
            && self.waiting.load(std::sync::atomic::Ordering::Relaxed)
            // The flag is cleared a moment after the state changes.
            && *self.state.borrow() != engines::State::Running
    }

    /// Called only on terminal failure, after the retry loop has finished.
    pub fn take_disconnect(&mut self) -> bool {
        self.stop.is_some() && self.connected.try_recv().is_ok()
    }

    pub fn stop(&mut self) {
        self.stop.take();
    }
    pub fn state(&self) -> engines::State {
        if self.stop.is_none() {
            return engines::State::Stopping;
        }
        match *self.state.borrow() {
            engines::State::Running => engines::State::Running,
            _ => engines::State::Starting,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultError;
    use bydlo_platform::{KeyStore, KeyringUnavailable};
    use std::cell::RefCell;

    #[test]
    fn appimage_is_used_only_by_the_program_inside_it() {
        let mount = std::path::Path::new("/tmp/.mount_bydlo1");
        let inside = mount.join("usr/lib/bydlo/bydlo");
        let outside = std::path::Path::new("/usr/lib/bydlo/bydlo");
        let image = std::path::PathBuf::from("/home/a/bydlo.AppImage");
        assert_eq!(
            appimage_file(image.clone(), mount, &inside),
            Some(image.clone())
        );
        assert_eq!(appimage_file(image, mount, outside), None);
        assert_eq!(appimage_file("bydlo.AppImage".into(), mount, &inside), None);
    }

    #[cfg(unix)]
    #[test]
    fn login_entry_avoids_the_nix_store() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let store = root.join("store");
        let build = |name: &str| {
            let exe = store.join(name).join("libexec/bydlo/bydlo");
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(&exe, "").unwrap();
            exe
        };
        let (old, new) = (build("aaa-bydlo-1"), build("bbb-bydlo-2"));
        let (system, user) = (root.join("system"), root.join("user"));
        let links = [root.join("missing"), system.clone(), user.clone()];
        let pick = |exe: &std::path::PathBuf| outside_store(exe.clone(), &store, &links);

        assert_eq!(pick(&new), new);
        std::os::unix::fs::symlink(&old, &system).unwrap();
        std::os::unix::fs::symlink(&new, &user).unwrap();
        assert_eq!(pick(&old), system);
        assert_eq!(pick(&new), user);
        // `nix run` of another build: the installed one starts at login.
        assert_eq!(pick(&build("ccc-bydlo-3")), system);
        let other = root.join("opt/bydlo");
        assert_eq!(pick(&other), other);
    }

    #[test]
    fn selected_mode_reaches_the_connection_options() {
        let prefs = |device_mode, system_proxy| Settings {
            device_mode,
            system_proxy,
            ..Settings::default()
        };
        // Proxy mode keeps the local proxy and the optional system proxy (sing-box only).
        let proxy = Options::new(&Protocol::Vless, &prefs(false, true), true);
        assert_eq!(
            proxy,
            Options {
                tun: false,
                system_proxy: true,
                engine: Some(Kind::SingBox)
            }
        );
        assert_eq!(
            Options::new(&Protocol::Vless, &prefs(false, false), true).engine,
            None
        );
        // Device mode never touches the system proxy.
        let device = Options::new(&Protocol::Vless, &prefs(true, true), true);
        assert_eq!(device.tun, DEVICE_MODE);
        assert_eq!(device.system_proxy, !DEVICE_MODE);
        if DEVICE_MODE {
            assert_eq!(device.engine, None);
        }
        // The user's own JSON stays a local proxy whatever the preferences say.
        for engine in Kind::ALL {
            assert_eq!(
                Options::new(&Protocol::Custom { engine }, &prefs(true, true), true),
                Options {
                    tun: false,
                    system_proxy: engine == Kind::SingBox,
                    engine: Some(engine),
                }
            );
        }
        // Excluded programs need sing-box, and only device mode knows programs.
        let mut apps = prefs(true, false);
        apps.network.apps = ["firefox".to_owned()].into();
        assert_eq!(apps.rules(true).apps.len(), 1);
        assert!(apps.rules(false).apps.is_empty());
        let device = Options::new(&Protocol::Vless, &apps, true);
        assert_eq!(device.engine, DEVICE_MODE.then_some(Kind::SingBox));
        assert_eq!(Options::new(&Protocol::OpenVpn, &apps, true).engine, None);
        // AmneziaWG and OpenVPN are always device-mode, whatever the preference says.
        for protocol in [Protocol::AmneziaWg, Protocol::OpenVpn] {
            for device_mode in [false, true] {
                let options = Options::new(&protocol, &prefs(device_mode, true), true);
                assert!(options.tun && !options.system_proxy && options.engine.is_none());
            }
        }
    }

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

    #[test]
    fn amneziawg_config_roundtrips_only_in_the_vault() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let text = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=vpn.example.org:51820\nAllowedIPs=0.0.0.0/0\n"
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let batch = amneziawg_import(&text, None).unwrap();
        Profiles::read_or_append(&store, &keys, Some(batch), None).unwrap();
        let (profiles, _) = Profiles::read_or_append(&store, &keys, None, None).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("vpn.example.org".into(), "AmneziaWG"))
        );
        assert!(
            matches!(&profiles.0[0].credentials, bydlo_core::profile::Credentials::AmneziaWg(conf) if conf.expose() == &text)
        );
        let state = std::fs::read_to_string(dir.path().join("state.json")).unwrap();
        assert!(!state.contains(key) && !state.contains("PrivateKey"));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn component_install_allows_settings_and_profile_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let _lock = crate::components::component_lock(dir.path()).unwrap();
        store
            .save_desktop(Settings {
                tray: true,
                ..Settings::default()
            })
            .unwrap();
        let batch = parse_subscription("socks://example.org:1080#Home").unwrap();
        Profiles::read_or_append(&store, &keys, Some(batch), None).unwrap();
        let crate::storage::Loaded::Current(state) = store.load().unwrap() else {
            panic!("expected readable settings after import");
        };
        assert!(state.settings.tray);
        assert_eq!(
            Profiles::load_with(&store, &keys).unwrap().labels().len(),
            1
        );
    }

    #[test]
    fn batch_import_roundtrips_and_refuses_missing_keys_or_damaged_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let batch = || {
            parse_subscription("socks://alice:private-password@example.org:1080#Home\nsocks://example.net:8080#Work").unwrap()
        };
        let add = || Profiles::read_or_append(&store, &keys, Some(batch()), None);
        assert_eq!(add().unwrap().1, 0);
        let encrypted = || std::fs::read(dir.path().join("secrets.bin")).unwrap();
        let original = encrypted();
        let public_files = || {
            ["state.json", "state.bak"].map(|file| std::fs::read(dir.path().join(file)).unwrap())
        };
        let original_public = public_files();
        assert!(matches!(add(), Err(ProfileError::Duplicate)));
        assert_eq!(original, encrypted());
        assert_eq!(original_public, public_files());
        let current = Profiles::read_or_append(&store, &keys, None, None)
            .unwrap()
            .0;
        let more = || {
            parse_subscription("socks://example.net:8080#Work\nsocks://example.org:1234#New\nsocks://example.org:1234#New\nsocks://alice:other@example.org:1080#Home").unwrap()
        };
        assert!(matches!(
            Profiles::read_or_append(&store, &keys, Some(more()), Some((0, &current.0[1]))),
            Err(ProfileError::Changed)
        ));
        assert_eq!(original, encrypted());
        assert_eq!(
            Profiles::read_or_append(&store, &keys, Some(more()), Some((1, &current.0[1])))
                .unwrap()
                .1,
            2
        );
        let (reopened, _) = Profiles::read_or_append(&store, &keys, None, None).unwrap();
        assert_eq!(reopened.labels().count(), 4);
        assert!(
            matches!(&reopened.0[0].credentials, bydlo_core::profile::Credentials::Login { password, .. } if password.expose()=="private-password")
        );
        for file in ["state.json", "state.bak"] {
            let public = std::fs::read_to_string(dir.path().join(file)).unwrap();
            assert!(!public.contains("private-password") && !public.contains("alice"));
        }
        let before = encrypted();
        let key = keys.0.take();
        assert!(matches!(
            add(),
            Err(ProfileError::Vault(VaultError::MissingKey))
        ));
        keys.0.replace(key);
        std::fs::write(dir.path().join("state.json"), b"bad").unwrap();
        assert!(matches!(add(), Err(ProfileError::Recovery)));
        assert_eq!(before, encrypted());
        store.restore_backup().unwrap();
        assert_eq!(
            Profiles::read_or_append(&store, &keys, None, None)
                .unwrap()
                .0
                .labels()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn only_a_started_session_can_report_one_loss() {
        let (stop, _shutdown) = oneshot::channel();
        let (first_start, connected) = oneshot::channel();
        let mut session = Session {
            split_openvpn: false,
            waiting: Default::default(),
            events: tokio::sync::broadcast::channel(1).1,
            stop: Some(stop),
            connected,
            meter: watch::channel(Default::default()).1,
            shown: watch::channel(true).0,
            state: watch::channel(engines::State::Stopped).1,
            task: tokio::spawn(async { Err(engines::Error::Exited) }),
        };
        assert!(!session.take_disconnect());
        first_start.send(()).unwrap();
        assert_eq!(
            (&mut session.task).await.unwrap(),
            Err(engines::Error::Exited)
        );
        assert!(session.take_disconnect());
        assert!(!session.take_disconnect());
    }

    #[tokio::test]
    async fn imported_credentials_never_reach_labels_and_mock_disconnects() {
        let mut profiles = Profiles::default();
        let data = parse_subscription("socks://user:secret@example.org:1234#Tokyo").unwrap();
        assert_eq!(profiles.append(data).unwrap(), 0);
        assert_eq!(
            profiles.labels().next(),
            Some(("Tokyo".to_owned(), "SOCKS"))
        );
        let policy = SafetyPolicy::from_sources(|_| None, ["--mock"]);
        let mut session = profiles
            .connect(
                0,
                policy,
                Settings::default(),
                &Store::at("unused".into()),
                Default::default(),
                false,
            )
            .unwrap();
        session
            .state
            .wait_for(|s| *s == engines::State::Running)
            .await
            .unwrap();
        assert_eq!(session.stats().bytes, None);
        assert!(!session.finished());
        session.stop();
        let mut changes = session.changes();
        while changes.changed().await.is_ok() {}
        assert!(session.finished());
        (&mut session.task).await.unwrap().unwrap();
        assert!(!session.take_disconnect());
    }
}
