use super::{Desktop, Notice, Phase, shared::profile_error, vpn::Vpn};
use bydlo_runtime::{
    IMPORT_BYTES,
    desktop::{self, Profiles, openvpn},
    import::{self, Parsed},
    storage::Store,
};
use slint::ComponentHandle;
use std::{
    cell::RefCell,
    io::Read,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

enum DropKind {
    Transfer,
    Image,
    Text,
}

fn drop_kind(path: &Path) -> DropKind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    match ext.to_ascii_lowercase().as_str() {
        "bydlo" => DropKind::Transfer,
        "png" | "jpg" | "jpeg" => DropKind::Image,
        _ => DropKind::Text,
    }
}

pub(super) fn bind_drops(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    transfer: impl Fn(&Desktop, PathBuf) + 'static,
) {
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
    let weak = ui.as_weak();
    ui.window().on_winit_window_event(move |_, event| {
        let WindowEvent::DroppedFile(path) = event else {
            return EventResult::Propagate;
        };
        if let Some(ui) = weak.upgrade().filter(|ui| ui.get_can_drop_file()) {
            match drop_kind(path) {
                DropKind::Transfer if ui.get_transfer_available() => transfer(&ui, path.clone()),
                DropKind::Transfer => ui.set_notice(Notice::TransferDisabled),
                kind => update_profiles(
                    &ui,
                    state.clone(),
                    store.clone(),
                    Some(Import::File(path.clone(), matches!(kind, DropKind::Image))),
                ),
            }
        }
        EventResult::PreventDefault
    });
}

pub(super) fn bind(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        let weak = ui.as_weak();
        let data = store.clone();
        ui.on_enable_key_file(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_mock()
                || ui.get_safe()
                || ui.get_loading()
                || ui.get_notice() != Notice::OfferKeyFile
            {
                return;
            }
            ui.set_loading(true);
            let store = data.clone();
            let weak = ui.as_weak();
            if slint::spawn_local(async move {
                let result =
                    tokio::task::spawn_blocking(move || Profiles::enable_key_file(&store)).await;
                let Some(ui) = weak.upgrade() else { return };
                ui.set_loading(false);
                ui.set_notice(match result {
                    Ok(Ok(())) => Notice::KeyFileEnabled,
                    Ok(Err(e)) => profile_error(e),
                    Err(_) => Notice::ProfileStorageFailed,
                });
            })
            .is_err()
            {
                ui.set_loading(false);
                ui.set_notice(Notice::ProfileStorageFailed);
            }
        });
    }
    let current = state.clone();
    let saved = state.clone();
    ui.bind_profile_edits(
        (!ui.get_mock() && !ui.get_safe()).then(|| store.clone()),
        move || current.borrow().profiles.clone(),
        move |profiles| saved.borrow_mut().profiles = profiles,
    );
    if !ui.get_mock() && !ui.get_safe() {
        let current = state.clone();
        ui.bind_selection(store.clone(), move || current.borrow().profiles.clone());
    }
    if ui.get_mock() {
        let mut state = state.borrow_mut();
        state.profiles.append(desktop::parse_subscription(
            "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
        )?)?;
        ui.show_profiles(&state.profiles, 0);
    }
    if !ui.get_mock()
        && !ui.get_safe()
        && ui.get_storage_state() == super::generated::StorageState::Ready
    {
        update_profiles(ui, state.clone(), store.clone(), None);
    }

    let weak = ui.as_weak();
    ui.on_import_source(move |source| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_loading() {
            return;
        }
        ui.set_loading(true);
        let weak = ui.as_weak();
        let state = state.clone();
        let store = store.clone();
        // Let Slint close the popup before opening a native modal dialog.
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let selection = Import::select(source);
            ui.set_loading(false);
            match selection {
                Ok(Some(input)) => {
                    if !matches!(
                        ui.get_notice(),
                        Notice::PreferencesSaveFailed | Notice::ProxyRecoveryRequired
                    ) {
                        ui.set_notice(Notice::None);
                    }
                    update_profiles(&ui, state, store, Some(input))
                }
                Ok(None) => (),
                Err(notice) => ui.set_notice(notice),
            }
        });
    });
    Ok(())
}

pub(super) fn bind_subscriptions(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    client: Option<bydlo_runtime::network::Client<bydlo_runtime::network::Https>>,
) {
    use bydlo_runtime::profiles::subscriptions::{Change, Error};
    let weak = ui.as_weak();
    ui.on_subscription(move |index, remove, name, url| {
        let Some(ui) = weak.upgrade() else { return };
        if !ui.get_can_manage_subscriptions() {
            return;
        }
        if !matches!(
            ui.get_notice(),
            Notice::PreferencesSaveFailed | Notice::ProxyRecoveryRequired
        ) {
            ui.set_notice(Notice::None);
        }
        let mut client = client.clone();
        let change = if index < 0 {
            Change::add(&name, &url)
        } else if remove {
            Change::Remove(index as usize)
        } else {
            Change::Refresh(index as usize)
        };
        let profiles = state.borrow().profiles.clone();
        let state = state.clone();
        let store = store.clone();
        let chosen = index < 0;
        ui.set_loading(true);
        let weak = ui.as_weak();
        if slint::spawn_local(async move {
            let result = tokio::task::spawn_blocking(move || {
                profiles.change_subscription(&store, client.as_mut(), change)
            })
            .await;
            let Some(ui) = weak.upgrade() else { return };
            let update = match result {
                Ok(Ok((profiles, index))) => Ok(ProfileUpdate {
                    report: Default::default(),
                    profiles,
                    index,
                    chosen,
                    notice: Notice::SubscriptionSaved,
                }),
                Ok(Err(Error::Storage(error))) => Err(profile_error(error)),
                _ => Err(Notice::SubscriptionFailed),
            };
            ui.finish_update(&state, update);
        })
        .is_err()
        {
            ui.set_loading(false);
            ui.set_notice(Notice::SubscriptionFailed);
        }
    });
}

/// Refresh subscriptions on the opt-in schedule (#777). Returns the step for the UI timer.
/// The window stays usable: a change made meanwhile wins, and the next round tries again.
pub(super) fn scheduled_subscriptions(
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    client: Option<bydlo_runtime::network::Client<bydlo_runtime::network::Https>>,
) -> impl FnMut(&Desktop) {
    use bydlo_runtime::profiles::subscriptions::Schedule;
    let schedule = Rc::new(RefCell::new(Schedule::default()));
    let running = Rc::new(std::cell::Cell::new(false));
    move |ui| {
        let Some(client) = &client else { return };
        if running.get()
            || !schedule.borrow_mut().due(&ui.prefs(), Instant::now())
            || ui.get_mock()
            || ui.get_safe()
            || !ui.get_can_drop_file()
            || !matches!(ui.get_phase(), Phase::Idle | Phase::Connected)
            || ui.get_storage_state() != super::generated::StorageState::Ready
        {
            return;
        }
        let profiles = state.borrow().profiles.clone();
        if profiles.subscription_names().next().is_none() {
            return;
        }
        running.set(true);
        let active = (ui.get_phase() != Phase::Idle)
            .then(|| usize::try_from(ui.get_selected()).ok())
            .flatten();
        let (mut client, data) = (client.clone(), store.clone());
        let work = tokio::task::spawn_blocking(move || {
            profiles.refresh_scheduled(&data, &mut client, active)
        });
        let (weak, state, store) = (ui.as_weak(), state.clone(), store.clone());
        let (schedule, finished) = (schedule.clone(), running.clone());
        let started = slint::spawn_local(async move {
            let round = work.await;
            finished.set(false);
            let success = round.as_ref().is_ok_and(|round| round.success);
            schedule.borrow_mut().finished(success, Instant::now());
            let Some((mut profiles, mut shown)) = round.ok().and_then(|round| round.updated) else {
                return;
            };
            // Another change is being written. Take its result from the disk afterwards.
            let mut reload = false;
            loop {
                let Some(ui) = weak.upgrade() else { return };
                if !ui.get_loading() && !ui.get_transfer_busy() {
                    break;
                }
                drop(ui);
                reload = true;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if reload {
                let data = store.clone();
                let loaded = tokio::task::spawn_blocking(move || {
                    let profiles = Profiles::load(&data).ok()?;
                    let shown = profiles.selected(&data).unwrap_or(0);
                    Some((profiles, shown))
                });
                let Ok(Some(loaded)) = loaded.await else {
                    return;
                };
                (profiles, shown) = loaded;
            }
            let Some(ui) = weak.upgrade() else { return };
            ui.show_profiles(&profiles, shown);
            // Connected meanwhile to a server that this round removed.
            if ui.get_phase() != Phase::Idle && profiles.selected(&store).is_none() {
                ui.set_selected(-1);
            }
            state.borrow_mut().profiles = profiles;
        });
        if started.is_err() {
            running.set(false);
        }
    }
}

impl Desktop {
    /// Show the result and remember a profile that the user has just added.
    fn finish_update(&self, vpn: &RefCell<Vpn>, result: Result<ProfileUpdate, Notice>) {
        let chosen = result.as_ref().is_ok_and(|update| update.chosen);
        self.apply_profiles(&mut vpn.borrow_mut(), result);
        // The callback reads the profiles, so the borrow has to end first.
        if chosen {
            self.invoke_profile_selected(self.get_selected());
        }
    }

    pub(super) fn apply_profiles(&self, vpn: &mut Vpn, result: Result<ProfileUpdate, Notice>) {
        self.set_loading(false);
        let notice = match result {
            Ok(update) => {
                self.show_import_report(&update.report);
                self.show_profiles(&update.profiles, update.index);
                vpn.profiles = update.profiles;
                update.notice
            }
            Err(notice) => notice,
        };
        // A session may have failed while the worker was reading the vault.
        if !self.get_connection_error() && self.get_notice() != Notice::PreferencesSaveFailed {
            self.set_notice(notice);
        }
    }
}

pub(super) enum Import {
    Clipboard(String),
    File(std::path::PathBuf, bool),
    /// Already parsed, for example an OpenVPN file after the login was entered.
    Ready(desktop::Subscription),
}

/// An OpenVPN file waiting for its login, with the file name as profile name.
pub(super) type PendingLogin = (Box<openvpn::Config>, Option<String>);

enum Step {
    Import(Import),
    Login(PendingLogin),
}

impl Import {
    fn select(source: i32) -> Result<Option<Self>, Notice> {
        if source == 0 {
            let text = arboard::Clipboard::new()
                .and_then(|mut c| c.get_text())
                .map_err(|_| Notice::ReadFailed)?;
            if text.len() > IMPORT_BYTES {
                return Err(Notice::InvalidSubscription);
            }
            return Ok(Some(Self::Clipboard(text)));
        }
        let picker = rfd::FileDialog::new();
        let picker = if source == 2 {
            picker.add_filter("QR", &["png", "jpg", "jpeg"])
        } else {
            picker
        };
        Ok(picker.pick_file().map(|path| Self::File(path, source == 2)))
    }

    /// Read text sources once and recognize tunnel files before link parsing.
    fn resolve(self) -> Result<Step, Notice> {
        let invalid = if matches!(&self, Self::File(..)) {
            Notice::InvalidFile
        } else {
            Notice::InvalidSubscription
        };
        let (text, name) = match self {
            Self::Clipboard(text) => (text, None),
            Self::File(path, false) => {
                let mut bytes = Vec::new();
                std::fs::File::open(&path)
                    .and_then(|f| f.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|_| Notice::ReadFailed)?;
                if bytes.len() > IMPORT_BYTES {
                    return Err(Notice::ReadFailed);
                }
                let text = String::from_utf8(bytes).map_err(|_| invalid)?;
                let name = path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned());
                (text, name)
            }
            other => return Ok(Step::Import(other)),
        };
        match import::parse_text(&text, name) {
            Ok(Parsed::Ready(data)) => Ok(Step::Import(Self::Ready(data))),
            Ok(Parsed::Login(config, name)) => Ok(Step::Login((config, name))),
            Err(import::Error::Links) => Err(invalid),
            Err(import::Error::AmneziaWg) => Err(Notice::AwgRejected),
            Err(import::Error::UnsupportedOptions) => Err(Notice::UnsupportedOptions),
            Err(import::Error::OpenVpn) => Err(Notice::OpenvpnRejected),
            Err(import::Error::Custom(_)) => Err(Notice::CustomRejected),
            Err(import::Error::CustomDesktop) => Err(Notice::CustomDesktop),
        }
    }

    fn parse(self) -> Result<desktop::Subscription, Notice> {
        match self.resolve()? {
            Step::Login(_) => Err(Notice::InvalidLogin),
            Step::Import(Self::Ready(data)) => Ok(data),
            // `resolve` leaves only QR images here.
            Step::Import(Self::Clipboard(_)) => Err(Notice::InvalidSubscription),
            Step::Import(Self::File(path, _)) => {
                let mut bytes = Vec::new();
                std::fs::File::open(path)
                    .and_then(|f| f.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|_| Notice::ReadFailed)?;
                if bytes.len() > IMPORT_BYTES {
                    return Err(Notice::ReadFailed);
                }
                desktop::parse_qr_image(&bytes).map_err(|e| {
                    if import::unsupported_options(&e) {
                        Notice::UnsupportedOptions
                    } else {
                        Notice::InvalidQr
                    }
                })
            }
        }
    }
}

pub(super) struct ProfileUpdate {
    report: import::ImportReport,
    profiles: Profiles,
    index: usize,
    /// The user added the profile at `index`, so it is the new choice.
    chosen: bool,
    notice: Notice,
}

impl ProfileUpdate {
    pub(super) fn prepare(
        profiles: Profiles,
        store: Option<&Store>,
        source: Import,
        active: Option<usize>,
    ) -> Result<Self, Notice> {
        let data = source.parse()?;
        let added = import::add(profiles, store, data, active).map_err(profile_error)?;
        let notice = if added.report != import::ImportReport::default() {
            Notice::ImportReport
        } else if active.is_some() {
            Notice::ProfilesAdded
        } else {
            Notice::None
        };
        Ok(Self {
            report: added.report,
            profiles: added.profiles,
            index: added.index,
            chosen: active.is_none(),
            notice,
        })
    }
}

pub(super) fn update_profiles(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    import: Option<Import>,
) {
    if ui.get_loading() {
        return;
    }
    let temporary = ui.get_mock() || ui.get_safe();
    let active = (ui.get_phase() != Phase::Idle).then(|| ui.get_selected() as usize);
    let profiles = state.borrow().profiles.clone();
    ui.set_loading(true);
    let weak = ui.as_weak();
    let work = tokio::task::spawn_blocking(move || {
        if let Some(source) = import {
            let source = match source.resolve() {
                Ok(Step::Import(source)) => source,
                Ok(Step::Login(pending)) => return Ok(Err(pending)),
                Err(notice) => return Err(notice),
            };
            ProfileUpdate::prepare(
                profiles,
                (!temporary).then_some(store.as_ref()),
                source,
                active,
            )
            .map(|update| Ok((update, None)))
        } else {
            let profiles = Profiles::load(&store).map_err(profile_error)?;
            let remembered = profiles.selected(&store);
            let update = ProfileUpdate {
                report: Default::default(),
                profiles,
                index: remembered.unwrap_or(0),
                chosen: false,
                notice: Notice::None,
            };
            Ok(Ok((update, remembered)))
        }
    });
    if slint::spawn_local(async move {
        let result = work.await.unwrap_or(Err(Notice::ProfileStorageFailed));
        if let Some(ui) = weak.upgrade() {
            match result {
                Ok(Err(pending)) => {
                    ui.set_loading(false);
                    state.borrow_mut().login = Some(pending);
                    ui.set_login_open(true);
                }
                Ok(Ok((update, remembered))) => {
                    ui.finish_update(&state, Ok(update));
                    state.borrow_mut().remembered = remembered;
                }
                Err(notice) => ui.finish_update(&state, Err(notice)),
            }
        }
    })
    .is_err()
    {
        ui.set_loading(false);
        ui.set_notice(Notice::ProfileStorageFailed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drops_route_transfers_and_images_before_text_parsing() {
        assert!(matches!(
            drop_kind(Path::new("backup.BYDLO")),
            DropKind::Transfer
        ));
        for file in ["code.JPG", "code.jpeg", "code.png"] {
            assert!(matches!(drop_kind(Path::new(file)), DropKind::Image));
        }
        for file in ["office.ovpn", "home.conf", "list", "backup.bydlo.txt"] {
            assert!(matches!(drop_kind(Path::new(file)), DropKind::Text));
        }
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(matches!(
            Import::File(file, false).parse(),
            Err(Notice::InvalidFile)
        ));
    }

    #[test]
    fn import_errors_do_not_require_native_dialogs() {
        assert!(matches!(
            Import::Clipboard("trojan://fake@example.org:443?allowInsecure=1".into()).parse(),
            Err(Notice::UnsupportedOptions)
        ));
        assert!(matches!(
            Import::Clipboard("bad".into()).parse(),
            Err(Notice::InvalidSubscription)
        ));
        assert!(matches!(
            Import::File("".into(), false).parse(),
            Err(Notice::ReadFailed)
        ));
        assert!(matches!(
            Import::File(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
                true
            )
            .parse(),
            Err(Notice::InvalidQr)
        ));
    }

    #[test]
    fn clash_and_wireguard_use_the_same_file_and_clipboard_pipeline() {
        let dir = std::env::temp_dir().join(format!("bydlo-formats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml = r#"proxies:
  - {type: trojan, name: Work, server: example.org, port: 443, password: fake, udp: true}
  - {type: unknown, password: private}
rules: []
"#;
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let link =
            format!("wireguard://{key}@example.org:51820?address=10.0.0.2%2F32&publickey={key}");
        for (name, text) in [("list.yaml", yaml), ("tunnel.txt", link.as_str())] {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            for source in [Import::Clipboard(text.into()), Import::File(path, false)] {
                let update =
                    ProfileUpdate::prepare(Profiles::default(), None, source, None).unwrap();
                assert_eq!(update.profiles.labels().len(), 1);
                if name == "list.yaml" {
                    assert_eq!(update.notice, Notice::ImportReport);
                    assert_eq!(update.report.invalid, 1);
                    assert_eq!(update.report.ignored_options, 1);
                    assert!(update.report.extra_sections);
                } else {
                    assert_eq!(update.profiles.labels().next().unwrap().1, "AmneziaWG");
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn own_json_is_recognized_and_checked_before_it_is_saved() {
        let sing = r#"{"outbounds":[{"type":"direct"}]}"#;
        let xray = r#"{"remarks":"Office","outbounds":[{"protocol":"freedom"}]}"#;
        for (text, name, protocol) in [
            (sing, "JSON", "sing-box JSON"),
            (xray, "Office", "Xray JSON"),
        ] {
            let source = Import::Clipboard(text.into());
            let update = ProfileUpdate::prepare(Profiles::default(), None, source, None).unwrap();
            let first = update.profiles.labels().next();
            assert_eq!(first, Some((name.into(), protocol)));
        }
        let tun = r#"{"inbounds":[{"type":"tun"}],"outbounds":[{"type":"direct"}]}"#;
        assert!(matches!(
            Import::Clipboard(tun.into()).parse(),
            Err(Notice::CustomRejected)
        ));
    }

    #[test]
    fn amneziawg_from_file_or_clipboard_rejects_hooks() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let text = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=203.0.113.7:51820\nAllowedIPs=0.0.0.0/0\n"
        );
        let dir = std::env::temp_dir().join(format!("bydlo-awg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Office.conf");
        std::fs::write(&file, format!("\u{feff}# comment\n{text}")).unwrap();
        let mut profiles = Profiles::default();
        profiles
            .append(Import::File(file, false).parse().unwrap())
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("Office".into(), "AmneziaWG"))
        );
        assert!(Import::Clipboard(text.clone()).parse().is_ok());
        assert!(matches!(
            Import::Clipboard(format!("{text}PostUp=x\n")).parse(),
            Err(Notice::AwgRejected)
        ));
    }

    #[test]
    fn openvpn_files_need_a_safe_config_and_ask_for_a_missing_login() {
        let base = "client\ndev tun\nremote vpn.example.org 1194\nauth-user-pass\n<ca>\n\
                    -----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n";
        let dir = std::env::temp_dir().join(format!("bydlo-ovpn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Office VPN.ovpn");
        std::fs::write(&file, base).unwrap();
        let step = Import::File(file, false).resolve();
        std::fs::remove_dir_all(&dir).unwrap();
        let Ok(Step::Login((mut config, name))) = step else {
            panic!("login expected");
        };
        assert_eq!(name.as_deref(), Some("Office VPN"));
        assert!(matches!(
            Import::Clipboard(base.into()).parse(),
            Err(Notice::InvalidLogin)
        ));
        assert!(config.set_credentials("alice", "line\nbreak").is_err());
        config.set_credentials("alice", "fake-secret").unwrap();
        let data = desktop::openvpn_import(*config, name).unwrap();
        let mut profiles = Profiles::default();
        profiles.append(data).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("Office VPN".to_owned(), "OpenVPN"))
        );
        for bad in ["script-security 2\nup x\n", "ca ca.crt\n", "plugin x\n"] {
            assert!(matches!(
                Import::Clipboard(format!("{base}{bad}")).parse(),
                Err(Notice::OpenvpnRejected)
            ));
        }
    }
}
