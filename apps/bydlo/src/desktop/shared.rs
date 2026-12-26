//! Window code of the desktop app and Android: saved settings, profile rows and errors.
//! `apps/bydlo-android` includes this file; only the generated window type differs.
use super::generated::{AccentPreset, Desktop, Language, Notice, Phase, ProfileRow, StorageState};
use bydlo_runtime::{
    color::{self, Rgb},
    latency::{Latency, Progress, WindowCheck},
    network::RequestLog,
    profiles::{ProfileEdit, ProfileError, Profiles},
    safety::SafetyPolicy,
    share,
    storage::{
        Accent, EnginePaths, Language as AppLanguage, Loaded, Network, NetworkError, Settings,
        Store, StoreError, Theme, local_proxy,
    },
    transfer::{self, Appearance, Applied, Contents, Exclusions, Secret},
    vault::VaultError,
};
use slint::{ComponentHandle, Model};
use std::{
    rc::Rc,
    sync::{Arc, Mutex, PoisonError},
};

/// One settings writer per window. Only successful snapshots are acknowledged.
pub(super) struct Preferences {
    store: Arc<Store>,
    saved: Option<Settings>,
    pub(super) task: Option<std::thread::JoinHandle<Option<Settings>>>,
    retry_at: Option<std::time::Instant>,
    failures: u32,
}

impl Preferences {
    pub(super) fn new(store: Arc<Store>, saved: Option<Settings>) -> Self {
        Self {
            store,
            saved,
            task: None,
            retry_at: None,
            failures: 0,
        }
    }

    fn completed(&mut self, saved: Option<Settings>, now: std::time::Instant) -> bool {
        if let Some(settings) = saved {
            self.saved = Some(settings);
            self.failures = 0;
            self.retry_at = None;
            true
        } else {
            // A failure can occur after publication. Recheck even if the user undid the change.
            self.saved = None;
            let delay = (1u64 << self.failures.min(6)).min(60);
            self.failures = self.failures.saturating_add(1);
            self.retry_at = Some(now + std::time::Duration::from_secs(delay));
            false
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.task.is_some() || self.retry_at.is_some()
    }

    pub(super) fn poll(&mut self, ui: &Desktop) {
        let now = std::time::Instant::now();
        if self.task.as_ref().is_some_and(|job| !job.is_finished()) {
            return;
        }
        if let Some(job) = self.task.take()
            && !self.completed(job.join().ok().flatten(), now)
        {
            ui.set_notice(Notice::PreferencesSaveFailed);
        }
        if ui.get_storage_state() != StorageState::Ready || self.retry_at.is_some_and(|t| now < t) {
            return;
        }
        let current = ui.prefs();
        if self.saved.as_ref() == Some(&current) {
            return;
        }
        let store = self.store.clone();
        match std::thread::Builder::new()
            .name("bydlo-settings".into())
            .spawn(move || store.save_desktop(current.clone()).ok().map(|()| current))
        {
            Ok(job) => self.task = Some(job),
            Err(_) => {
                self.completed(None, now);
                ui.set_notice(Notice::PreferencesSaveFailed);
            }
        }
    }

    pub(super) fn finish(&mut self, ui: &Desktop) -> Result<(), StoreError> {
        if let Some(job) = self.task.take() {
            let _ = job.join();
        }
        if ui.get_storage_state() == StorageState::Ready {
            self.store.save_desktop(ui.prefs())?;
        }
        Ok(())
    }
}

#[test]
fn settings_retry_only_acknowledges_a_successful_snapshot() {
    let store = Arc::new(Store::at("unused".into()));
    let mut writer = Preferences::new(store, Some(Settings::default()));
    let now = std::time::Instant::now();
    assert!(!writer.completed(None, now));
    assert!(writer.saved.is_none());
    assert_eq!(
        writer.retry_at,
        Some(now + std::time::Duration::from_secs(1))
    );
    for _ in 0..10 {
        writer.completed(None, now);
    }
    assert_eq!(
        writer.retry_at,
        Some(now + std::time::Duration::from_secs(60))
    );
    assert!(writer.completed(Some(Settings::default()), now));
    assert_eq!(writer.retry_at, None);
    assert!(writer.saved.is_some());
}

impl Desktop {
    pub(super) fn read_settings(&self, store: &Store) -> Option<Settings> {
        let issue = match store.load() {
            Ok(Loaded::Current(state)) => return Some(state.settings),
            Ok(Loaded::Recovered(_)) => StorageState::Backup,
            Err(StoreError::Version(_)) => StorageState::Newer,
            Err(StoreError::Damaged) => StorageState::Damaged,
            Err(_) => StorageState::Unavailable,
        };
        self.set_storage_state(issue);
        None
    }

    pub(super) fn show_restored_settings(&self, settings: &Settings) -> bool {
        if self.show_settings(settings).is_err() {
            self.set_notice(Notice::LanguageSwitchFailed);
            return false;
        }
        self.set_storage_state(StorageState::Ready);
        self.set_notice(Notice::None);
        true
    }

    pub(super) fn bind_restore(&self, store: Arc<Store>, replace: impl Fn(Profiles) + 'static) {
        let weak = self.as_weak();
        let replace = Rc::new(replace);
        self.on_restore_state(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_storage_state() != StorageState::Backup
                || ui.get_loading()
                || ui.get_phase() != Phase::Idle
                || ui.get_transfer_busy()
            {
                return;
            }
            ui.set_loading(true);
            let persistent = ui.get_android() || (!ui.get_mock() && !ui.get_safe());
            let data = store.clone();
            let (send, receive) = tokio::sync::oneshot::channel();
            let worker = std::thread::Builder::new()
                .name("restore-state".into())
                .spawn(move || {
                    let result =
                        data.restore_backup()
                            .and_then(|()| data.settings())
                            .map(|settings| {
                                let profiles = persistent.then(|| {
                                    let profiles = Profiles::load(&data)?;
                                    let selected = profiles.selected(&data).unwrap_or(0);
                                    Ok((profiles, selected))
                                });
                                (settings, profiles)
                            });
                    let _ = send.send(result);
                });
            let weak = ui.as_weak();
            let replace = replace.clone();
            if worker.is_err()
                || slint::spawn_local(async move {
                    let result = receive.await;
                    let Some(ui) = weak.upgrade() else { return };
                    ui.set_loading(false);
                    match result {
                        Ok(Ok((settings, profiles))) => {
                            if !ui.show_restored_settings(&settings) {
                                return;
                            }
                            match profiles {
                                Some(Ok((profiles, selected))) => {
                                    ui.show_profiles(&profiles, selected);
                                    replace(profiles);
                                    ui.set_transfer_available(true);
                                }
                                Some(Err(error)) => ui.set_notice(profile_error(error)),
                                None => (),
                            }
                        }
                        Ok(Err(StoreError::Version(_))) => {
                            ui.set_storage_state(StorageState::Newer)
                        }
                        Ok(Err(StoreError::Damaged)) => ui.set_storage_state(StorageState::Damaged),
                        _ => ui.set_notice(Notice::ProfileStorageFailed),
                    }
                })
                .is_err()
            {
                ui.set_loading(false);
                ui.set_notice(Notice::ProfileStorageFailed);
            }
        });
    }

    /// The saved fields only, never a half-typed value.
    fn network(&self) -> Network {
        Network::parse(
            &self.get_net_port(),
            &self.get_net_dns(),
            &self.get_net_domains(),
            &self.get_net_apps(),
        )
        .unwrap_or_default()
    }

    fn show_network(&self, network: &Network) {
        let [port, dns, domains, apps] = network.texts().map(slint::SharedString::from);
        self.set_draft_port(port.clone());
        self.set_draft_dns(dns.clone());
        self.set_draft_domains(domains.clone());
        self.set_draft_apps(apps.clone());
        self.set_net_port(port);
        self.set_net_dns(dns);
        self.set_net_domains(domains);
        self.set_net_apps(apps);
        let address = local_proxy(network.proxy_port, self.get_android());
        self.set_local_proxy(address.to_string().into());
    }

    fn save_network(&self) {
        if self.get_phase() != Phase::Idle {
            return;
        }
        let result = Network::parse(
            &self.get_draft_port(),
            &self.get_draft_dns(),
            &self.get_draft_domains(),
            &self.get_draft_apps(),
        );
        self.set_notice(match result {
            Ok(network) => {
                self.show_network(&network);
                Notice::NetworkSaved
            }
            Err(NetworkError::Port) => Notice::InvalidPort,
            Err(NetworkError::Dns) => Notice::InvalidDns,
            Err(NetworkError::Domains) => Notice::InvalidDomains,
            Err(NetworkError::Apps) => Notice::InvalidApps,
        });
    }

    pub(super) fn prefs(&self) -> Settings {
        let mut network = self.network();
        let android_port = if self.get_android() {
            network.proxy_port.take()
        } else {
            None
        };
        Settings {
            network,
            language: Some(match self.get_language() {
                Language::Ru => AppLanguage::Ru,
                Language::En => AppLanguage::En,
            }),
            theme: match self.get_theme() {
                1 => Theme::Light,
                2 => Theme::Dark,
                _ => Theme::System,
            },
            accent: Rgb::parse(&self.get_accent_hex())
                .map(Accent)
                .unwrap_or_default(),
            tinted: self.get_tinted(),
            reduce_motion: self.get_reduce_motion(),
            tray: self.get_minimize(),
            retry: self.get_retry(),
            bypass: self.get_except_ru(),
            system_proxy: self.get_system_proxy(),
            device_mode: self.get_device_mode(),
            connect_at_start: self.get_connect_at_start(),
            auto_update_subscriptions: self.get_auto_update(),
            engine_paths: EnginePaths {
                sing_box: filled(self.get_own_sing_box()),
                xray: filled(self.get_own_xray()),
            },
            android: self
                .get_android()
                .then(|| bydlo_runtime::storage::AndroidOptions {
                    proxy: !self.get_device_mode(),
                    disable_sing_box: !self.get_sing_enabled(),
                    disable_xray: !self.get_xray_enabled(),
                    disable_awg: !self.get_awg_enabled(),
                    excluded_apps: self.get_excluded_apps().to_string(),
                    proxy_port: android_port,
                }),
            ..Settings::default()
        }
    }

    /// Show `p` and react to language and accent changes.
    pub(super) fn show_settings(
        &self,
        p: &Settings,
    ) -> Result<(), slint::SelectBundledTranslationError> {
        self.apply_language(match p.language.unwrap_or_default() {
            AppLanguage::Ru => Language::Ru,
            AppLanguage::En => Language::En,
        })?;
        let weak = self.as_weak();
        self.on_select_language(move |language| {
            if let Some(ui) = weak.upgrade()
                && ui.apply_language(language).is_err()
            {
                ui.set_notice(Notice::LanguageSwitchFailed);
            }
        });
        self.show_telegram(bydlo_runtime::tg_ws::Form::new(p));
        self.set_theme(p.theme as i32);
        self.set_accent_presets(
            Rc::new(slint::VecModel::from(
                color::PRESETS
                    .iter()
                    .map(|&(seed, dark)| AccentPreset {
                        hex: seed.to_string().into(),
                        light: slint_color(seed),
                        dark: slint_color(dark),
                    })
                    .collect::<Vec<_>>(),
            ))
            .into(),
        );
        self.apply_accent(p.accent);
        let weak = self.as_weak();
        self.on_pick_accent(move |text, typed| {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            // While typing, wait for all six digits instead of flashing #RGB colours.
            let digits = text.trim().trim_start_matches('#').len();
            match Rgb::parse(&text) {
                Some(seed) if !typed || digits == 6 => {
                    ui.apply_accent(Accent(seed));
                    true
                }
                _ => false,
            }
        });
        self.set_reduce_motion(p.reduce_motion);
        self.set_tinted(p.tinted);
        self.set_minimize(p.tray);
        self.set_retry(p.retry);
        self.set_except_ru(p.bypass);
        self.set_connect_at_start(p.connect_at_start);
        self.set_auto_update(p.auto_update_subscriptions);
        self.set_system_proxy(p.system_proxy);
        let path = |path: &Option<String>| path.as_deref().unwrap_or_default().into();
        self.set_own_sing_box(path(&p.engine_paths.sing_box));
        self.set_own_xray(path(&p.engine_paths.xray));
        let weak = self.as_weak();
        self.on_save_network(move || {
            if let Some(ui) = weak.upgrade() {
                ui.save_network();
            }
        });
        let mut network = p.network.clone();
        if self.get_android() {
            let options = p.android.clone().unwrap_or_default();
            network.proxy_port = options.proxy_port;
            self.set_device_mode(!options.proxy);
            self.set_sing_enabled(!options.disable_sing_box);
            self.set_xray_enabled(!options.disable_xray);
            self.set_awg_enabled(!options.disable_awg);
            self.set_excluded_apps(options.excluded_apps.into());
        } else {
            self.set_device_mode(p.device_mode);
        }
        self.show_network(&network);
        Ok(())
    }

    pub(super) fn import_theme_file(&self, bytes: &[u8]) {
        let mut settings = self.prefs();
        if bydlo_runtime::theme::apply(&mut settings, bytes).is_err() {
            self.set_notice(Notice::ThemeInvalid);
            return;
        }
        self.show_appearance(&settings);
        self.set_notice(Notice::ThemeImported);
    }

    /// Names and kinds only. The addresses of subscriptions stay in `contents`.
    pub(super) fn show_transfer(&self, contents: &Contents) {
        let preview = contents.preview();
        let exclusions = transfer::usable(&preview.exclusions, self.get_android());
        let (feed, excluded) = (self.get_log_subscription(), self.get_transfer_exclusion());
        let rows = preview
            .feeds
            .into_iter()
            .map(|(name, servers)| format!("{name} · {feed} · {servers}"))
            .chain(
                preview
                    .profiles
                    .into_iter()
                    .map(|(name, protocol)| format!("{name} · {protocol}")),
            )
            .chain(
                [&exclusions.domains, &exclusions.apps, &exclusions.packages]
                    .into_iter()
                    .flatten()
                    .map(|name| format!("{name} · {excluded}")),
            )
            .map(slint::SharedString::from)
            .collect::<Vec<_>>();
        self.set_transfer_preview(Rc::new(slint::VecModel::from(rows)).into());
        self.set_transfer_count(contents.count() as i32);
        self.set_transfer_has_exclusions(!exclusions.is_empty());
        self.set_transfer_has_appearance(preview.appearance);
    }

    /// Show a finished import. `count` is the number of profiles in the file. The settings
    /// timer saves the new appearance and exclusions.
    pub(super) fn finish_transfer(
        &self,
        applied: &Applied,
        count: usize,
        exclusions: &Exclusions,
        look: Option<&Appearance>,
        active: Option<usize>,
    ) {
        let selected = match active {
            None if applied.added > 0 => applied.first,
            _ => usize::try_from(self.get_selected()).unwrap_or_default(),
        };
        self.show_profiles(&applied.profiles, selected);
        let mut settings = self.prefs();
        if let Some(look) = look {
            transfer::apply_appearance(&mut settings, look);
            self.show_appearance(&settings);
        }
        let excluded = transfer::usable(exclusions, self.get_android());
        let mut complete = true;
        if !excluded.is_empty() {
            complete = transfer::add_exclusions(&mut settings, &excluded, self.get_android());
            let mut network = settings.network;
            if let Some(options) = settings.android {
                network.proxy_port = options.proxy_port;
                self.set_excluded_apps(options.excluded_apps.into());
            }
            self.show_network(&network);
        }
        self.set_notice(if !complete {
            Notice::EntriesSkipped
        } else if count == 0 {
            Notice::NetworkSaved
        } else if applied.added == 0 {
            Notice::DuplicateProfiles
        } else if applied.added < count {
            Notice::EntriesSkipped
        } else if active.is_some() {
            Notice::ProfilesAdded
        } else {
            Notice::None
        });
    }

    fn show_appearance(&self, settings: &Settings) {
        self.set_theme(settings.theme as i32);
        self.apply_accent(settings.accent);
        self.set_tinted(settings.tinted);
        self.set_accent_invalid(false);
    }

    fn apply_accent(&self, accent: Accent) {
        let palette = color::palette(accent.0);
        self.set_accent_hex(accent.0.to_string().into());
        self.set_accent_light(slint_color(palette.light));
        self.set_accent_dark(slint_color(palette.dark));
    }

    pub(super) fn apply_language(
        &self,
        language: Language,
    ) -> Result<(), slint::SelectBundledTranslationError> {
        slint::select_bundled_translation(match language {
            Language::Ru => "ru",
            Language::En => "en",
        })?;
        self.set_language(language);
        Ok(())
    }

    pub(super) fn show_import_report(&self, report: &bydlo_runtime::import::ImportReport) {
        self.set_import_invalid(report.invalid as i32);
        self.set_import_duplicates(report.duplicates as i32);
        self.set_import_options(report.ignored_options as i32);
        self.set_import_sections(report.extra_sections);
    }

    pub(super) fn bind_profile_edits(
        &self,
        store: Option<Arc<Store>>,
        current: impl Fn() -> Profiles + 'static,
        replace: impl Fn(Profiles) + 'static,
    ) {
        let weak = self.as_weak();
        let replace = Rc::new(replace);
        self.on_edit_profile(move |row, name, delete| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(index) = usize::try_from(row) else {
                return;
            };
            if ui.get_loading() || ui.get_transfer_busy() || ui.get_transfer_step() != 0 {
                return;
            }
            let mut selected = ui.get_selected().max(0) as usize;
            let active = (ui.get_phase() != Phase::Idle).then_some(selected);
            #[cfg(target_os = "android")]
            let active = bydlo_runtime::vpn::active().or(active);
            if delete && active == Some(index) {
                ui.set_notice(Notice::ActiveProfile);
                return;
            }
            let profiles = current();
            let store = store.clone();
            let edit = if delete {
                ProfileEdit::Delete
            } else {
                ProfileEdit::Rename(name.to_string())
            };
            let replace = replace.clone();
            ui.set_loading(true);
            let (send, receive) = tokio::sync::oneshot::channel();
            let worker = std::thread::Builder::new()
                .name("profile-edit".into())
                .spawn(move || {
                    let _ = send.send(profiles.edit(store.as_deref(), index, edit, active));
                });
            let weak = ui.as_weak();
            if worker.is_err()
                || slint::spawn_local(async move {
                    let result = receive.await;
                    let Some(ui) = weak.upgrade() else { return };
                    ui.set_loading(false);
                    match result {
                        Ok(Ok(edited)) => {
                            let profiles = edited.profiles;
                            if delete && index < selected {
                                selected -= 1;
                            }
                            selected = selected.min(profiles.labels().len().saturating_sub(1));
                            ui.show_profiles(&profiles, selected);
                            replace(profiles);
                            if edited.cleanup_pending {
                                ui.set_notice(Notice::CleanupPending);
                            } else if matches!(
                                ui.get_notice(),
                                Notice::InvalidName
                                    | Notice::ActiveProfile
                                    | Notice::DuplicateProfiles
                                    | Notice::ProfilesAdded
                            ) {
                                ui.set_notice(Notice::None);
                            }
                        }
                        Ok(Err(error)) => ui.set_notice(profile_error(error)),
                        Err(_) => ui.set_notice(Notice::ProfileStorageFailed),
                    }
                })
                .is_err()
            {
                ui.set_loading(false);
                ui.set_notice(Notice::ProfileStorageFailed);
            }
        });
    }

    /// Remember every choice in the background. Of several quick ones only the last is written.
    pub(super) fn bind_selection(
        &self,
        store: Arc<Store>,
        current: impl Fn() -> Profiles + 'static,
    ) {
        type Choice = Arc<Mutex<Option<(Profiles, Option<usize>)>>>;
        let latest = Choice::default();
        let writing = Arc::new(Mutex::new(()));
        let weak = self.as_weak();
        self.on_profile_selected(move |index| {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_choice_revision(ui.get_choice_revision().wrapping_add(1));
            let index = usize::try_from(index).ok();
            *latest.lock().unwrap_or_else(PoisonError::into_inner) = Some((current(), index));
            let (latest, writing, store) = (latest.clone(), writing.clone(), store.clone());
            let window = weak.clone();
            let worker = std::thread::Builder::new()
                .name("profile-choice".into())
                .spawn(move || {
                    let _turn = writing.lock().unwrap_or_else(PoisonError::into_inner);
                    let choice = latest.lock().unwrap_or_else(PoisonError::into_inner).take();
                    if let Some((profiles, index)) = choice
                        && profiles.save_selection(&store, index).is_err()
                    {
                        let _ = window.upgrade_in_event_loop(|ui| {
                            ui.set_notice(Notice::PreferencesSaveFailed);
                        });
                    }
                });
            if worker.is_err()
                && let Some(ui) = weak.upgrade()
            {
                ui.set_notice(Notice::PreferencesSaveFailed);
            }
        });
    }

    /// "TCP latency" (#770): only after a click, and the results belong to the list on screen.
    pub(super) fn bind_latency(
        &self,
        policy: SafetyPolicy,
        log: RequestLog,
        current: impl Fn() -> Profiles + 'static,
    ) {
        self.set_latency_available(self.get_mock() || !self.get_safe());
        let weak = self.as_weak();
        let running = WindowCheck::default();
        self.on_check_latency(move || {
            let Some(ui) = weak.upgrade() else { return };
            running.cancel();
            if ui.get_checking() {
                ui.set_checking(false);
                return;
            }
            if ui.get_phase() != Phase::Idle || ui.get_loading() {
                return;
            }
            let profiles = current();
            ui.clear_latency();
            let rows = vec![0; profiles.labels().len()];
            ui.set_latency(Rc::new(slint::VecModel::from(rows)).into());
            ui.set_checking(true);
            let round = ui.get_latency_round();
            let cancel = running.begin();
            let (window, stop) = (ui.as_weak(), cancel.clone());
            let started = profiles.check_latency(policy, log.clone(), cancel, move |progress| {
                let stop = stop.clone();
                let _ = window.upgrade_in_event_loop(move |ui| {
                    // Another list, another check, or a connection that would distort the time.
                    if ui.get_latency_round() != round || !ui.get_checking() {
                        stop.cancel();
                    } else if ui.get_phase() != Phase::Idle {
                        stop.cancel();
                        ui.set_checking(false);
                    } else {
                        ui.show_latency(progress);
                    }
                });
            });
            if !started {
                ui.clear_latency();
            }
        });
    }

    fn clear_latency(&self) {
        self.set_checking(false);
        self.set_latency_round(self.get_latency_round().wrapping_add(1));
        self.set_latency(Default::default());
    }

    fn forget_shared_image(&self) {
        self.set_share_picture(false);
        self.set_share_image(Default::default());
    }

    pub(super) fn show_latency(&self, progress: Progress) {
        match progress {
            Progress::Row(row, latency) => self.get_latency().set_row_data(
                row,
                match latency {
                    Latency::Millis(ms) => ms as i32,
                    Latency::NoAnswer => -1,
                    Latency::Unsupported => -2,
                },
            ),
            Progress::Finished => self.set_checking(false),
        }
    }

    /// The dialog has warned the user about the access key (#778). `copy` returns false when
    /// the clipboard is unavailable.
    pub(super) fn bind_share(
        &self,
        current: impl Fn() -> Profiles + 'static,
        copy: impl Fn(&Secret<String>) -> bool + 'static,
    ) {
        let weak = self.as_weak();
        self.on_share_closed(move || {
            if let Some(ui) = weak.upgrade() {
                ui.forget_shared_image();
            }
        });
        let weak = self.as_weak();
        self.on_share_link(move |row, picture| {
            let Some(ui) = weak.upgrade() else { return };
            let link = usize::try_from(row)
                .ok()
                .and_then(|row| current().share_link(row));
            let Some(link) = link else {
                ui.set_sharing(-1);
                ui.set_notice(Notice::LinkUnavailable);
                return;
            };
            if picture {
                match share::qr(&link) {
                    Some(code) => {
                        ui.set_share_image(qr_image(&code));
                        ui.set_share_picture(true);
                    }
                    None => {
                        ui.set_sharing(-1);
                        ui.set_notice(Notice::LinkTooLong);
                    }
                }
            } else {
                ui.set_sharing(-1);
                ui.set_notice(if copy(&link) {
                    Notice::LinkCopied
                } else {
                    Notice::LinkCopyFailed
                });
            }
        });
    }

    /// The report is made on request, shown, and copied exactly as shown (#837).
    pub(super) fn bind_report(
        &self,
        report: impl Fn(bool, bool, bool) -> String + 'static,
        copy: impl Fn(&str) -> bool + 'static,
    ) {
        let weak = self.as_weak();
        self.on_preview_report(move || {
            let Some(ui) = weak.upgrade() else { return };
            let text = report(ui.get_device_active(), ui.get_mock(), ui.get_safe());
            ui.set_diagnostic_text(text.into());
        });
        let weak = self.as_weak();
        self.on_copy_report(move || {
            let Some(ui) = weak.upgrade() else { return };
            let text = ui.get_diagnostic_text();
            if text.is_empty() {
                return;
            }
            ui.set_notice(if copy(&text) {
                Notice::ReportCopied
            } else {
                Notice::ReportCopyFailed
            });
        });
    }

    /// Android: excluded apps that are not installed. Settings always name them; an active
    /// device-wide VPN, also one started by the system, warns once, on every page (#942).
    #[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
    pub(super) fn show_missing_apps(&self, names: &str) {
        let news = self.get_missing_apps() != names;
        self.set_missing_apps(names.into());
        let active = news && self.get_phase() != Phase::Idle && self.get_device_active();
        match self.get_notice() {
            Notice::None if active && !names.is_empty() => self.set_notice(Notice::MissingApps),
            Notice::MissingApps if names.is_empty() => self.set_notice(Notice::None),
            _ => (),
        }
    }

    pub(super) fn show_profiles(&self, profiles: &Profiles, index: usize) {
        self.clear_latency();
        self.forget_shared_image();
        let names = profiles
            .subscription_names()
            .map(slint::SharedString::from)
            .collect::<Vec<_>>();
        let sizes = profiles
            .subscription_sizes()
            .map(|size| size as i32)
            .collect::<Vec<_>>();
        self.set_subscription_sizes(Rc::new(slint::VecModel::from(sizes)).into());
        self.set_subscription_names(Rc::new(slint::VecModel::from(names)).into());
        let rows = profiles
            .labels()
            .map(|(name, protocol)| ProfileRow {
                name: name.into(),
                protocol: protocol.into(),
            })
            .collect::<Vec<_>>();
        self.set_profiles_revision(self.get_profiles_revision().wrapping_add(1));
        self.set_profiles(Rc::new(slint::VecModel::from(rows)).into());
        self.set_selected(index as i32);
    }
}

fn filled(text: slint::SharedString) -> Option<String> {
    (!text.is_empty()).then(|| text.into())
}

fn slint_color(Rgb(r, g, b): Rgb) -> slint::Color {
    slint::Color::from_rgb_u8(r, g, b)
}

pub(super) fn profile_error(error: ProfileError) -> Notice {
    match error {
        ProfileError::Active => Notice::ActiveProfile,
        ProfileError::InvalidName => Notice::InvalidName,
        ProfileError::Limit => Notice::ProfileLimit,
        ProfileError::Duplicate => Notice::DuplicateProfiles,
        ProfileError::Changed => Notice::ProfilesChanged,
        #[cfg(target_os = "linux")]
        ProfileError::OfferKeyFile => Notice::OfferKeyFile,
        ProfileError::Vault(VaultError::MissingKey) => Notice::VaultKeyMissing,
        ProfileError::Vault(_) => Notice::VaultLocked,
        ProfileError::Recovery => Notice::ProfileRecoveryRequired,
        ProfileError::Store(_) => Notice::ProfileStorageFailed,
    }
}

/// One pixel per module with the light border that scanners need. The window scales it.
fn qr_image(code: &share::Qr) -> slint::Image {
    const QUIET: usize = 4;
    let side = code.width + 2 * QUIET;
    let mut pixels = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(side as u32, side as u32);
    for (i, pixel) in pixels.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = ((i % side).checked_sub(QUIET), (i / side).checked_sub(QUIET));
        let dark = match (x, y) {
            (Some(x), Some(y)) if x < code.width && y < code.width => {
                code.dark.expose()[y * code.width + x]
            }
            _ => false,
        };
        let level = if dark { 0 } else { 255 };
        *pixel = slint::Rgb8Pixel::new(level, level, level);
    }
    slint::Image::from_rgb8(pixels)
}
