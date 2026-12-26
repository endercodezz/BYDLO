//! Settings → Transfer on Android (ADR-0014): the shared sheet of `desktop.slint`, the system
//! file picker, save dialog and share sheet, and `.bydlo` files opened from other apps.
//! Key derivation runs on a worker thread; results return through the Slint event loop.
use super::{
    generated::{Desktop, Notice, Phase},
    import::Importer,
    shared::profile_error,
};
use bydlo_runtime::{
    IMPORT_BYTES,
    import::ImportReport,
    profiles::Profiles,
    storage::Store,
    transfer::{
        self, Contents, Error, FormatError, MAGIC, Secret,
        documents::{Event, Kind, Opened},
    },
};
use slint::{ComponentHandle, ModelRc};
use std::{cell::RefCell, rc::Rc, sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// The document provider. Android uses the activity; tests use a fake.
pub(crate) trait Documents: 'static {
    fn open(&self, kind: Kind) -> bool;
    fn paste(&self) -> bool;
    fn save(&self, bytes: &[u8]) -> bool;
    fn save_theme(&self, bytes: &[u8]) -> bool;
    fn share(&self, bytes: &[u8]) -> bool;
    fn take(&self) -> Option<Event>;
}

#[cfg(target_os = "android")]
pub(crate) struct Activity;

#[cfg(target_os = "android")]
impl Documents for Activity {
    fn open(&self, kind: Kind) -> bool {
        transfer::documents::open(kind).is_ok()
    }
    fn paste(&self) -> bool {
        transfer::documents::paste().is_ok()
    }
    fn save(&self, bytes: &[u8]) -> bool {
        transfer::documents::save(bytes).is_ok()
    }
    fn save_theme(&self, bytes: &[u8]) -> bool {
        transfer::documents::save_theme(bytes).is_ok()
    }
    fn share(&self, bytes: &[u8]) -> bool {
        transfer::documents::share(bytes).is_ok()
    }
    fn take(&self) -> Option<Event> {
        transfer::documents::take()
    }
}

#[derive(Default)]
pub(crate) struct Pending {
    /// Bytes of the file being imported; encrypted, but cleared anyway.
    file: Option<Zeroizing<Vec<u8>>>,
    pub(crate) contents: Option<Contents>,
    /// What the shared content had besides `contents`.
    pub(crate) report: ImportReport,
    /// An export waits for the save dialog; the share sheet needs no answer.
    exporting: Option<Notice>,
}

/// The selected profile of a running connection: an import must not change it.
pub(crate) fn active(ui: &Desktop) -> Option<usize> {
    (ui.get_phase() != Phase::Idle)
        .then(|| usize::try_from(ui.get_selected()).ok())
        .flatten()
}

/// Show what an import contains and wait for the user's answer.
pub(crate) fn preview(
    ui: &Desktop,
    pending: &RefCell<Pending>,
    mut contents: Contents,
    report: ImportReport,
) {
    let skipped = contents.remove_desktop_profiles();
    ui.set_transfer_desktop_skipped(skipped as i32);
    if skipped > 0
        && contents.count() == 0
        && transfer::usable(&contents.exclusions, true).is_empty()
    {
        pending.borrow_mut().contents = None;
        ui.set_transfer_preview(Default::default());
        ui.set_transfer_step(0);
        ui.set_notice(Notice::CustomDesktop);
        return;
    }
    ui.show_transfer(&contents);
    ui.set_transfer_invalid(report.invalid as i32);
    ui.set_transfer_options(report.ignored_options as i32);
    let mut pending = pending.borrow_mut();
    pending.contents = Some(contents);
    pending.report = report;
    drop(pending);
    ui.set_transfer_step(3);
}

/// Repeat after the import what the sheet has said.
pub(crate) fn finish_report(ui: &Desktop, mut report: ImportReport, duplicates: usize) {
    if report != ImportReport::default() {
        report.duplicates = duplicates;
        ui.show_import_report(&report);
        ui.set_notice(Notice::ImportReport);
    }
}

/// Run `work` on a worker thread and hand its result to `done` on the UI thread.
pub(crate) fn background<T: Send + 'static>(
    ui: &Desktop,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(&Desktop, T) + 'static,
) {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("bydlo-transfer".into())
        .spawn(move || {
            let _ = sender.send(work());
        });
    let weak = ui.as_weak();
    let waiting = spawned.is_ok()
        && slint::spawn_local(async move {
            let result = receiver.await;
            let Some(ui) = weak.upgrade() else { return };
            match result {
                Ok(result) => done(&ui, result),
                Err(_) => failed(&ui),
            }
        })
        .is_ok();
    if !waiting {
        failed(ui);
    }
}

fn failed(ui: &Desktop) {
    ui.set_loading(false);
    ui.set_transfer_busy(false);
    ui.set_transfer_step(0);
    ui.set_notice(Notice::ProfileStorageFailed);
}

fn export_notice(error: Error) -> Notice {
    match error {
        Error::Profiles(e) => profile_error(e),
        Error::File => Notice::TransferWriteFailed,
        Error::Packages => Notice::InvalidApps,
        Error::Format(_) | Error::Random => Notice::ProfileStorageFailed,
    }
}

/// Wire the transfer sheet to `store`. Returns the timer that polls the document provider;
/// keep it alive as long as the window.
pub(crate) fn bind(
    ui: &Desktop,
    store: Arc<Store>,
    profiles: Rc<RefCell<Profiles>>,
    documents: Rc<dyn Documents>,
) -> slint::Timer {
    ui.set_transfer_available(true);
    ui.set_share_available(true);
    let pending = Rc::new(RefCell::new(Pending::default()));
    let importer = Importer::bind(
        ui,
        store.clone(),
        profiles.clone(),
        documents.clone(),
        pending.clone(),
    );

    let docs = documents.clone();
    let state = pending.clone();
    let weak = ui.as_weak();
    ui.on_theme_file(move |export| {
        let Some(ui) = weak.upgrade() else { return };
        if export {
            if bydlo_runtime::theme::encode(&ui.prefs()).is_ok_and(|bytes| docs.save_theme(&bytes))
            {
                state.borrow_mut().exporting = Some(Notice::ThemeExported);
                ui.set_transfer_busy(true);
            } else {
                ui.set_notice(Notice::TransferWriteFailed);
            }
        } else if !docs.open(Kind::Theme) {
            ui.set_notice(Notice::ReadFailed);
        }
    });

    for share in [false, true] {
        let data = store.clone();
        let docs = documents.clone();
        let state = pending.clone();
        let handler = move |ui: &Desktop, password: slint::SharedString, appearance: bool| {
            let password = Secret::new(password.to_string());
            let store = data.clone();
            let docs = docs.clone();
            let state = state.clone();
            ui.set_transfer_busy(true);
            background(
                ui,
                move || transfer::seal(&store, &password, appearance),
                move |ui, result| match result {
                    Ok((bytes, _)) => {
                        let bytes = Zeroizing::new(bytes);
                        if share {
                            ui.set_transfer_busy(false);
                            ui.set_transfer_step(0);
                            if !docs.share(&bytes) {
                                ui.set_notice(Notice::TransferWriteFailed);
                            }
                        } else if docs.save(&bytes) {
                            // Busy until the save dialog reports back through `take`.
                            state.borrow_mut().exporting = Some(Notice::TransferExported);
                        } else {
                            ui.set_transfer_busy(false);
                            ui.set_transfer_step(0);
                            ui.set_notice(Notice::TransferWriteFailed);
                        }
                    }
                    Err(error) => {
                        ui.set_transfer_busy(false);
                        ui.set_transfer_step(0);
                        ui.set_notice(export_notice(error));
                    }
                },
            );
        };
        let weak = ui.as_weak();
        let handler = move |password, appearance| {
            if let Some(ui) = weak.upgrade() {
                handler(&ui, password, appearance);
            }
        };
        if share {
            ui.on_share_transfer(handler);
        } else {
            ui.on_export_transfer(handler);
        }
    }

    let weak = ui.as_weak();
    let docs = documents.clone();
    ui.on_import_transfer(move || {
        if let Some(ui) = weak.upgrade()
            && !docs.open(Kind::Transfer)
        {
            ui.set_notice(Notice::ReadFailed);
        }
    });

    let weak = ui.as_weak();
    let state = pending.clone();
    ui.on_open_transfer(move |password| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(file) = state.borrow_mut().file.take() else {
            ui.set_transfer_step(0);
            return;
        };
        let password = Secret::new(password.to_string());
        ui.set_transfer_busy(true);
        ui.set_transfer_wrong(false);
        let state = state.clone();
        background(
            &ui,
            move || {
                let result = transfer::open_bytes(&file, &password);
                (file, result)
            },
            move |ui, (file, result)| {
                ui.set_transfer_busy(false);
                match result {
                    Ok(contents) => {
                        preview(ui, &state, contents, ImportReport::default());
                    }
                    Err(Error::Format(FormatError::Password)) => {
                        // Keep the file for another attempt.
                        state.borrow_mut().file = Some(file);
                        ui.set_transfer_wrong(true);
                    }
                    Err(error) => {
                        ui.set_transfer_step(0);
                        ui.set_notice(match error {
                            Error::Format(FormatError::Future) => Notice::TransferNewer,
                            _ => Notice::TransferInvalid,
                        });
                    }
                }
            },
        );
    });

    let weak = ui.as_weak();
    let state = pending.clone();
    let data = store.clone();
    let saved = profiles.clone();
    ui.on_apply_transfer(move |with_appearance| {
        let Some(ui) = weak.upgrade() else { return };
        // The exclusions on screen must be those of the running connection.
        if ui.get_phase() != Phase::Idle && ui.get_transfer_has_exclusions() {
            return;
        }
        let Some(mut contents) = state.borrow_mut().contents.take() else {
            ui.set_transfer_step(0);
            return;
        };
        let report = std::mem::take(&mut state.borrow_mut().report);
        ui.set_transfer_preview(ModelRc::default());
        let appearance = contents.appearance.take().filter(|_| with_appearance);
        let count = contents.count();
        let exclusions = std::mem::take(&mut contents.exclusions);
        let active = active(&ui);
        let current = saved.borrow().clone();
        let store = data.clone();
        let saved = saved.clone();
        ui.set_transfer_busy(true);
        background(
            &ui,
            move || transfer::apply(&store, &current, contents, active),
            move |ui, result| {
                ui.set_transfer_busy(false);
                ui.set_transfer_step(0);
                match result {
                    Ok(applied) => {
                        let look = appearance.as_ref();
                        ui.finish_transfer(&applied, count, &exclusions, look, active);
                        finish_report(ui, report, count.saturating_sub(applied.added));
                        *saved.borrow_mut() = applied.profiles;
                        if active.is_none() && applied.added > 0 {
                            ui.invoke_profile_selected(ui.get_selected());
                        }
                    }
                    Err(Error::Profiles(e)) => ui.set_notice(profile_error(e)),
                    Err(_) => ui.set_notice(Notice::ProfileStorageFailed),
                }
            },
        );
    });

    let weak = ui.as_weak();
    let state = pending.clone();
    ui.on_cancel_transfer(move || {
        *state.borrow_mut() = Pending::default();
        if let Some(ui) = weak.upgrade() {
            ui.set_transfer_wrong(false);
            ui.set_transfer_preview(ModelRc::default());
        }
    });

    let weak = ui.as_weak();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(500),
        move || {
            if !super::window_visible() {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            // Poll one document at a time. A save acknowledgement must still
            // reach the sheet while the export is marked busy.
            if pending.borrow().exporting.is_none()
                && (ui.get_loading()
                    || ui.get_transfer_busy()
                    || ui.get_transfer_step() != 0
                    || ui.get_login_open())
            {
                return;
            }
            if let Some(event) = documents.take() {
                handle(&ui, &pending, &importer, event);
            }
        },
    );
    timer
}

fn handle(ui: &Desktop, pending: &RefCell<Pending>, importer: &Importer, event: Event) {
    match event {
        Event::Opened(opened) => {
            if pending.borrow().exporting.is_some() || ui.get_transfer_busy() || ui.get_loading() {
                return;
            }
            if opened.kind == Kind::Theme {
                ui.import_theme_file(&opened.bytes);
                return;
            }
            if opened.kind != Kind::Transfer
                && (opened.kind == Kind::Image || !opened.bytes.starts_with(MAGIC))
            {
                importer.opened(ui, opened);
                return;
            }
            let Opened { bytes, .. } = opened;
            if bytes.len() > IMPORT_BYTES {
                ui.set_notice(Notice::TransferInvalid);
                return;
            }
            *pending.borrow_mut() = Pending {
                file: Some(Zeroizing::new(bytes)),
                ..Pending::default()
            };
            ui.set_transfer_wrong(false);
            ui.set_transfer_preview(ModelRc::default());
            ui.set_transfer_step(2);
        }
        Event::ReadFailed => {
            ui.set_notice(Notice::ReadFailed);
        }
        Event::Saved | Event::SaveFailed | Event::Cancelled => {
            let Some(success) = pending.borrow_mut().exporting.take() else {
                return;
            };
            ui.set_transfer_busy(false);
            ui.set_transfer_step(0);
            match event {
                Event::Saved => ui.set_notice(success),
                Event::SaveFailed => ui.set_notice(Notice::TransferWriteFailed),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) events: RefCell<Vec<Event>>,
        pub(crate) saved: RefCell<Vec<Vec<u8>>>,
        /// `None` is the clipboard.
        pub(crate) opened: RefCell<Vec<Option<Kind>>>,
    }

    impl Documents for Rc<Fake> {
        fn open(&self, kind: Kind) -> bool {
            self.opened.borrow_mut().push(Some(kind));
            true
        }
        fn paste(&self) -> bool {
            self.opened.borrow_mut().push(None);
            true
        }
        fn save(&self, bytes: &[u8]) -> bool {
            self.saved.borrow_mut().push(bytes.to_vec());
            true
        }
        fn save_theme(&self, bytes: &[u8]) -> bool {
            self.save(bytes)
        }
        fn share(&self, bytes: &[u8]) -> bool {
            self.save(bytes)
        }
        fn take(&self) -> Option<Event> {
            let mut events = self.events.borrow_mut();
            (!events.is_empty()).then(|| events.remove(0))
        }
    }

    pub(crate) fn opened(kind: Kind, shared: bool, name: Option<&str>, bytes: &[u8]) -> Event {
        Event::Opened(Opened {
            kind,
            shared,
            name: name.map(Into::into),
            bytes: bytes.to_vec(),
        })
    }

    // Slint allows one UI thread per process: the crate's only Slint test calls these.
    pub(crate) fn opened_files_start_the_password_step_and_save_results_end_the_export() {
        let ui = Desktop::new().unwrap();
        let pending = Rc::new(RefCell::new(Pending::default()));
        let dir = tempfile::tempdir().unwrap();
        let importer = Importer::bind(
            &ui,
            Arc::new(Store::at(dir.path().to_owned())),
            Rc::default(),
            Rc::new(Rc::new(Fake::default())),
            pending.clone(),
        );
        let handle = |ui: &Desktop, pending: &RefCell<Pending>, event| {
            handle(ui, pending, &importer, event);
        };
        let theme = br##"{"version":1,"theme":"dark","accent":"#abcdef","tinted":true}"##;
        handle(&ui, &pending, opened(Kind::Theme, false, None, theme));
        assert_eq!(ui.get_notice(), Notice::ThemeImported);
        assert!(ui.get_tinted());
        handle(&ui, &pending, opened(Kind::Theme, false, None, b"{}"));
        assert_eq!(ui.get_notice(), Notice::ThemeInvalid);
        assert!(ui.get_tinted());
        let large = vec![0; IMPORT_BYTES + 1];
        handle(&ui, &pending, opened(Kind::Transfer, false, None, &large));
        assert_eq!(ui.get_notice(), Notice::TransferInvalid);
        assert_eq!(ui.get_transfer_step(), 0);
        handle(&ui, &pending, opened(Kind::Transfer, false, None, MAGIC));
        assert_eq!(ui.get_transfer_step(), 2);
        assert!(pending.borrow().file.is_some());
        handle(&ui, &pending, Event::ReadFailed);
        assert_eq!(ui.get_notice(), Notice::ReadFailed);
        // A save result without a pending export changes nothing.
        ui.set_notice(Notice::None);
        handle(&ui, &pending, Event::Saved);
        assert_eq!(ui.get_notice(), Notice::None);
        ui.set_transfer_step(1);
        ui.set_transfer_busy(true);
        pending.borrow_mut().exporting = Some(Notice::TransferExported);
        handle(&ui, &pending, Event::Saved);
        assert_eq!(ui.get_notice(), Notice::TransferExported);
        assert!(!ui.get_transfer_busy());
        assert_eq!(ui.get_transfer_step(), 0);
        pending.borrow_mut().exporting = Some(Notice::TransferExported);
        ui.set_transfer_busy(true);
        handle(&ui, &pending, Event::Cancelled);
        assert!(!ui.get_transfer_busy());
        pending.borrow_mut().exporting = Some(Notice::TransferExported);
        ui.set_transfer_busy(true);
        handle(&ui, &pending, Event::SaveFailed);
        assert!(!ui.get_transfer_busy());
        assert_eq!(ui.get_notice(), Notice::TransferWriteFailed);
    }

    pub(crate) fn bound_sheet_opens_the_picker_and_polls_events() {
        let ui = Desktop::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::at(dir.path().to_owned()));
        let fake = Rc::new(Fake::default());
        let _timer = bind(
            &ui,
            store,
            Rc::new(RefCell::new(Profiles::default())),
            Rc::new(fake.clone()),
        );
        assert!(ui.get_transfer_available() && ui.get_share_available());
        ui.invoke_import_transfer();
        assert_eq!(*fake.opened.borrow(), [Some(Kind::Transfer)]);
        fake.events
            .borrow_mut()
            .push(opened(Kind::Config, true, None, MAGIC));
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(550));
        slint::platform::update_timers_and_animations();
        assert_eq!(ui.get_transfer_step(), 2);
        fake.events.borrow_mut().push(Event::ReadFailed);
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(550));
        slint::platform::update_timers_and_animations();
        assert_eq!(fake.events.borrow().len(), 1);
        ui.invoke_cancel_transfer();
        ui.set_transfer_step(0);
    }
}
