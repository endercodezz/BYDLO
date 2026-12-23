//! Saved settings. Slint has no change event for all of them, so a timer compares.
use super::generated::{Desktop, Notice};
use bydlo_runtime::storage::{Settings, Store};
use slint::ComponentHandle;
use std::{cell::RefCell, rc::Rc, sync::Arc, thread::JoinHandle, time::Duration};

type Pending = Rc<RefCell<Option<JoinHandle<bool>>>>;

pub(crate) struct Saver {
    pending: Pending,
    store: Arc<Store>,
    timer: slint::Timer,
}

/// Show the saved settings and keep later changes.
pub(crate) fn bind(ui: &Desktop, store: Arc<Store>) -> Saver {
    let shown = match ui.read_settings(&store) {
        Some(settings) => {
            if ui.show_settings(&settings).is_err() {
                ui.set_notice(Notice::LanguageSwitchFailed);
            }
            Some(ui.prefs())
        }
        None => None,
    };
    let last = RefCell::new(shown);
    let pending = Pending::default();
    let worker = pending.clone();
    let timer = slint::Timer::default();
    let weak = ui.as_weak();
    let data = store.clone();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(500),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut task = worker.borrow_mut();
            if task.as_ref().is_some_and(|job| !job.is_finished()) {
                return;
            }
            if let Some(job) = task.take()
                && !matches!(job.join(), Ok(true))
            {
                ui.set_notice(Notice::PreferencesSaveFailed);
            }
            let current = ui.prefs();
            if ui.get_storage_state() != super::generated::StorageState::Ready
                || last.borrow().as_ref() == Some(&current)
            {
                return;
            }
            let store = data.clone();
            let snapshot = current.clone();
            match std::thread::Builder::new()
                .name("android-settings".into())
                .spawn(move || store.save_desktop(snapshot).is_ok())
            {
                Ok(job) => {
                    *last.borrow_mut() = Some(current);
                    *task = Some(job);
                }
                Err(_) => ui.set_notice(Notice::PreferencesSaveFailed),
            }
        },
    );
    Saver {
        pending,
        store,
        timer,
    }
}

impl Saver {
    /// Write the last changes before the window closes. An equal file is not written again.
    pub(crate) fn finish(self, ui: &Desktop) {
        self.timer.stop();
        if let Some(job) = self.pending.borrow_mut().take() {
            let _ = job.join();
        }
        if ui.get_storage_state() == super::generated::StorageState::Ready {
            let _ = self.store.save_desktop(ui.prefs());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use bydlo_runtime::storage::{Language, Theme};

    // Called from the crate's only Slint test.
    pub(crate) fn changes_are_saved_and_restored() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::at(dir.path().to_owned()));
        let ui = Desktop::new().unwrap();
        ui.set_android(true);
        let saver = bind(&ui, store.clone());
        assert!(ui.get_device_mode());
        ui.set_device_mode(false);
        ui.set_sing_enabled(false);
        ui.set_excluded_apps("org.example.reader".into());
        ui.set_theme(2);
        ui.set_except_ru(true);
        ui.invoke_select_language(super::super::generated::Language::En);
        let previous = store.clone();
        let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = completed.clone();
        saver.pending.replace(Some(std::thread::spawn(move || {
            let saved = previous.save_desktop(Settings::default()).is_ok();
            flag.store(true, std::sync::atomic::Ordering::Release);
            saved
        })));
        saver.finish(&ui);
        assert!(completed.load(std::sync::atomic::Ordering::Acquire));
        let saved = store.settings().unwrap();
        assert!(saved.bypass && !saved.device_mode);
        assert_eq!(
            (saved.theme, saved.language),
            (Theme::Dark, Some(Language::En))
        );
        let ui = Desktop::new().unwrap();
        ui.set_android(true);
        let _saver = bind(&ui, store);
        assert_eq!(ui.prefs(), saved);
        assert!(!ui.get_sing_enabled() && ui.get_xray_enabled() && ui.get_awg_enabled());
        assert_eq!(ui.get_excluded_apps(), "org.example.reader");
        // A valid backup is offered but never published before confirmation.
        let store = Arc::new(Store::at(dir.path().to_owned()));
        store.save_desktop(Settings::default()).unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, b"broken").unwrap();
        let ui = Desktop::new().unwrap();
        ui.set_android(true);
        let saver = bind(&ui, store.clone());
        ui.bind_restore(store.clone(), |_| {});
        assert_eq!(
            ui.get_storage_state(),
            crate::generated::StorageState::Backup
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"broken");
        store.restore_backup().unwrap();
        assert!(ui.show_restored_settings(&store.settings().unwrap()));
        assert_eq!(ui.prefs(), saved);
        ui.set_theme(1);
        saver.finish(&ui);
        assert_eq!(store.settings().unwrap().theme, Theme::Light);
        let future = br#"{"version":999,"state":{}}"#;
        std::fs::write(&path, future).unwrap();
        let ui = Desktop::new().unwrap();
        ui.set_android(true);
        let saver = bind(&ui, store.clone());
        assert_eq!(
            ui.get_storage_state(),
            crate::generated::StorageState::Newer
        );
        ui.bind_restore(store.clone(), |_| {});
        ui.invoke_restore_state();
        saver.finish(&ui);
        assert_eq!(std::fs::read(&path).unwrap(), future);
        // A damaged file is reported and stays as it is.
        let damaged = tempfile::tempdir().unwrap();
        let file = damaged.path().join("state.json");
        std::fs::write(&file, b"bad").unwrap();
        let ui = Desktop::new().unwrap();
        ui.set_android(true);
        bind(&ui, Arc::new(Store::at(damaged.path().to_owned()))).finish(&ui);
        assert_eq!(
            ui.get_storage_state(),
            crate::generated::StorageState::Damaged
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"bad");
    }
}
