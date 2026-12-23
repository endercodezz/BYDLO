//! Settings → Transfer: `.bydlo` export and import (ADR-0014). The sheet in `desktop.slint`
//! collects the password; this module opens the native file dialogs and runs the slow
//! key derivation off the UI thread.
use super::{
    Desktop, Language, Notice, Phase, generated::MigrationStep, shared::profile_error, vpn::Vpn,
};
use bydlo_runtime::{
    migration,
    profiles::Profiles,
    storage::Store,
    transfer::{self, Contents, Error, FormatError, Secret},
};
use slint::ComponentHandle;
use std::{cell::RefCell, path::PathBuf, rc::Rc, sync::Arc, time::Duration};

#[derive(Default)]
struct Pending {
    path: Option<PathBuf>,
    contents: Option<Contents>,
}

fn select_transfer(ui: &Desktop, pending: &RefCell<Pending>, path: PathBuf) {
    *pending.borrow_mut() = Pending {
        path: Some(path),
        contents: None,
    };
    ui.set_transfer_wrong(false);
    ui.set_transfer_step(2);
}

pub(super) fn bind(ui: &Desktop, state: Rc<RefCell<Vpn>>, store: Arc<Store>) {
    bind_migration(ui, state.clone(), store.clone());
    let pending = Rc::new(RefCell::new(Pending::default()));
    let dropped = pending.clone();
    super::import::bind_drops(ui, state.clone(), store.clone(), move |ui, path| {
        select_transfer(ui, &dropped, path);
    });

    let weak = ui.as_weak();
    let data = store.clone();
    ui.on_export_transfer(move |password, appearance| {
        let password = Secret::new(password.to_string());
        let weak = weak.clone();
        let store = data.clone();
        // Let Slint repaint before the native modal dialog opens.
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(path) = rfd::FileDialog::new()
                .add_filter("BYDLO", &["bydlo"])
                .set_file_name("profiles.bydlo")
                .save_file()
            else {
                return;
            };
            ui.set_transfer_busy(true);
            let work = tokio::task::spawn_blocking(move || {
                transfer::export(&store, &path, &password, appearance)
            });
            let weak = ui.as_weak();
            spawn(&ui, async move {
                let result = work.await;
                let Some(ui) = weak.upgrade() else { return };
                ui.set_transfer_busy(false);
                ui.set_transfer_step(0);
                ui.set_notice(match result {
                    Ok(Ok(_)) => Notice::TransferExported,
                    Ok(Err(Error::File)) => Notice::TransferWriteFailed,
                    Ok(Err(Error::Profiles(e))) => profile_error(e),
                    Ok(Err(Error::Format(_) | Error::Random)) | Err(_) => {
                        Notice::ProfileStorageFailed
                    }
                });
            });
        });
    });

    let weak = ui.as_weak();
    let selected = pending.clone();
    ui.on_import_transfer(move || {
        let weak = weak.clone();
        let selected = selected.clone();
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(path) = rfd::FileDialog::new()
                .add_filter("BYDLO", &["bydlo"])
                .pick_file()
            else {
                return;
            };
            select_transfer(&ui, &selected, path);
        });
    });

    let weak = ui.as_weak();
    let opened = pending.clone();
    ui.on_open_transfer(move |password| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(path) = opened.borrow().path.clone() else {
            ui.set_transfer_step(0);
            return;
        };
        let password = Secret::new(password.to_string());
        ui.set_transfer_busy(true);
        ui.set_transfer_wrong(false);
        let work = tokio::task::spawn_blocking(move || transfer::open(&path, &password));
        let weak = ui.as_weak();
        let opened = opened.clone();
        spawn(&ui, async move {
            let result = work.await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_transfer_busy(false);
            match result {
                Ok(Ok(contents)) => {
                    let preview = contents.preview();
                    let rows = preview
                        .profiles
                        .into_iter()
                        .map(|(name, protocol)| format!("{name} · {protocol}").into())
                        .collect::<Vec<slint::SharedString>>();
                    ui.set_transfer_preview(Rc::new(slint::VecModel::from(rows)).into());
                    ui.set_transfer_has_appearance(preview.appearance);
                    opened.borrow_mut().contents = Some(contents);
                    ui.set_transfer_step(3);
                }
                Ok(Err(Error::Format(FormatError::Password))) => ui.set_transfer_wrong(true),
                other => {
                    *opened.borrow_mut() = Pending::default();
                    ui.set_transfer_step(0);
                    ui.set_notice(match other {
                        Ok(Err(Error::File)) => Notice::ReadFailed,
                        Ok(Err(Error::Format(FormatError::Future))) => Notice::TransferNewer,
                        _ => Notice::TransferInvalid,
                    });
                }
            }
        });
    });

    let weak = ui.as_weak();
    let chosen = pending.clone();
    ui.on_apply_transfer(move |appearance| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(contents) = std::mem::take(&mut *chosen.borrow_mut()).contents else {
            ui.set_transfer_step(0);
            return;
        };
        if appearance && let Some(look) = &contents.appearance {
            let mut prefs = ui.prefs();
            transfer::apply_appearance(&mut prefs, look);
            // The preference timer saves the new appearance.
            if ui.configure(&prefs).is_err() {
                ui.set_notice(Notice::LanguageSwitchFailed);
            }
        }
        ui.set_transfer_preview(Default::default());
        let count = contents.profiles.len();
        let active = (ui.get_phase() != Phase::Idle).then(|| ui.get_selected() as usize);
        let current = state.borrow().profiles.clone();
        let store = store.clone();
        ui.set_transfer_busy(true);
        ui.set_loading(true);
        let work = tokio::task::spawn_blocking(move || {
            transfer::apply(&store, &current, contents, active)
        });
        let weak = ui.as_weak();
        let state = state.clone();
        spawn(&ui, async move {
            let result = work.await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_transfer_busy(false);
            ui.set_loading(false);
            ui.set_transfer_step(0);
            match result {
                Ok(Ok(applied)) => {
                    ui.show_profiles(&applied.profiles, active.unwrap_or(applied.first));
                    state.borrow_mut().profiles = applied.profiles;
                    if active.is_none() && applied.added > 0 {
                        ui.invoke_profile_selected(ui.get_selected());
                    }
                    ui.set_notice(if applied.added == 0 && count > 0 {
                        Notice::DuplicateProfiles
                    } else if applied.added < count {
                        Notice::EntriesSkipped
                    } else if active.is_some() {
                        Notice::ProfilesAdded
                    } else {
                        Notice::None
                    });
                }
                Ok(Err(Error::Profiles(e))) => ui.set_notice(profile_error(e)),
                _ => ui.set_notice(Notice::ProfileStorageFailed),
            }
        });
    });

    let weak = ui.as_weak();
    ui.on_cancel_transfer(move || {
        *pending.borrow_mut() = Pending::default();
        if let Some(ui) = weak.upgrade() {
            ui.set_transfer_wrong(false);
            ui.set_transfer_preview(Default::default());
        }
    });
}

fn bind_migration(ui: &Desktop, state: Rc<RefCell<Vpn>>, store: Arc<Store>) {
    if ui.get_mock() || ui.get_safe() {
        return;
    }
    ui.set_migration_pending(migration::pending_local(&store));
    let weak = ui.as_weak();
    ui.on_migrate_profiles(move || {
        let Some(ui) = weak.upgrade() else { return };
        if !ui.get_transfer_available()
            || !ui.get_migration_pending()
            || ui.get_loading()
            || ui.get_transfer_busy()
            || ui.get_phase() != Phase::Idle
            || !matches!(
                ui.get_migration_step(),
                MigrationStep::Confirm | MigrationStep::Retry | MigrationStep::Failed
            )
        {
            return;
        }
        ui.set_loading(true);
        ui.set_transfer_busy(true);
        let store = store.clone();
        let work = tokio::task::spawn_blocking(move || {
            migration::migrate_local(&store).map(|report| (report, Profiles::load(&store)))
        });
        let weak = ui.as_weak();
        let state = state.clone();
        spawn(&ui, async move {
            let result = work.await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_loading(false);
            ui.set_transfer_busy(false);
            let Ok(Ok((report, profiles))) = result else {
                ui.set_migration_step(MigrationStep::Failed);
                return;
            };
            show_migration_report(&ui, &report);
            match profiles {
                Ok(profiles) => {
                    ui.show_profiles(&profiles, ui.get_selected().max(0) as usize);
                    state.borrow_mut().profiles = profiles;
                    ui.set_notice(Notice::None);
                }
                Err(error) => ui.set_notice(profile_error(error)),
            }
            if let Some(code) = report.language.as_deref() {
                let language = if code == "en" {
                    Language::En
                } else {
                    Language::Ru
                };
                if ui.apply_language(language).is_err() {
                    ui.set_notice(Notice::LanguageSwitchFailed);
                }
            }
        });
    });
}

pub(super) fn show_migration_report(ui: &Desktop, report: &migration::Report) {
    ui.set_migrated_count(report.migrated as i32);
    ui.set_existing_count(report.already_present as i32);
    ui.set_skipped_count((report.skipped.len() + report.damaged_profiles) as i32);
    let retry = report.retry_possible();
    ui.set_migration_pending(retry);
    ui.set_migration_step(if retry {
        MigrationStep::Retry
    } else {
        MigrationStep::Complete
    });
}

fn spawn(ui: &Desktop, work: impl std::future::Future<Output = ()> + 'static) {
    if slint::spawn_local(work).is_err() {
        ui.set_transfer_busy(false);
        ui.set_loading(false);
        ui.set_transfer_step(0);
        ui.set_notice(Notice::ProfileStorageFailed);
    }
}
