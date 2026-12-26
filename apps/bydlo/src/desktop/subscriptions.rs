//! Subscriptions by URL and their opt-in schedule. `apps/bydlo-android` includes this file.
//! Downloads run on a worker thread; results return through the Slint event loop.
use super::{
    generated::{Desktop, Notice, Phase, StorageState},
    shared::profile_error,
};
use bydlo_runtime::{
    network::{Client, Https},
    profiles::{
        Profiles,
        subscriptions::{Change, Error, Round, Schedule},
    },
    storage::Store,
};
use slint::ComponentHandle;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

/// Android can replace the activity during a download. The worker owns the
/// reservation, so neither the deadline nor the in-flight flag belongs to the UI.
#[derive(Default)]
struct Scheduler {
    schedule: Schedule,
    busy: bool,
    revision: u64,
}

type SharedSchedule = Arc<Mutex<Scheduler>>;

fn scheduler() -> SharedSchedule {
    #[cfg(target_os = "android")]
    {
        static SCHEDULE: std::sync::OnceLock<SharedSchedule> = std::sync::OnceLock::new();
        SCHEDULE.get_or_init(SharedSchedule::default).clone()
    }
    #[cfg(not(target_os = "android"))]
    SharedSchedule::default()
}

struct Reservation(SharedSchedule);

impl Reservation {
    fn claim(shared: &SharedSchedule, now: Instant) -> Option<Self> {
        let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
        if state.busy || !state.schedule.due_enabled(true, now) {
            return None;
        }
        state.busy = true;
        Some(Self(shared.clone()))
    }

    fn finish(self, success: bool, changed: bool, now: Instant) -> u64 {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.schedule.finished(success, now);
        if changed {
            state.revision = state.revision.wrapping_add(1);
        }
        state.revision
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).busy = false;
    }
}

impl Desktop {
    /// Never shows the address: it may contain a token.
    pub(super) fn subscription_error(&self, error: Error) -> Notice {
        match error {
            Error::Invalid => Notice::SubscriptionFailed,
            Error::Offline => Notice::SubscriptionOffline,
            Error::Status(code) => {
                self.set_subscription_status(code.into());
                Notice::SubscriptionStatus
            }
            Error::NoServers => Notice::SubscriptionEmpty,
            Error::Storage(error) => profile_error(error),
        }
    }
}

#[derive(Clone)]
pub(super) struct Subscriptions {
    pub(super) store: Arc<Store>,
    /// `None` in Mock Mode and with the safety lock.
    pub(super) client: Option<Client<Https>>,
    pub(super) current: Rc<dyn Fn() -> Profiles>,
    pub(super) replace: Rc<dyn Fn(Profiles)>,
}

impl Subscriptions {
    pub(super) fn bind(&self, ui: &Desktop) {
        let weak = ui.as_weak();
        let this = self.clone();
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
            let chosen = index < 0;
            let change = match usize::try_from(index) {
                Err(_) => Change::add(&name, &url),
                Ok(index) if remove => Change::Remove(index),
                Ok(index) => Change::Refresh(index),
            };
            this.change(&ui, change, chosen);
        });
    }

    fn change(&self, ui: &Desktop, change: Change, chosen: bool) {
        let profiles = (self.current)();
        let (store, mut client) = (self.store.clone(), self.client.clone());
        let replace = self.replace.clone();
        ui.set_loading(true);
        let started = background(
            ui,
            move || profiles.change_subscription(&store, client.as_mut(), change),
            move |ui, result| {
                ui.set_loading(false);
                let notice = match result {
                    Some(Ok(changed)) => {
                        ui.show_import_report(&changed.report);
                        ui.show_profiles(&changed.profiles, changed.index);
                        replace(changed.profiles);
                        if chosen {
                            // An error keeps the dialog open with the typed name and address.
                            ui.set_subscriptions_open(false);
                            ui.invoke_profile_selected(ui.get_selected());
                        }
                        if changed.report.incomplete() {
                            Notice::ImportReport
                        } else {
                            Notice::SubscriptionSaved
                        }
                    }
                    Some(Err(error)) => ui.subscription_error(error),
                    None => Notice::ProfileStorageFailed,
                };
                // A session may have failed during the download.
                if !ui.get_connection_error() && ui.get_notice() != Notice::PreferencesSaveFailed {
                    ui.set_notice(notice);
                }
            },
        );
        if !started {
            ui.set_loading(false);
            ui.set_notice(Notice::ProfileStorageFailed);
        }
    }

    /// Refresh subscriptions on the opt-in schedule (#777). Returns the step for the UI timer.
    /// The window stays usable: a change made meanwhile wins, and the next round tries again.
    pub(super) fn scheduled(self) -> impl FnMut(&Desktop) {
        let schedule = scheduler();
        let seen = Rc::new(Cell::new(
            schedule
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .revision,
        ));
        let running = Rc::new(Cell::new(false));
        let finished: Rc<RefCell<Option<Finished>>> = Rc::default();
        move |ui| {
            if ui.get_loading() || ui.get_transfer_busy() {
                // Another change is being written. Take its result from the disk afterwards.
                if let Some(finished) = finished.borrow_mut().as_mut() {
                    finished.stale = true;
                }
                return;
            }
            let done = finished.borrow_mut().take();
            if let Some(done) = done {
                self.show(ui, done, &finished, &running);
                return;
            }
            if running.get()
                || self.client.is_none()
                || ui.get_mock()
                || ui.get_safe()
                || !ui.get_can_drop_file()
                || !matches!(ui.get_phase(), Phase::Idle | Phase::Connected)
                || ui.get_storage_state() != StorageState::Ready
            {
                return;
            }
            let now = Instant::now();
            {
                let mut state = schedule.lock().unwrap_or_else(PoisonError::into_inner);
                if seen.replace(state.revision) != state.revision {
                    // A download from an earlier window has committed. Read the current disk state.
                    running.set(true);
                    finished.replace(Some(Finished {
                        profiles: Profiles::default(),
                        shown: 0,
                        revision: ui.get_profiles_revision(),
                        selection: None,
                        stale: true,
                    }));
                    return;
                }
                if state.busy || !state.schedule.due_enabled(ui.get_auto_update(), now) {
                    return;
                }
            }
            let profiles = (self.current)();
            let Some(mut client) = self.client.clone() else {
                return;
            };
            if profiles.subscription_names().next().is_none() {
                return;
            }
            let active = active(ui);
            let original = ui.get_choice_revision();
            let revision = ui.get_profiles_revision();
            let store = self.store.clone();
            let Some(reservation) = Reservation::claim(&schedule, now) else {
                return;
            };
            let (seen, waiting, finished) = (seen.clone(), running.clone(), finished.clone());
            running.set(true);
            let started = background(
                ui,
                move || {
                    let round = profiles.refresh_scheduled(&store, &mut client, active);
                    let generation =
                        reservation.finish(round.success, round.updated.is_some(), Instant::now());
                    (round, generation)
                },
                move |ui, result: Option<(Round, u64)>| {
                    let round = result.map(|(round, generation)| {
                        seen.set(generation);
                        round
                    });
                    match round
                        .and_then(|round| round.updated.map(|update| (update, round.positions)))
                    {
                        // The next step of the timer shows it.
                        Some(((profiles, shown), positions)) => {
                            finished.replace(Some(Finished {
                                profiles,
                                shown,
                                revision,
                                selection: Some((original, positions)),
                                stale: ui.get_loading() || ui.get_transfer_busy(),
                            }));
                        }
                        None => waiting.set(false),
                    }
                },
            );
            if !started {
                running.set(false);
            }
        }
    }

    fn show(
        &self,
        ui: &Desktop,
        done: Finished,
        finished: &Rc<RefCell<Option<Finished>>>,
        running: &Rc<Cell<bool>>,
    ) {
        // A complete import or edit may have started and finished between ticks.
        let revision = ui.get_profiles_revision();
        if done.stale || done.revision != revision {
            let (store, slot, waiting) = (self.store.clone(), finished.clone(), running.clone());
            let displayed = (self.current)();
            let started = background(
                ui,
                move || {
                    let profiles = Profiles::load(&store).ok()?;
                    done.reloaded(revision, &displayed, profiles, |list| list.selected(&store))
                },
                move |ui, loaded| match loaded.flatten() {
                    Some(mut result) => {
                        result.stale = ui.get_loading() || ui.get_transfer_busy();
                        slot.replace(Some(result));
                    }
                    None => waiting.set(false),
                },
            );
            if !started {
                running.set(false);
            }
            return;
        }
        running.set(false);
        let choice = done.selection.and_then(|(original, positions)| {
            changed_choice(
                original,
                ui.get_choice_revision(),
                ui.get_selected(),
                &positions,
            )
        });
        ui.show_profiles(&done.profiles, done.shown);
        if let Some(index) = choice.filter(|_| !ui.get_system_vpn()) {
            ui.set_selected(index);
            (self.replace)(done.profiles);
            // Persist against the new list. A write using the old one can be rejected.
            ui.invoke_profile_selected(index);
            return;
        }
        // Connected meanwhile to a server that this round removed.
        if ui.get_phase() != Phase::Idle && done.profiles.selected(&self.store).is_none() {
            ui.set_selected(-1);
        }
        (self.replace)(done.profiles);
    }
}

/// A finished round that waits until the window can show it.
struct Finished {
    profiles: Profiles,
    shown: usize,
    revision: i32,
    selection: Option<(i32, Vec<Option<usize>>)>,
    stale: bool,
}

impl Finished {
    fn reloaded(
        self,
        revision: i32,
        displayed: &Profiles,
        profiles: Profiles,
        selected: impl FnOnce(&Profiles) -> Option<usize>,
    ) -> Option<Self> {
        // An intervening import may already have published the latest list.
        // Never replay a choice read from disk over that window.
        if &profiles == displayed {
            return None;
        }
        if self.revision == revision && profiles == self.profiles {
            return Some(self);
        }
        let shown = selected(&profiles).unwrap_or(0);
        Some(Self {
            profiles,
            shown,
            revision,
            selection: None,
            stale: false,
        })
    }
}

fn changed_choice(
    original: i32,
    revision: i32,
    current: i32,
    positions: &[Option<usize>],
) -> Option<i32> {
    let index = usize::try_from(current).ok()?;
    match positions.get(index)? {
        None => Some(-1),
        Some(next) if original != revision => Some(*next as i32),
        Some(_) => None,
    }
}

fn active(ui: &Desktop) -> Option<usize> {
    let shown = (ui.get_phase() != Phase::Idle)
        .then(|| usize::try_from(ui.get_selected()).ok())
        .flatten();
    #[cfg(target_os = "android")]
    let shown = bydlo_runtime::vpn::active().or(shown);
    shown
}

/// Run `work` off the UI thread. `done` gets `None` if there was no thread for it. False means
/// that `done` will never run.
fn background<T: Send + 'static>(
    ui: &Desktop,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(&Desktop, Option<T>) + 'static,
) -> bool {
    let (send, receive) = tokio::sync::oneshot::channel();
    // Without a thread the sender is dropped, and the receiver reports it.
    let _ = std::thread::Builder::new()
        .name("subscriptions".into())
        .spawn(move || {
            let _ = send.send(work());
        });
    let weak = ui.as_weak();
    slint::spawn_local(async move {
        let result = receive.await.ok();
        if let Some(ui) = weak.upgrade() {
            done(&ui, result);
        }
    })
    .is_ok()
}

#[test]
fn late_selection_follows_the_server_instead_of_the_row() {
    let positions = [Some(0), None, Some(1)];
    assert_eq!(changed_choice(0, 1, 2, &positions), Some(1));
    assert_eq!(changed_choice(0, 1, 1, &positions), Some(-1));
    assert_eq!(changed_choice(0, 0, 0, &positions), None);
    assert_eq!(changed_choice(1, 1, 1, &positions), Some(-1));
    // A -> B -> A is still a new choice, even when A stayed at row zero.
    assert_eq!(changed_choice(0, 2, 0, &positions), Some(0));
}

#[test]
fn a_completed_import_keeps_its_live_choice_after_a_reload() {
    let done = Finished {
        profiles: Profiles::default(),
        shown: 1,
        revision: 1,
        selection: Some((0, vec![Some(1)])),
        stale: true,
    };
    let current = Profiles::default();
    let result = done.reloaded(2, &current, current.clone(), |_| panic!("stale choice"));
    assert!(result.is_none());
}

#[test]
fn reopening_a_window_does_not_restart_a_download_or_its_deadline() {
    let schedule = SharedSchedule::default();
    let reopened = schedule.clone();
    let now = Instant::now();
    assert!(Reservation::claim(&schedule, now).is_none());
    let due = now + std::time::Duration::from_secs(60);
    let Some(worker) = Reservation::claim(&schedule, due) else {
        panic!("not due")
    };
    drop(schedule);
    assert!(Reservation::claim(&reopened, due).is_none());
    assert_eq!(worker.finish(true, true, due), 1);
    assert!(Reservation::claim(&reopened, due + std::time::Duration::from_secs(60)).is_none());
    assert!(
        Reservation::claim(&reopened, due + std::time::Duration::from_secs(12 * 3600)).is_some()
    );
}
