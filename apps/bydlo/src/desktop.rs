mod components;
mod import;
mod shared;
mod subscriptions;
mod telegram;
#[cfg(test)]
mod tests;
mod theme;
mod tools;
mod transfer;
mod updates;
mod vpn;

use crate::tray::{self, Action, MenuState};
use bydlo_runtime::{
    components::{Id, Package},
    desktop,
    network::Client,
    safety::{EngineMode, SafetyPolicy},
    storage::{Settings, Store},
};
use slint::{CloseRequestResponse, ComponentHandle};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::runtime::Runtime;
use vpn::Vpn;

// Only the bindings produced by slint-build use these patterns.
#[allow(
    unreachable_pub,
    missing_debug_implementations,
    clippy::unwrap_used,
    clippy::todo
)]
mod generated {
    slint::include_modules!();
}
use generated::{ComponentRow, Desktop, Language, Metrics, Notice, Phase, RecoveryState};

impl Desktop {
    fn configure(&self, p: &Settings) -> Result<(), slint::SelectBundledTranslationError> {
        self.set_app_version(bydlo_runtime::VERSION.into());
        // Known at run time, so the package can use the released binary.
        self.set_nix_package(
            std::env::current_exe().is_ok_and(|exe| exe.starts_with("/nix/store")),
        );
        components::show(self);
        if let Ok(package) = Package::current(Id::OpenVpn) {
            self.set_openvpn_version(package.version().into());
        }
        self.show_settings(p)
    }
    fn menu(&self) -> MenuState {
        let status = if self.get_connection_lost() {
            self.get_loss_message()
        } else {
            self.get_status()
        };
        MenuState {
            tooltip: format!("BYDLO · {status}"),
            labels: [
                self.get_tray_open(),
                self.get_tray_toggle(),
                self.get_tray_quit(),
            ],
            enabled: self.get_can_toggle(),
        }
    }
}

fn window_actions(ui: &Desktop) {
    ui.on_quit(|| {
        let _ = slint::quit_event_loop();
    });
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        if let Some(ui) = weak.upgrade()
            && !(ui.get_minimize() && ui.get_has_tray())
        {
            ui.invoke_quit();
        }
        CloseRequestResponse::HideWindow
    });
}

/// Asks for the next step of the window without waiting for its timer.
#[derive(Clone, Default)]
struct Wake(Arc<tokio::sync::Notify>);
impl Wake {
    fn now(&self) {
        self.0.notify_one();
    }
    /// A step after every change and one after the end of the source.
    fn follow<T: Send + Sync + 'static>(&self, mut source: tokio::sync::watch::Receiver<T>) {
        let wake = self.clone();
        tokio::spawn(async move {
            while source.changed().await.is_ok() {
                wake.now();
            }
            wake.now();
        });
    }
}

/// The pause before the next step without an event. In the tray everything urgent comes as an
/// event. The rare step starts a due subscription update.
fn pause(shown: bool, saving: bool) -> Duration {
    match (shown, saving) {
        (true, _) => Duration::from_millis(200),
        (false, true) => Duration::from_secs(1),
        (false, false) => Duration::from_secs(15),
    }
}

fn open_window(ui: &Desktop) {
    use slint::winit_030::WinitWindowAccessor;
    let _ = ui.show();
    ui.window().set_minimized(false);
    // The window may be open behind others.
    ui.window()
        .with_winit_window(|window| window.focus_window());
}

fn tray_events(ui: &Desktop, wake: &Wake) -> impl FnMut(&Desktop) + use<> {
    let clicked = wake.clone();
    let mut tray = tray::create(ui.menu(), move || clicked.now());
    let changed = wake.clone();
    ui.on_tray_changed(move || changed.now());
    ui.set_has_tray(tray.is_some());
    move |ui| {
        while let Some(event) = tray.as_mut().and_then(|poll| poll(ui.menu())) {
            match event {
                Action::Open => open_window(ui),
                Action::Toggle => ui.invoke_toggle(),
                Action::Quit => ui.invoke_quit(),
            }
        }
    }
}

pub(super) fn run(
    policy: SafetyPolicy,
    mut instance: Option<desktop::Instance>,
) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::new()?;
    let _guard = runtime.enter();
    let store = Arc::new(Store::local()?);
    let ui = Desktop::new()?;
    ui.set_mock(policy.engine_mode() == EngineMode::Mock);
    ui.set_safe(policy.is_safe_dev());
    // Mock and Safe Dev do not read profiles from disk, so there is nothing to export.
    ui.set_transfer_available(!ui.get_mock() && !ui.get_safe());
    ui.set_windows(cfg!(windows));
    ui.set_appimage(desktop::appimage().is_some());
    ui.set_helper_installed(bydlo_runtime::helper_setup::installed());
    ui.global::<Metrics>()
        .set_touch(cfg!(target_os = "android"));
    ui.set_system_proxy_available(bydlo_runtime::recovery::system_proxy_available());
    ui.set_system_proxy_needs_helper(cfg!(target_os = "macos"));
    ui.set_device_mode_available(desktop::DEVICE_MODE);
    if let Ok(enabled) = desktop::autostart_enabled(policy) {
        ui.set_autostart(enabled);
        ui.set_autostart_available(true);
        if enabled {
            // Best effort: the old entry keeps working while its file exists.
            let _ = desktop::refresh_autostart(policy);
        }
        let weak = ui.as_weak();
        ui.on_set_login(move |value| {
            let Some(ui) = weak.upgrade() else { return };
            if desktop::set_autostart(policy, value).is_ok() {
                ui.set_autostart(value);
            } else {
                ui.set_notice(Notice::AutostartFailed);
            }
        });
    }
    let tpws = Package::current(Id::Tpws).is_ok();
    ui.set_zap_tpws(tpws);
    ui.set_zap_supported(tpws || Package::current(Id::Zapret2).is_ok());
    let prefs = ui.read_settings(&store);
    ui.configure(prefs.as_ref().unwrap_or(&Settings::default()))?;
    if prefs.is_none() {
        ui.set_transfer_available(false);
    }

    let vpn = Rc::new(RefCell::new(Vpn::default()));
    let restored = vpn.clone();
    ui.bind_restore(store.clone(), move |profiles| {
        restored.borrow_mut().profiles = profiles
    });
    import::bind(&ui, vpn.clone(), store.clone())?;
    theme::bind(&ui);
    transfer::bind(&ui, vpn.clone(), store.clone());
    let client = Client::online(policy).ok();
    let log = client.as_ref().map(Client::request_log).unwrap_or_default();
    let mut refresh_journal = updates::bind(&ui, client.clone());
    let (current, replaced) = (vpn.clone(), vpn.clone());
    let subscriptions = subscriptions::Subscriptions {
        store: store.clone(),
        client: client.clone(),
        current: Rc::new(move || current.borrow().profiles.clone()),
        replace: Rc::new(move |profiles| replaced.borrow_mut().profiles = profiles),
    };
    subscriptions.bind(&ui);
    let mut refresh_subscriptions = subscriptions.scheduled();
    vpn.borrow_mut().log = log.clone();
    let measured = vpn.clone();
    ui.bind_latency(policy, log, move || measured.borrow().profiles.clone());
    let wake = Wake::default();
    let tg = tools::telegram(&ui, policy, store.clone(), client, wake.clone());
    let zap = tools::zapret(&ui, wake.clone());
    vpn::bind(&ui, policy, vpn.clone(), store.clone(), wake.clone());
    window_actions(&ui);

    // Another start of the application, or on macOS a click on its icon.
    let asked = Arc::new(AtomicBool::new(false));
    let ask = {
        let (asked, wake) = (asked.clone(), wake.clone());
        move || {
            asked.store(true, Ordering::Relaxed);
            wake.now();
        }
    };
    #[cfg(target_os = "macos")]
    let _reopen = desktop::Reopen::new(ask.clone());
    if let Some(instance) = &instance {
        instance.on_show(ask);
    }

    ui.show()?;
    let mut poll_tray = tray_events(&ui, &wake);
    let weak = ui.as_weak();
    let state = vpn.clone();
    let telegram = tg.clone();
    let timer = Rc::new(slint::Timer::default());
    let writes = Rc::new(RefCell::new(shared::Preferences::new(
        store.clone(),
        Some(ui.prefs()),
    )));
    let save = writes.clone();
    let mut visible = true;
    let tick = wake.clone();
    timer.start(slint::TimerMode::Repeated, pause(true, false), move || {
        tick.now()
    });
    let clock = timer.clone();
    slint::spawn_local(async move {
        loop {
            wake.0.notified().await;
            let Some(ui) = weak.upgrade() else { return };
            state.borrow_mut().poll(&ui);
            vpn::connect_at_start(&ui, policy, &state);
            refresh_subscriptions(&ui);
            zap(&ui);
            tools::poll(&ui, &telegram);
            poll_tray(&ui);
            if asked.swap(false, Ordering::Relaxed) {
                open_window(&ui);
            }
            let shown = ui.window().is_visible();
            if visible || shown || save.borrow().pending() {
                save.borrow_mut().poll(&ui);
            }
            visible = shown;
            if shown && ui.get_journal_visible() {
                refresh_journal(&ui);
            }
            let next = pause(shown, save.borrow().pending());
            if clock.interval() != next {
                clock.set_interval(next);
            }
        }
    })?;

    let result = slint::run_event_loop_until_quit();
    if let Some(instance) = &mut instance {
        instance.stop_answering();
    }
    timer.stop();
    vpn.borrow_mut().stop(&runtime);
    tools::stop(&tg, &runtime);
    writes.borrow_mut().finish(&ui)?;
    result?;
    Ok(())
}
