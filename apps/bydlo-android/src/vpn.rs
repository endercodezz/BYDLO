//! The connect button outside Mock Mode, and the native methods of `Native.kt`.
use super::{
    generated::{Desktop, Notice, Phase},
    polls::{self, Hidden, Polling},
};
use bydlo_runtime::{
    Routing,
    byedpi::Strategy,
    engines,
    profiles::Profiles,
    vpn::{self, Error, Status},
};
use jni::{
    EnvUnowned,
    errors::ThrowRuntimeExAndDefault,
    jni_sig, jni_str,
    objects::{JObject, JValue},
    sys::{jboolean, jint, jlong},
};
use slint::ComponentHandle;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

static MANAGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn managed() -> bool {
    MANAGED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Wire the connect button to the VPN connection of this process. It may already be running
/// from an earlier window. Returns what follows it; keep it as long as the window.
pub(crate) fn bind(ui: &Desktop, profiles: Option<Rc<RefCell<Profiles>>>) -> Polling {
    if let Some(index) = vpn::active().and_then(|index| i32::try_from(index).ok()) {
        ui.set_selected(index);
    }
    let weak = ui.as_weak();
    ui.on_vpn_settings(move || {
        if !vpn::open_settings()
            && let Some(ui) = weak.upgrade()
        {
            ui.set_notice(Notice::VpnSettingsUnavailable);
        }
    });
    let packages = Rc::new(Packages::default());
    let shown = Rc::new(Cell::new(None));
    let last = shown.clone();
    let elapsed = Cell::new(None);
    let refresh = move |ui: &Desktop| {
        let state = (vpn::status(), vpn::byedpi().is_some());
        let (status, byedpi) = state;
        ui.set_system_vpn(managed());
        if ui.get_system_vpn()
            && let Some(index) = vpn::active().and_then(|i| i32::try_from(i).ok())
        {
            ui.set_selected(index);
        }
        if let (Status::Connected { since }, false) = state {
            let t = since.elapsed().as_secs();
            if elapsed.replace(Some(t)) != Some(t) {
                ui.set_elapsed(format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60).into());
            }
        }
        if last.replace(Some(state)) == Some(state) {
            return;
        }
        // ByeDPI uses the same service, but it is not a connection of the VPN page.
        let running = byedpi && !matches!(status, Status::Idle | Status::Failed(_));
        ui.set_zap(running);
        ui.set_zap_busy(byedpi && status == Status::Stopping);
        ui.set_phase(match status {
            _ if byedpi => Phase::Idle,
            Status::Idle | Status::Failed(_) => Phase::Idle,
            Status::Connecting => Phase::Connecting,
            Status::Connected { .. } => Phase::Connected,
            Status::Stopping => Phase::Stopping,
        });
        if let Status::Failed(error) = status {
            ui.set_notice(match notice(error) {
                Notice::ConnectionFailed if byedpi => Notice::ByedpiFailed,
                notice => notice,
            });
        }
    };
    if let Some(strategy) = vpn::byedpi()
        && let Some(index) = Strategy::all().position(|other| other == strategy)
    {
        ui.set_zap_strategy(i32::try_from(index).unwrap_or_default());
    }
    refresh(ui);

    let weak = ui.as_weak();
    let sync_status = refresh.clone();
    let (byedpi_shown, sync_byedpi) = (shown.clone(), refresh.clone());
    let chosen = packages.clone();
    ui.on_toggle(move || {
        let Some(ui) = weak.upgrade() else { return };
        if managed() {
            ui.invoke_vpn_settings();
            return;
        }
        if ui.get_phase() != Phase::Idle {
            vpn::disconnect();
            return;
        }
        if ui.get_zap() {
            ui.set_notice(Notice::ByedpiOrVpn);
            return;
        }
        let Some(profiles) = &profiles else { return };
        let Ok(index) = usize::try_from(ui.get_selected()) else {
            return;
        };
        ui.set_notice(Notice::None);
        ui.invoke_profile_selected(ui.get_selected());
        let prefs = ui.prefs();
        let rules = prefs.rules(false);
        let retry = prefs.retry;
        let options = prefs.android.unwrap_or_default();
        let routing = Routing::Custom(&rules);
        vpn::connect(&profiles.borrow(), index, routing, &options, retry);
        // Apply the transition before another tap can select a different server.
        shown.set(None);
        sync_status(&ui);
        // Every connection warns again, also about names that Settings already show.
        ui.set_missing_apps("".into());
        chosen.check(&ui);
    });

    let weak = ui.as_weak();
    ui.on_zapret(move || {
        let Some(ui) = weak.upgrade() else { return };
        if managed() {
            ui.invoke_vpn_settings();
            return;
        }
        if ui.get_zap() {
            vpn::disconnect();
            return;
        }
        if ui.get_phase() != Phase::Idle {
            ui.set_notice(Notice::ByedpiOrVpn);
            return;
        }
        ui.set_notice(Notice::None);
        let strategy = usize::try_from(ui.get_zap_strategy())
            .ok()
            .and_then(|index| Strategy::all().nth(index))
            .unwrap_or(Strategy::AUTO);
        let prefs = ui.prefs();
        let rules = prefs.rules(false);
        let retry = prefs.retry;
        let options = prefs.android.unwrap_or_default();
        vpn::start_byedpi(strategy, Routing::Custom(&rules), &options, retry);
        byedpi_shown.set(None);
        sync_byedpi(&ui);
    });

    let weak = ui.as_weak();
    polls::start(Duration::from_millis(250), move |visible| {
        if !visible {
            packages.forget();
        } else if let Some(ui) = weak.upgrade() {
            refresh(&ui);
            packages.poll(&ui);
        }
        Hidden::Stop
    })
}

/// Watches for excluded apps that are not on the device (#942). A typo would silently send
/// an app through the VPN.
#[derive(Default)]
struct Packages {
    /// The list at the previous tick. Do not ask about a name that is still being typed.
    typed: RefCell<Option<slint::SharedString>>,
    checked: RefCell<Option<slint::SharedString>>,
}

impl Packages {
    /// Apps may be installed or removed while another window is on the screen.
    fn forget(&self) {
        self.checked.replace(None);
    }

    fn poll(&self, ui: &Desktop) {
        let apps = ui.get_excluded_apps();
        let settled = self.typed.replace(Some(apps.clone())).as_ref() == Some(&apps);
        if settled && self.checked.borrow().as_ref() != Some(&apps) {
            self.check(ui);
        }
    }

    fn check(&self, ui: &Desktop) {
        let apps = ui.get_excluded_apps();
        ui.show_missing_apps(&vpn::missing_apps(&apps));
        self.checked.replace(Some(apps));
    }
}

fn notice(error: Error) -> Notice {
    match error {
        Error::ExcludedApp => Notice::ExcludedApp,
        Error::Permission => Notice::VpnPermission,
        Error::Engine(engines::Error::Safety(_)) => Notice::SafetyLock,
        Error::Engine(engines::Error::Config(bydlo_runtime::import::ConfigError::Option)) => {
            Notice::UnsupportedOptions
        }
        Error::Engine(engines::Error::Config(bydlo_runtime::import::ConfigError::PlainVless)) => {
            Notice::XrayPlainVless
        }
        Error::Engine(engines::Error::Unsupported) => Notice::EngineDisabled,
        Error::Engine(engines::Error::Config(_)) => Notice::ProtocolUnsupported,
        Error::Engine(engines::Error::PortUnavailable) => Notice::PortBusy,
        Error::Engine(_) | Error::Interface => Notice::ConnectionFailed,
    }
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_managed<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    enabled: jboolean,
) {
    MANAGED.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// The system can start TunnelService with no activity and no unlocked profiles in memory.
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_restore<'l>(
    mut env: EnvUnowned<'l>,
    _this: JObject<'l>,
    service: JObject<'l>,
) -> jboolean {
    env.with_env(|env| -> jni::errors::Result<_> {
        Ok(vpn::service_storage(env, &service)?.is_some_and(|(dir, keys)| vpn::restore(dir, keys)))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// Interface settings, or null if no connection waits for the interface.
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_begin<'l>(
    mut env: EnvUnowned<'l>,
    _this: JObject<'l>,
) -> JObject<'l> {
    env.with_env(|env| -> jni::errors::Result<_> {
        Ok(match vpn::begin() {
            Some(settings) => env.new_string(settings)?.into(),
            None => JObject::null(),
        })
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_run<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    session: jlong,
    tun: jint,
) -> jboolean {
    vpn::run(session, tun)
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_managedRetryMs<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    previous: jlong,
    connected: jlong,
) -> jlong {
    vpn::managed_retry_ms(previous, connected)
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_session<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
) -> jlong {
    vpn::session()
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_cancelStart<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
) {
    vpn::cancel_start();
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_watch<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    session: jlong,
) {
    vpn::watch(session);
}

/// Milliseconds before the next attempt, or -1 when the connection has ended.
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_retry<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    session: jlong,
) -> jlong {
    vpn::retry(session)
        .and_then(|delay| jlong::try_from(delay.as_millis()).ok())
        .unwrap_or(-1)
}

/// Runs the local proxy. True if a working proxy was lost.
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_localRun<'l>(
    mut env: EnvUnowned<'l>,
    _this: JObject<'l>,
    service: JObject<'l>,
) -> jboolean {
    env.with_env(|env| -> jni::errors::Result<_> {
        Ok(vpn::run_proxy(|state| {
            let state = [JValue::Int(state as jint)];
            // The proxy also works without the notification.
            if env
                .call_method(&service, jni_str!("show"), jni_sig!("(I)V"), &state)
                .is_err()
            {
                env.exception_clear();
            }
        }))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_localStop<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    failed: jboolean,
) {
    vpn::stop_proxy(failed);
}

/// True once for a connection that worked and then failed for good.
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_lost<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    session: jlong,
) -> jboolean {
    vpn::lost(session)
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_end<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    reason: jint,
) {
    vpn::end(match reason {
        1 => Some(Error::Permission),
        2 => Some(Error::Interface),
        _ => None,
    });
}
