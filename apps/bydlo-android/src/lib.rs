//! Android application: the shared Slint window and the native side of `TunnelService`.
#![cfg(any(target_os = "android", test))]

use bydlo_runtime::{
    byedpi::Strategy,
    engines::{Engine, MockEngine, State},
    safety::{EngineMode, SafetyPolicy},
    storage::Settings,
};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::cell::RefCell;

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
use generated::{Desktop, Metrics, Notice, Phase, ProfileRow};

#[cfg(target_os = "android")]
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_windowVisible<'l>(
    _env: jni::EnvUnowned<'l>,
    _this: jni::objects::JObject<'l>,
    visible: jni::sys::jboolean,
) {
    polls::set_visible(visible);
}

/// Set while Android replaces the window, see `Native.kt`.
#[cfg(target_os = "android")]
static REPLACED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "android")]
#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_windowReplaced<'l>(
    _env: jni::EnvUnowned<'l>,
    _this: jni::objects::JObject<'l>,
) {
    REPLACED.store(true, std::sync::atomic::Ordering::Relaxed);
}

mod import;
mod polls;
#[cfg(target_os = "android")]
mod proxy;
mod settings;
// Host tests build the window without the storage and tunnel code that calls the rest.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
#[path = "../../bydlo/src/desktop/shared.rs"]
mod shared;
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
#[path = "../../bydlo/src/desktop/subscriptions.rs"]
mod subscriptions;
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
#[path = "../../bydlo/src/desktop/telegram.rs"]
mod telegram;
mod transfer;
#[cfg(target_os = "android")]
#[path = "../../bydlo/src/desktop/updates.rs"]
mod updates;
#[cfg(target_os = "android")]
mod vpn;

/// Saved profiles and `.bydlo` transfer (ADR-0014). Profiles are kept in the app's private
/// storage with the secret store key in Android Keystore, in Mock Mode too. Returns the profiles
/// and the timers that must live as long as the window.
#[cfg(target_os = "android")]
fn storage(
    ui: &Desktop,
    store: std::sync::Arc<bydlo_runtime::storage::Store>,
    client: Option<bydlo_runtime::network::Client<bydlo_runtime::network::Https>>,
    documents: std::rc::Rc<dyn transfer::Documents>,
) -> Option<(
    std::rc::Rc<RefCell<bydlo_runtime::profiles::Profiles>>,
    [polls::Polling; 2],
)> {
    use bydlo_runtime::profiles::Profiles;
    let ready = ui.get_storage_state() == generated::StorageState::Ready;
    let profiles = if !ready {
        Profiles::default()
    } else {
        match Profiles::load(&store) {
            Ok(profiles) => profiles,
            Err(error) => {
                ui.set_notice(shared::profile_error(error));
                return None;
            }
        }
    };
    if profiles.labels().next().is_some() {
        ui.show_profiles(&profiles, profiles.selected(&store).unwrap_or(0));
    }
    let profiles = std::rc::Rc::new(RefCell::new(profiles));
    let current = profiles.clone();
    let saved = profiles.clone();
    ui.bind_profile_edits(
        Some(store.clone()),
        move || current.borrow().clone(),
        move |profiles| *saved.borrow_mut() = profiles,
    );
    let chosen = profiles.clone();
    ui.bind_selection(store.clone(), move || chosen.borrow().clone());
    let (current, replaced) = (profiles.clone(), profiles.clone());
    let log = client
        .as_ref()
        .map(bydlo_runtime::network::Client::request_log)
        .unwrap_or_default();
    let subscriptions = subscriptions::Subscriptions {
        store: store.clone(),
        client,
        current: std::rc::Rc::new(move || current.borrow().clone()),
        replace: std::rc::Rc::new(move |profiles| *replaced.borrow_mut() = profiles),
    };
    subscriptions.bind(ui);
    let mut refresh = subscriptions.scheduled();
    let weak = ui.as_weak();
    let schedule = polls::start(std::time::Duration::from_secs(1), move |_| {
        let Some(ui) = weak.upgrade() else {
            return polls::Hidden::Stop;
        };
        refresh(&ui);
        // The schedule counts minutes at least.
        if ui.get_auto_update() {
            polls::Hidden::Rarely
        } else {
            polls::Hidden::Stop
        }
    });
    let measured = profiles.clone();
    ui.bind_latency(SafetyPolicy::from_process(), log, move || {
        measured.borrow().clone()
    });
    let shared = profiles.clone();
    ui.bind_share(
        move || shared.borrow().clone(),
        |link| bydlo_runtime::transfer::documents::copy(link.expose().as_bytes()).is_ok(),
    );
    let restored = profiles.clone();
    ui.bind_restore(store.clone(), move |profiles| {
        *restored.borrow_mut() = profiles
    });
    let timer = transfer::bind(ui, store, profiles.clone(), documents);
    ui.set_transfer_available(ready);
    Some((profiles, [timer, schedule]))
}

/// The window. In Mock Mode the connect button only simulates a connection.
fn window(policy: SafetyPolicy) -> Result<Desktop, slint::PlatformError> {
    let ui = Desktop::new()?;
    let mock = policy.engine_mode() == EngineMode::Mock;
    ui.set_android(true);
    ui.set_device_mode_available(true);
    ui.set_zap_supported(true);
    let strategies: Vec<slint::SharedString> = Strategy::all()
        .map(|strategy| strategy.id().into())
        .collect();
    ui.set_zap_strategies(ModelRc::new(VecModel::from(strategies)));
    ui.global::<Metrics>().set_touch(true);
    ui.set_mock(mock);
    ui.set_safe(policy.is_safe_dev());
    ui.set_app_version(bydlo_runtime::VERSION.into());
    if ui.show_settings(&Settings::default()).is_err() {
        ui.set_notice(Notice::LanguageSwitchFailed);
    }
    if mock {
        simulate(&ui);
    }
    Ok(ui)
}

fn simulate(ui: &Desktop) {
    ui.set_profiles(ModelRc::new(VecModel::from(vec![ProfileRow {
        name: "BYDLO".into(),
        protocol: "MOCK".into(),
    }])));
    ui.set_selected(0);
    let engine = RefCell::new(MockEngine::default());
    let weak = ui.as_weak();
    ui.on_toggle(move || {
        let Some(ui) = weak.upgrade() else { return };
        let mut engine = engine.borrow_mut();
        let state = engine.state();
        if *state.borrow() == State::Running {
            engine.stop_simulation();
        } else if engine.start_simulation().is_err() {
            ui.set_notice(Notice::ConnectionFailed);
        }
        ui.set_phase(if *state.borrow() == State::Running {
            Phase::Connected
        } else {
            Phase::Idle
        });
    });
}

// NativeActivity loads this cdylib via JNI. android-activity requires this unique symbol.
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    // Android opens a replacement only after the old window has finished.
    REPLACED.store(false, std::sync::atomic::Ordering::Relaxed);
    // Storage and the secret store report their own errors when opened.
    let activity = bydlo_runtime::init_android(&app).ok();
    let ready = activity.is_some();
    if slint::android::init(app).is_err() {
        return;
    }
    let policy = SafetyPolicy::from_process();
    if let Ok(ui) = window(policy) {
        let store = ready
            .then(bydlo_runtime::storage::Store::local)
            .and_then(Result::ok)
            .map(std::sync::Arc::new);
        let settings = store
            .as_ref()
            .map(|store| settings::bind(&ui, store.clone()));
        let client = bydlo_runtime::network::Client::online(policy).ok();
        ui.bind_report(bydlo_runtime::vpn::report, |text| {
            bydlo_runtime::transfer::documents::copy(text.as_bytes()).is_ok()
        });
        let _proxy = store
            .as_ref()
            .map(|store| proxy::bind(&ui, policy, store.clone(), client.clone()));
        let documents = std::rc::Rc::new(transfer::Activity);
        let saved = store.and_then(|store| storage(&ui, store, client.clone(), documents));
        // The service may outlive the window, even if reopening the vault failed.
        let _timer = (!ui.get_mock()).then(|| {
            let profiles = saved.as_ref().map(|(profiles, _)| profiles.clone());
            vpn::bind(&ui, profiles)
        });
        let mut refresh = updates::bind(&ui, client);
        let weak = ui.as_weak();
        let journal = polls::start(std::time::Duration::from_secs(1), move |visible| {
            if visible
                && let Some(ui) = weak.upgrade()
                && ui.get_journal_visible()
            {
                refresh(&ui);
            }
            polls::Hidden::Stop
        });
        let _ = ui.run();
        drop(journal);
        // The next window follows the connections of this one.
        if !REPLACED.load(std::sync::atomic::Ordering::Relaxed) {
            bydlo_runtime::vpn::close_window();
            bydlo_runtime::tg_ws::service::close_window();
        }
        if let Some(settings) = settings {
            settings.finish(&ui);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use slint::{
        Model,
        platform::{PointerEventButton, WindowEvent},
    };

    /// One testing backend for every test of this crate.
    pub(crate) fn platform() {
        use i_slint_backend_testing::{TestingBackend, TestingBackendOptions};
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            slint::platform::set_platform(Box::new(TestingBackend::new(TestingBackendOptions {
                mock_time: true,
                threading: false,
                renderer_name: Some("software".into()),
            })))
            .unwrap();
        });
    }

    #[test]
    fn mock_window_simulates_and_navigates_while_connected() {
        platform();
        // Outside Mock Mode nothing is simulated and there is no profile to connect.
        let ui = window(SafetyPolicy::from_sources(|_| None, [] as [&str; 0])).unwrap();
        assert!(!ui.get_mock() && !ui.get_can_toggle());
        assert!(ui.get_zap_supported() && !ui.get_zap());
        assert_eq!(ui.get_zap_strategies().row_data(0).unwrap(), "auto");
        ui.invoke_toggle();
        assert_eq!(ui.get_phase(), Phase::Idle);
        assert!(ui.get_offer_paste());
        ui.set_notice(Notice::ProfileStorageFailed);
        for phase in [Phase::Connecting, Phase::Connected] {
            ui.set_phase(phase);
            assert!(ui.get_can_toggle());
            assert!(!ui.get_offer_paste());
        }
        let ui = window(SafetyPolicy::from_sources(|_| None, ["--mock"])).unwrap();
        ui.window().set_size(slint::LogicalSize::new(390., 780.));
        ui.show().unwrap();
        assert!(ui.get_mock() && ui.get_can_toggle() && ui.get_device_active());
        assert_eq!(ui.get_language(), generated::Language::Ru);
        ui.invoke_select_language(generated::Language::En);
        assert_eq!(ui.get_language(), generated::Language::En);
        assert_eq!(ui.get_phase(), Phase::Idle);
        ui.invoke_toggle();
        assert_eq!(ui.get_phase(), Phase::Connected);
        ui.bind_profile_edits(None, Default::default, |_| panic!("active profile edited"));
        ui.invoke_edit_profile(0, "".into(), true);
        assert_eq!(ui.get_notice(), Notice::ActiveProfile);
        assert!(!ui.get_loading());
        ui.set_notice(Notice::None);
        for (x, page) in [(195., 1), (325., 2), (65., 0)] {
            let position = slint::LogicalPosition::new(x, 754.);
            let button = PointerEventButton::Left;
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            ui.window()
                .dispatch_event(WindowEvent::PointerPressed { position, button });
            ui.window()
                .dispatch_event(WindowEvent::PointerReleased { position, button });
            assert_eq!(ui.get_page(), page);
            assert_eq!(ui.get_phase(), Phase::Connected);
            // "Back" returns to the first page and leaves the connection alone.
            slint::platform::update_timers_and_animations();
            let text = slint::SharedString::from(slint::platform::Key::Back);
            ui.window().dispatch_event(WindowEvent::KeyPressed { text });
            assert_eq!(ui.get_page(), 0);
            assert_eq!(ui.get_phase(), Phase::Connected);
        }
        ui.invoke_toggle();
        assert_eq!(ui.get_phase(), Phase::Idle);
        report_is_copied_exactly_as_shown(&ui);
        subscriptions_need_real_mode_and_no_connection();
        transfer::tests::opened_files_start_the_password_step_and_save_results_end_the_export();
        transfer::tests::bound_sheet_opens_the_picker_and_polls_events();
        import::tests::content_is_imported_or_previewed();
        settings::tests::changes_are_saved_and_restored();
        polls::tests::a_hidden_window_stops_polling();
    }

    fn report_is_copied_exactly_as_shown(ui: &Desktop) {
        let copied = std::rc::Rc::new(RefCell::new(Vec::new()));
        let log = copied.clone();
        ui.bind_report(
            |device, mock, safe| format!("report {device} {mock} {safe}"),
            move |text| {
                log.borrow_mut().push(text.to_owned());
                log.borrow().len() < 2
            },
        );
        // Nothing to copy before the user has seen it.
        ui.invoke_copy_report();
        assert!(copied.borrow().is_empty() && ui.get_diagnostic_text().is_empty());
        ui.invoke_preview_report();
        assert_eq!(ui.get_diagnostic_text(), "report true true false");
        assert!(copied.borrow().is_empty());
        for notice in [Notice::ReportCopied, Notice::ReportCopyFailed] {
            ui.invoke_copy_report();
            assert_eq!(ui.get_notice(), notice);
        }
        assert_eq!(*copied.borrow(), ["report true true false"; 2]);
        ui.set_notice(Notice::None);
        ui.set_diagnostic_text("".into());
    }

    fn subscriptions_need_real_mode_and_no_connection() {
        let ui = window(SafetyPolicy::from_sources(|_| None, [] as [&str; 0])).unwrap();
        assert!(ui.get_can_manage_subscriptions());
        ui.set_phase(Phase::Connected);
        assert!(!ui.get_can_manage_subscriptions());
        ui.set_phase(Phase::Idle);
        ui.set_mock(true);
        assert!(!ui.get_can_manage_subscriptions());
        ui.set_mock(false);
        // Without a client, as with the safety lock, nothing is downloaded.
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(bydlo_runtime::storage::Store::at(dir.path().into()));
        let current =
            || -> bydlo_runtime::profiles::Profiles { panic!("no schedule without a client") };
        let mut step = subscriptions::Subscriptions {
            store,
            client: None,
            current: std::rc::Rc::new(current),
            replace: std::rc::Rc::new(|_| ()),
        }
        .scheduled();
        ui.set_auto_update(true);
        step(&ui);
        assert!(!ui.get_loading());
    }
}
