use super::{
    Desktop, Notice, Phase, RecoveryState,
    import::{Import, PendingLogin, update_profiles},
};
use bydlo_runtime::{
    desktop::{self, Profiles, Session, SessionStats},
    engines::{ConfigError, Error, State},
    recovery::{self, Report, Resource},
    safety::SafetyPolicy,
    storage::Store,
    transfer::Secret,
};
use slint::ComponentHandle;
use std::{cell::RefCell, rc::Rc, sync::Arc};
use tokio::runtime::Runtime;

pub(super) fn bind(
    ui: &Desktop,
    policy: SafetyPolicy,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    wake: super::Wake,
) {
    openvpn_actions(ui, policy, state.clone(), store.clone());
    helper_action(ui, policy);
    restore_action(ui, policy);
    engine_files(ui);
    let source = state.clone();
    ui.bind_report(
        move |device, mock, safe| source.borrow().diagnostics.report(device, mock, safe),
        copier(|clipboard, text: &str| clipboard.set_text(text)),
    );
    let source = state.clone();
    ui.bind_share(
        move || source.borrow().profiles.clone(),
        copier(|clipboard, link: &Secret<String>| private(clipboard.set()).text(link.expose())),
    );
    let weak = ui.as_weak();
    ui.on_toggle(move || {
        if let Some(ui) = weak.upgrade() {
            let connecting = ui.get_phase() == Phase::Idle;
            state.borrow_mut().toggle(&ui, policy, &store);
            if connecting && let Some(session) = &state.borrow().session {
                wake.follow(session.changes());
            }
            if connecting && ui.get_phase() == Phase::Connecting {
                ui.invoke_profile_selected(ui.get_selected());
            }
        }
    });
}

/// On Linux the clipboard owner must stay alive after setting the selection.
pub(super) fn copier<T: ?Sized>(
    set: impl Fn(&mut arboard::Clipboard, &T) -> Result<(), arboard::Error>,
) -> impl Fn(&T) -> bool {
    let clipboard = RefCell::new(None);
    move |text| {
        let mut clipboard = clipboard.borrow_mut();
        if clipboard.is_none() {
            *clipboard = arboard::Clipboard::new().ok();
        }
        clipboard.as_mut().is_some_and(|c| set(c, text).is_ok())
    }
}

/// Ask clipboard managers and cloud synchronization to leave an access key alone.
pub(super) fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        set.exclude_from_monitoring()
            .exclude_from_cloud()
            .exclude_from_history()
    }
    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        set.exclude_from_history()
    }
    #[cfg(target_os = "macos")]
    {
        use arboard::SetExtApple;
        set.exclude_from_history()
    }
}

/// "Connect at launch" (#772): once, after the profiles are loaded and the network of an
/// interrupted session is restored. Without a remembered profile nothing happens.
pub(super) fn connect_at_start(ui: &Desktop, policy: SafetyPolicy, state: &Rc<RefCell<Vpn>>) {
    let Some(index) = state.borrow_mut().remembered.take() else {
        return;
    };
    if !ui.get_connect_at_start() || ui.get_mock() || ui.get_safe() {
        return;
    }
    let work = tokio::task::spawn_blocking(move || recovery::restore_at_start(policy));
    let vpn = state.clone();
    let weak = ui.as_weak();
    let _ = slint::spawn_local(async move {
        let result = work.await.unwrap_or(Err(recovery::Error::Storage));
        let Some(ui) = weak.upgrade() else { return };
        // The user may have connected or chosen something else meanwhile.
        if ui.get_phase() != Phase::Idle || usize::try_from(ui.get_selected()) != Ok(index) {
            return;
        }
        let (state, report) = recovery_outcome(result);
        if matches!(state, RecoveryState::Done | RecoveryState::Nothing) && report.retry.is_empty()
        {
            vpn.borrow_mut().at_launch = true;
            ui.invoke_toggle();
        } else {
            show_recovery(&ui, state, &report);
            ui.set_notice(Notice::ProxyRecoveryRequired);
        }
    });
}

#[derive(Default)]
pub(super) struct Vpn {
    pub(super) log: bydlo_runtime::network::RequestLog,
    pub(super) profiles: Profiles,
    pub(super) session: Option<Session>,
    pub(super) previous: Option<SessionStats>,
    diagnostics: desktop::Diagnostics,
    pub(super) login: Option<PendingLogin>,
    /// The saved choice, set once by the first load.
    pub(super) remembered: Option<usize>,
    /// The next connection was not started by the user (#941).
    at_launch: bool,
}

impl Vpn {
    pub(super) fn stop(&mut self, runtime: &Runtime) {
        if let Some(mut session) = self.session.take() {
            session.stop();
            let _ = runtime.block_on(session.task);
        }
    }

    pub(super) fn toggle(&mut self, ui: &Desktop, policy: SafetyPolicy, store: &Store) {
        let at_launch = std::mem::take(&mut self.at_launch);
        if !ui.get_can_toggle() {
            return;
        }
        if let Some(session) = self.session.as_mut() {
            session.stop();
            ui.set_network_waiting(false);
            ui.set_phase(Phase::Stopping);
            return;
        }
        ui.set_notice(Notice::None);
        if ui.get_safe() && !ui.get_mock() {
            ui.set_notice(Notice::SafetyLock);
            return;
        }
        self.session = self.profiles.connect(
            ui.get_selected() as usize,
            policy,
            ui.prefs(),
            store,
            self.log.clone(),
            at_launch,
        );
        if self.session.is_some() {
            ui.set_connection_lost(false);
            ui.set_phase(Phase::Connecting);
        }
    }

    pub(super) fn poll(&mut self, ui: &Desktop) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        self.diagnostics.collect(session);
        session.show_traffic(ui.window().is_visible());
        if session.finished() {
            let result = tokio::runtime::Handle::current().block_on(&mut session.task);
            self.diagnostics.collect(session);
            if let Ok(Err(error)) = &result {
                self.diagnostics.failure(*error);
            }
            if !matches!(&result, Ok(Ok(()))) && session.take_disconnect() {
                ui.set_connection_lost(true);
                if !ui.get_mock() && !ui.get_safe() {
                    desktop::notify_disconnect(ui.get_loss_message().to_string());
                }
            }
            self.session = None;
            ui.set_network_waiting(false);
            ui.set_split_openvpn(false);
            self.previous = None;
            ui.set_phase(Phase::Idle);
            if matches!(
                ui.get_notice(),
                Notice::DnsUnchanged | Notice::DnsUnprotected
            ) {
                ui.set_notice(Notice::None);
            }
            let error = match result {
                Ok(Ok(())) => return,
                Ok(Err(Error::Missing(_))) => Notice::EngineMissing,
                Ok(Err(Error::Integrity(_))) => Notice::ComponentIntegrity,
                Ok(Err(Error::Safety(_))) => Notice::SafetyLock,
                Ok(Err(Error::Proxy | Error::Journal)) => Notice::ProxyRecoveryRequired,
                Ok(Err(Error::ProxyUnsupported)) => Notice::ProxyUnsupported,
                Ok(Err(Error::DriverRequired)) => Notice::DriverRequired,
                Ok(Err(Error::Unsupported)) => Notice::ProtocolUnsupported,
                Ok(Err(Error::AmneziaWgMissing)) => Notice::AwgMissing,
                Ok(Err(Error::OpenVpnMissing)) => Notice::OpenvpnMissing,
                Ok(Err(Error::StrictReversePath)) => Notice::StrictReversePath,
                Ok(Err(Error::Authentication)) => Notice::LoginRefused,
                Ok(Err(Error::Unreachable)) => Notice::ServerSilent,
                Ok(Err(Error::Tls)) => Notice::TlsFailed,
                Ok(Err(Error::NetworkConflict)) => Notice::NetworkConflict,
                Ok(Err(Error::Adapter)) => Notice::AdapterFailed,
                Ok(Err(Error::HelperRequired | Error::HelperUnavailable)) => Notice::HelperRequired,
                Ok(Err(Error::Config(ConfigError::Option))) => Notice::UnsupportedOptions,
                Ok(Err(Error::Config(ConfigError::PlainVless))) => Notice::XrayPlainVless,
                Ok(Err(Error::PortUnavailable)) => Notice::PortBusy,
                Ok(Err(Error::Version)) => Notice::VersionMismatch,
                Ok(Err(Error::OwnMissing)) => Notice::OwnEngineMissing,
                Ok(Err(Error::OwnUnsuitable)) => Notice::OwnEngineUnsuitable,
                Ok(Err(Error::Elevated)) => Notice::Elevated,
                _ => Notice::ConnectionFailed,
            };
            ui.set_notice(error);
        } else {
            ui.set_network_waiting(session.waiting());
            let phase = match session.state() {
                State::Running => Phase::Connected,
                State::Stopping => Phase::Stopping,
                _ => Phase::Connecting,
            };
            if phase != ui.get_phase() {
                ui.set_split_openvpn(session.split_openvpn);
                ui.set_phase(phase);
                if phase == Phase::Connected && session.dns_unchanged() {
                    ui.set_notice(if cfg!(windows) {
                        Notice::DnsUnprotected
                    } else {
                        Notice::DnsUnchanged
                    });
                }
            }
            if phase != Phase::Connected {
                self.previous = None;
                return;
            }
            if !ui.window().is_visible() {
                return;
            }
            let stats = session.stats();
            if self
                .previous
                .is_none_or(|prev| prev.seconds != stats.seconds)
            {
                let t = stats.seconds;
                ui.set_elapsed(format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60).into());
            }
            if self.previous.is_none_or(|prev| prev.bytes != stats.bytes) {
                ui.set_received(format_bytes(stats.bytes.map(|v| v.0)).into());
                ui.set_sent(format_bytes(stats.bytes.map(|v| v.1)).into());
            }
            self.previous = Some(stats);
        }
    }
}

/// Settings → Advanced: the user's own sing-box or Xray (#784). The next connection checks it.
fn engine_files(ui: &Desktop) {
    let weak = ui.as_weak();
    ui.on_choose_engine(move |engine| {
        let weak = weak.clone();
        // Let Slint finish the click before the native modal dialog opens.
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            let picker = rfd::FileDialog::new();
            #[cfg(windows)]
            let picker = picker.add_filter("exe", &["exe"]);
            let (Some(path), Some(ui)) = (picker.pick_file(), weak.upgrade()) else {
                return;
            };
            // The state file stores text, so a path in another encoding cannot be kept.
            let Some(path) = path.to_str() else {
                ui.set_notice(Notice::ReadFailed);
                return;
            };
            if engine == 0 {
                ui.set_own_sing_box(path.into());
            } else {
                ui.set_own_xray(path.into());
            }
        });
    });
}

/// Login for an imported OpenVPN file and the consented DCO driver setup.
fn openvpn_actions(ui: &Desktop, policy: SafetyPolicy, vpn: Rc<RefCell<Vpn>>, store: Arc<Store>) {
    let weak = ui.as_weak();
    let state = vpn.clone();
    ui.on_login_submit(move |user, password| {
        let Some(ui) = weak.upgrade() else {
            return true;
        };
        let Some((mut config, name)) = state.borrow_mut().login.take() else {
            return true;
        };
        if config.set_credentials(&user, &password).is_err() {
            state.borrow_mut().login = Some((config, name));
            return false;
        }
        match desktop::openvpn_import(*config, name) {
            Ok(data) => {
                update_profiles(&ui, state.clone(), store.clone(), Some(Import::Ready(data)))
            }
            Err(_) => ui.set_notice(Notice::OpenvpnRejected),
        }
        true
    });
    ui.on_login_cancel(move || {
        vpn.borrow_mut().login.take();
    });
    let weak = ui.as_weak();
    ui.on_install_driver(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_driver_busy() || ui.get_phase() != Phase::Idle {
            return;
        }
        ui.set_driver_busy(true);
        ui.set_notice(Notice::None);
        let weak = weak.clone();
        tokio::task::spawn_blocking(move || {
            let notice = match bydlo_runtime::engines::install_openvpn_driver(policy) {
                Ok(()) => Notice::DriverInstalled,
                Err(Error::Safety(_)) => Notice::SafetyLock,
                Err(Error::Unsupported) => Notice::ProtocolUnsupported,
                Err(Error::OpenVpnMissing) => Notice::OpenvpnMissing,
                Err(Error::HelperRequired | Error::HelperUnavailable) => Notice::HelperRequired,
                Err(_) => Notice::DriverInstallFailed,
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_driver_busy(false);
                ui.set_notice(notice);
            });
        });
    });
}

/// Settings → BYDLO Helper service: the consented setup of an AppImage (ADR-0004).
fn helper_action(ui: &Desktop, policy: SafetyPolicy) {
    use bydlo_runtime::helper_setup::{self, Error};
    let weak = ui.as_weak();
    ui.on_setup_helper(move |install| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_helper_busy() || ui.get_phase() != Phase::Idle || ui.get_zap() {
            return;
        }
        ui.set_helper_busy(true);
        ui.set_notice(Notice::None);
        let weak = weak.clone();
        tokio::task::spawn_blocking(move || {
            let result = if install {
                helper_setup::install(policy)
            } else {
                helper_setup::remove(policy)
            };
            let notice = match result {
                Ok(()) if install => Notice::HelperInstalled,
                Ok(()) => Notice::HelperRemoved,
                Err(Error::Declined) => Notice::None,
                Err(Error::Safety(_)) => Notice::SafetyLock,
                Err(Error::Foreign) => Notice::HelperForeign,
                Err(Error::Unavailable) => Notice::HelperUnavailable,
                Err(Error::Failed | Error::Io(_)) => Notice::HelperSetupFailed,
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_helper_busy(false);
                ui.set_helper_installed(helper_setup::installed());
                ui.set_notice(notice);
            });
        });
    });
}

/// Settings → Restore network (#592): replay this user's unfinished BYDLO journals only.
/// The runtime refuses while a session holds the lease, so an active session is never touched.
fn restore_action(ui: &Desktop, policy: SafetyPolicy) {
    ui.on_restore_network(recovery_action(ui, move || {
        recovery::restore_network(policy)
    }));
    // The user agreed to put a damaged journal aside. Then show what is left to restore.
    ui.on_archive_journal(recovery_action(ui, move || {
        recovery::archive_damaged(policy).and_then(|()| recovery::restore_network(policy))
    }));
}

fn recovery_action<F>(ui: &Desktop, work: F) -> impl Fn() + use<F>
where
    F: Fn() -> Result<Report, recovery::Error> + Copy + Send + 'static,
{
    let weak = ui.as_weak();
    move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_recovery_state() == RecoveryState::Running || ui.get_phase() != Phase::Idle {
            return;
        }
        show_recovery(&ui, RecoveryState::Running, &Report::default());
        let weak = weak.clone();
        tokio::task::spawn_blocking(move || {
            let result = work();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let (state, report) = recovery_outcome(result);
                show_recovery(&ui, state, &report);
                let finished = matches!(state, RecoveryState::Done | RecoveryState::Nothing);
                if finished
                    && report.retry.is_empty()
                    && ui.get_notice() == Notice::ProxyRecoveryRequired
                {
                    ui.set_notice(Notice::None);
                }
            });
        });
    }
}

fn recovery_outcome(result: Result<Report, recovery::Error>) -> (RecoveryState, Report) {
    match result {
        Ok(report) if report.helper_damaged => (RecoveryState::Invalid, report),
        Ok(report) if report.helper_busy => (RecoveryState::Active, report),
        Ok(report)
            if report.restored.is_empty()
                && report.skipped.is_empty()
                && report.retry.is_empty() =>
        {
            (RecoveryState::Nothing, report)
        }
        Ok(report) => (RecoveryState::Done, report),
        Err(recovery::Error::Active) => (RecoveryState::Active, Report::default()),
        Err(recovery::Error::Invalid) => (RecoveryState::Invalid, Report::default()),
        Err(recovery::Error::Unavailable) => (RecoveryState::Disabled, Report::default()),
        Err(_) => (RecoveryState::Failed, Report::default()),
    }
}

fn show_recovery(ui: &Desktop, state: RecoveryState, report: &Report) {
    let codes = |items: &[Resource]| -> slint::ModelRc<i32> {
        let codes: Vec<i32> = items
            .iter()
            .map(|resource| match resource {
                Resource::Proxy => 0,
                Resource::Dns => 1,
                Resource::Route => 2,
                Resource::Tun => 3,
            })
            .collect();
        Rc::new(slint::VecModel::from(codes)).into()
    };
    ui.set_recovery_restored(codes(&report.restored));
    ui.set_recovery_skipped(codes(&report.skipped));
    ui.set_recovery_retry(codes(&report.retry));
    ui.set_recovery_state(state);
}

fn format_bytes(value: Option<u64>) -> String {
    let Some(bytes) = value else {
        return "—".into();
    };
    let mut size = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if size < 1024.0 {
            break;
        }
        unit = next;
        size /= 1024.0;
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_outcome_separates_restored_skipped_and_retry() {
        assert_eq!(
            recovery_outcome(Ok(Report::default())).0,
            RecoveryState::Nothing
        );
        let (state, report) = recovery_outcome(Ok(Report {
            restored: vec![Resource::Proxy],
            skipped: vec![Resource::Dns],
            retry: vec![Resource::Tun],
            ..Report::default()
        }));
        assert_eq!(state, RecoveryState::Done);
        assert_eq!(report.retry, [Resource::Tun]);
        let (state, report) = recovery_outcome(Ok(Report {
            helper_busy: true,
            ..report
        }));
        assert_eq!(state, RecoveryState::Active);
        let damaged = Report {
            helper_damaged: true,
            ..Report::default()
        };
        assert_eq!(recovery_outcome(Ok(damaged)).0, RecoveryState::Invalid);
        assert_eq!(report.restored, [Resource::Proxy]);
        assert_eq!(report.retry, [Resource::Tun]);
        for (error, state) in [
            (recovery::Error::Active, RecoveryState::Active),
            (recovery::Error::Invalid, RecoveryState::Invalid),
            (recovery::Error::Unavailable, RecoveryState::Disabled),
            (recovery::Error::Storage, RecoveryState::Failed),
            (recovery::Error::Pending, RecoveryState::Failed),
        ] {
            assert_eq!(recovery_outcome(Err(error)).0, state);
        }
    }

    #[test]
    fn unavailable_traffic_is_distinct_from_zero() {
        assert_eq!(format_bytes(None), "—");
        assert_eq!(format_bytes(Some(0)), "0 B");
        assert_eq!(format_bytes(Some(1536)), "1.5 KiB");
        assert_eq!(format_bytes(Some(1048576)), "1.0 MiB");
    }
}
