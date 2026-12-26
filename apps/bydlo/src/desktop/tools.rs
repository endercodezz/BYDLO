use super::{
    Desktop, Notice,
    telegram::failure,
    vpn::{copier, private},
};
use bydlo_runtime::{
    network::{Client, Https},
    safety::SafetyPolicy,
    storage::Store,
    tg_ws::{Telegram, ToolError, domain_source},
};
use slint::ComponentHandle;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{Arc, Mutex},
};
use tokio::runtime::Runtime;

use super::Wake;

pub(super) fn telegram(
    ui: &Desktop,
    policy: SafetyPolicy,
    store: Arc<Store>,
    client: Option<Client<Https>>,
    wake: Wake,
) -> Rc<RefCell<Option<Telegram>>> {
    let tool = Rc::new(RefCell::new(None::<Telegram>));
    let state = tool.clone();
    let weak = ui.as_weak();
    // The link carries the proxy key.
    let copy = copier(|clipboard, link: &str| private(clipboard.set()).text(link));
    ui.on_copy_link(move || {
        if let Some(ui) = weak.upgrade() {
            let copied = state
                .borrow()
                .as_ref()
                .and_then(Telegram::link)
                .is_some_and(&copy);
            ui.set_notice(if copied {
                Notice::LinkCopied
            } else {
                Notice::ReadFailed
            });
        }
    });
    ui.bind_telegram_settings(policy, store.clone());
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_telegram(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_tool_busy() {
            return;
        }
        ui.set_notice(Notice::None);
        if ui.get_mock() {
            ui.set_tg(!ui.get_tg());
            return;
        }
        ui.set_tool_busy(true);
        ui.set_tg_client_failed(false);
        ui.set_tg_domains_failed(false);
        let store = store.clone();
        let state = state.clone();
        let weak = weak.clone();
        let wake = wake.clone();
        let log = client.as_ref().map(Client::request_log).unwrap_or_default();
        let domains = client
            .clone()
            .map(|client| domain_source(Arc::new(Mutex::new(client))));
        if slint::spawn_local(async move {
            let current = state.borrow_mut().take();
            let result = match current {
                Some(t) => t.finish(true).await.map(|()| None),
                None => tokio::spawn(Telegram::start(store, policy, log, domains))
                    .await
                    .unwrap_or(Err(ToolError::Unavailable))
                    .map(Some),
            };
            let Some(ui) = weak.upgrade() else { return };
            ui.set_tool_busy(false);
            match result {
                Ok(next) => {
                    ui.set_tg(next.is_some());
                    if let Some(proxy) = &next {
                        wake.follow(proxy.changes());
                    }
                    *state.borrow_mut() = next;
                }
                Err(error) => {
                    ui.set_tg(false);
                    ui.set_notice(failure(error));
                }
            }
        })
        .is_err()
        {
            ui.set_tool_busy(false);
            ui.set_notice(Notice::TelegramUnavailable);
        }
    });
    tool
}

/// Zapret, or tpws on macOS, runs in the helper. Returns the poll step for the UI timer.
pub(super) fn zapret(
    ui: &Desktop,
    #[cfg_attr(
        not(any(windows, target_os = "linux", target_os = "macos")),
        allow(unused_variables)
    )]
    wake: Wake,
) -> Box<dyn Fn(&Desktop)> {
    use bydlo_runtime::zapret::Platform;
    let platform = if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Linux
    };
    let strategies = platform.strategies();
    let labels: Vec<slint::SharedString> = strategies.iter().map(|s| s.label().into()).collect();
    ui.set_zap_strategies(Rc::new(slint::VecModel::from(labels)).into());
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let slot = Rc::new(RefCell::new(None::<bydlo_runtime::zapret::ZapretSession>));
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let state = slot.clone();
    let weak = ui.as_weak();
    ui.on_zapret(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_notice(Notice::None);
        let mock = ui.get_mock();
        if mock {
            ui.set_zap(!ui.get_zap());
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if !mock {
            use bydlo_runtime::zapret::{GameFilter, Settings, ZapretSession};
            if ui.get_zap_busy() {
                return;
            }
            let picked = usize::try_from(ui.get_zap_strategy())
                .ok()
                .and_then(|i| strategies.get(i));
            let Some(&strategy) = picked.or(strategies.first()) else {
                return;
            };
            let settings = Settings {
                strategy,
                game_filter: match ui.get_zap_game() {
                    // tpws has no game filter, and the choice is not shown.
                    _ if ui.get_zap_tpws() => GameFilter::Off,
                    1 => GameFilter::Tcp,
                    2 => GameFilter::Udp,
                    3 => GameFilter::All,
                    _ => GameFilter::Off,
                },
                include: String::new(),
                exclude: String::new(),
            };
            ui.set_zap_busy(true);
            let wake = wake.clone();
            let state = state.clone();
            let weak = weak.clone();
            if slint::spawn_local(async move {
                let current = state.borrow_mut().take();
                let (running, notice) = match current {
                    Some(session) => match tokio::spawn(session.stop()).await {
                        Ok(Ok(())) => (false, Notice::None),
                        _ => (false, Notice::ZapretStopped),
                    },
                    None => match tokio::spawn(ZapretSession::start(settings)).await {
                        Ok(Ok(session)) => {
                            wake.follow(session.changes());
                            *state.borrow_mut() = Some(session);
                            (true, Notice::None)
                        }
                        _ => (false, Notice::ZapretFailed),
                    },
                };
                let Some(ui) = weak.upgrade() else { return };
                ui.set_zap(running);
                ui.set_zap_busy(false);
                if notice != Notice::None {
                    ui.set_notice(notice);
                }
            })
            .is_err()
            {
                ui.set_zap_busy(false);
                ui.set_notice(Notice::ZapretFailed);
            }
        }
    });
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    return Box::new(move |ui: &Desktop| {
        if slot.borrow().as_ref().is_some_and(|s| s.is_finished()) {
            slot.borrow_mut().take();
            ui.set_zap(false);
            ui.set_notice(Notice::ZapretStopped);
        }
    });
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Box::new(|_: &Desktop| {})
}

pub(super) fn poll(ui: &Desktop, telegram: &RefCell<Option<Telegram>>) {
    let mut slot = telegram.borrow_mut();
    if let Some(t) = slot.take_if(|t| t.finished()) {
        ui.set_tg(false);
        ui.set_tg_client_failed(false);
        if let Err(error) = tokio::runtime::Handle::current().block_on(t.finish(false)) {
            ui.set_notice(failure(error));
        }
    } else if let Some(t) = slot.as_ref() {
        ui.set_tg_client_failed(t.client_failed());
        ui.set_tg_domains_failed(t.domains_failed());
    }
}

pub(super) fn stop(telegram: &RefCell<Option<Telegram>>, runtime: &Runtime) {
    if let Some(t) = telegram.borrow_mut().take() {
        // The window has already closed. Wait for all client tasks before exiting.
        let _ = runtime.block_on(t.finish(true));
    }
}
