//! TgWsProxy in "Tools" (#836). `ProxyService` runs it, so it survives a closed window; this
//! module starts and stops it and follows its state.
use super::{
    generated::{Desktop, Notice},
    telegram::failure,
};
use bydlo_runtime::{
    network::{Client, Https},
    safety::SafetyPolicy,
    storage::Store,
    tg_ws::{
        domain_source,
        service::{self, Status},
    },
    transfer::documents,
};
use jni::{EnvUnowned, objects::JObject, sys::jboolean};
use slint::ComponentHandle;
use std::{
    cell::Cell,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Returns the timer that follows the proxy; keep it as long as the window.
pub(crate) fn bind(
    ui: &Desktop,
    policy: SafetyPolicy,
    store: Arc<Store>,
    client: Option<Client<Https>>,
) -> slint::Timer {
    ui.bind_telegram_settings(policy, store);
    let weak = ui.as_weak();
    ui.on_copy_link(move || {
        let Some(ui) = weak.upgrade() else { return };
        let copied = service::link(|link| documents::copy(link.as_bytes()).is_ok());
        ui.set_notice(if copied {
            Notice::LinkCopied
        } else {
            Notice::LinkCopyFailed
        });
    });
    let asked = Rc::new(Cell::new(false));
    let pressed = asked.clone();
    let weak = ui.as_weak();
    ui.on_telegram(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_tool_busy() {
            return;
        }
        ui.set_notice(Notice::None);
        if ui.get_mock() {
            ui.set_tg(!ui.get_tg());
        } else if ui.get_tg() {
            service::stop(false);
        } else {
            let log = client.as_ref().map(Client::request_log).unwrap_or_default();
            let domains = client
                .clone()
                .map(|client| domain_source(Arc::new(Mutex::new(client))));
            // Show the same failure again after another attempt.
            pressed.set(true);
            ui.set_tool_busy(true);
            service::start(policy, log, domains);
        }
    });

    let timer = slint::Timer::default();
    if ui.get_mock() {
        return timer;
    }
    let shown = Cell::new(Status::Stopped);
    let weak = ui.as_weak();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(500),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            if !super::window_visible() {
                return;
            }
            let (status, client_failed, domains_failed) = service::status();
            if ui.get_tg_client_failed() != client_failed {
                ui.set_tg_client_failed(client_failed);
            }
            if ui.get_tg_domains_failed() != domains_failed {
                ui.set_tg_domains_failed(domains_failed);
            }
            // Saving the settings also makes the tool busy, but only while it is stopped.
            let again = asked.take();
            if shown.replace(status) == status && !again {
                return;
            }
            ui.set_tg(matches!(status, Status::Running | Status::Stopping));
            ui.set_tool_busy(matches!(status, Status::Starting | Status::Stopping));
            if let Status::Failed(error) = status {
                ui.set_notice(failure(error));
            }
        },
    );
    timer
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_proxyRun<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
) {
    service::run();
}

#[allow(unsafe_code, non_snake_case)]
#[unsafe(no_mangle)]
extern "system" fn Java_org_bydlo_preview_Native_proxyStop<'l>(
    _env: EnvUnowned<'l>,
    _this: JObject<'l>,
    failed: jboolean,
) {
    service::stop(failed);
}
