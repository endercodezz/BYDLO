//! Shared settings actions and network journal on desktop and Android.
use super::generated::{Desktop, Language, UpdateState};
use bydlo_runtime::{
    network::{Client, Https, Purpose, Request, RequestLog},
    updates,
};
use slint::ComponentHandle;

pub(super) fn bind(ui: &Desktop, client: Option<Client<Https>>) -> impl FnMut(&Desktop) + use<> {
    let log = client.as_ref().map(Client::request_log).unwrap_or_default();
    let weak = ui.as_weak();
    ui.on_check_updates(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_update_state() == UpdateState::Checking {
            return;
        }
        let Some(mut client) = client.clone() else {
            ui.set_update_state(UpdateState::Failed);
            return;
        };
        let settings = ui.prefs();
        ui.set_update_state(UpdateState::Checking);
        let window = ui.as_weak();
        let worker = std::thread::Builder::new()
            .name("bydlo-update".into())
            .spawn(move || {
                let result = updates::check(&mut client, &settings);
                let _ = window.upgrade_in_event_loop(move |ui| match result {
                    Ok(Some(update)) => {
                        ui.set_update_version(update.version().to_string().into());
                        ui.set_update_state(UpdateState::Available);
                        let weak = ui.as_weak();
                        ui.on_open_release(move || {
                            if let Some(ui) = weak.upgrade()
                                && matches!(
                                    ui.get_update_state(),
                                    UpdateState::Available | UpdateState::OpenFailed
                                )
                                && update.open().is_err()
                            {
                                ui.set_update_state(UpdateState::OpenFailed);
                            }
                        });
                    }
                    Ok(None) => ui.set_update_state(UpdateState::Current),
                    Err(_) => ui.set_update_state(UpdateState::Failed),
                });
            });
        if worker.is_err() {
            ui.set_update_state(UpdateState::Failed);
        }
    });
    journal(ui.get_language(), log)
}

pub(super) fn format_request(ui: &Desktop, request: &Request) -> String {
    let seconds = request
        .time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let purpose = match request.purpose {
        Purpose::Subscription => ui.get_log_subscription(),
        Purpose::UpdateCheck => ui.get_log_update_check(),
        Purpose::ConnectionCheck => ui.get_log_connection_check(),
        Purpose::Latency => ui.get_log_latency(),
        Purpose::ProxyDomains => ui.get_log_proxy_domains(),
        Purpose::PeerLookup => ui.get_log_peer_lookup(),
        Purpose::Telegram => ui.get_log_telegram(),
    };
    format!(
        "{:02}:{:02}:{:02} UTC · {purpose} · {}",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
        request.host
    )
}

fn journal(mut language: Language, log: RequestLog) -> impl FnMut(&Desktop) {
    let mut revision = 0;
    move |ui| {
        if language != ui.get_language() {
            language = ui.get_language();
            revision = 0;
        }
        if let Some((next, requests)) = log.snapshot_since(revision) {
            revision = next;
            let text = requests
                .iter()
                .rev()
                .map(|r| format_request(ui, r))
                .collect::<Vec<_>>()
                .join("\n");
            ui.set_journal(text.into());
        }
    }
}
