//! TgWsProxy settings of the window, shared with Android: the form under "Advanced", the key
//! and error messages. Start and stop differ per platform.
use super::generated::{Desktop, Notice, TelegramForm};
use bydlo_runtime::{
    safety::SafetyPolicy,
    storage::Store,
    tg_ws::{self, Form, ToolError},
};
use slint::ComponentHandle;
use std::sync::Arc;

pub(super) fn failure(error: ToolError) -> Notice {
    match error {
        ToolError::InvalidPort => Notice::TelegramInvalid,
        ToolError::InvalidListen => Notice::TelegramListen,
        ToolError::InvalidNode => Notice::TelegramNode,
        ToolError::InvalidTls => Notice::TelegramTls,
        ToolError::InvalidDomains => Notice::TelegramDomains,
        ToolError::Address => Notice::TelegramForeign,
        ToolError::InUse => Notice::TelegramOccupied,
        ToolError::Storage => Notice::TelegramStorage,
        ToolError::Unavailable => Notice::TelegramUnavailable,
        ToolError::Stopped => Notice::TelegramStopped,
    }
}

impl Desktop {
    pub(super) fn show_telegram(&self, form: Form) {
        self.set_tg_saved(TelegramForm {
            port: form.port.into(),
            listen: form.listen.into(),
            node: form.node.into(),
            tls: form.tls.into(),
            workers: form.workers.into(),
            domains: form.domains.into(),
            refresh: form.refresh,
            tcp: form.tcp,
        });
        self.invoke_reset_telegram();
    }

    pub(super) fn bind_telegram_settings(&self, policy: SafetyPolicy, store: Arc<Store>) {
        let weak = self.as_weak();
        let data = store.clone();
        self.on_save_telegram(move |form| {
            let Some(ui) = weak.upgrade() else { return };
            let form = Form {
                port: form.port.into(),
                listen: form.listen.into(),
                node: form.node.into(),
                tls: form.tls.into(),
                workers: form.workers.into(),
                domains: form.domains.into(),
                refresh: form.refresh,
                tcp: form.tcp,
            };
            let store = data.clone();
            ui.change_telegram(
                move || tg_ws::save(&store, &form),
                |ui, form| {
                    ui.show_telegram(form);
                    ui.set_notice(Notice::TelegramSaved);
                },
            );
        });
        let weak = self.as_weak();
        self.on_telegram_key(move || {
            let Some(ui) = weak.upgrade() else { return };
            let store = store.clone();
            ui.change_telegram(
                move || tg_ws::regenerate(&store, policy),
                |ui, ()| ui.set_notice(Notice::TelegramChanged),
            );
        });
    }

    /// Only while the proxy is stopped, and off the UI thread: the secret store may be slow.
    fn change_telegram<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, ToolError> + Send + 'static,
        done: impl FnOnce(&Desktop, T) + Send + 'static,
    ) {
        if self.get_tg() || self.get_tool_busy() || self.get_mock() || self.get_safe() {
            return;
        }
        self.set_tool_busy(true);
        self.set_notice(Notice::None);
        let window = self.as_weak();
        let worker = std::thread::Builder::new()
            .name("bydlo-telegram".into())
            .spawn(move || {
                let result = work();
                let _ = window.upgrade_in_event_loop(move |ui| {
                    ui.set_tool_busy(false);
                    match result {
                        Ok(value) => done(&ui, value),
                        Err(error) => ui.set_notice(failure(error)),
                    }
                });
            });
        if worker.is_err() {
            self.set_tool_busy(false);
            self.set_notice(Notice::TelegramUnavailable);
        }
    }
}
