//! TgWsProxy inside the Android foreground service `ProxyService` (ADR-0009). One value lives
//! as long as the process, so the proxy survives the window. The window asks for a start, the
//! service lends its thread and keeps the process in the foreground.
use super::{
    DomainSource, Secret, Zeroizing,
    tool::{Flags, Telegram, ToolError, allowed},
};
use crate::{network::RequestLog, safety::SafetyPolicy};
use std::sync::{Mutex, MutexGuard, PoisonError};
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed(ToolError),
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct Request {
    policy: SafetyPolicy,
    log: RequestLog,
    domains: Option<DomainSource>,
}

struct Slot {
    status: Status,
    /// A start that waits for the service.
    pending: Option<(Request, oneshot::Receiver<()>)>,
    stop: Option<oneshot::Sender<()>>,
    link: Option<Secret<Zeroizing<String>>>,
    flags: Flags,
}

struct Service(Mutex<Slot>);

impl Service {
    const fn new() -> Self {
        Self(Mutex::new(Slot {
            status: Status::Stopped,
            pending: None,
            stop: None,
            link: None,
            flags: Flags::NONE,
        }))
    }

    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns whether the service has to be started. Refused in Mock Mode and Safe Dev.
    fn request(&self, request: Request) -> bool {
        let mut slot = self.slot();
        if !matches!(slot.status, Status::Stopped | Status::Failed(_)) {
            return false;
        }
        if let Err(error) = allowed(request.policy) {
            slot.status = Status::Failed(error);
            return false;
        }
        let (stop, stopped) = oneshot::channel();
        slot.pending = Some((request, stopped));
        slot.stop = Some(stop);
        slot.flags = Flags::NONE;
        slot.status = Status::Starting;
        true
    }

    /// Does not block. `error` is for a service that Android did not start.
    fn stop(&self, error: Option<ToolError>) {
        let mut slot = self.slot();
        let stop = slot.stop.take();
        if slot.pending.take().is_some() {
            slot.status = error.map_or(Status::Stopped, Status::Failed);
        } else if let Some(stop) = stop {
            let _ = stop.send(());
            slot.status = Status::Stopping;
        }
    }

    /// Blocks until the proxy has stopped and its port is free again.
    fn run(&self, start: impl AsyncFnOnce(Request) -> Result<Telegram, ToolError>) {
        let Some((request, stopped)) = self.slot().pending.take() else {
            return;
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let result = match runtime {
            Ok(runtime) => {
                let result = runtime.block_on(async {
                    let telegram = start(request).await?;
                    self.running(&telegram);
                    let stopped = async {
                        let _ = stopped.await;
                    };
                    telegram.until(stopped).await
                });
                // A list download may still wait for its answer.
                runtime.shutdown_background();
                result
            }
            Err(_) => Err(ToolError::Unavailable),
        };
        let mut slot = self.slot();
        slot.link = None;
        slot.stop = None;
        slot.flags = Flags::NONE;
        slot.status = result.map_or_else(Status::Failed, |()| Status::Stopped);
    }

    fn running(&self, telegram: &Telegram) {
        let mut slot = self.slot();
        // Stopped by the user during the start: `until` returns at once.
        if slot.status == Status::Starting {
            slot.status = Status::Running;
            slot.link = telegram
                .link()
                .map(|link| Secret::new(Zeroizing::new(link.to_owned())));
            slot.flags = telegram.flags();
        }
    }

    fn status(&self) -> (Status, bool, bool) {
        let slot = self.slot();
        (
            slot.status,
            slot.flags.client_failed(),
            slot.flags.domains_failed(),
        )
    }

    fn link(&self, copy: impl FnOnce(&str) -> bool) -> bool {
        let slot = self.slot();
        slot.link
            .as_ref()
            .filter(|_| slot.status == Status::Running)
            .is_some_and(|link| copy(link.expose()))
    }
}

#[cfg(target_os = "android")]
pub use process::{close_window, link, run, start, status, stop};

#[cfg(target_os = "android")]
mod process {
    use super::*;
    use crate::storage::Store;
    use std::sync::Arc;

    static SERVICE: Service = Service::new();

    /// Start with the saved settings. Errors appear in [`status`].
    pub fn start(policy: SafetyPolicy, log: RequestLog, domains: Option<DomainSource>) {
        let request = Request {
            policy,
            log,
            domains,
        };
        if SERVICE.request(request) && bydlo_platform::android::start_proxy().is_err() {
            stop(true);
        }
    }

    /// For the service, see `Native.kt`.
    pub fn run() {
        SERVICE.run(async |request: Request| {
            let store = Store::local().map_err(|_| ToolError::Storage)?;
            let Request {
                policy,
                log,
                domains,
            } = request;
            Telegram::start(Arc::new(store), policy, log, domains).await
        });
    }

    /// Nobody can answer a permission request without the window. A running proxy stays.
    pub fn close_window() {
        if SERVICE.status().0 == Status::Starting {
            stop(false);
        }
    }

    pub fn stop(failed: bool) {
        SERVICE.stop(failed.then_some(ToolError::Unavailable));
    }

    /// The state, a failed client connection, and a failed download of the domain list.
    pub fn status() -> (Status, bool, bool) {
        SERVICE.status()
    }

    /// Hand the link to `copy` while the proxy runs.
    pub fn link(copy: impl FnOnce(&str) -> bool) -> bool {
        SERVICE.link(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tool::tests::fake;
    use super::*;
    use std::{ffi::OsString, time::Duration};

    /// `ensure_allowed` also asks the process, and CI holds the lock. The pending start is
    /// therefore placed directly; `request` is tested for its refusal.
    fn pending(service: &Service) {
        let (stop, stopped) = oneshot::channel();
        let request = Request {
            policy: SafetyPolicy::from_sources(|_| None, std::iter::empty::<OsString>()),
            log: RequestLog::default(),
            domains: None,
        };
        let mut slot = service.slot();
        slot.pending = Some((request, stopped));
        slot.stop = Some(stop);
        slot.status = Status::Starting;
    }

    #[test]
    fn mock_mode_and_safe_dev_never_reach_the_service() {
        for variable in [crate::safety::SAFE_DEV_VAR, crate::safety::MOCK_VAR] {
            let service = Service::new();
            let policy = SafetyPolicy::from_sources(
                |name| (name == variable).then(|| OsString::from("1")),
                std::iter::empty::<OsString>(),
            );
            let started = service.request(Request {
                policy,
                log: RequestLog::default(),
                domains: None,
            });
            assert!(!started);
            let failed = Status::Failed(ToolError::Unavailable);
            assert_eq!(service.status().0, failed);
            service
                .run(async |_| -> Result<Telegram, ToolError> { panic!("started under the lock") });
            assert_eq!(service.status().0, failed);
        }
    }

    #[test]
    fn runs_until_stopped_and_forgets_the_link() {
        let service = Service::new();
        pending(&service);
        assert!(!service.link(|_| true));
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| service.run(async |_| Ok(fake(false))));
            while service.status().0 != Status::Running {
                assert!(!worker.is_finished());
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(service.status(), (Status::Running, true, false));
            assert!(service.link(|link| link == "fake"));
            service.stop(None);
            assert!(!service.link(|_| true));
            worker.join().unwrap();
        });
        assert_eq!(service.status(), (Status::Stopped, false, false));
        assert!(service.slot().link.is_none());
        // It can start again.
        pending(&service);
        service.run(async |_| Ok(fake(true)));
        assert_eq!(service.status().0, Status::Failed(ToolError::Stopped));
        pending(&service);
        service.run(async |_| Err(ToolError::InUse));
        assert_eq!(service.status().0, Status::Failed(ToolError::InUse));
    }

    #[test]
    fn stop_works_before_and_during_the_start() {
        let service = Service::new();
        pending(&service);
        service.stop(None);
        assert_eq!(service.status().0, Status::Stopped);
        service.run(async |_| -> Result<Telegram, ToolError> { panic!("cancelled") });
        // Android refused the service.
        pending(&service);
        service.stop(Some(ToolError::Unavailable));
        let refused = Status::Failed(ToolError::Unavailable);
        assert_eq!(service.status().0, refused);
        pending(&service);
        service.run(async |_| {
            service.stop(None);
            assert_eq!(service.status().0, Status::Stopping);
            Ok(fake(false))
        });
        assert_eq!(service.status(), (Status::Stopped, false, false));
        // Nothing to stop.
        service.stop(None);
        assert_eq!(service.status().0, Status::Stopped);
    }
}
