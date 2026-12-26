//! Request handling for one authorized connection. Transport and caller checks live in
//! `server`; system changes live behind [`Services`] (#559).
use bydlo_ipc::{Activity, Config, PROTOCOL_VERSION, Refusal, Request, Response, TunEngine};
use bydlo_runtime::{
    safety::{GuardedAction, SafetyPolicy},
    zapret::Settings,
};

/// Privileged operations. Every method runs only after the safety policy allowed it.
pub trait Services {
    /// Whether the session still works. May put back what another program changed.
    fn alive(&mut self) -> bool {
        true
    }
    /// Why the last session ended by itself, once.
    fn ended(&mut self) -> Option<Refusal> {
        None
    }
    fn activity(&self) -> Activity;
    /// The running device mode left the system DNS as it was.
    fn dns_unchanged(&self) -> bool {
        false
    }
    fn start_tun(
        &mut self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<(), Refusal>;
    fn stop_tun(&mut self) -> Result<(), Refusal>;
    fn start_proxy(&mut self, _port: std::num::NonZeroU16) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
    fn stop_proxy(&mut self) -> Result<(), Refusal> {
        Err(Refusal::NotRunning)
    }
    fn install_driver(&mut self, _engine: TunEngine) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
    fn start_zapret(&mut self, settings: &Settings) -> Result<(), Refusal>;
    fn stop_zapret(&mut self) -> Result<(), Refusal>;
    fn restore_network(&mut self) -> Result<(), Refusal>;
    fn archive_journal(&mut self) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
}

/// Refuse operations on platforms without a trusted component adapter.
#[derive(Debug, Default)]
pub struct Unavailable;

impl Services for Unavailable {
    fn activity(&self) -> Activity {
        Activity::Idle
    }
    fn start_tun(&mut self, _: TunEngine, _: &str, _: &Config) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
    fn stop_tun(&mut self) -> Result<(), Refusal> {
        Err(Refusal::NotRunning)
    }
    fn start_zapret(&mut self, _: &Settings) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
    fn stop_zapret(&mut self) -> Result<(), Refusal> {
        Err(Refusal::NotRunning)
    }
    fn restore_network(&mut self) -> Result<(), Refusal> {
        Err(Refusal::Unsupported)
    }
}

/// What the server does after sending the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Continue,
    Close,
}

#[derive(Debug, Default)]
pub struct Connection {
    greeted: bool,
    owns_tun: bool,
    owns_proxy: bool,
    owns_zapret: bool,
}

impl Connection {
    pub fn disconnect(&mut self, services: &mut impl Services) {
        if std::mem::take(&mut self.owns_tun) {
            let _ = services.stop_tun();
        }
        if std::mem::take(&mut self.owns_proxy) {
            let _ = services.stop_proxy();
        }
        // A failed cleanup is reported as Recovering, so RestoreNetwork can retry it.
        if std::mem::take(&mut self.owns_zapret) {
            let _ = services.stop_zapret();
        }
    }

    /// The answer that needs no services: a greeting, or a refusal without one.
    pub fn greet(&mut self, request: &Request) -> Option<(Response, Next)> {
        let refused = |reason, next| Some((Response::Refused { reason }, next));
        match request {
            Request::Hello { .. } if self.greeted => refused(Refusal::Failed, Next::Continue),
            Request::Hello { protocol } if *protocol == PROTOCOL_VERSION => {
                self.greeted = true;
                Some((
                    Response::Hello {
                        protocol: PROTOCOL_VERSION,
                        version: bydlo_runtime::VERSION.to_owned(),
                    },
                    Next::Continue,
                ))
            }
            Request::Hello { .. } => refused(Refusal::VersionMismatch, Next::Close),
            _ if !self.greeted => refused(Refusal::HelloRequired, Next::Close),
            _ => None,
        }
    }

    pub fn handle(
        &mut self,
        policy: &SafetyPolicy,
        services: &mut impl Services,
        request: &Request,
    ) -> (Response, Next) {
        let refused = |reason| (Response::Refused { reason }, Next::Continue);
        if let Some(answer) = self.greet(request) {
            return answer;
        }
        if matches!(request, Request::Status {}) {
            if (self.owns_tun || self.owns_zapret) && !services.alive() {
                let reason = services.ended();
                self.disconnect(services);
                // A failed rollback is more important than the reason.
                if let Some(reason) = reason
                    && services.activity() == Activity::Idle
                {
                    return refused(reason);
                }
            }
            return (
                Response::Status {
                    activity: services.activity(),
                },
                Next::Continue,
            );
        }
        if policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .is_err()
        {
            return refused(Refusal::Safety);
        }
        let result = match request {
            Request::StartTun {
                engine,
                version,
                config,
            } => services
                .start_tun(*engine, version, config)
                .map(|()| self.owns_tun = true),
            Request::StopTun {} if self.owns_tun => {
                self.owns_tun = false;
                services.stop_tun()
            }
            Request::StopTun {} => Err(Refusal::NotRunning),
            Request::StartProxy { port } => {
                services.start_proxy(*port).map(|()| self.owns_proxy = true)
            }
            Request::StopProxy {} if self.owns_proxy => {
                self.owns_proxy = false;
                services.stop_proxy()
            }
            Request::StopProxy {} => Err(Refusal::NotRunning),
            Request::InstallDriver { engine } => services.install_driver(*engine),
            Request::StartZapret { settings } => services
                .start_zapret(settings)
                .map(|()| self.owns_zapret = true),
            Request::StopZapret {} if self.owns_zapret => {
                self.owns_zapret = false;
                services.stop_zapret()
            }
            Request::StopZapret {} => Err(Refusal::NotRunning),
            Request::RestoreNetwork {} => services.restore_network(),
            Request::ArchiveJournal {} => services.archive_journal(),
            Request::Hello { .. } | Request::Status {} => Err(Refusal::Failed),
        };
        match result {
            Ok(()) if matches!(request, Request::StartTun { .. }) && services.dns_unchanged() => {
                (Response::DnsUnchanged, Next::Continue)
            }
            Ok(()) => (Response::Done, Next::Continue),
            Err(reason) => refused(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[derive(Default)]
    struct Recorder(Vec<&'static str>);
    impl Services for Recorder {
        fn activity(&self) -> Activity {
            Activity::Idle
        }
        fn start_tun(&mut self, _: TunEngine, _: &str, _: &Config) -> Result<(), Refusal> {
            self.0.push("start-tun");
            Ok(())
        }
        fn stop_tun(&mut self) -> Result<(), Refusal> {
            self.0.push("stop-tun");
            Ok(())
        }
        fn start_zapret(&mut self, _: &Settings) -> Result<(), Refusal> {
            self.0.push("start-zapret");
            Ok(())
        }
        fn stop_zapret(&mut self) -> Result<(), Refusal> {
            self.0.push("stop-zapret");
            Err(Refusal::NotRunning)
        }
        fn restore_network(&mut self) -> Result<(), Refusal> {
            self.0.push("restore");
            Ok(())
        }
    }

    fn policy(safe_dev: bool) -> SafetyPolicy {
        SafetyPolicy::from_sources(
            |name| (safe_dev && name == "BYDLO_SAFE_DEV").then(|| OsString::from("1")),
            std::iter::empty::<OsString>(),
        )
    }
    const HELLO: Request = Request::Hello {
        protocol: PROTOCOL_VERSION,
    };
    fn start_tun() -> Request {
        Request::StartTun {
            engine: TunEngine::SingBox,
            version: "1".into(),
            config: Config("{}".into()),
        }
    }

    #[test]
    fn hello_is_required_first_and_versions_must_match() {
        let mut services = Recorder::default();
        let (response, next) =
            Connection::default().handle(&policy(false), &mut services, &start_tun());
        assert_eq!(
            (response, next),
            (
                Response::Refused {
                    reason: Refusal::HelloRequired
                },
                Next::Close
            )
        );
        let old = Request::Hello { protocol: 1 };
        let (response, next) = Connection::default().handle(&policy(false), &mut services, &old);
        assert_eq!(
            response,
            Response::Refused {
                reason: Refusal::VersionMismatch
            }
        );
        assert_eq!(next, Next::Close);
        assert!(services.0.is_empty());
    }

    #[test]
    fn safety_lock_refuses_every_change_but_allows_status() {
        let mut services = Recorder::default();
        let mut connection = Connection::default();
        let policy = policy(true);
        assert!(matches!(
            connection.handle(&policy, &mut services, &HELLO).0,
            Response::Hello { .. }
        ));
        assert!(matches!(
            connection
                .handle(&policy, &mut services, &Request::Status {})
                .0,
            Response::Status { .. }
        ));
        for request in [
            start_tun(),
            Request::StartProxy {
                port: std::num::NonZeroU16::MIN,
            },
            Request::StopProxy {},
            Request::StopTun {},
            Request::StopZapret {},
            Request::RestoreNetwork {},
        ] {
            assert_eq!(
                connection.handle(&policy, &mut services, &request),
                (
                    Response::Refused {
                        reason: Refusal::Safety
                    },
                    Next::Continue
                )
            );
        }
        assert!(services.0.is_empty());
    }

    #[test]
    fn allowed_requests_reach_services_and_report_refusals() {
        let mut services = Recorder::default();
        let mut connection = Connection::default();
        let policy = policy(false);
        connection.handle(&policy, &mut services, &HELLO);
        assert_eq!(
            connection.handle(&policy, &mut services, &start_tun()).0,
            Response::Done
        );
        assert_eq!(
            connection
                .handle(&policy, &mut services, &Request::StopZapret {})
                .0,
            Response::Refused {
                reason: Refusal::NotRunning
            }
        );
        assert_eq!(
            connection.handle(&policy, &mut services, &HELLO).0,
            Response::Refused {
                reason: Refusal::Failed
            }
        );
        assert_eq!(services.0, ["start-tun"]);
    }

    #[test]
    fn zapret_belongs_to_the_connection_that_started_it() {
        let policy = policy(false);
        let settings = Settings {
            strategy: bydlo_runtime::zapret::Strategy::GENERAL,
            game_filter: bydlo_runtime::zapret::GameFilter::Off,
            include: String::new(),
            exclude: String::new(),
        };
        let start = Request::StartZapret { settings };
        let mut services = Recorder::default();
        let mut owner = Connection::default();
        let mut other = Connection::default();
        owner.handle(&policy, &mut services, &HELLO);
        other.handle(&policy, &mut services, &HELLO);
        assert_eq!(
            owner.handle(&policy, &mut services, &start).0,
            Response::Done
        );
        assert_eq!(
            other
                .handle(&policy, &mut services, &Request::StopZapret {})
                .0,
            Response::Refused {
                reason: Refusal::NotRunning
            }
        );
        other.disconnect(&mut services);
        assert_eq!(services.0, ["start-zapret"]);
        owner.disconnect(&mut services);
        owner.disconnect(&mut services);
        assert_eq!(services.0, ["start-zapret", "stop-zapret"]);
    }

    #[test]
    fn unavailable_services_change_nothing() {
        let mut services = Unavailable;
        let mut connection = Connection::default();
        let policy = policy(false);
        connection.handle(&policy, &mut services, &HELLO);
        assert_eq!(
            connection.handle(&policy, &mut services, &start_tun()).0,
            Response::Refused {
                reason: Refusal::Unsupported
            }
        );
    }
}
