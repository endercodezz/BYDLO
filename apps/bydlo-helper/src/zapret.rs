//! Adds a Zapret session to the TUN services. Only one of them runs at a time,
//! so the reported activity always names the owner of the network changes.
use crate::dispatch::Services;
use bydlo_ipc::{Activity, Config, Refusal, TunEngine};
use bydlo_runtime::zapret::{Backend, Error, Session, Settings};

#[allow(missing_debug_implementations)]
pub struct WithZapret<S: Services, B: Backend> {
    inner: S,
    zapret: Session<B>,
    cleanup_pending: bool,
}

impl<S: Services, B: Backend> WithZapret<S, B> {
    pub fn new(inner: S, zapret: Session<B>) -> Self {
        Self {
            inner,
            zapret,
            cleanup_pending: false,
        }
    }
}

fn refusal(error: Error) -> Refusal {
    match error {
        Error::Safety(_) => Refusal::Safety,
        Error::Config(_) => Refusal::InvalidConfig,
        Error::Busy => Refusal::Busy,
        Error::Prepare => Refusal::Component,
        Error::Start | Error::Firewall | Error::Cleanup => Refusal::Failed,
    }
}

impl<S: Services, B: Backend> Services for WithZapret<S, B> {
    fn alive(&self) -> bool {
        if self.zapret.active() {
            self.zapret.alive()
        } else {
            self.inner.alive()
        }
    }
    fn activity(&self) -> Activity {
        if self.cleanup_pending {
            Activity::Recovering
        } else if self.zapret.active() {
            Activity::Zapret
        } else {
            self.inner.activity()
        }
    }
    fn dns_unchanged(&self) -> bool {
        self.inner.dns_unchanged()
    }
    fn start_tun(
        &mut self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<(), Refusal> {
        if self.zapret.active() {
            return Err(Refusal::Busy);
        }
        self.inner.start_tun(engine, version, config)
    }
    fn stop_tun(&mut self) -> Result<(), Refusal> {
        self.inner.stop_tun()
    }
    fn install_driver(&mut self, engine: TunEngine) -> Result<(), Refusal> {
        if self.activity() != Activity::Idle {
            return Err(Refusal::Busy);
        }
        self.inner.install_driver(engine)
    }
    fn start_zapret(&mut self, settings: &Settings) -> Result<(), Refusal> {
        if self.inner.activity() != Activity::Idle {
            return Err(Refusal::Busy);
        }
        let result = self.zapret.start(settings);
        // A failed launch can itself fail to roll back. Busy is not a failed cleanup.
        if matches!(result, Err(Error::Cleanup)) {
            self.cleanup_pending = true;
        }
        result.map_err(refusal)
    }
    fn stop_zapret(&mut self) -> Result<(), Refusal> {
        if !self.zapret.active() {
            return Err(Refusal::NotRunning);
        }
        let result = self.zapret.stop();
        self.cleanup_pending = result.is_err();
        result.map_err(refusal)
    }
    fn restore_network(&mut self) -> Result<(), Refusal> {
        // A pending Zapret cleanup is finished first; it never touches the TUN journal.
        if self.zapret.active() {
            if !self.cleanup_pending {
                return Err(Refusal::Busy);
            }
            self.stop_zapret()?;
        }
        self.inner.restore_network()
    }
}

impl<S: Services, B: Backend> Drop for WithZapret<S, B> {
    fn drop(&mut self) {
        if self.zapret.active() {
            let _ = self.zapret.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::Unavailable;
    use bydlo_runtime::{
        safety::SafetyPolicy,
        zapret::{Driver, GameFilter, Nft, Plan, Platform},
    };
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct State {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        dead: bool,
    }
    #[derive(Default, Clone)]
    struct Fake(Rc<RefCell<State>>);
    impl Fake {
        fn record(&mut self, op: &'static str) -> Result<(), ()> {
            let mut state = self.0.borrow_mut();
            state.calls.push(op);
            if state.fail == Some(op) {
                state.fail = None;
                return Err(());
            }
            Ok(())
        }
    }
    impl Backend for Fake {
        type Failure = ();
        fn platform(&self) -> Platform {
            Platform::Windows
        }
        fn alive(&self) -> bool {
            !self.0.borrow().dead
        }
        fn prepare(&mut self, _: &Plan) -> Result<Driver, ()> {
            self.record("prepare").map(|()| Driver::Absent)
        }
        fn spawn(&mut self, _: &Plan) -> Result<(), ()> {
            self.record("spawn")
        }
        fn install_table(&mut self, _: &Nft) -> Result<(), ()> {
            self.record("install")
        }
        fn remove_owned_table(&mut self) -> Result<(), ()> {
            self.record("rollback")
        }
        fn stop_child(&mut self) -> Result<(), ()> {
            self.record("wait")
        }
        fn unload_owned_driver(&mut self) -> Result<(), ()> {
            self.record("unload")
        }
        fn finish(&mut self) -> Result<(), ()> {
            self.record("finish")
        }
    }

    /// Reports an active TUN session without touching anything.
    struct Tun(Activity);
    impl Services for Tun {
        fn activity(&self) -> Activity {
            self.0
        }
        fn install_driver(&mut self, engine: TunEngine) -> Result<(), Refusal> {
            assert_eq!(engine, TunEngine::OpenVpn);
            Ok(())
        }
        fn start_tun(&mut self, _: TunEngine, _: &str, _: &Config) -> Result<(), Refusal> {
            self.0 = Activity::Tun;
            Ok(())
        }
        fn stop_tun(&mut self) -> Result<(), Refusal> {
            self.0 = Activity::Idle;
            Ok(())
        }
        fn start_zapret(&mut self, _: &Settings) -> Result<(), Refusal> {
            unreachable!()
        }
        fn stop_zapret(&mut self) -> Result<(), Refusal> {
            unreachable!()
        }
        fn restore_network(&mut self) -> Result<(), Refusal> {
            Ok(())
        }
    }

    fn settings() -> Settings {
        Settings {
            strategy: Platform::Windows.strategies()[0],
            game_filter: GameFilter::Off,
            include: String::new(),
            exclude: String::new(),
        }
    }

    fn services<S: Services>(inner: S) -> (WithZapret<S, Fake>, Fake) {
        let fake = Fake::default();
        let session = Session::new(fake.clone(), SafetyPolicy::default());
        (WithZapret::new(inner, session), fake)
    }

    #[test]
    fn driver_request_reaches_the_wrapped_idle_service_only() {
        use crate::dispatch::Connection;
        use bydlo_ipc::{PROTOCOL_VERSION, Request, Response};

        let mut client = Connection::default();
        let policy = SafetyPolicy::default();
        let mut both = services(Tun(Activity::Idle)).0;
        client.handle(
            &policy,
            &mut both,
            &Request::Hello {
                protocol: PROTOCOL_VERSION,
            },
        );
        let request = Request::InstallDriver {
            engine: TunEngine::OpenVpn,
        };
        assert_eq!(
            client.handle(&policy, &mut both, &request).0,
            Response::Done
        );
        both.inner.0 = Activity::Tun;
        assert_eq!(
            client.handle(&policy, &mut both, &request).0,
            Response::Refused {
                reason: Refusal::Busy
            }
        );
    }

    #[test]
    fn zapret_and_tun_exclude_each_other() {
        let (mut both, fake) = services(Tun(Activity::Idle));
        both.start_zapret(&settings()).unwrap();
        assert_eq!(both.activity(), Activity::Zapret);
        assert_eq!(both.restore_network(), Err(Refusal::Busy));
        assert_eq!(both.install_driver(TunEngine::OpenVpn), Err(Refusal::Busy));
        let config = Config(String::new());
        assert_eq!(
            both.start_tun(TunEngine::SingBox, "", &config),
            Err(Refusal::Busy)
        );
        both.stop_zapret().unwrap();
        assert_eq!(both.activity(), Activity::Idle);
        assert_eq!(both.stop_zapret(), Err(Refusal::NotRunning));
        both.start_tun(TunEngine::SingBox, "", &config).unwrap();
        assert_eq!(both.start_zapret(&settings()), Err(Refusal::Busy));
        assert_eq!(
            fake.0.borrow().calls,
            ["prepare", "spawn", "wait", "unload", "finish"]
        );
    }

    #[test]
    fn failed_cleanup_stays_reported_until_retried() {
        let (mut both, fake) = services(Unavailable);
        both.start_zapret(&settings()).unwrap();
        fake.0.borrow_mut().fail = Some("unload");
        assert_eq!(both.stop_zapret(), Err(Refusal::Failed));
        assert_eq!(both.activity(), Activity::Recovering);
        assert_eq!(both.install_driver(TunEngine::OpenVpn), Err(Refusal::Busy));
        assert_eq!(both.start_zapret(&settings()), Err(Refusal::Busy));
        fake.0.borrow_mut().dead = true;
        assert!(!both.alive());
        // Unavailable refuses a restore, but the Zapret cleanup runs first.
        assert_eq!(both.restore_network(), Err(Refusal::Unsupported));
        assert_eq!(both.activity(), Activity::Idle);
    }

    #[test]
    fn mock_and_safe_dev_refuse_before_any_backend_call() {
        let fake = Fake::default();
        let policy = SafetyPolicy::from_sources(|_| Some("1".into()), [""]);
        let mut both = WithZapret::new(Unavailable, Session::new(fake.clone(), policy));
        assert_eq!(both.start_zapret(&settings()), Err(Refusal::Safety));
        assert_eq!(both.activity(), Activity::Idle);
        assert!(fake.0.borrow().calls.is_empty());
    }
}
