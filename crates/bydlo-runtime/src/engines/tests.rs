use super::*;
use bydlo_core::{generate::Routing, import::parse_link, profile::ImportedProfile};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
struct Fake {
    tun: Option<bydlo_ipc::TunEngine>,
    starts: usize,
    stops: Arc<AtomicUsize>,
    hang_start: bool,
    hang_stop: bool,
    crash: bool,
    lives: Duration,
    unsuitable: bool,
    restart_error: Option<Error>,
    /// Errors of the first starts, the last one first.
    first_errors: Vec<Error>,
}
struct Child {
    stops: Arc<AtomicUsize>,
    hang: bool,
    /// Exits after this time.
    crash: Option<Duration>,
}
impl Runner for Fake {
    type Child = Child;
    async fn launch_tun(
        &mut self,
        req: TunRequest,
        _: broadcast::Sender<Event>,
    ) -> Result<Child, Error> {
        self.tun = Some(req.engine);
        let kind = match req.engine {
            bydlo_ipc::TunEngine::SingBox => Kind::SingBox,
            bydlo_ipc::TunEngine::Xray => Kind::Xray,
            bydlo_ipc::TunEngine::AmneziaWg => {
                let wg = bydlo_core::tunnel_import::wireguard(req.config.expose()).unwrap();
                assert!(generate::amneziawg(&wg).is_ok());
                assert_eq!(wg.awg["Jc"], "3");
                assert_eq!(
                    req.version,
                    Package::current(Id::AmneziaWg).unwrap().version()
                );
                return Ok(Child {
                    stops: self.stops.clone(),
                    hang: false,
                    crash: None,
                });
            }
            bydlo_ipc::TunEngine::OpenVpn => {
                assert!(req.config.expose().starts_with("client\ndev tun\n"));
                return Ok(Child {
                    stops: self.stops.clone(),
                    hang: false,
                    crash: None,
                });
            }
        };
        assert_eq!(req.version, kind.schema());
        assert!(req.config.expose().contains("\"tun\""));
        Ok(Child {
            stops: self.stops.clone(),
            hang: false,
            crash: None,
        })
    }
    async fn launch(&mut self, plan: Plan, _: broadcast::Sender<Event>) -> Result<Child, Error> {
        self.starts += 1;
        if let Some(error) = self.restart_error {
            match self.starts {
                1 => self.crash = true,
                2 | 3 => return Err(error),
                _ => self.crash = false,
            }
        }
        if let Some(error) = self.first_errors.pop() {
            return Err(error);
        }
        if self.unsuitable {
            return Err(Error::Version);
        }
        assert!(plan.config.expose().contains("fake-secret"));
        if self.hang_start {
            std::future::pending::<()>().await
        }
        Ok(Child {
            stops: self.stops.clone(),
            hang: self.hang_stop,
            crash: self.crash.then_some(self.lives),
        })
    }
}
impl Process for Child {
    async fn wait(&mut self) -> Result<(), Error> {
        if let Some(lives) = self.crash {
            tokio::task::yield_now().await;
            if !lives.is_zero() {
                tokio::time::sleep(lives).await;
            }
            Ok(())
        } else {
            std::future::pending().await
        }
    }
    async fn stop_tree(&mut self) -> Result<(), Error> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        if self.hang {
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}
fn profile() -> ImportedProfile {
    parse_link("https://user:fake-secret@example.org:443").unwrap()
}
fn request<'a>(profile: &'a ImportedProfile, data: &'a Path) -> Connection<'a> {
    Connection {
        profile,
        data,
        mode: Mode::Proxy(1080.try_into().unwrap()),
        routing: Routing::All,
        selection: None,
        own: Own::default(),
    }
}
fn local<'a>(profile: &'a ImportedProfile, tmp: &'a tempfile::TempDir) -> Connection<'a> {
    let mut c = request(profile, tmp.path());

    c.selection = Some(Kind::SingBox);
    c.own.sing_box = Some(Path::new("Cargo.toml"));
    c.own.xray = Some(Path::new("Cargo.toml"));
    c
}
#[tokio::test]
async fn restart_stops_tree_and_supports_both_engines() {
    let p = profile();
    let tmp = tempfile::tempdir().unwrap();
    let mut c = local(&p, &tmp);
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    let mut logs = s.logs();
    s.start(&c).await.unwrap();
    assert_eq!(s.start(&c).await, Err(Error::Busy));
    c.selection = Some(Kind::Xray);
    s.stop().await.unwrap();
    s.start(&c).await.unwrap();
    assert_eq!(*s.state().borrow(), State::Running);
    s.stop().await.unwrap();
    s.stop().await.unwrap();
    assert_eq!(s.runner.starts, 2);
    assert_eq!(s.runner.stops.load(Ordering::SeqCst), 2);
    assert_eq!(*s.state().borrow(), State::Stopped);
    for event in [
        Event::Started,
        Event::Stopped,
        Event::Started,
        Event::Stopped,
    ] {
        assert_eq!(logs.try_recv().unwrap(), event)
    }
}
#[tokio::test]
async fn own_engine_is_never_replaced_or_elevated() {
    let p = profile();
    let tmp = tempfile::tempdir().unwrap();
    let mut c = request(&p, tmp.path());
    // The bundled engines are missing here too, but the error names the user's file.
    c.own.sing_box = Some(Path::new("no-such-file"));
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    assert_eq!(s.start(&c).await, Err(Error::OwnMissing));
    // The only own engine is used before the bundled sing-box.
    c.own = Own {
        xray: Some(Path::new("Cargo.toml")),
        ..Own::default()
    };
    s.start(&c).await.unwrap();
    s.stop().await.unwrap();
    s.runner.unsuitable = true;
    assert_eq!(s.start(&c).await, Err(Error::OwnUnsuitable));
    let starts = s.runner.starts;
    s.elevated = true;
    assert_eq!(s.start(&c).await, Err(Error::Elevated));
    assert_eq!(s.runner.starts, starts);
}
#[tokio::test]
async fn own_json_runs_only_as_a_local_proxy_without_administrator_rights() {
    let text = r#"{"outbounds":[{"type":"trojan","server":"example.org","server_port":443,"password":"fake-secret"}]}"#;
    let p = bydlo_core::custom::profile(Kind::SingBox, text, None).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut c = local(&p, &tmp);
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    s.start(&c).await.unwrap();
    s.stop().await.unwrap();
    c.selection = Some(Kind::Xray);
    assert!(matches!(s.start(&c).await, Err(Error::Config(_))));
    c.selection = Some(Kind::SingBox);
    s.elevated = true;
    assert_eq!(s.start(&c).await, Err(Error::Elevated));
    s.elevated = false;
    // Device mode has a bundled engine and still never reaches the helper.
    c.own = Own::default();
    c.mode = Mode::Tun;
    let component = Component::current(Kind::SingBox).unwrap();
    let root = tmp
        .path()
        .join("components/sing-box")
        .join(component.package().sha256());
    std::fs::create_dir_all(&root).unwrap();
    let name = format!("sing-box{}", std::env::consts::EXE_SUFFIX);
    std::fs::write(root.join(name), b"fake").unwrap();
    assert!(matches!(s.start(&c).await, Err(Error::Config(_))));
    assert_eq!((s.runner.starts, s.runner.tun), (1, None));
}
#[tokio::test]
async fn timeout_and_unexpected_exit_are_observable() {
    let p = profile();
    let tmp = tempfile::tempdir().unwrap();
    let c = local(&p, &tmp);
    let mut s = Supervisor::new(
        SafetyPolicy::default(),
        Fake {
            hang_start: true,
            ..Fake::default()
        },
    );
    s.start_limit = Duration::from_millis(5);
    assert_eq!(s.start(&c).await, Err(Error::StartTimeout));
    s.runner.hang_start = false;
    s.runner.hang_stop = true;
    s.stop_limit = Duration::from_millis(5);
    s.start(&c).await.unwrap();
    assert_eq!(s.stop().await, Err(Error::StopTimeout));
    assert_eq!(*s.state().borrow(), State::Failed(Error::StopTimeout));
    s.runner.crash = true;
    s.start(&c).await.unwrap();
    let mut states = s.state();
    timeout(
        Duration::from_secs(1),
        states.wait_for(|s| *s == State::Failed(Error::Exited)),
    )
    .await
    .unwrap()
    .unwrap();
}
#[tokio::test]
async fn safety_precedes_resolution_and_mock_needs_no_install() {
    let p = profile();
    let tmp = tempfile::tempdir().unwrap();
    let mut c = request(&p, tmp.path());
    c.selection = None;
    let policy = SafetyPolicy::from_sources(
        |k| (k == crate::safety::SAFE_DEV_VAR).then(|| "1".into()),
        [] as [&str; 0],
    );
    let mut s = Supervisor::new(policy, Fake::default());
    assert!(matches!(s.start(&c).await, Err(Error::Safety(_))));
    assert_eq!(s.runner.starts, 0);
    let mut mock = session(SafetyPolicy::from_sources(
        |k| (k == crate::safety::SAFE_DEV_VAR).then(|| "1".into()),
        ["--mock"],
    ));
    mock.start(&c).await.unwrap();
    assert_eq!(*mock.state().borrow(), State::Running);
    mock.stop().await.unwrap();
    let mut missing = Supervisor::new(SafetyPolicy::default(), Fake::default());
    assert!(matches!(missing.start(&c).await, Err(Error::Missing(_))));
    assert_eq!(missing.runner.starts, 0);
}
#[tokio::test]
async fn tun_requires_managed_component_and_never_uses_local_runner() {
    let p = profile();
    let tmp = tempfile::tempdir().unwrap();
    let mut c = local(&p, &tmp);
    c.mode = Mode::Tun;
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    assert_eq!(s.start(&c).await, Err(Error::CustomTun));
    c.selection = None;
    c.own = Own::default();
    for (kind, name) in [(Kind::Xray, "xray"), (Kind::SingBox, "sing-box")] {
        let component = Component::current(kind).unwrap();
        let root = tmp
            .path()
            .join("components")
            .join(name)
            .join(component.package().sha256());
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)),
            b"fake",
        )
        .unwrap();
        s.start(&c).await.unwrap();
        assert_eq!(s.runner.tun, Some(tun_engine(kind)));
        assert_eq!(s.runner.starts, 0);
        s.stop().await.unwrap();
    }
}

#[tokio::test]
async fn cancelling_start_or_stop_never_allows_overlapping_children() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let c = local(&p, &tmp);
    let mut s = Supervisor::new(
        SafetyPolicy::default(),
        Fake {
            hang_start: true,
            ..Fake::default()
        },
    );
    assert!(futures_util::poll!(Box::pin(s.start(&c))).is_pending());
    assert_eq!(*s.state().borrow(), State::Stopped);
    s.runner.hang_start = false;
    s.start(&c).await.unwrap();
    assert!(futures_util::poll!(Box::pin(s.stop())).is_pending());
    assert_eq!(s.start(&c).await, Err(Error::Busy));
    s.stop().await.unwrap();
    assert_eq!(s.runner.stops.load(Ordering::SeqCst), 1);
}

#[derive(Default)]
struct Network {
    applied: usize,
    restored: usize,
    lost: bool,
}
impl guardian::Network for Network {
    async fn lost(&mut self) -> Result<(), Error> {
        if !self.lost {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn enable(&mut self, _: NonZeroU16) -> Result<(), Error> {
        self.applied += 1;
        Ok(())
    }
    async fn rollback(&mut self) -> Result<(), Error> {
        self.restored += 1;
        Ok(())
    }
}

#[tokio::test]
async fn guardian_stops_the_engine_when_the_helper_connection_is_lost() {
    let tmp = tempfile::tempdir().unwrap();
    let mut runner = Fake::default();
    let mut network = Network {
        lost: true,
        ..Network::default()
    };
    let (_owner, exit) = oneshot::channel();
    let (confirm, rx) = oneshot::channel();
    confirm.send(()).unwrap();
    let result = guardian::supervise(
        &mut runner,
        local(&profile(), &tmp).prepare().await.unwrap(),
        exit,
        Vec::new(),
        Some((&mut network, rx)),
    )
    .await;
    assert_eq!(result, Ok(()));
    assert_eq!((network.applied, network.restored), (1, 1));
    assert_eq!(runner.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn guardian_keeps_tray_session_and_rolls_back_on_owner_loss_or_each_crash() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let mut network = Network::default();
    let mut runner = Fake::default();
    for attempt in 1..=4 {
        let plan = local(&p, &tmp).prepare().await.unwrap();
        let (owner, exit) = oneshot::channel();
        let (confirm, rx) = oneshot::channel();
        confirm.send(()).unwrap();
        runner.crash = attempt > 1;
        let stops = runner.stops.clone();
        let mut task = Box::pin(guardian::supervise(
            &mut runner,
            plan,
            exit,
            Vec::new(),
            Some((&mut network, rx)),
        ));
        if attempt == 1 {
            assert!(futures_util::poll!(&mut task).is_pending());
            assert_eq!(stops.load(Ordering::SeqCst), 0);
            drop(owner);
        }
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stops.load(Ordering::SeqCst), attempt);
        assert_eq!((network.applied, network.restored), (attempt, attempt));
    }
}

#[tokio::test]
async fn cancelled_owner_cannot_confirm_delayed_proxy_activation() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let mut network = Network::default();
    for pending in [true, false] {
        let mut runner = Fake {
            hang_start: pending,
            ..Default::default()
        };
        let plan = local(&p, &tmp).prepare().await.unwrap();
        let (owner, exit) = oneshot::channel();
        let (confirm, rx) = oneshot::channel();
        let mut task = Box::pin(guardian::supervise(
            &mut runner,
            plan,
            exit,
            Vec::new(),
            Some((&mut network, rx)),
        ));
        assert!(futures_util::poll!(&mut task).is_pending());
        drop(owner);
        drop(confirm);
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runner.stops.load(Ordering::SeqCst), usize::from(!pending));
    }
    assert_eq!((network.applied, network.restored), (0, 0));
}
#[tokio::test]
async fn retry_budget_reaps_each_crash_and_stops_at_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    for retries in [0, 3] {
        let s = Supervisor::new(
            SafetyPolicy::default(),
            Fake {
                crash: true,
                ..Default::default()
            },
        );
        let mut events = s.logs();
        let (_tx, rx) = oneshot::channel();
        let (first_start, connected) = oneshot::channel();
        let result = timeout(
            Duration::from_secs(2),
            run_tracked(
                s,
                &local(&p, &tmp),
                retries,
                Duration::ZERO,
                rx,
                Some(first_start),
                Startup::default(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result, Err(Error::Exited));
        connected.await.unwrap();
        for _ in 0..=retries {
            assert_eq!(events.try_recv().unwrap(), Event::Started);
            assert_eq!(events.try_recv().unwrap(), Event::Error);
        }
        assert!(events.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn failed_restarts_consume_one_attempt_each() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let c = local(&p, &tmp);
    for error in [
        Error::Process,
        Error::StartTimeout,
        Error::Config(generate::Error::Option),
        Error::Proxy,
    ] {
        let s = Supervisor::new(
            SafetyPolicy::default(),
            Fake {
                restart_error: Some(error),
                ..Default::default()
            },
        );
        let mut events = s.logs();
        let (tx, rx) = oneshot::channel();
        let start = tokio::time::Instant::now();
        let task = run_connection(s, &c, 3, Duration::from_secs(2), rx);
        if matches!(error, Error::Process | Error::StartTimeout) {
            let (result, ()) = tokio::join!(task, async {
                for expected in [Event::Started, Event::Error, Event::Started] {
                    assert_eq!(events.recv().await.unwrap(), expected);
                }
                assert_eq!(start.elapsed(), Duration::from_secs(14));
                tx.send(()).unwrap();
            });
            result.unwrap();
        } else {
            assert_eq!(task.await, Err(error));
            assert_eq!(start.elapsed(), Duration::from_secs(2));
        }
    }
}

/// #941: at login the network and the helper may not be ready yet.
#[tokio::test(start_paused = true)]
async fn a_connection_at_launch_waits_for_the_network() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let c = local(&p, &tmp);
    let run = |errors: Vec<Error>, startup: Startup, rx, first| {
        let s = Supervisor::new(
            SafetyPolicy::default(),
            Fake {
                first_errors: errors,
                ..Default::default()
            },
        );
        run_tracked(s, &c, 0, RECONNECT_DELAY, rx, Some(first), startup)
    };
    let begin = tokio::time::Instant::now;

    // Two failed starts, then a connection.
    let (stop, rx) = oneshot::channel();
    let (first, connected) = oneshot::channel();
    let startup = Startup::patient();
    let waiting = startup.waiting.clone();
    let start = begin();
    let errors = vec![Error::HelperUnavailable, Error::Process];
    let (result, ()) = tokio::join!(run(errors, startup, rx, first), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(waiting.load(Ordering::Relaxed));
        connected.await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 2 + 4);
        assert!(!waiting.load(Ordering::Relaxed));
        stop.send(()).unwrap();
    });
    assert_eq!(result, Ok(()));

    // Cancelling ends the wait at once.
    let (stop, rx) = oneshot::channel();
    let (first, _connected) = oneshot::channel();
    let start = begin();
    let errors = vec![Error::Process; 9];
    let (result, ()) = tokio::join!(run(errors, Startup::patient(), rx, first), async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        stop.send(()).unwrap();
    });
    assert_eq!(result, Ok(()));
    assert_eq!(start.elapsed().as_secs(), 3);

    // The wait has a limit, a permanent error and the button have none.
    for (error, startup, seconds) in [
        (Error::Process, Startup::patient(), 2 + 4 + 8 + 16 + 32),
        (Error::Proxy, Startup::patient(), 0),
        (Error::HelperRequired, Startup::patient(), 0),
        (Error::Process, Startup::default(), 0),
    ] {
        let (_stop, rx) = oneshot::channel();
        let (first, _connected) = oneshot::channel();
        let start = begin();
        let result = run(vec![error; 9], startup, rx, first).await;
        assert_eq!(result, Err(error));
        assert_eq!(start.elapsed().as_secs(), seconds);
    }
}

/// #925: a stable connection is not the same outage as the previous one.
#[tokio::test(start_paused = true)]
async fn a_stable_connection_restores_the_retry_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let c = local(&p, &tmp);
    for (lives, stable) in [(59, false), (60, true)] {
        let lives = Duration::from_secs(lives);
        let s = Supervisor::new(
            SafetyPolicy::default(),
            Fake {
                crash: true,
                lives,
                ..Default::default()
            },
        );
        let mut events = s.logs();
        let (tx, rx) = oneshot::channel();
        let start = tokio::time::Instant::now();
        let task = run_connection(s, &c, 3, Duration::from_secs(2), rx);
        if stable {
            let (result, ()) = tokio::join!(task, async {
                for _ in 0..10 {
                    assert_eq!(events.recv().await.unwrap(), Event::Started);
                    assert_eq!(events.recv().await.unwrap(), Event::Error);
                }
                // The pause does not grow either.
                assert_eq!(start.elapsed().as_secs(), 10 * 60 + 9 * 2);
                tx.send(()).unwrap();
            });
            result.unwrap();
        } else {
            assert_eq!(task.await, Err(Error::Exited));
            assert_eq!(start.elapsed().as_secs(), 4 * 59 + 2 + 4 + 8);
        }
    }
}

#[tokio::test]
async fn owner_loss_during_retry_delay_cancels_the_next_start() {
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let c = local(&p, &tmp);
    let s = Supervisor::new(
        SafetyPolicy::default(),
        Fake {
            crash: true,
            ..Default::default()
        },
    );
    let mut events = s.logs();
    let (tx, rx) = oneshot::channel();
    let mut task = Box::pin(run_connection(s, &c, 3, Duration::from_secs(60), rx));
    tokio::select! {
        result = &mut task => panic!("early exit {result:?}"),
        _ = async {
            assert_eq!(events.recv().await.unwrap(),Event::Started);
            assert_eq!(events.recv().await.unwrap(),Event::Error);
        } => (),
    }
    assert!(futures_util::poll!(&mut task).is_pending());
    drop(tx);
    timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn partial_proxy_activation_is_reverted_before_returning() {
    struct Partial(bool);
    impl guardian::Network for Partial {
        async fn enable(&mut self, _: NonZeroU16) -> Result<(), Error> {
            self.0 = true;
            Err(Error::Proxy)
        }
        async fn rollback(&mut self) -> Result<(), Error> {
            self.0 = false;
            Ok(())
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    let mut runner = Fake::default();
    let mut network = Partial(false);
    let (_owner, exit) = oneshot::channel();
    let (confirm, rx) = oneshot::channel();
    confirm.send(()).unwrap();
    let result = guardian::supervise(
        &mut runner,
        local(&p, &tmp).prepare().await.unwrap(),
        exit,
        Vec::new(),
        Some((&mut network, rx)),
    )
    .await;
    assert_eq!(result, Err(Error::Proxy));
    assert!(!network.0);
    assert_eq!(runner.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn each_reconnect_waits_for_guardian_cleanup_and_aborts_on_rollback_error() {
    #[derive(Clone, Default)]
    struct ProxyState {
        enabled: Arc<AtomicUsize>,
        restores: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
        fail: bool,
    }
    impl guardian::Network for ProxyState {
        async fn enable(&mut self, _: NonZeroU16) -> Result<(), Error> {
            assert_eq!(self.enabled.swap(1, Ordering::SeqCst), 0);
            Ok(())
        }
        async fn rollback(&mut self) -> Result<(), Error> {
            self.restores.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(Error::Proxy);
            }
            assert_eq!(self.enabled.swap(0, Ordering::SeqCst), 1);
            Ok(())
        }
    }
    struct Host(Option<Plan>, ProxyState);
    impl Process for Host {
        async fn wait(&mut self) -> Result<(), Error> {
            let mut runner = Fake {
                crash: true,
                stops: self.1.stops.clone(),
                ..Fake::default()
            };
            let (_owner, exit) = oneshot::channel();
            let (confirm, rx) = oneshot::channel();
            confirm.send(()).unwrap();
            guardian::supervise(
                &mut runner,
                self.0.take().unwrap(),
                exit,
                Vec::new(),
                Some((&mut self.1, rx)),
            )
            .await
        }
        async fn stop_tree(&mut self) -> Result<(), Error> {
            panic!("shutdown was not requested")
        }
    }
    impl Runner for ProxyState {
        type Child = Host;
        async fn launch(&mut self, plan: Plan, _: broadcast::Sender<Event>) -> Result<Host, Error> {
            assert_eq!(self.enabled.load(Ordering::SeqCst), 0);
            assert_eq!(
                self.stops.load(Ordering::SeqCst),
                self.restores.load(Ordering::SeqCst)
            );
            Ok(Host(Some(plan), self.clone()))
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let p = profile();
    for fail in [false, true] {
        let proxy = ProxyState {
            fail,
            ..Default::default()
        };
        let engine = Supervisor::new(SafetyPolicy::default(), proxy.clone());
        let (_tx, rx) = oneshot::channel();
        let result = timeout(
            Duration::from_secs(2),
            run_connection(engine, &local(&p, &tmp), 3, Duration::ZERO, rx),
        )
        .await
        .unwrap();
        assert_eq!(result, Err(if fail { Error::Proxy } else { Error::Exited }));
        let expected = if fail { 1 } else { 4 };
        assert_eq!(proxy.restores.load(Ordering::SeqCst), expected);
        assert_eq!(proxy.stops.load(Ordering::SeqCst), expected);
        assert_eq!(proxy.enabled.load(Ordering::SeqCst), usize::from(fail));
    }
}

#[tokio::test]
async fn amneziawg_revalidates_saved_profiles_and_only_uses_the_helper() {
    let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let text = format!(
        "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=203.0.113.7:51820\nAllowedIPs=0.0.0.0/0\n"
    );
    let mut p = crate::desktop::amneziawg_import(&text, None)
        .unwrap()
        .profiles
        .remove(0);
    let tmp = tempfile::tempdir().unwrap();
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    let result = s.start(&request(&p, tmp.path())).await;
    if cfg!(any(
        windows,
        target_os = "linux",
        all(target_os = "macos", target_arch = "aarch64")
    )) {
        result.unwrap();
        assert_eq!(s.runner.tun, Some(bydlo_ipc::TunEngine::AmneziaWg));
        s.stop().await.unwrap();
    } else {
        assert_eq!(result, Err(Error::Unsupported));
        assert_eq!(s.runner.tun, None);
    }
    assert_eq!(s.runner.starts, 0);
    assert!(s.journal.snapshot_since(0).is_none());
    p.credentials = Credentials::AmneziaWg(Secret::new(format!("{text}PostUp=x\n")));
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    assert!(matches!(
        s.start(&request(&p, tmp.path())).await,
        Err(Error::Config(_))
    ));
    assert_eq!(s.runner.tun, None);
}

#[tokio::test]
async fn openvpn_profiles_go_to_the_helper_as_validated_canonical_text() {
    let text = "client\ndev tun\nremote vpn.example.org 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nalice\nfake-secret\n</auth-user-pass>\n";
    let p = bydlo_core::openvpn::parse(text)
        .unwrap()
        .into_profile(None)
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let c = request(&p, tmp.path());
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    let result = s.start(&c).await;
    if cfg!(any(
        windows,
        target_os = "linux",
        all(target_os = "macos", target_arch = "aarch64")
    )) {
        result.unwrap();
        assert_eq!(s.runner.tun, Some(bydlo_ipc::TunEngine::OpenVpn));
        assert_eq!(s.runner.starts, 0);
        s.stop().await.unwrap();
    } else {
        assert_eq!(result, Err(Error::Unsupported));
        assert_eq!(s.runner.tun, None);
    }
    // A tampered stored config never reaches a runner.
    let mut bad = bydlo_core::openvpn::parse(text)
        .unwrap()
        .into_profile(None)
        .unwrap();
    bad.credentials = Credentials::OpenVpn(Secret::new(format!("{text}script-security 2\nup x\n")));
    let mut s = Supervisor::new(SafetyPolicy::default(), Fake::default());
    assert!(matches!(
        s.start(&request(&bad, tmp.path())).await,
        Err(Error::Config(_))
    ));
    assert_eq!(s.runner.tun, None);
    // Safe-dev refuses before anything else.
    let locked = SafetyPolicy::from_sources(
        |name| (name == "BYDLO_SAFE_DEV").then(|| "1".into()),
        std::iter::empty::<std::ffi::OsString>(),
    );
    let mut s = Supervisor::new(locked, Fake::default());
    assert!(matches!(s.start(&c).await, Err(Error::Safety(_))));
}
