use super::*;

#[test]
fn failed_table_removal_does_not_leave_child_running() {
    let (mut session, settings) = fixture(Platform::Linux);
    session.start(&settings).unwrap();
    session.backend.fail = Some("rollback");
    assert_eq!(session.stop(), Err(Error::Cleanup));
    assert_eq!(session.start(&settings), Err(Error::Busy));
    session.stop().unwrap();
    assert_eq!(
        session.backend.calls,
        [
            "prepare", "spawn", "install", "rollback", "wait", "rollback", "finish"
        ]
    );
}

struct Fake {
    platform: Platform,
    driver: Driver,
    fail: Option<&'static str>,
    calls: Vec<&'static str>,
}

impl Fake {
    fn record(&mut self, op: &'static str) -> Result<(), ()> {
        self.calls.push(op);
        if self.fail == Some(op) {
            self.fail = None;
            Err(())
        } else {
            Ok(())
        }
    }
}
impl Backend for Fake {
    type Failure = ();
    fn platform(&self) -> Platform {
        self.platform
    }
    fn prepare(&mut self, _: &Plan) -> Result<Driver, ()> {
        self.record("prepare")?;
        Ok(self.driver)
    }
    fn spawn(&mut self, _: &Plan) -> Result<(), ()> {
        self.record("spawn")
    }
    fn install_table(&mut self, _: &Firewall) -> Result<(), ()> {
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

fn fixture(platform: Platform) -> (Session<Fake>, Settings) {
    let backend = Fake {
        platform,
        driver: Driver::Absent,
        fail: None,
        calls: vec![],
    };
    let settings = Settings {
        strategy: platform.strategies()[0],
        game_filter: GameFilter::Off,
        include: String::new(),
        exclude: String::new(),
    };
    (Session::new(backend, SafetyPolicy::default()), settings)
}

#[test]
fn safety_and_validation_precede_operations() {
    let (mut session, mut settings) = fixture(Platform::Linux);
    for policy in [
        SafetyPolicy::from_sources(|_| None, ["--mock"]),
        SafetyPolicy::from_sources(|_| Some("1".into()), [""]),
    ] {
        session.policy = policy;
        assert!(matches!(session.start(&settings), Err(Error::Safety(_))));
        assert!(matches!(session.stop(), Err(Error::Safety(_))));
    }
    session.policy = SafetyPolicy::default();
    settings.include = "bad/path".into();
    assert!(matches!(session.start(&settings), Err(Error::Config(_))));
    assert!(session.backend.calls.is_empty());
}

#[test]
fn only_unload_after_exit_and_retry_failed_steps() {
    let (mut session, settings) = fixture(Platform::Windows);
    session.start(&settings).unwrap();
    assert_eq!(session.start(&settings), Err(Error::Busy));
    for step in ["wait", "unload", "finish"] {
        session.backend.fail = Some(step);
        assert_eq!(session.stop(), Err(Error::Cleanup));
        assert_eq!(session.start(&settings), Err(Error::Busy));
    }
    session.stop().unwrap();
    session.stop().unwrap();
    assert_eq!(
        session.backend.calls,
        [
            "prepare", "spawn", "wait", "wait", "unload", "unload", "finish", "finish"
        ]
    );
}

#[test]
fn failed_spawn_preserves_existing_driver() {
    let (mut session, settings) = fixture(Platform::Windows);
    session.backend.driver = Driver::PreExisting;
    session.backend.fail = Some("spawn");
    assert_eq!(session.start(&settings), Err(Error::Start));
    assert_eq!(
        session.backend.calls,
        ["prepare", "spawn", "wait", "finish"]
    );
}

#[test]
fn linux_rolls_back_before_stopping() {
    for failed in [false, true] {
        let (mut session, settings) = fixture(Platform::Linux);
        if failed {
            session.backend.fail = Some("install");
            assert_eq!(session.start(&settings), Err(Error::Firewall));
        } else {
            session.start(&settings).unwrap();
        }
        session.stop().unwrap();
        assert_eq!(
            session.backend.calls,
            ["prepare", "spawn", "install", "rollback", "wait", "finish"]
        );
    }
}

#[test]
fn tpws_keeps_running_while_its_rules_remain() {
    let (mut session, settings) = fixture(Platform::MacOs);
    session.start(&settings).unwrap();
    session.backend.fail = Some("rollback");
    // Without tpws the redirected connections would go nowhere.
    assert_eq!(session.stop(), Err(Error::Cleanup));
    assert_eq!(
        session.backend.calls,
        ["prepare", "spawn", "install", "rollback"]
    );
    session.stop().unwrap();
    assert_eq!(session.backend.calls[4..], ["rollback", "wait", "finish"]);
}
