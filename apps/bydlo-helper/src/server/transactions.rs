use super::*;
use crate::dispatch::Services;
use bydlo_helper::network::{Network, Platform};
use bydlo_ipc::{Activity, Config, PROTOCOL_VERSION, TunEngine};
use bydlo_runtime::recovery::{
    Backend, Lease,
    Resource::{self, *},
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type Snapshot = (Resource, u8);

#[derive(Clone, Default)]
struct Fake {
    values: Arc<Mutex<[u8; 4]>>,
    fail_restore: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    partial: bool,
}
impl Backend for Fake {
    type Snapshot = Snapshot;
    fn resource(value: &Snapshot) -> Resource {
        value.0
    }
    fn capture(&self, target: &Snapshot) -> io::Result<Snapshot> {
        Ok((target.0, self.values.lock().unwrap()[target.0 as usize]))
    }
    fn replace(&mut self, expected: &Snapshot, desired: &Snapshot) -> io::Result<bool> {
        let mut values = self.values.lock().unwrap();
        let value = &mut values[desired.0 as usize];
        if *value != expected.1 {
            return Ok(false);
        }
        if *desired == (Route, 0) && self.fail_restore.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        *value = desired.1;
        if self.partial && *desired == (Dns, 1) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(true)
    }
}
impl Platform for Fake {
    fn alive(&self) -> bool {
        !self.exited.load(Ordering::SeqCst)
    }
    fn plan(&self, _: TunEngine, _: &str, _: &Config) -> Result<Vec<Snapshot>, Refusal> {
        Ok(vec![(Tun, 1), (Route, 1), (Dns, 1), (Proxy, 1)])
    }
    fn plan_driver(engine: TunEngine) -> Result<Vec<Snapshot>, Refusal> {
        match engine {
            TunEngine::OpenVpn => Ok(vec![(Tun, 2), (Dns, 1)]),
            _ => Err(Refusal::Unsupported),
        }
    }
}
const HELLO: Request = Request::Hello {
    protocol: PROTOCOL_VERSION,
};
fn start() -> Request {
    Request::StartTun {
        engine: TunEngine::SingBox,
        version: "test".into(),
        config: Config("fake-secret".into()),
    }
}
fn policy() -> SafetyPolicy {
    SafetyPolicy::default()
}

#[tokio::test(start_paused = true)]
async fn disconnected_owner_recovers_without_another_ipc_request() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake::default();
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let mut owner = Connection::default();
    owner.handle(&policy(), &mut net, &HELLO);
    assert_eq!(
        owner.handle(&policy(), &mut net, &start()).0,
        Response::Done
    );
    os.fail_restore.store(true, Ordering::SeqCst);
    owner.disconnect(&mut net);
    assert_eq!(net.activity(), Activity::Recovering);
    assert_eq!(*os.values.lock().unwrap(), [0, 0, 1, 0]);

    let services = Arc::new(Shared::new(net));
    let task = tokio::spawn(retry_recovery(policy(), services.clone()));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    os.fail_restore.store(false, Ordering::SeqCst);
    // The failed first retry at 1s moves the next attempt to 3s.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(services.lock().unwrap().activity(), Activity::Recovering);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(services.lock().unwrap().activity(), Activity::Idle);
    assert_eq!(*os.values.lock().unwrap(), [0; 4]);
    task.abort();
}

/// Counts how often somebody looks at the state, and when it was restored.
struct Watched {
    activity: Activity,
    failures: usize,
    looks: Arc<AtomicUsize>,
    restores: Vec<tokio::time::Instant>,
}
impl Services for Watched {
    fn activity(&self) -> Activity {
        self.looks.fetch_add(1, Ordering::SeqCst);
        self.activity
    }
    fn start_tun(&mut self, _: TunEngine, _: &str, _: &Config) -> Result<(), Refusal> {
        panic!("not used")
    }
    fn stop_tun(&mut self) -> Result<(), Refusal> {
        self.activity = Activity::Recovering;
        Err(Refusal::Failed)
    }
    fn start_zapret(&mut self, _: &bydlo_runtime::zapret::Settings) -> Result<(), Refusal> {
        panic!("not used")
    }
    fn stop_zapret(&mut self) -> Result<(), Refusal> {
        panic!("not used")
    }
    fn restore_network(&mut self) -> Result<(), Refusal> {
        self.restores.push(tokio::time::Instant::now());
        if self.failures > 0 {
            self.failures -= 1;
            return Err(Refusal::Failed);
        }
        self.activity = Activity::Idle;
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn retry_sleeps_without_a_timer_until_a_rollback_fails() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let looks = Arc::new(AtomicUsize::new(0));
    let services = Arc::new(Shared::new(Watched {
        activity: Activity::Idle,
        failures: 7,
        looks: looks.clone(),
        restores: Vec::new(),
    }));
    let task = tokio::spawn(retry_recovery(policy(), services.clone()));
    let before = looks.load(Ordering::SeqCst);
    tokio::time::sleep(DAY).await;
    assert_eq!(looks.load(Ordering::SeqCst), before);

    // Twice: the first recovery must not reset or lengthen the pauses of the second one.
    for failures in [7, 1] {
        services.lock().unwrap().failures = failures;
        let failed = tokio::time::Instant::now();
        assert!(services.lock().unwrap().stop_tun().is_err());
        tokio::time::sleep(DAY).await;
        let restores = std::mem::take(&mut services.lock().unwrap().restores);
        let seconds: Vec<_> = restores
            .iter()
            .map(|at| at.duration_since(failed).as_secs())
            .collect();
        assert_eq!(seconds, [1, 3, 7, 15, 31, 63, 123, 183][..=failures]);
        assert_eq!(services.lock().unwrap().activity, Activity::Idle);
    }
    let before = looks.load(Ordering::SeqCst);
    tokio::time::sleep(DAY).await;
    assert_eq!(looks.load(Ordering::SeqCst), before);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_panic_during_an_operation_still_ends_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let net = Network::open(dir.path(), Fake::default(), policy()).unwrap();
    let services = Arc::new(Shared::new(net));
    let task = tokio::spawn(retry_recovery(policy(), services.clone()));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!task.is_finished());
    let broken = tokio::task::spawn_blocking(move || {
        let guard = services.lock().unwrap();
        assert_eq!(guard.activity(), Activity::Tun, "an operation failed");
    });
    assert!(broken.await.is_err());
    assert!(task.await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn delayed_retry_checks_policy_before_touching_pending_changes() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake::default();
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    net.start_tun(TunEngine::SingBox, "test", &Config(String::new()))
        .unwrap();
    os.fail_restore.store(true, Ordering::SeqCst);
    assert_eq!(net.stop_tun(), Err(Refusal::Failed));
    os.fail_restore.store(false, Ordering::SeqCst);
    let services = Arc::new(Shared::new(net));
    let blocked = SafetyPolicy::from_sources(|_| None, ["--mock"]);
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        retry_recovery(blocked, services.clone()),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    assert_eq!(services.lock().unwrap().activity(), Activity::Recovering);
    assert_eq!(*os.values.lock().unwrap(), [0, 0, 1, 0]);
}

#[tokio::test(start_paused = true)]
async fn retry_after_restart_respects_manual_recovery_and_new_owner() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake::default();
    {
        let mut lease = Lease::open(dir.path(), os.clone()).unwrap();
        lease
            .apply(vec![(Tun, 1), (Route, 1), (Dns, 1), (Proxy, 1)])
            .unwrap();
    }
    os.fail_restore.store(true, Ordering::SeqCst);
    let net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let services = Arc::new(Shared::new(net));
    let task = tokio::spawn(retry_recovery(policy(), services.clone()));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    os.fail_restore.store(false, Ordering::SeqCst);
    os.values.lock().unwrap()[Route as usize] = 9;
    {
        let mut net = services.lock().unwrap();
        net.restore_network().unwrap();
        assert_eq!(*os.values.lock().unwrap(), [0, 0, 9, 0]);
        net.start_tun(TunEngine::SingBox, "test", &Config(String::new()))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(65)).await;
    assert_eq!(services.lock().unwrap().activity(), Activity::Tun);
    assert_eq!(*os.values.lock().unwrap(), [1; 4]);
    services.lock().unwrap().stop_tun().unwrap();
    assert_eq!(*os.values.lock().unwrap(), [0, 0, 9, 0]);
    task.abort();
}

#[test]
fn startup_recovers_owned_changes_and_blocks_starts_until_retry() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake::default();
    {
        let mut lease = Lease::open(dir.path(), os.clone()).unwrap();
        lease.apply(vec![(Tun, 1), (Route, 1), (Dns, 1)]).unwrap();
    }
    os.values.lock().unwrap()[Dns as usize] = 9;
    os.fail_restore.store(true, Ordering::SeqCst);
    let mut network = Network::open(dir.path(), os.clone(), policy()).unwrap();
    assert_eq!(network.activity(), Activity::Recovering);
    assert_eq!(
        network.start_tun(TunEngine::SingBox, "test", &Config(String::new())),
        Err(Refusal::Busy)
    );
    assert_eq!(network.restore_network(), Err(Refusal::Failed));
    os.fail_restore.store(false, Ordering::SeqCst);
    network.restore_network().unwrap();
    network.restore_network().unwrap();
    assert_eq!(*os.values.lock().unwrap(), [0, 9, 0, 0]);
    assert_eq!(network.activity(), Activity::Idle);
}

#[test]
fn partial_start_never_leaves_a_session_or_secret_in_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake {
        partial: true,
        ..Default::default()
    };
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let mut c = Connection::default();
    c.handle(&policy(), &mut net, &HELLO);
    assert_eq!(
        c.handle(&policy(), &mut net, &start()).0,
        Response::Refused {
            reason: Refusal::Failed
        }
    );
    assert_eq!(net.activity(), Activity::Idle);
    assert_eq!(*os.values.lock().unwrap(), [0; 4]);
    assert!(
        !std::fs::read_to_string(dir.path().join("rollback.json"))
            .unwrap()
            .contains("fake-secret")
    );
}

#[test]
fn engine_exit_releases_the_owner_before_the_next_session() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake::default();
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let mut owner = Connection::default();
    owner.handle(&policy(), &mut net, &HELLO);
    assert_eq!(
        owner.handle(&policy(), &mut net, &start()).0,
        Response::Done
    );
    os.exited.store(true, Ordering::SeqCst);
    assert_eq!(
        owner.handle(&policy(), &mut net, &Request::Status {}).0,
        Response::Status {
            activity: Activity::Idle
        }
    );
    assert_eq!(*os.values.lock().unwrap(), [0; 4]);
    os.exited.store(false, Ordering::SeqCst);
    let mut next = Connection::default();
    next.handle(&policy(), &mut net, &HELLO);
    assert_eq!(next.handle(&policy(), &mut net, &start()).0, Response::Done);
    owner.disconnect(&mut net);
    assert_eq!(net.activity(), Activity::Tun);
    next.disconnect(&mut net);
}
#[test]
fn stale_connection_cannot_stop_a_new_owner() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake::default();
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let mut a = Connection::default();
    let mut b = Connection::default();
    for c in [&mut a, &mut b] {
        c.handle(&policy(), &mut net, &HELLO);
    }
    let stop = Request::StopTun {};
    assert_eq!(a.handle(&policy(), &mut net, &start()).0, Response::Done);
    assert_eq!(a.handle(&policy(), &mut net, &stop).0, Response::Done);
    assert_eq!(b.handle(&policy(), &mut net, &start()).0, Response::Done);
    assert_eq!(
        a.handle(&policy(), &mut net, &stop).0,
        Response::Refused {
            reason: Refusal::NotRunning
        }
    );
    a.disconnect(&mut net);
    assert_eq!(net.restore_network(), Err(Refusal::Busy));
    assert_eq!(*os.values.lock().unwrap(), [1; 4]);
    b.disconnect(&mut net);
    assert_eq!(*os.values.lock().unwrap(), [0; 4]);
}

#[tokio::test]
async fn channel_loss_or_cancel_rolls_back_even_without_stop() {
    for cancel in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let os = Fake::default();
        let net = Arc::new(Shared::new(
            Network::open(dir.path(), os.clone(), policy()).unwrap(),
        ));
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(run(server, policy(), net.clone()));
        for req in [HELLO, start()] {
            client.write_all(&encode(&req).unwrap()).await.unwrap();
            let len = client.read_u32_le().await.unwrap();
            let mut reply = vec![0; len as usize];
            client.read_exact(&mut reply).await.unwrap();
            assert!(matches!(
                decode::<Response>(&reply).unwrap(),
                Response::Hello { .. } | Response::Done
            ));
        }
        assert_eq!(*os.values.lock().unwrap(), [1; 4]);
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            drop(client);
            task.await.unwrap().unwrap();
        }
        assert_eq!(net.lock().unwrap().activity(), Activity::Idle);
        assert_eq!(*os.values.lock().unwrap(), [0; 4]);
    }
}

#[test]
fn driver_install_is_permanent_and_a_partial_one_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    let os = Fake {
        partial: true,
        ..Default::default()
    };
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let mut c = Connection::default();
    c.handle(&policy(), &mut net, &HELLO);
    let install = |engine| Request::InstallDriver { engine };
    assert_eq!(
        c.handle(&policy(), &mut net, &install(TunEngine::SingBox))
            .0,
        Response::Refused {
            reason: Refusal::Unsupported
        }
    );
    assert_eq!(
        c.handle(&policy(), &mut net, &install(TunEngine::OpenVpn))
            .0,
        Response::Refused {
            reason: Refusal::Failed
        }
    );
    assert_eq!(*os.values.lock().unwrap(), [0; 4]);
    assert_eq!(net.activity(), Activity::Idle);
    drop(net);
    let os = Fake::default();
    let mut net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let mut c = Connection::default();
    c.handle(&policy(), &mut net, &HELLO);
    assert_eq!(
        c.handle(&policy(), &mut net, &install(TunEngine::OpenVpn))
            .0,
        Response::Done
    );
    // Neither recovery nor a later session undoes the installed driver.
    net.restore_network().unwrap();
    assert_eq!(c.handle(&policy(), &mut net, &start()).0, Response::Done);
    c.disconnect(&mut net);
    assert_eq!(*os.values.lock().unwrap(), [0, 1, 0, 2]);
    drop(net);
    Network::open(dir.path(), os.clone(), policy()).unwrap();
    assert_eq!(*os.values.lock().unwrap(), [0, 1, 0, 2]);
}

#[test]
fn mock_policy_refuses_before_creating_service_storage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("system");
    assert!(matches!(
        Network::open(
            &path,
            Fake::default(),
            SafetyPolicy::from_sources(|_| None, ["--mock"])
        ),
        Err(Refusal::Safety)
    ));
    assert!(!path.exists());
}

#[tokio::test(start_paused = true)]
async fn a_damaged_journal_is_reported_and_waits_for_consent() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("rollback.json");
    std::fs::write(&journal, "damaged").unwrap();
    let os = Fake::default();
    let net = Network::open(dir.path(), os.clone(), policy()).unwrap();
    let services = Arc::new(Shared::new(net));
    // The background retry never puts the file aside by itself.
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        retry_recovery(policy(), services.clone()),
    )
    .await;
    let mut net = services.lock().unwrap();
    let mut owner = Connection::default();
    owner.handle(&policy(), &mut *net, &HELLO);
    let mut ask = |request: Request| owner.handle(&policy(), &mut *net, &request).0;
    let damaged = Response::Refused {
        reason: Refusal::Journal,
    };
    assert_eq!(
        ask(Request::Status {}),
        Response::Status {
            activity: Activity::JournalDamaged
        }
    );
    assert_eq!(ask(start()), damaged);
    assert_eq!(ask(Request::RestoreNetwork {}), damaged);
    assert_eq!(std::fs::read(&journal).unwrap(), b"damaged");
    assert_eq!(*os.values.lock().unwrap(), [0; 4]);

    assert_eq!(ask(Request::ArchiveJournal {}), Response::Done);
    assert_eq!(ask(start()), Response::Done);
    assert_eq!(ask(Request::StopTun {}), Response::Done);
    // Nothing is left to put aside.
    assert_eq!(
        ask(Request::ArchiveJournal {}),
        Response::Refused {
            reason: Refusal::NotRunning
        }
    );
    let copies = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| std::fs::read(path).is_ok_and(|bytes| bytes == b"damaged"))
        .count();
    assert_eq!(copies, 1);
}
