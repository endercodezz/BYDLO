use super::*;
use bydlo_runtime::zapret::{GameFilter, Session, Settings};
use std::{cell::RefCell, rc::Rc};

#[derive(Default)]
struct State {
    calls: Vec<String>,
    running: bool,
    fail: Option<&'static str>,
}

#[derive(Default, Clone)]
struct Fake(Rc<RefCell<State>>);

impl Fake {
    fn call(&self, op: &str) -> io::Result<()> {
        let mut state = self.0.borrow_mut();
        state.calls.push(op.to_owned());
        if state.fail.is_some_and(|f| op.starts_with(f)) {
            state.fail = None;
            return Err(io::ErrorKind::Other.into());
        }
        Ok(())
    }
    fn calls(&self) -> Vec<String> {
        self.0.borrow().calls.clone()
    }
}

impl Os for Fake {
    const PLATFORM: Platform = Platform::Linux;
    fn stage(&mut self, dir: &Path, plan: &Plan) -> io::Result<PathBuf> {
        self.call("stage")?;
        for (name, text) in plan.lists() {
            fs::write(dir.join(name), text)?;
        }
        Ok(dir.to_owned())
    }
    fn spawn(&mut self, cwd: &Path, executable: &str, args: &[String]) -> io::Result<()> {
        assert!(cwd.join("default-hosts.txt").is_file());
        assert_eq!(executable, "nfqws2");
        assert!(!args.is_empty());
        self.call("spawn")?;
        self.0.borrow_mut().running = true;
        Ok(())
    }
    fn alive(&self) -> bool {
        self.0.borrow().running
    }
    fn stop(&mut self) -> io::Result<()> {
        self.call("stop")?;
        self.0.borrow_mut().running = false;
        Ok(())
    }
    fn install_rules(&mut self, dir: &Path, rules: &str) -> io::Result<()> {
        assert!(dir.is_dir());
        assert!(rules.starts_with("create table inet bydlo_zapret\n"));
        self.call("rules-create")
    }
    fn remove_rules(&mut self, dir: &Path) -> io::Result<()> {
        // Its own notes are still there, also after a crash.
        assert!(dir.is_dir());
        self.call("rules-remove")
    }
}

fn settings() -> Settings {
    Settings {
        strategy: Platform::Linux.strategies()[0],
        game_filter: GameFilter::Off,
        include: "example.org".into(),
        exclude: String::new(),
    }
}

fn session(state: &Path) -> (Session<UnixZapret<Fake>>, Fake) {
    let fake = Fake::default();
    let backend = UnixZapret::new(fake.clone(), state.to_owned(), SafetyPolicy::default());
    (Session::new(backend, SafetyPolicy::default()), fake)
}

fn marker(state: &Path) -> Option<Marker> {
    let bytes = fs::read(state.join(MARKER)).ok()?;
    Some(serde_json::from_slice(&bytes).unwrap())
}

fn sessions(state: &Path) -> usize {
    fs::read_dir(state)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().is_dir())
        .count()
}

#[test]
fn a_session_records_the_table_and_removes_everything_it_created() {
    let state = tempfile::tempdir().unwrap();
    let (mut session, fake) = session(state.path());
    session.start(&settings()).unwrap();
    assert!(session.alive());
    assert!(marker(state.path()).unwrap().table);
    assert_eq!(sessions(state.path()), 1);
    session.stop().unwrap();
    assert!(!session.active());
    assert_eq!(
        fake.calls(),
        ["stage", "spawn", "rules-create", "rules-remove", "stop"]
    );
    assert!(marker(state.path()).is_none());
    assert_eq!(sessions(state.path()), 0);
}

#[test]
fn a_table_that_could_not_be_created_is_never_removed() {
    let state = tempfile::tempdir().unwrap();
    let (mut session, fake) = session(state.path());
    fake.0.borrow_mut().fail = Some("rules-create");
    assert!(session.start(&settings()).is_err());
    assert!(!session.active());
    // A table of the same name that already existed belongs to someone else.
    assert!(!fake.calls().contains(&"rules-remove".to_owned()));
    assert!(marker(state.path()).is_none());
    assert_eq!(sessions(state.path()), 0);
}

#[test]
fn a_failed_removal_stops_interception_and_is_retried() {
    let state = tempfile::tempdir().unwrap();
    let (mut session, fake) = session(state.path());
    session.start(&settings()).unwrap();
    fake.0.borrow_mut().fail = Some("rules-remove");
    assert!(session.stop().is_err());
    assert!(session.active());
    assert!(!session.alive());
    assert!(marker(state.path()).unwrap().table);
    session.stop().unwrap();
    assert!(marker(state.path()).is_none());
    assert_eq!(sessions(state.path()), 0);
}

#[test]
fn a_restarted_helper_removes_a_crashed_session() {
    let state = tempfile::tempdir().unwrap();
    let (mut crashed, _) = session(state.path());
    crashed.start(&settings()).unwrap();
    std::mem::forget(crashed);
    let fake = Fake::default();
    let mut backend = UnixZapret::new(
        fake.clone(),
        state.path().to_owned(),
        SafetyPolicy::default(),
    );
    backend.recover().unwrap();
    assert_eq!(fake.calls(), ["rules-remove"]);
    assert!(marker(state.path()).is_none());
    assert_eq!(sessions(state.path()), 0);
}

#[test]
fn recovery_keeps_the_marker_until_the_table_is_gone() {
    let state = tempfile::tempdir().unwrap();
    let (mut crashed, _) = session(state.path());
    crashed.start(&settings()).unwrap();
    std::mem::forget(crashed);
    let fake = Fake::default();
    fake.0.borrow_mut().fail = Some("rules-remove");
    let mut backend = UnixZapret::new(
        fake.clone(),
        state.path().to_owned(),
        SafetyPolicy::default(),
    );
    assert!(backend.recover().is_err());
    assert!(marker(state.path()).unwrap().table);
    // The next start retries the cleanup before anything else.
    let mut session = Session::new(backend, SafetyPolicy::default());
    session.start(&settings()).unwrap();
    assert_eq!(
        fake.calls(),
        [
            "rules-remove",
            "rules-remove",
            "stage",
            "spawn",
            "rules-create"
        ]
    );
    session.stop().unwrap();
}

#[test]
fn recovery_ignores_a_marker_outside_the_state_directory() {
    let state = tempfile::tempdir().unwrap();
    let outside = state.path().join("keep");
    fs::create_dir(&outside).unwrap();
    let bad = Marker {
        version: 1,
        dir: "../keep".into(),
        table: true,
    };
    fs::write(state.path().join(MARKER), serde_json::to_vec(&bad).unwrap()).unwrap();
    let fake = Fake::default();
    let mut backend = UnixZapret::new(
        fake.clone(),
        state.path().to_owned(),
        SafetyPolicy::default(),
    );
    assert!(backend.recover().is_err());
    assert!(fake.calls().is_empty());
    assert!(outside.exists());
    assert!(state.path().join(MARKER).exists());
}

#[test]
fn safe_dev_refuses_before_any_system_call() {
    let state = tempfile::tempdir().unwrap();
    let policy = SafetyPolicy::from_sources(|_| Some("1".into()), [""]);
    let fake = Fake::default();
    let backend = UnixZapret::new(fake.clone(), state.path().to_owned(), policy);
    let mut session = Session::new(backend, policy);
    assert!(session.start(&settings()).is_err());
    assert!(fake.calls().is_empty());
    assert_eq!(sessions(state.path()), 0);
}
