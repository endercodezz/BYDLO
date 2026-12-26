//! Engines inside the Android application (ADR-0016): one Go library instead of processes.
//! The TUN device comes from `VpnService`; this module never creates one.
use super::{Error, Event, State, Streams};
use crate::safety::{GuardedAction, SafetyPolicy};
use bydlo_core::{profile::Secret, redaction::engine_event};
use std::sync::{Arc, atomic::AtomicBool};
use tokio::sync::{broadcast, watch};

/// Receives raw engine lines.
pub type Sink = Box<dyn Fn(&str) + Send>;

/// Engine numbers of the library, see `components/android-engines/main.go`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibraryKind {
    SingBox = 1,
    Xray = 2,
    AmneziaWg = 3,
    /// ByeDPI together with sing-box (ADR-0020).
    ByeDpi = 4,
}

/// Result codes of the library, see the same file.
const OK: i32 = 0;
const BUSY: i32 = 1;
/// Descriptor value for local proxy mode.
const NO_TUN: i32 = -1;

/// The C API of the library. Tests replace it with a fake.
pub trait Native {
    /// Returns a result code, or `None` if the configuration cannot be passed to C.
    fn start(
        &self,
        engine: i32,
        config: &str,
        tun: i32,
        sink: Sink,
        cancelled: Arc<AtomicBool>,
    ) -> Option<i32>;
    fn stop(&self) -> i32;
}

#[cfg(target_os = "android")]
impl Native for &'static bydlo_platform::android::engines::EngineLibrary {
    fn start(
        &self,
        engine: i32,
        config: &str,
        tun: i32,
        sink: Sink,
        cancelled: Arc<AtomicBool>,
    ) -> Option<i32> {
        (**self).start(engine, config, tun, sink, cancelled)
    }
    fn stop(&self) -> i32 {
        (**self).stop()
    }
}

/// One connection through the library. `start` and `stop` block, so call them off the UI thread.
#[derive(Debug)]
pub struct LibraryEngine<N> {
    streams: Streams,
    policy: SafetyPolicy,
    load: fn() -> Option<N>,
    native: Option<N>,
}

#[cfg(target_os = "android")]
impl LibraryEngine<&'static bydlo_platform::android::engines::EngineLibrary> {
    pub fn new(policy: SafetyPolicy) -> Self {
        Self::with_loader(
            policy.with_process(),
            bydlo_platform::android::engines::EngineLibrary::load,
        )
    }
}

impl<N: Native> LibraryEngine<N> {
    pub(crate) fn with_loader(policy: SafetyPolicy, load: fn() -> Option<N>) -> Self {
        Self {
            streams: Streams::default(),
            policy,
            load,
            native: None,
        }
    }

    pub fn state(&self) -> watch::Receiver<State> {
        self.streams.state.subscribe()
    }

    pub fn logs(&self) -> broadcast::Receiver<Event> {
        self.streams.logs.subscribe()
    }

    /// Starts one engine. `tun` is a descriptor from `VpnService`, or `None` for a local proxy;
    /// the library duplicates it and the caller closes its own. With the safety lock or in Mock
    /// Mode the library is not even loaded.
    pub fn start(
        &mut self,
        kind: LibraryKind,
        config: &Secret<String>,
        tun: Option<i32>,
    ) -> Result<(), Error> {
        self.start_cancellable(kind, config, tun, Arc::default())
    }

    pub(crate) fn start_cancellable(
        &mut self,
        kind: LibraryKind,
        config: &Secret<String>,
        tun: Option<i32>,
        cancelled: Arc<AtomicBool>,
    ) -> Result<(), Error> {
        self.policy.ensure_allowed(GuardedAction::StartEngine)?;
        if !matches!(
            *self.streams.state.borrow(),
            State::Stopped | State::Failed(_)
        ) {
            return Err(Error::Busy);
        }
        self.streams.state.send_replace(State::Starting);
        let result = self.launch(kind, config, tun, cancelled);
        self.streams.state.send_if_modified(|state| {
            // The engine may already have failed on its own between its start and this line.
            let current = *state == State::Starting;
            if current {
                *state = result.map_or_else(State::Failed, |()| State::Running);
            }
            current
        });
        if result.is_ok() {
            let _ = self.streams.logs.send(Event::Started);
        }
        result
    }

    fn launch(
        &mut self,
        kind: LibraryKind,
        config: &Secret<String>,
        tun: Option<i32>,
        cancelled: Arc<AtomicBool>,
    ) -> Result<(), Error> {
        if self.native.is_none() {
            self.native = (self.load)();
        }
        let native = self.native.as_ref().ok_or(Error::Process)?;
        // An engine that failed on its own is still registered in the library.
        native.stop();
        let (state, logs) = (self.streams.state.clone(), self.streams.logs.clone());
        let sink = Box::new(move |line: &str| {
            let event = engine_event(line, &[]);
            if event == Event::Stopped {
                // The library reports only a stop that nobody asked for.
                state.send_replace(State::Failed(Error::Exited));
            }
            let _ = logs.send(event);
        });
        let tun = tun.unwrap_or(NO_TUN);
        match native.start(kind as i32, config.expose(), tun, sink, cancelled) {
            Some(OK) => Ok(()),
            Some(BUSY) => Err(Error::Busy),
            _ => Err(Error::Process),
        }
    }

    /// A failure event already reached the diagnostic stream. Release the native
    /// instance without replacing the original failure or logging a second stop.
    pub(crate) fn release_failed(&self) {
        if let Some(native) = &self.native {
            native.stop();
        }
    }

    /// Stops the engine. Without a running engine it changes nothing.
    pub fn stop(&mut self) -> Result<(), Error> {
        let Some(native) = &self.native else {
            return Ok(());
        };
        if *self.streams.state.borrow() == State::Stopped {
            return Ok(());
        }
        self.streams.state.send_replace(State::Stopping);
        let result = match native.stop() {
            OK => Ok(()),
            _ => Err(Error::Process),
        };
        self.streams
            .state
            .send_replace(result.map_or_else(State::Failed, |()| State::Stopped));
        let _ = self.streams.logs.send(Event::Stopped);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        ffi::OsString,
    };

    thread_local! {
        static LOADS: Cell<u32> = const { Cell::new(0) };
        static CODE: Cell<i32> = const { Cell::new(OK) };
        static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static SINK: RefCell<Option<Sink>> = const { RefCell::new(None) };
    }

    struct Fake;
    impl Native for Fake {
        fn start(
            &self,
            engine: i32,
            config: &str,
            tun: i32,
            sink: Sink,
            _: Arc<AtomicBool>,
        ) -> Option<i32> {
            CALLS.with_borrow_mut(|calls| calls.push(format!("start {engine} {config} {tun}")));
            SINK.set(Some(sink));
            Some(CODE.get())
        }
        fn stop(&self) -> i32 {
            CALLS.with_borrow_mut(|calls| calls.push("stop".into()));
            OK
        }
    }

    fn load() -> Option<Fake> {
        LOADS.set(LOADS.get() + 1);
        Some(Fake)
    }
    fn policy(name: &'static str) -> SafetyPolicy {
        SafetyPolicy::from_sources(
            |variable| (variable == name).then(|| OsString::from("1")),
            std::iter::empty::<OsString>(),
        )
    }
    /// A policy without the lock is safe here: the fake library starts nothing.
    fn engine() -> LibraryEngine<Fake> {
        LibraryEngine::with_loader(policy(""), load)
    }
    fn config() -> Secret<String> {
        Secret::new("fake-config".to_owned())
    }
    fn report(line: &str) {
        SINK.with_borrow(|sink| sink.as_ref().unwrap()(line));
    }

    #[test]
    fn safety_lock_and_mock_mode_never_load_the_library() {
        for variable in [crate::safety::SAFE_DEV_VAR, crate::safety::MOCK_VAR] {
            let mut engine = LibraryEngine::with_loader(policy(variable), load);
            let result = engine.start(LibraryKind::SingBox, &config(), Some(7));
            assert!(matches!(result, Err(Error::Safety(_))));
            assert_eq!(engine.stop(), Ok(()));
            assert_eq!(*engine.state().borrow(), State::Stopped);
        }
        assert_eq!(LOADS.get(), 0);
        assert!(CALLS.with_borrow(Vec::is_empty));
    }

    #[test]
    fn starts_once_and_stops() {
        let mut engine = engine();
        assert_eq!(
            engine.start(LibraryKind::SingBox, &config(), Some(7)),
            Ok(())
        );
        assert_eq!(*engine.state().borrow(), State::Running);
        assert_eq!(
            engine.start(LibraryKind::Xray, &config(), None),
            Err(Error::Busy)
        );
        assert_eq!(*engine.state().borrow(), State::Running);
        assert_eq!(engine.stop(), Ok(()));
        assert_eq!(*engine.state().borrow(), State::Stopped);
        assert_eq!(engine.start(LibraryKind::Xray, &config(), None), Ok(()));
        assert_eq!(engine.stop(), Ok(()));
        assert_eq!(LOADS.get(), 1);
        CALLS.with_borrow(|calls| {
            let starts: Vec<_> = calls.iter().filter(|c| *c != "stop").collect();
            assert_eq!(starts, ["start 1 fake-config 7", "start 2 fake-config -1"]);
        });
    }

    #[test]
    fn failed_start_and_missing_library_are_errors() {
        CODE.set(3);
        let mut broken = engine();
        let result = broken.start(LibraryKind::AmneziaWg, &config(), Some(7));
        assert_eq!(result, Err(Error::Process));
        assert_eq!(*broken.state().borrow(), State::Failed(Error::Process));

        let mut missing = LibraryEngine::<Fake>::with_loader(policy(""), || None);
        let result = missing.start(LibraryKind::SingBox, &config(), None);
        assert_eq!(result, Err(Error::Process));
    }

    #[test]
    fn unexpected_stop_fails_the_connection_and_lines_are_redacted() {
        let mut engine = engine();
        engine
            .start(LibraryKind::AmneziaWg, &config(), Some(7))
            .unwrap();
        let mut logs = engine.logs();
        report("[ERROR] peer 192.0.2.1 secret");
        report("stopped");
        assert_eq!(logs.try_recv(), Ok(Event::Error));
        assert_eq!(logs.try_recv(), Ok(Event::Stopped));
        assert_eq!(*engine.state().borrow(), State::Failed(Error::Exited));
        // The next start first clears the dead engine in the library.
        let result = engine.start(LibraryKind::AmneziaWg, &config(), Some(8));
        assert_eq!(result, Ok(()));
        assert_eq!(engine.stop(), Ok(()));
    }
}
