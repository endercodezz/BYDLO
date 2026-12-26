#[cfg(not(target_os = "android"))]
use crate::network::counters::Meter;
use crate::safety::SafetyError;
use bydlo_core::{
    engine::Engine as Kind,
    generate::{self, Mode, Routing},
    profile::ImportedProfile,
    redaction::Event,
};
use std::{path::Path, time::Duration};
use thiserror::Error;
use tokio::sync::{broadcast, watch};

#[cfg(target_os = "android")]
pub mod library;

/// Retry budget and initial delay after loss of a running connection.
pub(crate) const RECONNECT_ATTEMPTS: u8 = 3;
pub(crate) const RECONNECT_DELAY: Duration = Duration::from_secs(2);
/// A connection that worked this long gets the whole budget again, as in Always-on VPN.
pub(crate) const RECONNECT_STABLE: Duration = Duration::from_secs(60);

/// The attempts to restore one lost connection. The pauses double.
#[derive(Debug, Default)]
pub(crate) struct Attempts {
    limit: u8,
    used: u8,
    delay: Duration,
}
impl Attempts {
    pub(crate) fn new(limit: u8, delay: Duration) -> Self {
        Self {
            limit,
            used: 0,
            delay,
        }
    }
    /// Call when a running connection was lost.
    pub(crate) fn worked_for(&mut self, time: Duration) {
        if time >= RECONNECT_STABLE {
            self.used = 0;
        }
    }
    /// Uses one attempt and returns the pause before it.
    pub(crate) fn next(&mut self) -> Option<Duration> {
        if self.used >= self.limit {
            return None;
        }
        let pause = self.delay.saturating_mul(1 << self.used.min(31));
        self.used += 1;
        Some(pause)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed(Error),
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error(transparent)]
    Safety(#[from] SafetyError),
    #[error("engine already active")]
    Busy,
    #[error("{0:?} is missing from the release; reinstall BYDLO or select a local executable")]
    Missing(Kind),
    #[error("bundled {0:?} does not match the components lock file")]
    Integrity(Kind),
    #[error("incompatible engine version")]
    Version,
    #[error("the engine file chosen by the user is missing")]
    OwnMissing,
    #[error("the engine file chosen by the user does not start or has another version")]
    OwnUnsuitable,
    #[error("the user's own engine and JSON never run with administrator rights")]
    Elevated,
    #[error("unsupported profile or configuration")]
    Config(#[from] generate::Error),
    #[error("device mode requires the privileged helper")]
    HelperRequired,
    #[error("the installed helper does not answer")]
    HelperUnavailable,
    #[error("custom executables cannot run with elevated privileges")]
    CustomTun,
    #[error("system proxy unavailable or recovery pending")]
    Proxy,
    #[error("the helper cannot read its recovery journal")]
    Journal,
    #[error("incompatible system proxy settings")]
    ProxyUnsupported,
    #[error("strict Linux reverse path filtering (rp_filter) prevents device mode")]
    StrictReversePath,
    #[error("the server refused the login")]
    Authentication,
    #[error("the server does not answer")]
    Unreachable,
    #[error("no secure connection to the server: check its certificate, the keys and the clock")]
    Tls,
    #[error("the engine could not create its network interface")]
    Adapter,
    #[error("another program keeps changing the routes or DNS")]
    NetworkConflict,
    #[error("engine process failed")]
    Process,
    #[error("local proxy port is unavailable")]
    PortUnavailable,
    #[error("engine exited unexpectedly")]
    Exited,
    #[error("install the AmneziaWG component for the helper")]
    AmneziaWgMissing,
    #[error("device protocol is not available on this platform yet")]
    Unsupported,
    #[error("install the OpenVPN component for the helper")]
    OpenVpnMissing,
    #[error("install the OpenVPN DCO driver first")]
    DriverRequired,
    #[error("engine startup timed out")]
    StartTimeout,
    #[error("engine shutdown timed out")]
    StopTimeout,
}
impl Error {
    /// A restart that failed this way may work later. Safety refusals, configuration errors
    /// and failed rollbacks never do.
    pub(crate) fn transient(self) -> bool {
        matches!(
            self,
            Self::Process
                | Self::StartTimeout
                | Self::Exited
                | Self::HelperUnavailable
                | Self::Unreachable
                | Self::Adapter
        )
    }
}
/// Files that the user chose instead of the bundled engines (ADR-0013). Never verified, so
/// they run only as a local proxy without administrator rights.
#[derive(Debug, Clone, Copy, Default)]
pub struct Own<'a> {
    pub sing_box: Option<&'a Path>,
    pub xray: Option<&'a Path>,
}
#[cfg(not(target_os = "android"))]
impl<'a> Own<'a> {
    pub(super) fn get(self, kind: Kind) -> Option<&'a Path> {
        match kind {
            Kind::SingBox => self.sing_box,
            Kind::Xray => self.xray,
        }
    }
    pub(super) fn is_empty(self) -> bool {
        self.sing_box.is_none() && self.xray.is_none()
    }
}

/// User choices for one connection. Without `selection` any compatible engine is used.
#[allow(missing_debug_implementations)]
pub struct Connection<'a> {
    pub data: &'a Path,
    pub profile: &'a ImportedProfile,
    pub mode: Mode,
    pub routing: Routing<'a>,
    pub selection: Option<Kind>,
    pub own: Own<'a>,
}

pub trait Engine: Send {
    fn state(&self) -> watch::Receiver<State>;
    fn logs(&self) -> broadcast::Receiver<Event>;
    fn start(
        &mut self,
        connection: &Connection<'_>,
    ) -> impl Future<Output = Result<(), Error>> + Send;
    fn stop(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
}

#[derive(Debug)]
pub(super) struct Streams {
    #[cfg(not(target_os = "android"))]
    pub(super) meter: watch::Sender<Meter>,
    pub(super) state: watch::Sender<State>,
    pub(super) logs: broadcast::Sender<Event>,
}
impl Default for Streams {
    fn default() -> Self {
        Self {
            #[cfg(not(target_os = "android"))]
            meter: watch::channel(Meter::default()).0,
            state: watch::channel(State::Stopped).0,
            logs: broadcast::channel(128).0,
        }
    }
}
#[derive(Debug, Default)]
pub struct MockEngine {
    pub(super) streams: Streams,
}
impl Engine for MockEngine {
    fn state(&self) -> watch::Receiver<State> {
        self.streams.state.subscribe()
    }
    fn logs(&self) -> broadcast::Receiver<Event> {
        self.streams.logs.subscribe()
    }
    async fn start(&mut self, _: &Connection<'_>) -> Result<(), Error> {
        self.start_simulation()
    }
    async fn stop(&mut self) -> Result<(), Error> {
        self.stop_simulation();
        Ok(())
    }
}

impl MockEngine {
    /// A simulation needs neither credentials nor a fabricated connection profile.
    pub fn start_simulation(&mut self) -> Result<(), Error> {
        if *self.streams.state.borrow() == State::Running {
            return Err(Error::Busy);
        }
        self.streams.state.send_replace(State::Starting);
        #[cfg(not(target_os = "android"))]
        self.streams.meter.send_replace(Meter::running());
        self.streams.state.send_replace(State::Running);
        let _ = self.streams.logs.send(Event::Started);
        Ok(())
    }
    pub fn stop_simulation(&mut self) {
        if self.streams.state.send_replace(State::Stopped) != State::Stopped {
            let _ = self.streams.logs.send(Event::Stopped);
        }
    }
}
