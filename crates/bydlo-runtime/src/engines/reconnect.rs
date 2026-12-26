use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// What happens when the first start fails. By default the user sees the error at once.
#[derive(Debug, Default)]
pub(crate) struct Startup {
    attempts: Attempts,
    /// True from the first failed start to a connection.
    pub(crate) waiting: Arc<AtomicBool>,
}
impl Startup {
    /// A connection at login: Wi-Fi or the helper may need about a minute more.
    pub(crate) fn patient() -> Self {
        Self {
            attempts: Attempts::new(5, RECONNECT_DELAY),
            ..Self::default()
        }
    }
}

/// Own one connection until the caller sends (or drops) shutdown.
/// Only unexpected exits start a retry cycle. Never retry a failed
/// cleanup, a safety refusal, or a configuration error. A connection that
/// worked for a while gets all retries again.
pub async fn run_connection(
    engine: impl Engine,
    connection: &Connection<'_>,
    retries: u8,
    delay: Duration,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), Error> {
    run_tracked(
        engine,
        connection,
        retries,
        delay,
        shutdown,
        None,
        Startup::default(),
    )
    .await
}

pub(crate) async fn run_tracked(
    mut engine: impl Engine,
    connection: &Connection<'_>,
    retries: u8,
    delay: Duration,
    mut shutdown: oneshot::Receiver<()>,
    mut first_start: Option<oneshot::Sender<()>>,
    mut startup: Startup,
) -> Result<(), Error> {
    let mut state = engine.state();
    let mut attempts = Attempts::new(retries, delay);
    let mut pause = None;
    let mut connected = false;
    loop {
        if let Some(pause) = pause {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(pause) => (),
            }
        }
        let started = tokio::select! {
            biased;
            _ = &mut shutdown => None,
            result = engine.start(connection) => Some(result),
        };
        let Some(result) = started else {
            return engine.stop().await;
        };
        // Initial failures go straight to the user, except at login. Once a running
        // session was lost, a transient launch failure costs one attempt.
        if let Err(error) = result {
            if !error.transient() {
                return Err(error);
            }
            pause = if connected {
                attempts.next()
            } else {
                startup.attempts.next()
            };
            if pause.is_none() {
                return Err(error);
            }
            startup.waiting.store(!connected, Ordering::Relaxed);
            engine.stop().await?;
            continue;
        }
        connected = true;
        startup.waiting.store(false, Ordering::Relaxed);
        let since = tokio::time::Instant::now();
        // A short-lived connection can start and fail between two UI polls.
        if let Some(tx) = first_start.take() {
            let _ = tx.send(());
        }
        let terminal = tokio::select! {
            biased;
            _ = &mut shutdown => None,
            result = state.wait_for(|s| matches!(s, State::Stopped | State::Failed(_))) =>
                Some(result.map(|s| *s).unwrap_or(State::Failed(Error::Process))),
        };
        attempts.worked_for(since.elapsed());
        engine.stop().await?;
        let Some(State::Failed(error)) = terminal else {
            return Ok(());
        };
        if error != Error::Exited {
            return Err(error);
        }
        pause = attempts.next();
        if pause.is_none() {
            return Err(error);
        }
    }
}
