use super::*;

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
    run_tracked(engine, connection, retries, delay, shutdown, None).await
}

pub(crate) async fn run_tracked(
    mut engine: impl Engine,
    connection: &Connection<'_>,
    retries: u8,
    delay: Duration,
    mut shutdown: oneshot::Receiver<()>,
    mut first_start: Option<oneshot::Sender<()>>,
) -> Result<(), Error> {
    let mut state = engine.state();
    let mut attempts = Attempts::new(retries, delay);
    let mut pause = None;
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
        // Initial failures still go straight to the user. Once a running
        // session was lost, a transient launch failure costs one attempt.
        if let Err(error) = result {
            if pause.is_none() || !error.transient() {
                return Err(error);
            }
            pause = attempts.next();
            if pause.is_none() {
                return Err(error);
            }
            engine.stop().await?;
            continue;
        }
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
