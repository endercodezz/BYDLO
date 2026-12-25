use super::*;

/// Own one connection until the caller sends (or drops) shutdown.
/// Only unexpected exits consume the retry budget. Never retry a failed
/// cleanup, a safety refusal, or a configuration error.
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
    let mut pause = delay;
    for attempt in 0..=retries {
        if attempt != 0 {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(pause) => (),
            }
            pause = pause.saturating_mul(2);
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
        if attempt > 0
            && attempt < retries
            && matches!(
                result,
                Err(Error::Process | Error::StartTimeout | Error::Exited)
            )
        {
            engine.stop().await?;
            continue;
        }
        result?;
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
        engine.stop().await?;
        match terminal {
            Some(State::Failed(Error::Exited)) if attempt < retries => continue,
            Some(State::Failed(error)) => return Err(error),
            _ => return Ok(()),
        }
    }
    Err(Error::Exited)
}
