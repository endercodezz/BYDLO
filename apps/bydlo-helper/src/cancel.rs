//! Cancellation of one helper operation (#756). An operation runs on a worker thread, and the
//! waits of a *start* on that thread ask [`check`] whether to go on. Stops and rollbacks never
//! ask: they must finish.
use bydlo_ipc::limits;
use std::{
    cell::RefCell,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

thread_local! {
    static CURRENT: RefCell<Option<Token>> = const { RefCell::new(None) };
}

/// Shared by the worker and the connection that can cancel it.
#[derive(Clone, Debug)]
pub struct Token {
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}
impl Default for Token {
    fn default() -> Self {
        Self {
            cancelled: Arc::default(),
            deadline: Instant::now() + limits::START_WAIT,
        }
    }
}
impl Token {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
    /// Run an operation on this thread under the token. Its time starts now.
    pub fn scope<R>(&self, operation: impl FnOnce() -> R) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                CURRENT.with(|current| current.replace(None));
            }
        }
        let token = Self {
            cancelled: self.cancelled.clone(),
            ..Self::default()
        };
        CURRENT.with(|current| current.replace(Some(token)));
        let _reset = Reset;
        operation()
    }
}

/// Fails once the current start was cancelled or has used up its time.
pub fn check() -> io::Result<()> {
    CURRENT.with(|current| match &*current.borrow() {
        Some(token) if token.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
        Some(token) if Instant::now() >= token.deadline => Err(io::ErrorKind::TimedOut.into()),
        _ => Ok(()),
    })
}

/// [`Receiver::recv_timeout`] that also ends on cancellation.
pub fn receive<T>(receiver: &Receiver<T>, limit: Duration) -> io::Result<T> {
    const STEP: Duration = Duration::from_millis(50);
    let deadline = Instant::now() + limit;
    loop {
        check()?;
        let left = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(left.min(STEP)) {
            Ok(value) => return Ok(value),
            Err(RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
            Err(RecvTimeoutError::Timeout) if left.is_zero() => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_current_operation_is_cancelled() {
        let token = Token::default();
        token.scope(|| check().unwrap());
        token.cancel();
        // Outside an operation nothing is cancelled, so a rollback elsewhere goes on.
        check().unwrap();
        let (_keep, receiver) = std::sync::mpsc::channel::<()>();
        let error = token.scope(|| receive(&receiver, Duration::from_secs(60)));
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        check().unwrap();
        let error = Token::default().scope(|| receive(&receiver, Duration::ZERO));
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
