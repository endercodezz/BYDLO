//! Local transport: a Unix socket owned by the owner (mode 0600) or a named pipe whose DACL
//! admits only SYSTEM and the owner. The OS-reported caller is checked again on every accept.
use crate::{
    dispatch::{Connection, Next, Services},
    owner::Owner,
};
use bydlo_helper::cancel::Token;
use bydlo_ipc::{
    Activity, FrameError, Refusal, Request, Response, body_len, decode, encode, limits,
};
use bydlo_runtime::safety::{GuardedAction, SafetyPolicy};
use std::{
    io,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Notify, Semaphore},
    time::timeout,
};

/// A client that sends nothing for this long is disconnected.
const IDLE: Duration = Duration::from_secs(300);
/// Status does not wait for a running operation, only for a short one.
const STATUS_WAIT: Duration = Duration::from_millis(200);
/// Pause after a failed accept, so a persistent error (e.g. no free descriptors) cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// The app keeps one connection per session. Past the limit a new client is closed at once.
const MAX_CLIENTS: usize = 32;

fn unavailable<T>(_: T) -> io::Error {
    io::Error::other("service unavailable")
}

/// The services behind one lock. Every release of the lock in the state `Recovering` wakes
/// [`retry_recovery`], so it needs no timer while nothing has to be restored.
pub(crate) struct Shared<S: Services> {
    services: Mutex<S>,
    recovery: Notify,
}
impl<S: Services> Shared<S> {
    fn new(services: S) -> Self {
        let recovery = Notify::new();
        // The cleanup after a crash may have failed before the server started.
        if services.activity() == Activity::Recovering {
            recovery.notify_one();
        }
        Self {
            services: Mutex::new(services),
            recovery,
        }
    }
    fn guard<'a>(&'a self, services: MutexGuard<'a, S>) -> Guard<'a, S> {
        Guard {
            services,
            recovery: &self.recovery,
        }
    }
    fn lock(&self) -> io::Result<Guard<'_, S>> {
        let services = self.services.lock().map_err(unavailable)?;
        Ok(self.guard(services))
    }
    /// `None` while another operation runs.
    fn try_lock(&self) -> io::Result<Option<Guard<'_, S>>> {
        match self.services.try_lock() {
            Ok(services) => Ok(Some(self.guard(services))),
            Err(TryLockError::Poisoned(_)) => Err(unavailable(())),
            Err(TryLockError::WouldBlock) => Ok(None),
        }
    }
}

struct Guard<'a, S: Services> {
    services: MutexGuard<'a, S>,
    recovery: &'a Notify,
}
impl<S: Services> Deref for Guard<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.services
    }
}
impl<S: Services> DerefMut for Guard<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.services
    }
}
impl<S: Services> Drop for Guard<'_, S> {
    fn drop(&mut self) {
        // A panic poisons the lock. The retry then ends the server, and the system restarts it.
        if std::thread::panicking() || self.services.activity() == Activity::Recovering {
            self.recovery.notify_one();
        }
    }
}

/// One client. The guard also runs when the server is stopped during an operation: it cancels
/// a start, waits for its rollback and then ends what this client still owns.
struct Session<S: Services> {
    services: Arc<Shared<S>>,
    connection: Arc<Mutex<Connection>>,
    operation: Token,
}
impl<S: Services> Session<S> {
    fn close(services: &Shared<S>, connection: &Mutex<Connection>) {
        // Always in this order, as in `perform`.
        if let Ok(mut services) = services.lock()
            && let Ok(mut connection) = connection.lock()
        {
            connection.disconnect(&mut *services);
        }
    }
}
impl<S: Services> Drop for Session<S> {
    fn drop(&mut self) {
        self.operation.cancel();
        Self::close(&self.services, &self.connection);
    }
}

/// Take the services within `limit`. One operation runs at a time; a poisoned lock is an error.
fn acquire<'a, S: Services>(
    services: &'a Shared<S>,
    limit: Duration,
    token: &Token,
) -> io::Result<Option<Guard<'a, S>>> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(services) = services.try_lock()? {
            return Ok(Some(services));
        }
        if token.cancelled() || Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Handle one request on a worker thread.
fn perform<S: Services>(
    policy: SafetyPolicy,
    services: &Shared<S>,
    connection: &Mutex<Connection>,
    token: &Token,
    request: &Request,
) -> io::Result<(Response, Next)> {
    let refused = |reason| Ok((Response::Refused { reason }, Next::Continue));
    let mut guard = match request {
        // A stop always gets its turn, even after its client has gone.
        Request::StopTun {} | Request::StopProxy {} | Request::StopZapret {} => services.lock()?,
        Request::Status {} => match acquire(services, STATUS_WAIT, token)? {
            Some(guard) => guard,
            None => {
                let activity = Activity::Working;
                return Ok((Response::Status { activity }, Next::Continue));
            }
        },
        _ => match acquire(services, limits::QUEUE, token)? {
            // The client left before its operation began.
            Some(_) if token.cancelled() => return refused(Refusal::Failed),
            Some(guard) => guard,
            None => return refused(Refusal::Busy),
        },
    };
    let mut connection = connection.lock().map_err(unavailable)?;
    Ok(token.scope(|| connection.handle(&policy, &mut *guard, request)))
}

/// Serve one authorized connection until it closes or breaks the protocol.
pub(crate) async fn run<T, S>(
    mut stream: T,
    policy: SafetyPolicy,
    services: Arc<Shared<S>>,
) -> Result<(), FrameError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Services + Send + 'static,
{
    let mut session = Session {
        services,
        connection: Arc::default(),
        operation: Token::default(),
    };
    let result = converse(&mut stream, policy, &mut session).await;
    // A rollback can take seconds, so it must not hold up the other clients.
    // Move the guard itself: Drop is the only close, never a second lock on
    // the IPC thread. Cancellation during converse still drops the guard.
    let _ = tokio::task::spawn_blocking(move || drop(session)).await;
    result
}

async fn converse<T, S>(
    stream: &mut T,
    policy: SafetyPolicy,
    session: &mut Session<S>,
) -> Result<(), FrameError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Services + Send + 'static,
{
    // First byte of the next frame, if it came while an operation was running.
    let mut early = None;
    loop {
        let mut header = [0; 4];
        let start = match early.take() {
            Some(byte) => {
                header[0] = byte;
                1
            }
            None => 0,
        };
        match timeout(IDLE, stream.read_exact(&mut header[start..])).await {
            Err(_) => return Ok(()),
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(result) => result?,
        };
        let mut body = vec![0; body_len(header)?];
        timeout(IDLE, stream.read_exact(&mut body))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let (response, next) = match decode::<Request>(&body) {
            Ok(request) => execute(stream, &mut early, policy, session, request).await?,
            Err(_) => (
                Response::Refused {
                    reason: Refusal::Failed,
                },
                Next::Close,
            ),
        };
        let frame = encode(&response)?;
        timeout(IDLE, async {
            stream.write_all(&frame).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if next == Next::Close {
            return Ok(());
        }
    }
}

/// Run a request off this thread and cancel it when the client disconnects.
async fn execute<T, S>(
    stream: &mut T,
    early: &mut Option<u8>,
    policy: SafetyPolicy,
    session: &mut Session<S>,
    request: Request,
) -> io::Result<(Response, Next)>
where
    T: AsyncRead + Unpin,
    S: Services + Send + 'static,
{
    let greeting = session
        .connection
        .lock()
        .map_err(unavailable)?
        .greet(&request);
    if let Some(answer) = greeting {
        return Ok(answer);
    }
    session.operation = Token::default();
    let token = session.operation.clone();
    let services = session.services.clone();
    let connection = session.connection.clone();
    let mut operation = tokio::task::spawn_blocking(move || {
        perform(policy, &services, &connection, &token, &request)
    });
    let mut byte = [0];
    let mut listening = true;
    loop {
        tokio::select! {
            result = &mut operation => return result.map_err(io::Error::other)?,
            read = stream.read(&mut byte), if listening => {
                listening = false;
                match read {
                    Ok(1) => *early = Some(byte[0]),
                    _ => session.operation.cancel(),
                }
            }
        }
    }
}

pub(crate) async fn serve<S: Services + Send + 'static>(
    owner: Owner,
    policy: SafetyPolicy,
    services: S,
) -> io::Result<()> {
    let services = Arc::new(Shared::new(services));
    // Keep retries scoped to this server, including when service shutdown cancels it.
    tokio::select! {
        result = accept(owner, policy, services.clone()) => result,
        result = retry_recovery(policy, services) => result,
    }
}

/// Repeat a failed rollback after 1, 2, 4 … 60 seconds. Between failures it only waits for
/// [`Shared`] to report one.
async fn retry_recovery<S: Services + Send + 'static>(
    policy: SafetyPolicy,
    services: Arc<Shared<S>>,
) -> io::Result<()> {
    const FIRST: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(60);
    loop {
        services.recovery.notified().await;
        let mut delay = FIRST;
        loop {
            tokio::time::sleep(delay).await;
            let services = services.clone();
            // Check and restore under the same lock as IPC. Never retry a stale session
            // after a manual restore and a new connection during the delay.
            let restored = tokio::task::spawn_blocking(move || {
                let mut service = services.lock()?;
                if service.activity() != Activity::Recovering {
                    return Ok(true);
                }
                policy
                    .ensure_allowed(GuardedAction::PrivilegedOperation)
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(service.restore_network().is_ok())
            })
            .await
            .map_err(io::Error::other)??;
            if restored {
                break;
            }
            delay = (delay * 2).min(MAX);
        }
    }
}

#[cfg(any(unix, test))]
async fn next_client<T, F>(mut accept: impl FnMut() -> F) -> T
where
    F: Future<Output = io::Result<T>>,
{
    loop {
        match accept().await {
            Ok(client) => return client,
            Err(_) => tokio::time::sleep(ACCEPT_RETRY).await,
        }
    }
}

#[cfg(unix)]
async fn accept<S: Services + Send + 'static>(
    owner: Owner,
    policy: SafetyPolicy,
    services: Arc<Shared<S>>,
) -> io::Result<()> {
    use bydlo_ipc::UNIX_SOCKET as SOCKET;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::UnixListener;

    let uid: u32 = owner
        .as_str()
        .parse()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    match std::fs::symlink_metadata(SOCKET) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(SOCKET)?,
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(SOCKET)?;
    std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(SOCKET, Some(uid), None)?;
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let (stream, _) = next_client(|| listener.accept()).await;
        let admitted = stream
            .peer_cred()
            .is_ok_and(|cred| owner.admits(&cred.uid().to_string()));
        if !admitted {
            continue;
        }
        let Ok(permit) = Arc::clone(&clients).try_acquire_owned() else {
            continue;
        };
        let services = Arc::clone(&services);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = run(stream, policy, services).await;
        });
    }
}

#[cfg(windows)]
async fn accept<S: Services + Send + 'static>(
    owner: Owner,
    policy: SafetyPolicy,
    services: Arc<Shared<S>>,
) -> io::Result<()> {
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{})", owner.as_str());
    let mut first = true;
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let server = windows::create_pipe(bydlo_ipc::WINDOWS_PIPE, &sddl, first)?;
        first = false;
        if server.connect().await.is_err() {
            tokio::time::sleep(ACCEPT_RETRY).await;
            continue;
        }
        if !windows::client_sid(&server).is_ok_and(|sid| owner.admits(&sid)) {
            continue;
        }
        let Ok(permit) = Arc::clone(&clients).try_acquire_owned() else {
            continue;
        };
        let services = Arc::clone(&services);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = run(server, policy, services).await;
        });
    }
}

#[cfg(windows)]
mod windows;

#[cfg(test)]
mod transactions;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::Unavailable;
    use bydlo_ipc::{PROTOCOL_VERSION, body_len, decode};
    use std::ffi::OsString;

    fn policy() -> SafetyPolicy {
        SafetyPolicy::from_sources(|_| None, std::iter::empty::<OsString>())
    }

    async fn exchange(input: Vec<u8>) -> Vec<Response> {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(run(server, policy(), Arc::new(Shared::new(Unavailable))));
        client.write_all(&input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).await.unwrap();
        let _ = task.await.unwrap();
        let mut slice = output.as_slice();
        let mut responses = Vec::new();
        while !slice.is_empty() {
            let (header, rest) = slice.split_first_chunk().unwrap();
            let (body, rest) = rest.split_at(body_len(*header).unwrap());
            responses.push(decode(body).unwrap());
            slice = rest;
        }
        responses
    }

    #[tokio::test]
    async fn closing_client_does_not_block_the_ipc_thread() {
        let services = Arc::new(Shared::new(Slow::default()));
        let (mut first, first_task) = client(&services).await;
        let (mut second, second_task) = client(&services).await;
        let log = services.lock().unwrap().log.clone();
        send(&mut second, start("slow")).await;
        started(&log).await;
        first.shutdown().await.unwrap();
        // The second client is holding the service lock. Only the IPC thread can
        // observe its disconnect and cancel the operation.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!first_task.is_finished());
        drop(second);
        let _ = second_task.await.unwrap();
        let _ = first_task.await.unwrap();
        assert_eq!(*log.lock().unwrap(), ["start", "rollback"]);
    }

    #[tokio::test]
    async fn frames_flow_in_order_until_the_client_closes() {
        let mut input = encode(&Request::Hello {
            protocol: PROTOCOL_VERSION,
        })
        .unwrap();
        input.extend(encode(&Request::Status {}).unwrap());
        let responses = exchange(input).await;
        assert!(matches!(responses[0], Response::Hello { .. }));
        assert!(matches!(responses[1], Response::Status { .. }));
        assert_eq!(responses.len(), 2);
    }

    #[tokio::test]
    async fn malformed_requests_close_the_connection() {
        let mut input = encode(&Request::Hello {
            protocol: PROTOCOL_VERSION,
        })
        .unwrap();
        input.extend(3u32.to_le_bytes());
        input.extend(b"sh!");
        input.extend(encode(&Request::Status {}).unwrap());
        let responses = exchange(input).await;
        assert_eq!(responses.len(), 2);
        assert_eq!(
            responses[1],
            Response::Refused {
                reason: Refusal::Failed
            }
        );
    }

    /// A start that lasts until it is cancelled, like an engine that never gets ready.
    #[derive(Default)]
    struct Slow {
        running: bool,
        log: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Slow {
        fn note(&self, event: &'static str) {
            self.log.lock().unwrap().push(event);
        }
    }
    impl Services for Slow {
        fn activity(&self) -> Activity {
            if self.running {
                Activity::Tun
            } else {
                Activity::Idle
            }
        }
        fn start_tun(
            &mut self,
            _: bydlo_ipc::TunEngine,
            version: &str,
            _: &bydlo_ipc::Config,
        ) -> Result<(), Refusal> {
            self.note("start");
            if version != "slow" {
                self.running = true;
                return Ok(());
            }
            while bydlo_helper::cancel::check().is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.note("rollback");
            Err(Refusal::Failed)
        }
        fn stop_tun(&mut self) -> Result<(), Refusal> {
            self.note("stop");
            self.running = false;
            Ok(())
        }
        fn start_zapret(&mut self, _: &bydlo_runtime::zapret::Settings) -> Result<(), Refusal> {
            Err(Refusal::Unsupported)
        }
        fn stop_zapret(&mut self) -> Result<(), Refusal> {
            Err(Refusal::NotRunning)
        }
        fn restore_network(&mut self) -> Result<(), Refusal> {
            Ok(())
        }
    }

    type Client = tokio::io::DuplexStream;
    async fn send(client: &mut Client, request: Request) {
        client.write_all(&encode(&request).unwrap()).await.unwrap();
    }
    async fn receive(client: &mut Client) -> Response {
        let len = client.read_u32_le().await.unwrap();
        let mut body = vec![0; len as usize];
        client.read_exact(&mut body).await.unwrap();
        decode(&body).unwrap()
    }
    type Task = tokio::task::JoinHandle<Result<(), FrameError>>;
    async fn client(services: &Arc<Shared<Slow>>) -> (Client, Task) {
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(run(server, policy(), services.clone()));
        let protocol = PROTOCOL_VERSION;
        send(&mut client, Request::Hello { protocol }).await;
        assert!(matches!(receive(&mut client).await, Response::Hello { .. }));
        (client, task)
    }
    fn start(version: &str) -> Request {
        Request::StartTun {
            engine: bydlo_ipc::TunEngine::SingBox,
            version: version.into(),
            config: bydlo_ipc::Config(String::new()),
        }
    }
    async fn started(log: &Mutex<Vec<&'static str>>) {
        while log.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn status_answers_during_a_start_and_a_lost_client_cancels_it() {
        let services = Arc::new(Shared::new(Slow::default()));
        let log = services.lock().unwrap().log.clone();
        let (mut slow, task) = client(&services).await;
        send(&mut slow, start("slow")).await;
        started(&log).await;
        let (mut other, _task) = client(&services).await;
        let begun = Instant::now();
        send(&mut other, Request::Status {}).await;
        assert_eq!(
            receive(&mut other).await,
            Response::Status {
                activity: Activity::Working
            }
        );
        assert!(begun.elapsed() < limits::STATUS);
        assert_eq!(*log.lock().unwrap(), ["start"]);
        // The next start waits for the rollback of the cancelled one.
        send(&mut other, start("fast")).await;
        drop(slow);
        let _ = task.await.unwrap();
        assert_eq!(receive(&mut other).await, Response::Done);
        assert_eq!(*log.lock().unwrap(), ["start", "rollback", "start"]);
        assert!(begun.elapsed() < limits::QUEUE);
    }

    #[tokio::test]
    async fn stopping_the_server_during_a_start_rolls_back_at_once() {
        let services = Arc::new(Shared::new(Slow::default()));
        let log = services.lock().unwrap().log.clone();
        let (mut slow, task) = client(&services).await;
        send(&mut slow, start("slow")).await;
        started(&log).await;
        let begun = Instant::now();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(*log.lock().unwrap(), ["start", "rollback"]);
        assert!(begun.elapsed() < limits::START_WAIT / 2);
        assert_eq!(services.lock().unwrap().activity(), Activity::Idle);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_accept_pauses_and_then_recovers() {
        let begun = tokio::time::Instant::now();
        let mut attempts = 0;
        let client = next_client(|| {
            attempts += 1;
            std::future::ready(if attempts <= 3 {
                Err(io::Error::from(io::ErrorKind::Other))
            } else {
                Ok("client")
            })
        })
        .await;
        assert_eq!((client, attempts), ("client", 4));
        assert_eq!(begun.elapsed(), ACCEPT_RETRY * 3);
    }

    #[tokio::test]
    async fn oversized_frames_end_the_connection_without_a_reply() {
        let input = u32::MAX.to_le_bytes().to_vec();
        assert!(exchange(input).await.is_empty());
    }
}
