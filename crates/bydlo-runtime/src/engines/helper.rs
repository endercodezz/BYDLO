//! Device mode owns a single authenticated helper connection until rollback.
//! Windows: the service's named pipe, checked against the service PID.
//! Linux: the root-owned Unix socket, checked with the peer's credentials.
use super::*;
use bydlo_ipc::{
    Activity, Config, PROTOCOL_VERSION, Request, Response, TunEngine, body_len, decode, encode,
    limits,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) struct Host(pub(super) guardian::Guardian);
pub(super) enum Child {
    Proxy(Box<guardian::Remote>),
    Tun {
        stop: Option<oneshot::Sender<()>>,
        task: JoinHandle<Result<(), Error>>,
        dns_unchanged: bool,
    },
}

#[cfg(windows)]
type Pipe = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(any(target_os = "linux", target_os = "macos"))]
type Pipe = tokio::net::UnixStream;

/// None when the helper is not installed.
#[cfg(windows)]
#[allow(unsafe_code)]
async fn connect() -> Result<Option<Pipe>, Error> {
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    ensure_process_allows(GuardedAction::PrivilegedOperation)?;
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|_| Error::HelperRequired)?;
    let service = match scm.open_service(bydlo_ipc::WINDOWS_SERVICE, ServiceAccess::QUERY_STATUS) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            return Ok(None);
        }
        Err(_) => return Err(Error::HelperRequired),
    };
    let pipe = ClientOptions::new()
        .open(bydlo_ipc::WINDOWS_PIPE)
        .map_err(|_| Error::HelperUnavailable)?;
    let mut pid = 0;
    // SAFETY: the connected pipe outlives the call and pid is a valid out parameter.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0
        || pid == 0
        || service.query_status().ok().and_then(|s| s.process_id) != Some(pid)
    {
        return Err(Error::HelperRequired);
    }
    Ok(Some(pipe))
}

#[cfg(target_os = "linux")]
const SERVICE_FILE: &str = "/etc/systemd/system/bydlo-helper.service";
#[cfg(target_os = "macos")]
const SERVICE_FILE: &str = "/Library/LaunchDaemons/org.bydlo.helper.plist";

/// None when the helper is not installed. Only a root server is trusted: the socket
/// lives in root-owned `/run`, and the peer credentials must name UID 0.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn connect() -> Result<Option<Pipe>, Error> {
    use bydlo_ipc::UNIX_SOCKET as SOCKET;
    ensure_process_allows(GuardedAction::PrivilegedOperation)?;
    match std::path::Path::new(SOCKET).symlink_metadata() {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return Err(Error::HelperRequired);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if std::path::Path::new(SERVICE_FILE).exists() {
                Err(Error::HelperUnavailable)
            } else {
                Ok(None)
            };
        }
        Err(_) => return Err(Error::HelperRequired),
    }
    let stream = Pipe::connect(SOCKET)
        .await
        .map_err(|_| Error::HelperUnavailable)?;
    if !stream.peer_cred().is_ok_and(|cred| cred.uid() == 0) {
        return Err(Error::HelperRequired);
    }
    Ok(Some(stream))
}

/// Engines the helper on this platform can run in device mode.
fn allowed(engine: TunEngine) -> bool {
    match engine {
        TunEngine::SingBox | TunEngine::Xray => true,
        TunEngine::OpenVpn | TunEngine::AmneziaWg => cfg!(any(
            windows,
            target_os = "linux",
            all(target_os = "macos", target_arch = "aarch64")
        )),
    }
}
async fn exchange(
    pipe: &mut (impl AsyncRead + AsyncWrite + Unpin),
    req: Request,
) -> Result<Response, Error> {
    let frame = encode(&req).map_err(|_| Error::Process)?;
    pipe.write_all(&frame).await.map_err(|_| Error::Process)?;
    let mut len = [0; 4];
    pipe.read_exact(&mut len)
        .await
        .map_err(|_| Error::Process)?;
    let mut body = vec![0; body_len(len).map_err(|_| Error::Process)?];
    pipe.read_exact(&mut body)
        .await
        .map_err(|_| Error::Process)?;
    decode(&body).map_err(|_| Error::Process)
}
/// Only report a verified build version. Never echo arbitrary text from a peer.
static MATCHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn verified_version() -> Option<&'static str> {
    MATCHED
        .load(std::sync::atomic::Ordering::Relaxed)
        .then_some(crate::VERSION)
}

async fn handshake() -> Result<Option<Pipe>, Error> {
    let Some(mut pipe) = connect().await? else {
        return Ok(None);
    };
    let hello = exchange(
        &mut pipe,
        Request::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await?;
    let matched = matches!(hello,Response::Hello{protocol:PROTOCOL_VERSION,version} if version==crate::VERSION);
    MATCHED.store(matched, std::sync::atomic::Ordering::Relaxed);
    if !matched {
        return Err(Error::Version);
    }
    Ok(Some(pipe))
}

/// Wait until the newly registered service of this version answers. Runs on a blocking thread.
#[cfg(target_os = "linux")]
pub(crate) fn wait_ready() -> Result<(), Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        timeout(Duration::from_secs(10), async {
            while !matches!(handshake().await, Ok(Some(_))) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| Error::StartTimeout)
    })
}

/// At login the installed service may start after the app. Runs on a blocking thread.
pub(crate) fn wait_started() {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let _ = rt.block_on(timeout(Duration::from_secs(30), async {
        while matches!(connect().await, Err(Error::HelperUnavailable)) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }));
}

// Called by the synchronous settings action on a dedicated thread, including
// when the caller already runs inside an async runtime.
pub(crate) fn restore() -> Result<bool, Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        timeout(limits::app(limits::TUN_STOP), async {
            let Some(mut pipe) = handshake().await? else {
                return Ok(false);
            };
            match exchange(&mut pipe, Request::Status {}).await? {
                Response::Status {
                    activity: Activity::Idle,
                } => Ok(false),
                Response::Status {
                    activity: Activity::Recovering,
                } => match exchange(&mut pipe, Request::RestoreNetwork {}).await? {
                    Response::Done => Ok(true),
                    Response::Refused {
                        reason: bydlo_ipc::Refusal::Busy,
                    } => Err(Error::Busy),
                    _ => Err(Error::Process),
                },
                Response::Status {
                    activity: Activity::JournalDamaged,
                } => Err(Error::Journal),
                Response::Status { .. } => Err(Error::Busy),
                _ => Err(Error::Process),
            }
        })
        .await
        .map_err(|_| Error::Process)?
    })
}
/// The user agreed to put a damaged journal aside. Like [`restore`], on a dedicated thread.
pub(crate) fn archive_journal() -> Result<(), Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        timeout(limits::app(limits::TUN_STOP), async {
            match handshake().await? {
                Some(mut pipe) => archive(&mut pipe).await,
                None => Ok(()),
            }
        })
        .await
        .map_err(|_| Error::Process)?
    })
}
async fn archive(pipe: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<(), Error> {
    match exchange(pipe, Request::Status {}).await? {
        Response::Status {
            activity: Activity::JournalDamaged,
        } => match exchange(pipe, Request::ArchiveJournal {}).await? {
            Response::Done => Ok(()),
            _ => Err(Error::Process),
        },
        // Only the journal of the user was damaged.
        Response::Status { .. } => Ok(()),
        _ => Err(Error::Process),
    }
}
/// One consented driver setup on a dedicated thread, like [`restore`].
#[cfg(windows)]
pub(crate) fn install_driver() -> Result<(), Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        timeout(limits::app(limits::DRIVER), async {
            let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
            let request = Request::InstallDriver {
                engine: TunEngine::OpenVpn,
            };
            match exchange(&mut pipe, request).await? {
                Response::Done => Ok(()),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Busy,
                } => Err(Error::Busy),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Component,
                } => Err(Error::OpenVpnMissing),
                _ => Err(Error::Process),
            }
        })
        .await
        .map_err(|_| Error::Process)?
    })
}
// A broken status pipe also tells the service to roll back. Only a fresh,
// authenticated Idle response confirms it is safe to report a clean exit.
async fn idle_after_disconnect() -> Result<(), Error> {
    timeout(limits::app(limits::TUN_STOP), async {
        loop {
            match handshake().await {
                Ok(Some(mut pipe)) => match exchange(&mut pipe, Request::Status {}).await? {
                    Response::Status {
                        activity: Activity::Idle,
                    } => return Ok(()),
                    Response::Status {
                        activity: Activity::Working | Activity::Tun | Activity::Proxy,
                    } => (),
                    Response::Status {
                        activity: Activity::JournalDamaged,
                    } => return Err(Error::Journal),
                    _ => return Err(Error::Proxy),
                },
                Err(Error::HelperRequired | Error::HelperUnavailable) | Ok(None) => (),
                Err(error) => return Err(error),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| Error::StopTimeout)?
}

/// Poll the helper while `active` holds and send `halt` on stop.
async fn monitor(
    mut pipe: impl AsyncRead + AsyncWrite + Unpin,
    mut stop: oneshot::Receiver<()>,
    active: Activity,
    halt: fn() -> Request,
    halt_limit: Duration,
    after_loss: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    loop {
        // Finish each frame before sending another one, including during stop.
        let stopping = tokio::select! {
            _=&mut stop=>true,
            _=tokio::time::sleep(Duration::from_secs(2))=>false,
        };
        let (request, limit) = if stopping {
            (halt(), limits::app(halt_limit))
        } else {
            (Request::Status {}, limits::APP_STATUS)
        };
        let response = match timeout(limit, exchange(&mut pipe, request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) if stopping => return Err(error),
            Err(_) if stopping => return Err(Error::StopTimeout),
            _ => {
                drop(pipe);
                return after_loss.await;
            }
        };
        match (stopping, response) {
            (true, Response::Done) => return Ok(()),
            // Another client's request is being handled. This session goes on.
            (false, Response::Status { activity })
                if activity == active || activity == Activity::Working => {}
            (
                false,
                Response::Status {
                    activity: Activity::Idle,
                },
            ) => return Ok(()),
            // The helper has already rolled the session back.
            (
                false,
                Response::Refused {
                    reason: bydlo_ipc::Refusal::NetworkConflict,
                },
            ) => return Err(Error::NetworkConflict),
            _ => return Err(Error::Process),
        }
    }
}
impl Runner for Host {
    type Child = Child;
    async fn launch(&mut self, plan: Plan, logs: broadcast::Sender<Event>) -> Result<Child, Error> {
        self.0
            .launch(plan, logs)
            .await
            .map(Box::new)
            .map(Child::Proxy)
    }
    async fn launch_tun(
        &mut self,
        request: TunRequest,
        _: broadcast::Sender<Event>,
    ) -> Result<Child, Error> {
        if !allowed(request.engine) {
            return Err(Error::HelperRequired);
        }
        let pipe = handshake().await?.ok_or(Error::HelperRequired)?;
        begin(pipe, request).await
    }
}

/// Start a session on an authenticated connection.
async fn begin(
    mut pipe: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    request: TunRequest,
) -> Result<Child, Error> {
    let start = Request::StartTun {
        engine: request.engine,
        version: request.version,
        config: Config(request.config.expose().clone()),
    };
    let dns_unchanged = match exchange(&mut pipe, start).await? {
        Response::Done => false,
        Response::DnsUnchanged => true,
        Response::Refused {
            reason: bydlo_ipc::Refusal::StrictReversePath,
        } => return Err(Error::StrictReversePath),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Authentication,
        } => return Err(Error::Authentication),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Unreachable,
        } => return Err(Error::Unreachable),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Tls,
        } => return Err(Error::Tls),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Adapter,
        } => return Err(Error::Adapter),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Busy,
        } => return Err(Error::Busy),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Component,
        } => {
            return Err(match request.engine {
                TunEngine::OpenVpn => Error::OpenVpnMissing,
                TunEngine::Xray => Error::Missing(Kind::Xray),
                TunEngine::AmneziaWg => Error::AmneziaWgMissing,
                TunEngine::SingBox => Error::Missing(Kind::SingBox),
            });
        }
        Response::Refused {
            reason: bydlo_ipc::Refusal::Driver,
        } => return Err(Error::DriverRequired),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Journal,
        } => return Err(Error::Journal),
        // The installed helper was built for another BYDLO release.
        Response::Refused {
            reason: bydlo_ipc::Refusal::VersionMismatch,
        } => return Err(Error::Version),
        Response::Refused {
            reason: bydlo_ipc::Refusal::InvalidConfig,
        } => return Err(Error::Config(generate::Error::Option)),
        Response::Refused {
            reason: bydlo_ipc::Refusal::Failed,
        } => {
            // A failed launch can also mean rollback failed. Never retry that.
            return match exchange(&mut pipe, Request::Status {}).await {
                Ok(Response::Status {
                    activity: Activity::Idle,
                }) => Err(Error::Process),
                _ => Err(Error::Proxy),
            };
        }
        Response::Refused {
            reason: bydlo_ipc::Refusal::Safety | bydlo_ipc::Refusal::Unauthorized,
        } => return Err(Error::HelperRequired),
        _ => return Err(Error::Unsupported),
    };
    let (stop, rx) = oneshot::channel();
    Ok(Child::Tun {
        dns_unchanged,
        stop: Some(stop),
        task: tokio::spawn(monitor(
            pipe,
            rx,
            Activity::Tun,
            || Request::StopTun {},
            limits::TUN_STOP,
            idle_after_disconnect(),
        )),
    })
}
impl Process for Child {
    fn dns_unchanged(&self) -> bool {
        matches!(
            self,
            Child::Tun {
                dns_unchanged: true,
                ..
            }
        )
    }
    async fn wait(&mut self) -> Result<(), Error> {
        match self {
            Child::Proxy(child) => child.wait().await,
            Child::Tun { task, .. } => task.await.map_err(|_| Error::Process)?,
        }
    }
    async fn stop_tree(&mut self) -> Result<(), Error> {
        match self {
            Child::Proxy(child) => child.stop_tree().await,
            Child::Tun { stop, task, .. } => {
                if let Some(tx) = stop.take() {
                    let _ = tx.send(());
                }
                task.await.map_err(|_| Error::Process)?
            }
        }
    }
}

/// Keep the authenticated connection alive until the guardian releases it.
#[cfg(target_os = "macos")]
type ProxyMonitor = (oneshot::Sender<()>, JoinHandle<Result<(), Error>>);
#[cfg(target_os = "macos")]
#[derive(Default)]
pub(super) struct MacProxy(Option<ProxyMonitor>);

#[cfg(target_os = "macos")]
impl guardian::Network for MacProxy {
    async fn enable(&mut self, port: NonZeroU16) -> Result<(), Error> {
        let pipe = timeout(limits::app(limits::PROXY), async {
            let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
            match exchange(&mut pipe, Request::StartProxy { port }).await? {
                Response::Done => Ok(pipe),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Busy,
                } => Err(Error::Busy),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Unsupported,
                } => Err(Error::ProxyUnsupported),
                _ => Err(Error::Proxy),
            }
        })
        .await
        .map_err(|_| Error::Proxy)??;
        let (stop, rx) = oneshot::channel();
        self.0 = Some((
            stop,
            tokio::spawn(monitor(
                pipe,
                rx,
                Activity::Proxy,
                || Request::StopProxy {},
                limits::PROXY,
                idle_after_disconnect(),
            )),
        ));
        Ok(())
    }

    async fn lost(&mut self) -> Result<(), Error> {
        let (_, task) = self.0.as_mut().ok_or(Error::Proxy)?;
        let result = task.await;
        self.0 = None;
        result.map_err(|_| Error::Proxy)?
    }

    async fn rollback(&mut self) -> Result<(), Error> {
        if let Some((stop, task)) = self.0.take() {
            let _ = stop.send(());
            task.await.map_err(|_| Error::Proxy)??;
        }
        Ok(())
    }
}

/// Zapret run by the helper. The helper stops it when this pipe closes,
/// so dropping the session without `stop` still ends interception.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[allow(missing_debug_implementations)]
pub struct ZapretSession {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), Error>>,
    ended: tokio::sync::watch::Receiver<()>,
}
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl ZapretSession {
    pub async fn start(settings: crate::zapret::Settings) -> Result<Self, Error> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
        let answer = timeout(
            limits::app(limits::QUEUE + limits::ZAPRET_START),
            exchange(&mut pipe, Request::StartZapret { settings }),
        )
        .await
        .map_err(|_| Error::StartTimeout)??;
        match answer {
            Response::Done => (),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Busy,
            } => return Err(Error::Busy),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Unsupported,
            } => return Err(Error::HelperRequired),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Journal,
            } => return Err(Error::Journal),
            _ => return Err(Error::Process),
        }
        let (stop, rx) = oneshot::channel();
        let (running, ended) = tokio::sync::watch::channel(());
        let session = monitor(
            pipe,
            rx,
            Activity::Zapret,
            || Request::StopZapret {},
            limits::ZAPRET_STOP,
            std::future::ready(Err(Error::Process)),
        );
        Ok(Self {
            stop: Some(stop),
            ended,
            task: tokio::spawn(async move {
                let _running = running;
                session.await
            }),
        })
    }
    /// True once the helper reported an exit or the pipe broke.
    pub fn is_finished(&self) -> bool {
        self.ended.has_changed().is_err()
    }
    /// Closed at the end of the session.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.ended.clone()
    }
    pub async fn stop(mut self) -> Result<(), Error> {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        (&mut self.task).await.map_err(|_| Error::Process)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A helper that answers each request at the end of its own limit.
    async fn slowest(mut pipe: tokio::io::DuplexStream) {
        loop {
            let Ok(len) = pipe.read_u32_le().await else {
                return;
            };
            let mut body = vec![0; len as usize];
            pipe.read_exact(&mut body).await.unwrap();
            let (limit, response) = match decode::<Request>(&body).unwrap() {
                Request::Status {} => (
                    limits::STATUS,
                    Response::Status {
                        activity: Activity::Working,
                    },
                ),
                Request::StopTun {} => (limits::TUN_STOP, Response::Done),
                _ => (limits::QUEUE + limits::TUN_START, Response::Done),
            };
            tokio::time::sleep(limit).await;
            pipe.write_all(&encode(&response).unwrap()).await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn broken_tun_pipe_requires_confirmed_rollback() {
        for rollback in [Ok(()), Err(Error::Proxy), Err(Error::Journal)] {
            let (client, server) = tokio::io::duplex(128);
            let (_stop, rx) = oneshot::channel();
            drop(server);
            let result = monitor(
                client,
                rx,
                Activity::Tun,
                || Request::StopTun {},
                limits::TUN_STOP,
                std::future::ready(rollback),
            )
            .await;
            assert_eq!(result, rollback);
        }
    }

    /// #939: the session ended, and a new one would end the same way.
    #[tokio::test(start_paused = true)]
    async fn a_network_conflict_is_reported_and_not_retried() {
        let (client, mut server) = tokio::io::duplex(128);
        let (_stop, rx) = oneshot::channel();
        let helper = async {
            let len = server.read_u32_le().await.unwrap();
            server.read_exact(&mut vec![0; len as usize]).await.unwrap();
            let answer = encode(&Response::Refused {
                reason: bydlo_ipc::Refusal::NetworkConflict,
            });
            server.write_all(&answer.unwrap()).await.unwrap();
        };
        let session = monitor(
            client,
            rx,
            Activity::Tun,
            || Request::StopTun {},
            limits::TUN_STOP,
            std::future::ready(Ok(())),
        );
        let (result, ()) = tokio::join!(session, helper);
        assert_eq!(result, Err(Error::NetworkConflict));
        assert!(!Error::NetworkConflict.transient());
    }

    /// #909: the user learns the reason, and only a reason that can pass is tried again.
    #[tokio::test]
    async fn the_reason_of_a_failed_engine_reaches_the_app() {
        use bydlo_ipc::Refusal;
        for (reason, expected, transient) in [
            (Refusal::Authentication, Error::Authentication, false),
            (Refusal::Tls, Error::Tls, false),
            (Refusal::Unreachable, Error::Unreachable, true),
            (Refusal::Adapter, Error::Adapter, true),
        ] {
            let (client, mut server) = tokio::io::duplex(4096);
            let request = TunRequest {
                engine: TunEngine::OpenVpn,
                version: "test".into(),
                config: Secret::new("{}".into()),
            };
            let helper = async {
                let len = server.read_u32_le().await.unwrap();
                server.read_exact(&mut vec![0; len as usize]).await.unwrap();
                let answer = encode(&Response::Refused { reason }).unwrap();
                server.write_all(&answer).await.unwrap();
            };
            let (child, ()) = tokio::join!(begin(client, request), helper);
            assert_eq!(child.err(), Some(expected));
            assert_eq!(expected.transient(), transient);
        }
    }

    struct Slow;
    impl Runner for Slow {
        type Child = Child;
        async fn launch(&mut self, _: Plan, _: broadcast::Sender<Event>) -> Result<Child, Error> {
            Err(Error::Unsupported)
        }
        async fn launch_tun(
            &mut self,
            request: TunRequest,
            _: broadcast::Sender<Event>,
        ) -> Result<Child, Error> {
            let (client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(slowest(server));
            begin(client, request).await
        }
    }

    #[tokio::test]
    async fn an_unchanged_dns_is_a_start_with_a_warning() {
        for (response, expected) in [(Response::Done, false), (Response::DnsUnchanged, true)] {
            let (client, mut server) = tokio::io::duplex(4096);
            let request = TunRequest {
                engine: TunEngine::SingBox,
                version: "test".into(),
                config: Secret::new("{}".into()),
            };
            let helper = async {
                let len = server.read_u32_le().await.unwrap();
                server.read_exact(&mut vec![0; len as usize]).await.unwrap();
                server.write_all(&encode(&response).unwrap()).await.unwrap();
            };
            let (child, ()) = tokio::join!(begin(client, request), helper);
            assert_eq!(child.ok().unwrap().dns_unchanged(), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_slowest_allowed_helper_is_neither_a_failed_start_nor_a_failed_stop() {
        let text = "client\ndev tun\nremote vpn.example.org 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nalice\nfake\n</auth-user-pass>\n";
        let profile = bydlo_core::openvpn::parse(text)
            .unwrap()
            .into_profile(None)
            .unwrap();
        let connection = Connection {
            profile: &profile,
            data: Path::new("unused"),
            mode: Mode::Tun,
            routing: generate::Routing::All,
            selection: None,
            own: Own::default(),
        };
        if Package::current(Id::OpenVpn).is_err() {
            return;
        }
        let mut engine = Supervisor::new(SafetyPolicy::default(), Slow);
        engine.start(&connection).await.unwrap();
        // Stop while the slowest Status answer is still on its way.
        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert_eq!(*engine.state().borrow(), State::Running);
        engine.stop().await.unwrap();
        assert_eq!(*engine.state().borrow(), State::Stopped);
    }
}
