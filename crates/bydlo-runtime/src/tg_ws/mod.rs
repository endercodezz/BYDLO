//! Local Telegram MTProxy to WebSocket adapter for issue #565.
//! Based on Flowseal tg-ws-proxy v1.12.0, MIT (see THIRD_PARTY_NOTICES.md).
#[cfg(target_os = "android")]
mod android;
mod config;
mod http2;
mod protocol;
mod records;
mod routes;
#[cfg(any(target_os = "android", test))]
pub mod service;
mod tool;
pub use config::{Config, DOMAINS_URL, DomainSource, domain_source};
use routes::{Connected, Router};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
pub use tool::{Form, Telegram, ToolError, regenerate, save};
type Journal = dyn Fn(&str) + Send + Sync;

/// Per-instance counters. No addresses, request contents or keys are retained.
#[derive(Default, Debug)]
pub struct Stats {
    pub total: AtomicU64,
    pub active: AtomicU64,
    pub errors: AtomicU64,
    pub ws: AtomicU64,
    pub tcp: AtomicU64,
    pub cf: AtomicU64,
    pub h2: AtomicU64,
    pub requests: AtomicU64,
    pub route_errors: AtomicU64,
    pub pool_hits: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

use crate::safety::{GuardedAction, SafetyError, SafetyPolicy, ensure_process_allows};
use bydlo_core::profile::Secret;
use futures_util::{SinkExt, StreamExt};
use protocol::{LIMIT, Session};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Error>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const DEADLINE: Duration = Duration::from_secs(10);
/// Telegram Desktop keeps several long-lived connections per DC and opens more for media.
/// Past this limit a client is closed at once so it retries instead of waiting in the backlog.
const MAX_CLIENTS: usize = 128;
/// Pause after a failed `accept` so a persistent error (e.g. no free descriptors) cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// How often the CF domain list is loaded, and the first pause after a failure.
const DOMAINS_REFRESH: Duration = Duration::from_secs(3600);
const DOMAINS_RETRY: Duration = Duration::from_secs(60);

/// The pause before the next request. The network may be a few seconds late after a login, so
/// a failure does not wait for the usual hour. `retry` is the pause of the next failure.
fn domains_pause(loaded: bool, retry: &mut Duration) -> Duration {
    if loaded {
        *retry = DOMAINS_RETRY;
        return DOMAINS_REFRESH;
    }
    let pause = *retry;
    *retry = (pause * 2).min(DOMAINS_REFRESH);
    pause
}

/// Session failures never carry client bytes, keys, URLs or peer error strings.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid Telegram proxy configuration")]
    Config,
    #[error("untrusted client or invalid PROXY header")]
    Peer,
    #[error("could not update proxy domains")]
    Domains,
    #[error(transparent)]
    Refused(#[from] SafetyError),
    #[error("invalid or privileged local port")]
    Port,
    #[error("local socket unavailable")]
    Socket,
    #[error("local port already in use")]
    InUse,
    #[error("the address does not belong to this device")]
    Address,
    #[error("invalid Telegram handshake")]
    Handshake,
    #[error("invalid Telegram packet length")]
    Packet,
    #[error("random source unavailable")]
    Random,
    #[error("Telegram upstream unavailable")]
    Upstream,
    #[error("DC {dc} · {transport}: {source}")]
    Route {
        dc: i16,
        transport: &'static str,
        source: Box<Error>,
    },
    #[error("retry delay active for DC {0}")]
    Backoff(i16),
    #[error("DNS: {0:?}")]
    Dns(std::io::ErrorKind),
    #[error("TCP: {0:?}")]
    Tcp(std::io::ErrorKind),
    #[error("TLS certificate rejected")]
    Certificate,
    #[error("TLS handshake failed")]
    Tls,
    #[error("WebSocket upgrade: HTTP {0}")]
    HttpStatus(u16),
    #[error("WebSocket subprotocol mismatch")]
    Subprotocol,
    #[error("WebSocket {0}: {1:?}")]
    WsIo(&'static str, std::io::ErrorKind),
    #[error("WebSocket {0}: peer closed connection")]
    Closed(&'static str),
    #[error("WebSocket {0}: invalid protocol or frame")]
    Protocol(&'static str),
    #[error("Telegram session timed out")]
    Timeout,
    #[error("too many local Telegram clients")]
    Busy,
}

/// What happened while serving. Clients report from their own tasks.
#[derive(Debug)]
pub enum Event {
    /// A client reached Telegram.
    Connected,
    /// The CF domain list was downloaded.
    Domains,
    Failed(Error),
    /// A session that had reached Telegram was interrupted. Clients reconnect on their own.
    Ended(Error),
}

impl Event {
    fn session(connected: bool, error: Error) -> Self {
        if connected {
            Self::Ended(error)
        } else {
            Self::Failed(error)
        }
    }
}

// Keep peer-provided headers, body, close reason and nested I/O messages out of errors.
fn websocket_error(stage: &'static str, error: tokio_tungstenite::tungstenite::Error) -> Error {
    use tokio_tungstenite::tungstenite::{Error as Ws, error::ProtocolError};
    match error {
        Ws::Http(response) => Error::HttpStatus(response.status().as_u16()),
        Ws::Io(io) => match io
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::InvalidCertificate(_)) => Error::Certificate,
            Some(_) => Error::Tls,
            None => Error::WsIo(stage, io.kind()),
        },
        Ws::Tls(_) => Error::Tls,
        Ws::Protocol(ProtocolError::SecWebSocketSubProtocolError(_)) => Error::Subprotocol,
        Ws::AlreadyClosed
        | Ws::ConnectionClosed
        | Ws::Protocol(ProtocolError::ResetWithoutClosingHandshake) => Error::Closed(stage),
        _ => Error::Protocol(stage),
    }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Socket
    }
}

/// Defaults to loopback. LAN requires an explicit private interface address.
/// Port zero asks the OS to choose an available port.
#[allow(missing_debug_implementations)] // Contains the MTProxy key.
pub struct TgWsProxy {
    listener: TcpListener,
    config: Config,
    stats: Arc<Stats>,
    secret: Arc<Secret<Zeroizing<[u8; 16]>>>,
    domains: Option<DomainSource>,
}

fn local_address(policy: &SafetyPolicy, config: &Config) -> Result<(Ipv4Addr, u16)> {
    policy.ensure_allowed(GuardedAction::StartEngine)?;
    config.validate()?;
    Ok((config.listen, config.port))
}

fn telegram_link(config: &Config, port: u16, key: &[u8; 16]) -> Secret<Zeroizing<String>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let kind = if config.fake_tls_domain.is_some() {
        "ee"
    } else {
        "dd"
    };
    let mut link = Zeroizing::new(format!(
        "tg://proxy?server={}&port={port}&secret={kind}",
        config.listen
    ));
    let domain = config
        .fake_tls_domain
        .as_deref()
        .unwrap_or_default()
        .as_bytes();
    link.reserve(32 + domain.len() * 2);
    for byte in key.iter().chain(domain) {
        link.push(HEX[usize::from(byte >> 4)] as char);
        link.push(HEX[usize::from(byte & 15)] as char);
    }
    Secret::new(link)
}

fn bind_error(e: std::io::Error) -> Error {
    match e.kind() {
        std::io::ErrorKind::AddrInUse => Error::InUse,
        std::io::ErrorKind::AddrNotAvailable => Error::Address,
        _ => Error::Socket,
    }
}

impl TgWsProxy {
    /// Generate a fresh per-installation key for the secret store.
    pub fn generate_secret() -> Result<Secret<Zeroizing<[u8; 16]>>> {
        let mut key = Zeroizing::new([0; 16]);
        getrandom::fill(&mut *key).map_err(|_| Error::Random)?;
        Ok(Secret::new(key))
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    pub async fn bind_with_config(
        policy: &SafetyPolicy,
        config: Config,
        secret: Secret<Zeroizing<[u8; 16]>>,
    ) -> Result<Self> {
        // Like `network::Client::online`: a caller-supplied policy cannot lift the process lock.
        ensure_process_allows(GuardedAction::StartEngine)?;
        let listener = TcpListener::bind(local_address(policy, &config)?)
            .await
            .map_err(bind_error)?;
        Ok(Self {
            listener,
            config,
            stats: Arc::default(),
            secret: Arc::new(secret),
            domains: None,
        })
    }

    /// Required for [`Config::refresh_domains`]; see [`domain_source`].
    pub fn with_domain_source(mut self, source: DomainSource) -> Self {
        self.domains = Some(source);
        self
    }

    pub fn port(&self) -> Result<u16> {
        Ok(self.listener.local_addr()?.port())
    }

    /// For an explicit "Open in Telegram" action only. Never log this URI.
    pub fn link(&self) -> Result<Secret<Zeroizing<String>>> {
        Ok(telegram_link(
            &self.config,
            self.port()?,
            self.secret.expose(),
        ))
    }

    /// Serve until shutdown. Only destination hosts are passed to the local journal.
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()>,
        journal: impl Fn(&str) + Send + Sync + 'static,
        on_event: impl Fn(Event) + Send + Sync + 'static,
    ) -> Result<()> {
        let on_event = Arc::new(on_event);
        let mut tasks = JoinSet::new();
        let mut fillers = JoinSet::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let journal: Arc<Journal> = Arc::new(journal);
        tokio::pin!(shutdown);
        let router = Arc::new(Router::new(self.config, journal, self.stats, tx)?);
        let refresh = (router.cfg.refresh_domains && router.cfg.cf_domains.is_empty())
            .then_some(self.domains)
            .flatten();
        if router.cfg.refresh_domains && router.cfg.cf_domains.is_empty() && refresh.is_none() {
            on_event(Event::Failed(Error::Domains));
        }
        let mut refreshes = JoinSet::new();
        let timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(timer);
        let mut retry = DOMAINS_RETRY;
        let mut accept_failures = 0;
        let result = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                // Armed again when the request ends.
                () = &mut timer, if refresh.is_some() && refreshes.is_empty() => {
                    if let Some(source) = refresh.clone() {
                        refreshes.spawn(config::refresh(source));
                    }
                }
                Some(done) = refreshes.join_next(), if !refreshes.is_empty() => {
                    let loaded = if let Ok(Ok(names)) = done {
                        router.update_domains(names).await;
                        on_event(Event::Domains);
                        true
                    } else {
                        on_event(Event::Failed(Error::Domains));
                        false
                    };
                    let pause = domains_pause(loaded, &mut retry);
                    timer.as_mut().reset(tokio::time::Instant::now() + pause);
                }
                Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                    if done.is_err() {
                        on_event(Event::Failed(Error::Socket));
                    }
                }
                Some(_) = fillers.join_next(), if !fillers.is_empty() => {},
                Some(route) = rx.recv(), if fillers.len()<2 => {
                    let shared=router.clone();
                    fillers.spawn(async move {shared.refill(route).await});
                }
                incoming = self.listener.accept() => {
                    // One failed accept (aborted handshake, descriptor limit) must not stop the proxy.
                    let Ok((client, peer)) = incoming else {
                        accept_failures += 1;
                        if accept_failures >= 10 {
                            break Err(Error::Socket);
                        }
                        on_event(Event::Failed(Error::Socket));
                        tokio::time::sleep(ACCEPT_RETRY).await;
                        continue;
                    };
                    accept_failures = 0;
                    if tasks.len() >= MAX_CLIENTS {
                        drop(client);
                        on_event(Event::Failed(Error::Busy));
                        continue;
                    }
                    let std::net::IpAddr::V4(ip)=peer.ip() else {continue};
                    if config::check_peer(&router.cfg,ip).is_err(){on_event(Event::Failed(Error::Peer));continue}
                    let key=Arc::clone(&self.secret);
                    let shared=router.clone();
                    let on_event=on_event.clone();
                    tasks.spawn(async move {
                        let stats=&shared.stats;
                        stats.total.fetch_add(1,Relaxed);
                        stats.active.fetch_add(1,Relaxed);
                        let connected=AtomicBool::new(false);
                        let result=handle(client,key.expose(),&shared,&|| {
                            connected.store(true,Relaxed);
                            on_event(Event::Connected);
                        }).await;
                        stats.active.fetch_sub(1,Relaxed);
                        if let Err(error)=result {
                            stats.errors.fetch_add(1,Relaxed);
                            on_event(Event::session(connected.load(Relaxed),error));
                        }
                    });
                }
            }
        };
        drop(self.listener);
        refreshes.shutdown().await;
        fillers.shutdown().await;
        tasks.shutdown().await;
        router.stats.active.store(0, Relaxed);
        result
    }
}

fn endpoints(session: &Session) -> impl Iterator<Item = String> {
    let dc = match session.dc.unsigned_abs() {
        203 => 2,
        n => n,
    };
    let media = (session.dc < 0).then(|| format!("kws{dc}-1.web.telegram.org"));
    media
        .into_iter()
        .chain(std::iter::once(format!("kws{dc}.web.telegram.org")))
}

fn request(uri: &str) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let mut request = uri.into_client_request().map_err(|_| Error::Upstream)?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        "binary".parse().map_err(|_| Error::Upstream)?,
    );
    Ok(request)
}

async fn handle(
    client: TcpStream,
    key: &[u8; 16],
    router: &Router,
    connected: &(dyn Fn() + Sync),
) -> Result<()> {
    let mut client = tokio::io::BufReader::new(client);
    timeout(DEADLINE, async {
        if router.cfg.trusted_proxy.is_some() {
            config::proxy_header(&mut client).await?
        }
        if router.cfg.fake_tls_domain.is_some() {
            records::handshake(&mut client, key, &router.replay).await?
        }
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| Error::Timeout)??;
    if router.cfg.fake_tls_domain.is_some() {
        let (pipe, plain) = tokio::io::duplex(router.cfg.buffer_size);
        tokio::select! {
            result = records::pump(client,pipe) => result,
            result = relay(plain,key,router,connected) => result,
        }
    } else {
        relay(client, key, router, connected).await
    }
}

async fn relay<C: AsyncRead + AsyncWrite + Unpin>(
    mut client: C,
    key: &[u8; 16],
    router: &Router,
    connected: &(dyn Fn() + Sync),
) -> Result<()> {
    let mut init = Zeroizing::new([0; 64]);
    timeout(DEADLINE, client.read_exact(&mut init[..]))
        .await
        .map_err(|_| Error::Timeout)??;
    let session = Session::accept(&init, key)?;
    let dc = session.dc;
    let upstream = router.connect(&session).await?;
    connected();
    match upstream {
        Connected::Web(ws) => bridge(client, *ws, session, &router.stats)
            .await
            .map_err(|source| Error::Route {
                dc,
                transport: "WebSocket",
                source: Box::new(source),
            }),
        Connected::Http(host) => http2::bridge(client, session, router, &host).await,
        Connected::Tcp(stream) => {
            tcp_bridge(
                client,
                stream,
                session,
                &router.stats,
                router.cfg.buffer_size,
            )
            .await
        }
    }
}

async fn tcp_bridge<C: AsyncRead + AsyncWrite + Unpin, T: AsyncRead + AsyncWrite + Unpin>(
    client: C,
    stream: T,
    session: Session,
    stats: &Stats,
    size: usize,
) -> Result<()> {
    async fn copy(
        mut reader: impl AsyncRead + Unpin,
        mut writer: impl AsyncWrite + Unpin,
        mut cipher: protocol::Direction,
        count: &AtomicU64,
        size: usize,
    ) -> Result<()> {
        let mut buf = vec![0; size];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            cipher.translate(&mut buf[..n]);
            writer.write_all(&buf[..n]).await?;
            count.fetch_add(n as u64, Relaxed);
        }
    }
    let (cr, cw) = tokio::io::split(client);
    let (sr, sw) = tokio::io::split(stream);
    tokio::select! {
        result = copy(cr,sw,session.upload,&stats.bytes_up,size) => result,
        result = copy(sr,cw,session.download,&stats.bytes_down,size) => result,
    }
}

async fn bridge<C, W>(
    client: C,
    ws: WebSocketStream<W>,
    mut session: Session,
    stats: &Stats,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(client);
    let (mut sink, mut source) = ws.split();
    // Keep the packet reader alive while replies arrive, including partial headers.
    let upload = async {
        while let Some(packet) = session.upload.packet(&mut reader, session.abridged).await? {
            let size = packet.len() as u64;
            sink.send(Message::binary(packet))
                .await
                .map_err(|e| websocket_error("send", e))?;
            stats.bytes_up.fetch_add(size, Relaxed);
        }
        Ok(())
    };
    let download = async {
        while let Some(message) = source.next().await {
            match message.map_err(|e| websocket_error("receive", e))? {
                Message::Binary(data) => {
                    let mut reply = data.to_vec();
                    session.download.translate(&mut reply);
                    writer.write_all(&reply).await?;
                    stats.bytes_down.fetch_add(reply.len() as u64, Relaxed);
                }
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => return Err(Error::Protocol("receive")),
            }
        }
        Ok(())
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

#[cfg(test)]
mod tests;
