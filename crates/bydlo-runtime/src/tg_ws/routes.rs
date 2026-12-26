//! Per-instance connection selection, backoff and bounded pools of unused WebSockets.
use super::*;
use std::{collections::HashMap, sync::atomic::Ordering::Relaxed};
use tokio::{
    sync::{Mutex, mpsc},
    time::Instant,
};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Route {
    Web {
        host: String,
        ip: Option<Ipv4Addr>,
        path: String,
        tls: bool,
        cf: bool,
    },
    Http(String),
    Tcp(Ipv4Addr),
}

impl Route {
    fn failure(&self, dc: i16, source: Error) -> Error {
        let transport = match self {
            Self::Web { tls: true, .. } => "WSS",
            Self::Web { .. } => "WS",
            Self::Http(_) => "HTTP/2",
            Self::Tcp(_) => "TCP",
        };
        Error::Route {
            dc,
            transport,
            source: Box::new(source),
        }
    }
}

fn address(dc: u16, test: bool) -> Result<Ipv4Addr> {
    let bytes = match (dc, test) {
        (1, false) => [149, 154, 175, 50],
        (2, false) => [149, 154, 167, 51],
        (3, false) => [149, 154, 175, 100],
        (4, false) => [149, 154, 167, 91],
        (5, false) => [149, 154, 171, 5],
        (203, false) => [91, 105, 192, 100],
        (1, true) => [149, 154, 175, 10],
        (2, true) => [149, 154, 167, 40],
        (3, true) => [149, 154, 175, 117],
        _ => return Err(Error::Handshake),
    };
    Ok(bytes.into())
}

pub(super) fn plan(session: &Session, cfg: &Config) -> Result<Vec<Route>> {
    let mut routes = Vec::new();
    let dc = session.dc.unsigned_abs();
    let test = session.test || cfg.force_test_dc;
    let dst = address(dc, test)?;
    for host in endpoints(session) {
        routes.push(Route::Web {
            host,
            ip: cfg.dc_ips.get(&dc).copied(),
            path: if test { "apiws_test" } else { "apiws" }.into(),
            tls: true,
            cf: false,
        });
    }
    for host in &cfg.worker_domains {
        routes.push(Route::Web {
            host: host.clone(),
            ip: None,
            path: format!("apiws?dst={dst}&dc={dc}"),
            tls: !cfg.plain_cf,
            cf: true,
        });
    }
    if !test {
        for domain in &cfg.cf_domains {
            let host = format!("kws{dc}.{domain}");
            if session.dc < 0 && cfg.http2_media && !cfg.plain_cf {
                routes.push(Route::Http(host.clone()))
            }
            routes.push(Route::Web {
                host,
                ip: None,
                path: "apiws".into(),
                tls: !cfg.plain_cf,
                cf: true,
            });
        }
    }
    if cfg.tcp_fallback {
        routes.push(Route::Tcp(dst))
    }
    Ok(routes)
}

pub(super) enum Connected {
    Web(Box<Socket>),
    Http(String),
    Tcp(TcpStream),
}

#[derive(Default)]
struct State {
    downloaded: Vec<String>,
    worker_reset: HashMap<String, Instant>,
    idle: HashMap<Route, Vec<(Instant, Socket)>>,
    retry: HashMap<Route, (u8, Instant)>,
    preferred: HashMap<(i16, bool), Route>,
    /// No route is tried ahead of its pause before this time.
    next_probe: Option<Instant>,
    /// Since the last connection.
    probes: u32,
}

/// Without a network every route collects a pause of up to two minutes. Afterwards one of them
/// is tried early, so that Telegram does not wait, but no more often than this.
const PROBE: Duration = Duration::from_secs(5);

impl State {
    /// A Worker that used up its daily requests.
    fn exhausted(&self, route: &Route, now: Instant) -> bool {
        matches!(route, Route::Web { path, host, .. } if path.contains('?')
            && self.worker_reset.get(host).is_some_and(|until| *until > now))
    }

    fn blocked(&self, route: &Route, now: Instant) -> bool {
        self.exhausted(route, now) || self.retry.get(route).is_some_and(|(_, until)| *until > now)
    }

    /// One paused route to try early: the last one that worked in turn with the one whose
    /// pause ends first, in case the network has changed.
    fn probe(
        &mut self,
        paused: &[Route],
        preferred: Option<&Route>,
        now: Instant,
    ) -> Option<Route> {
        if self.next_probe.is_some_and(|next| next > now) {
            return None;
        }
        let until = |route: &&Route| self.retry.get(*route).map(|(_, until)| *until);
        let paused = || paused.iter().filter(|route| !self.exhausted(route, now));
        let last =
            paused().find(|route| self.probes.is_multiple_of(2) && Some(*route) == preferred);
        let route = last.or_else(|| paused().min_by_key(until))?.clone();
        self.next_probe = Some(now + PROBE);
        self.probes = self.probes.wrapping_add(1);
        Some(route)
    }
}

pub(super) struct Router {
    pub(super) cfg: Config,
    pub(super) log: Arc<Journal>,
    pub(super) stats: Arc<Stats>,
    pub(super) http: reqwest::Client,
    /// `None` uses the certificates of the desktop system.
    tls: Option<tokio_tungstenite::Connector>,
    state: Mutex<State>,
    refill: mpsc::Sender<Route>,
    pub(super) replay: super::records::Replay,
}

impl Router {
    pub(super) fn new(
        cfg: Config,
        log: Arc<Journal>,
        stats: Arc<Stats>,
        refill: mpsc::Sender<Route>,
    ) -> Result<Self> {
        #[cfg(target_os = "android")]
        let certificates = super::android::certificates()?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEADLINE)
            .timeout(Duration::from_secs(65))
            .pool_max_idle_per_host(4);
        #[cfg(target_os = "android")]
        let http = certificates
            .iter()
            .filter_map(|c| reqwest::Certificate::from_der(c).ok())
            .fold(http.tls_built_in_root_certs(false), |http, certificate| {
                http.add_root_certificate(certificate)
            });
        let http = http.build().map_err(|_| Error::Upstream)?;
        Ok(Self {
            #[cfg(target_os = "android")]
            tls: Some(super::android::connector(&certificates)?),
            #[cfg(not(target_os = "android"))]
            tls: None,
            cfg,
            log,
            stats,
            http,
            state: Mutex::default(),
            refill,
            replay: Default::default(),
        })
    }

    async fn dial_ws(&self, route: &Route) -> Result<Socket> {
        let Route::Web {
            host,
            ip,
            path,
            tls,
            ..
        } = route
        else {
            return Err(Error::Config);
        };
        let scheme = if *tls { "wss" } else { "ws" };
        let req = request(&format!("{scheme}://{host}/{path}"))?;
        let config = WebSocketConfig::default()
            .max_frame_size(Some(LIMIT))
            .max_message_size(Some(LIMIT));
        (self.log)(host);
        let port = if *tls { 443 } else { 80 };
        let addresses = if let Some(ip) = ip {
            vec![std::net::SocketAddr::from((*ip, port))]
        } else {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| Error::Dns(e.kind()))?
                .collect::<Vec<_>>()
        };
        if addresses.is_empty() {
            return Err(Error::Dns(std::io::ErrorKind::NotFound));
        }
        let stream = TcpStream::connect(addresses.as_slice())
            .await
            .map_err(|e| Error::Tcp(e.kind()))?;
        stream.set_nodelay(true).map_err(|e| Error::Tcp(e.kind()))?;
        let tls = self.tls.clone();
        let result =
            tokio_tungstenite::client_async_tls_with_config(req, stream, Some(config), tls).await;
        if let Err(tokio_tungstenite::tungstenite::Error::Http(response)) = &result
            && path.contains('?')
            && response.status() == 429
        {
            let seconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let until = Instant::now() + Duration::from_secs(86400 - seconds % 86400);
            self.state
                .lock()
                .await
                .worker_reset
                .insert(host.clone(), until);
        }
        result
            .map(|(ws, _)| ws)
            .map_err(|e| websocket_error("upgrade", e))
    }

    pub(super) async fn update_domains(&self, names: Vec<String>) {
        let mut state = self.state.lock().await;
        state.downloaded = names;
        state.idle.clear();
        state.retry.clear();
        state.preferred.clear();
    }

    pub(super) async fn refill(&self, route: Route) {
        let size = if matches!(&route, Route::Web{path,..} if path.contains('?')) {
            self.cfg.pool_size.min(1)
        } else {
            self.cfg.pool_size
        };
        for _ in 0..size {
            let full = |state: &State| {
                state.idle.values().map(Vec::len).sum::<usize>() >= 32
                    || state.idle.get(&route).is_some_and(|v| v.len() >= size)
            };
            let mut state = self.state.lock().await;
            let now = Instant::now();
            state.idle.retain(|_, entries| {
                entries.retain(|(at, _)| now.duration_since(*at) < Duration::from_secs(45));
                !entries.is_empty()
            });
            if full(&state) || state.blocked(&route, now) {
                break;
            }
            drop(state);
            let Ok(Ok(ws)) = timeout(DEADLINE, self.dial_ws(&route)).await else {
                break;
            };
            let mut state = self.state.lock().await;
            if full(&state) {
                break;
            }
            state
                .idle
                .entry(route.clone())
                .or_default()
                .push((Instant::now(), ws));
        }
    }

    async fn attempt(&self, route: &Route, session: &Session) -> Result<Connected> {
        match route {
            Route::Tcp(ip) => {
                (self.log)(&ip.to_string());
                let mut stream = TcpStream::connect((*ip, 443))
                    .await
                    .map_err(|e| Error::Tcp(e.kind()))?;
                stream.write_all(&session.init).await?;
                Ok(Connected::Tcp(stream))
            }
            Route::Http(host) => {
                (self.log)(host);
                let response = self
                    .http
                    .head(format!("https://{host}/api"))
                    .send()
                    .await
                    .map_err(|_| Error::Upstream)?;
                if response.version() != reqwest::Version::HTTP_2
                    || !(response.status().is_success()
                        || matches!(response.status().as_u16(), 405 | 501))
                {
                    return Err(Error::Upstream);
                }
                Ok(Connected::Http(host.clone()))
            }
            Route::Web { .. } => {
                let cached = self
                    .state
                    .lock()
                    .await
                    .idle
                    .get_mut(route)
                    .and_then(Vec::pop);
                let mut socket = None;
                if let Some((at, mut ws)) = cached
                    && at.elapsed() < Duration::from_secs(45)
                    && ws
                        .send(Message::binary(session.init.to_vec()))
                        .await
                        .is_ok()
                {
                    self.stats.pool_hits.fetch_add(1, Relaxed);
                    socket = Some(ws);
                }
                let ws = match socket {
                    Some(ws) => ws,
                    None => {
                        let mut ws = self.dial_ws(route).await?;
                        ws.send(Message::binary(session.init.to_vec()))
                            .await
                            .map_err(|e| websocket_error("init", e))?;
                        ws
                    }
                };
                if self.cfg.pool_size > 0 {
                    let _ = self.refill.try_send(route.clone());
                }
                Ok(Connected::Web(Box::new(ws)))
            }
        }
    }

    pub(super) async fn connect(&self, s: &Session) -> Result<Connected> {
        let mut cfg = self.cfg.clone();
        if cfg.refresh_domains && cfg.cf_domains.is_empty() {
            cfg.cf_domains = self.state.lock().await.downloaded.clone();
        }
        let mut routes = plan(s, &cfg)?;
        let key = (s.dc, s.test);
        let preferred = self.state.lock().await.preferred.get(&key).cloned();
        if let Some(preferred) = &preferred {
            // Prefer a working CF domain within its transport tier.
            if let Some(i) = routes.iter().position(|r| r == preferred) {
                let tier = |r: &Route| match r {
                    Route::Web { cf: true, path, .. } if path.contains('?') => 1,
                    Route::Web { cf: true, .. } | Route::Http(_) => 2,
                    _ => 0,
                };
                if tier(preferred) > 0
                    && let Some(first) = routes.iter().position(|r| tier(r) == tier(preferred))
                {
                    routes[first..=i].rotate_right(1);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut last = Error::Backoff(s.dc);
        let mut paused = Vec::new();
        // The last step tries one of the paused routes.
        for route in routes.into_iter().map(Some).chain([None]) {
            let route = {
                let mut state = self.state.lock().await;
                let now = Instant::now();
                match route {
                    Some(route) if state.blocked(&route, now) => {
                        paused.push(route);
                        continue;
                    }
                    Some(route) => route,
                    None => match state.probe(&paused, preferred.as_ref(), now) {
                        Some(route) => route,
                        None => break,
                    },
                }
            };
            // Reserve the last attempt for TCP even if multiple WebSocket hosts timed out.
            let end = if self.cfg.tcp_fallback && !matches!(route, Route::Tcp(_)) {
                deadline - DEADLINE
            } else {
                deadline
            };
            if Instant::now() >= end {
                continue;
            }
            let until = end.min(Instant::now() + DEADLINE);
            match tokio::time::timeout_at(until, self.attempt(&route, s)).await {
                Err(_) => last = route.failure(s.dc, Error::Timeout),
                Ok(Err(error)) => last = route.failure(s.dc, error),
                Ok(Ok(connected)) => {
                    let mut state = self.state.lock().await;
                    state.retry.remove(&route);
                    state.probes = 0;
                    match &route {
                        Route::Web { cf, .. } => {
                            self.stats.ws.fetch_add(1, Relaxed);
                            if *cf {
                                self.stats.cf.fetch_add(1, Relaxed);
                            }
                        }
                        Route::Tcp(_) => {
                            self.stats.tcp.fetch_add(1, Relaxed);
                        }
                        Route::Http(_) => {
                            self.stats.h2.fetch_add(1, Relaxed);
                            self.stats.cf.fetch_add(1, Relaxed);
                        }
                    }
                    state.preferred.insert(key, route);
                    return Ok(connected);
                }
            }
            self.stats.route_errors.fetch_add(1, Relaxed);
            let mut state = self.state.lock().await;
            let (count, until) = state.retry.entry(route).or_insert((0, Instant::now()));
            *count = (*count + 1).min(7);
            *until = Instant::now() + Duration::from_secs(1 << *count);
        }
        Err(last)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_quota_applies_to_all_dcs_until_reset() {
        let mut state = State::default();
        let now = Instant::now();
        let host = "example.net".to_owned();
        let later = now + Duration::from_secs(30);
        state.worker_reset.insert(host.clone(), later);
        let route = Route::Web {
            host,
            ip: None,
            path: "apiws?dc=2".to_owned(),
            tls: true,
            cf: true,
        };
        assert!(state.blocked(&route, now));
        assert!(!state.blocked(&route, later));
        assert!(!state.blocked(&Route::Tcp(Ipv4Addr::LOCALHOST), now));
        // Nor is it tried ahead of the reset.
        state.retry.insert(route.clone(), (1, now));
        assert_eq!(state.probe(std::slice::from_ref(&route), None, now), None);
        assert_eq!(
            state.probe(std::slice::from_ref(&route), None, later),
            Some(route.clone())
        );
    }

    #[test]
    fn a_long_loss_of_the_network_does_not_delay_the_next_connection() {
        let mut state = State::default();
        let now = Instant::now();
        let seconds = |n| now + Duration::from_secs(n);
        let tcp = |n| Route::Tcp(Ipv4Addr::new(192, 0, 2, n));
        let routes = [tcp(1), tcp(2), tcp(3)];
        for (route, pause) in routes.iter().zip([128, 90, 120]) {
            state.retry.insert(route.clone(), (7, seconds(pause)));
            assert!(state.blocked(route, now));
        }
        // The route that worked before, then the one whose pause ends first.
        let last = Some(&routes[2]);
        assert_eq!(state.probe(&routes, last, now), Some(tcp(3)));
        assert_eq!(state.probe(&routes, last, seconds(4)), None);
        assert_eq!(state.probe(&routes, last, seconds(5)), Some(tcp(2)));
        // A failed attempt lengthens the pause, so the next one takes another route.
        state.retry.insert(tcp(2), (7, seconds(133)));
        state.retry.insert(tcp(3), (7, seconds(128)));
        assert_eq!(state.probe(&routes, None, seconds(10)), Some(tcp(1)));
        // At most one early attempt in five seconds.
        let early = (15..75).filter(|n| state.probe(&routes, last, seconds(*n)).is_some());
        assert_eq!(early.count(), 12);
        assert_eq!(state.probe(&[], last, seconds(200)), None);
        // An early attempt does not lift the pauses.
        assert!(
            routes
                .iter()
                .all(|route| state.blocked(route, seconds(100)))
        );
    }
}
