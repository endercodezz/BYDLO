//! Time of a TCP connection to every server, only after a click (#770). It does not prove that
//! the protocol works, and servers that listen on UDP cannot be measured this way at all.
use crate::{
    network::{Purpose, RequestLog},
    profiles::Profiles,
    safety::{EngineMode, SafetyPolicy},
};
use bydlo_core::profile::{Profile, Protocol};
use std::{
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const WORKERS: usize = 16;
/// Name lookup and connection together.
const LIMIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Latency {
    Millis(u32),
    NoAnswer,
    /// The server listens on UDP or the profile does not name a TCP port.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Row of the profile list and its result.
    Row(usize, Latency),
    /// Every row is done or the check was cancelled.
    Finished,
}

/// Stops the check. Connections already started end within the time limit.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);
impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Owned only by the window callback. Workers hold a token, never the owner.
#[derive(Debug, Default)]
pub struct WindowCheck(std::cell::RefCell<Cancel>);

impl WindowCheck {
    pub fn cancel(&self) {
        self.0.borrow().cancel();
    }

    pub fn begin(&self) -> Cancel {
        let next = Cancel::default();
        self.0.replace(next.clone()).cancel();
        next
    }
}

impl Drop for WindowCheck {
    fn drop(&mut self) {
        self.0.get_mut().cancel();
    }
}

trait Dial: Send + Sync + 'static {
    /// Time of the connection alone, without the name lookup.
    fn dial(&self, host: &str, port: u16) -> Option<Duration>;
}

struct Tcp(RequestLog, Cancel);
impl Dial for Tcp {
    fn dial(&self, host: &str, port: u16) -> Option<Duration> {
        self.0.record(Purpose::Latency, host);
        let deadline = Instant::now() + LIMIT;
        let addresses = lookup(host.to_owned(), port)?;
        for (i, address) in addresses.iter().enumerate() {
            if self.1.cancelled() {
                return None;
            }
            // An unreachable IPv6 address must leave time for the IPv4 one.
            let left = deadline.saturating_duration_since(Instant::now());
            let share = left / (addresses.len() - i) as u32;
            if share.is_zero() {
                return None;
            }
            let start = Instant::now();
            if TcpStream::connect_timeout(address, share).is_ok() {
                return Some(start.elapsed());
            }
        }
        None
    }
}

/// More than there are workers: a lookup that outlives its time limit keeps its slot, and the
/// other servers still need theirs.
const LOOKUPS: usize = WORKERS * 4;

// Keep the permit until the resolver returns, including after the caller times out.
fn lookup(host: String, port: u16) -> Option<Vec<SocketAddr>> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(LOOKUPS);
    resolve(&SLOTS, host, port)
}

fn resolve(
    slots: &'static tokio::sync::Semaphore,
    host: String,
    port: u16,
) -> Option<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![SocketAddr::new(ip, port)]);
    }
    bounded_lookup(slots, LIMIT, move || {
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|list| list.take(4).collect())
            .unwrap_or_default()
    })
}

fn bounded_lookup(
    slots: &'static tokio::sync::Semaphore,
    limit: Duration,
    resolve: impl FnOnce() -> Vec<SocketAddr> + Send + 'static,
) -> Option<Vec<SocketAddr>> {
    let permit = slots.try_acquire().ok()?;
    let (send, receive) = mpsc::channel();
    std::thread::Builder::new()
        .name("latency-lookup".into())
        .spawn(move || {
            let found = resolve();
            drop(permit);
            let _ = send.send(found);
        })
        .ok()?;
    receive.recv_timeout(limit).ok()
}

/// Mock Mode opens no connections.
struct Simulated;
impl Dial for Simulated {
    fn dial(&self, _: &str, _: u16) -> Option<Duration> {
        Some(Duration::from_millis(42))
    }
}

fn tcp_port(profile: &Profile) -> Option<u16> {
    let udp = match &profile.protocol {
        // The servers of the user's own JSON are part of its secret.
        Protocol::Custom { .. } => return None,
        Protocol::Hysteria2 | Protocol::Tuic | Protocol::AmneziaWg | Protocol::OpenVpn => true,
        Protocol::Vless | Protocol::Vmess { .. } | Protocol::Trojan => matches!(
            profile.transport.as_deref(),
            Some("kcp" | "mkcp" | "quic" | "hysteria")
        ),
        Protocol::Socks | Protocol::Http | Protocol::Shadowsocks { .. } => false,
    };
    (!udp).then_some(profile.port.get())
}

impl Profiles {
    /// Measure every server in the background. `report` runs on worker threads. False when
    /// this mode allows no connections.
    pub fn check_latency(
        &self,
        policy: SafetyPolicy,
        log: RequestLog,
        cancel: Cancel,
        report: impl Fn(Progress) + Send + Sync + 'static,
    ) -> bool {
        let policy = policy.with_process();
        if policy.engine_mode() == EngineMode::Mock {
            self.measure(Simulated, cancel, report)
        } else if policy.is_safe_dev() {
            false
        } else {
            self.measure(Tcp(log, cancel.clone()), cancel, report)
        }
    }

    fn measure(
        &self,
        dial: impl Dial,
        stop: Cancel,
        report: impl Fn(Progress) + Send + Sync + 'static,
    ) -> bool {
        let targets: Vec<_> = self
            .items()
            .map(|item| (item.profile.host.clone(), tcp_port(&item.profile)))
            .collect();
        std::thread::Builder::new()
            .name("latency".into())
            .spawn(move || {
                let next = AtomicUsize::new(0);
                let work = || {
                    while !stop.cancelled() {
                        let row = next.fetch_add(1, Ordering::Relaxed);
                        let Some((host, port)) = targets.get(row) else {
                            break;
                        };
                        let result = match port {
                            None => Latency::Unsupported,
                            Some(port) => dial.dial(host, *port).map_or(Latency::NoAnswer, |t| {
                                Latency::Millis(t.as_millis().clamp(1, 9999) as u32)
                            }),
                        };
                        report(Progress::Row(row, result));
                    }
                };
                std::thread::scope(|scope| {
                    for _ in 1..WORKERS.min(targets.len()) {
                        // This thread works too, so a refused thread only makes the check slower.
                        let _ = std::thread::Builder::new().spawn_scoped(scope, work);
                    }
                    work();
                });
                report(Progress::Finished);
            })
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn closing_the_window_cancels_the_last_round() {
        let owner = WindowCheck::default();
        let first = owner.begin();
        let second = owner.begin();
        assert!(first.cancelled());
        assert!(!second.cancelled());
        drop(owner);
        assert!(second.cancelled());
    }

    #[test]
    fn a_timed_out_lookup_still_occupies_its_slot() {
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let (release, wait) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        assert!(
            bounded_lookup(&SLOTS, Duration::ZERO, move || {
                let _ = wait.recv();
                let _ = done.send(());
                Vec::new()
            })
            .is_none()
        );
        assert_eq!(SLOTS.available_permits(), 0);
        assert!(bounded_lookup(&SLOTS, LIMIT, Vec::new).is_none());
        release.send(()).unwrap();
        finished.recv_timeout(LIMIT).unwrap();
    }

    #[test]
    fn an_address_needs_no_lookup_slot() {
        static NONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let address = SocketAddr::new(ip.parse().unwrap(), 443);
            assert_eq!(resolve(&NONE, ip.into(), 443), Some(vec![address]));
        }
        // Without a slot a name is refused before anything asks the system.
        assert_eq!(resolve(&NONE, "server.example".into(), 443), None);
    }

    /// Never opens a connection.
    #[derive(Default)]
    struct Fake {
        busy: AtomicUsize,
        most: Arc<AtomicUsize>,
        dialled: Arc<Mutex<Vec<String>>>,
    }
    impl Dial for Fake {
        fn dial(&self, host: &str, _: u16) -> Option<Duration> {
            let busy = self.busy.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(busy, Ordering::SeqCst);
            self.dialled.lock().unwrap().push(host.to_owned());
            std::thread::sleep(Duration::from_millis(1));
            self.busy.fetch_sub(1, Ordering::SeqCst);
            (host != "dead.example").then_some(Duration::from_micros(300))
        }
    }

    fn profiles(links: &str) -> Profiles {
        let mut profiles = Profiles::default();
        profiles
            .append(bydlo_core::import::parse_subscription(links).unwrap())
            .unwrap();
        profiles
    }

    fn run(profiles: &Profiles, dial: Fake) -> Vec<(usize, Latency)> {
        let (send, receive) = mpsc::channel();
        assert!(profiles.measure(dial, Cancel::default(), move |progress| {
            send.send(progress).unwrap()
        }));
        let mut rows = Vec::new();
        while let Progress::Row(row, latency) =
            receive.recv_timeout(Duration::from_secs(20)).unwrap()
        {
            rows.push((row, latency));
        }
        rows.sort_by_key(|(row, _)| *row);
        rows
    }

    #[test]
    fn only_tcp_servers_are_dialled() {
        let id = "11111111-2222-3333-4444-555555555555";
        let list = profiles(&format!(
            "socks://live.example:1080\nsocks://dead.example:1080\n\
             hysteria2://fake@udp.example:443?sni=udp.example\n\
             tuic://{id}:fake@udp.example:443?sni=udp.example"
        ));
        let dial = Fake::default();
        let dialled = dial.dialled.clone();
        assert_eq!(
            run(&list, dial),
            [
                (0, Latency::Millis(1)),
                (1, Latency::NoAnswer),
                (2, Latency::Unsupported),
                (3, Latency::Unsupported),
            ]
        );
        let mut hosts = dialled.lock().unwrap().clone();
        hosts.sort();
        assert_eq!(hosts, ["dead.example", "live.example"]);
    }

    #[test]
    fn long_lists_use_a_limited_number_of_connections() {
        let links: Vec<_> = (0..200)
            .map(|i| format!("socks://s{i}.example:1080"))
            .collect();
        let dial = Fake::default();
        let most = dial.most.clone();
        assert_eq!(run(&profiles(&links.join("\n")), dial).len(), 200);
        assert!(most.load(Ordering::SeqCst) <= WORKERS);
    }

    #[test]
    fn a_cancelled_check_stops_before_the_rest_of_the_list() {
        let links: Vec<_> = (0..500)
            .map(|i| format!("socks://s{i}.example:1080"))
            .collect();
        let (send, receive) = mpsc::channel();
        let dial = Fake::default();
        let dialled = dial.dialled.clone();
        let cancel = Cancel::default();
        let list = profiles(&links.join("\n"));
        assert!(list.measure(dial, cancel.clone(), move |progress| {
            send.send(progress).unwrap()
        }));
        receive.recv_timeout(Duration::from_secs(20)).unwrap();
        cancel.cancel();
        while receive.recv_timeout(Duration::from_secs(20)).unwrap() != Progress::Finished {}
        assert!(dialled.lock().unwrap().len() < 500);
    }

    #[test]
    fn mock_and_safe_dev_open_no_connections() {
        let log = RequestLog::default();
        let list = profiles("socks://live.example:1080");
        let (send, receive) = mpsc::channel();
        let mock = SafetyPolicy::from_sources(|_| None, ["--mock"]);
        let cancel = Cancel::default;
        assert!(
            list.check_latency(mock, log.clone(), cancel(), move |progress| {
                let _ = send.send(progress);
            })
        );
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(20)).unwrap(),
            Progress::Row(0, Latency::Millis(42))
        );
        let safe = SafetyPolicy::from_sources(
            |name| (name == "BYDLO_SAFE_DEV").then(|| "1".into()),
            [] as [&str; 0],
        );
        // The lock of the process counts too: with BYDLO_MOCK=1 the answer is simulated.
        let simulated = SafetyPolicy::from_process().engine_mode() == EngineMode::Mock;
        assert_eq!(
            list.check_latency(safe, log.clone(), cancel(), |_| ()),
            simulated
        );
        assert!(log.snapshot_since(0).is_none());
    }
}
