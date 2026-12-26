//! Settings and lifecycle. The installation lock spans key selection through listener shutdown.
use super::{
    Config, DomainSource, Error, Event, Secret, TgWsProxy, Zeroizing,
    config::{MAX_DOMAINS, domain, local},
};
use crate::{
    network::RequestLog,
    safety::{GuardedAction, SafetyPolicy},
    storage::{Loaded, Settings, Store, TelegramOptions, exclusive_lock, writer_lock},
    vault::Vault,
};
use bydlo_platform::{KeyStore, OsKeyring};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum ToolError {
    #[error("invalid port")]
    InvalidPort,
    #[error("the address is not private")]
    InvalidListen,
    #[error("the address of the trusted node is not private")]
    InvalidNode,
    #[error("invalid Fake TLS domain")]
    InvalidTls,
    #[error("invalid Worker or CF domain")]
    InvalidDomains,
    #[error("the address does not belong to this device")]
    Address,
    #[error("port in use")]
    InUse,
    #[error("cannot access Telegram settings or vault")]
    Storage,
    #[error("Telegram proxy unavailable")]
    Unavailable,
    #[error("Telegram listener stopped")]
    Stopped,
}

fn configured_port(settings: &Settings) -> u16 {
    settings
        .telegram_port
        .unwrap_or_else(|| Config::default().port)
}

fn configuration(settings: &Settings) -> Config {
    let options = settings.telegram.clone();
    let default = Config::default();
    Config {
        port: configured_port(settings),
        listen: options.listen.unwrap_or(default.listen),
        trusted_proxy: options.trusted_proxy,
        tcp_fallback: !options.no_tcp,
        cf_domains: options.cf_domains,
        worker_domains: options.worker_domains,
        refresh_domains: options.refresh_domains,
        fake_tls_domain: options.fake_tls_domain,
        ..default
    }
}

/// The settings as the user types them. An empty field means the default value.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Form {
    pub port: String,
    pub listen: String,
    pub node: String,
    pub tls: String,
    pub workers: String,
    pub domains: String,
    pub refresh: bool,
    pub tcp: bool,
}

impl Form {
    pub fn new(settings: &Settings) -> Self {
        let options = &settings.telegram;
        let address = |ip: Option<Ipv4Addr>| ip.map(|ip| ip.to_string()).unwrap_or_default();
        Self {
            port: configured_port(settings).to_string(),
            listen: address(options.listen),
            node: address(options.trusted_proxy),
            tls: options.fake_tls_domain.clone().unwrap_or_default(),
            workers: options.worker_domains.join(", "),
            domains: options.cf_domains.join(", "),
            refresh: options.refresh_domains,
            tcp: !options.no_tcp,
        }
    }

    fn parse(&self) -> Result<(u16, TelegramOptions), ToolError> {
        let port = parse_port(self.port.trim())?;
        let address = |text: &str, error| match text.trim() {
            "" => Ok(None),
            text => match text.parse().ok().filter(|ip| local(*ip)) {
                Some(ip) => Ok(Some(ip)),
                None => Err(error),
            },
        };
        let mut tls = parse_domains(&self.tls).ok_or(ToolError::InvalidTls)?;
        if tls.len() > 1 {
            return Err(ToolError::InvalidTls);
        }
        let list = |text: &str| parse_domains(text).ok_or(ToolError::InvalidDomains);
        let options = TelegramOptions {
            listen: address(&self.listen, ToolError::InvalidListen)?
                .filter(|ip| *ip != Ipv4Addr::LOCALHOST),
            trusted_proxy: address(&self.node, ToolError::InvalidNode)?,
            fake_tls_domain: tls.pop(),
            worker_domains: list(&self.workers)?,
            cf_domains: list(&self.domains)?,
            refresh_domains: self.refresh,
            no_tcp: !self.tcp,
        };
        if options.worker_domains.len() + options.cf_domains.len() > MAX_DOMAINS {
            return Err(ToolError::InvalidDomains);
        }
        Ok((port, options))
    }
}

/// Keeps the order of the user. International names become punycode.
fn parse_domains(text: &str) -> Option<Vec<String>> {
    let mut list = Vec::new();
    let names = text.split(|c: char| c == ',' || c == ';' || c.is_whitespace());
    for name in names.filter(|name| !name.is_empty()) {
        let name = bydlo_core::generate::parse_domains(name)?.pop_first()?;
        if !domain(&name) {
            return None;
        }
        if !list.contains(&name) {
            list.push(name);
        }
    }
    Some(list)
}

fn parse_port(value: &str) -> Result<u16, ToolError> {
    let port = value.parse::<u16>().map_err(|_| ToolError::InvalidPort)?;
    if port == 0 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ToolError::InvalidPort);
    }
    Config {
        port,
        ..Config::default()
    }
    .validate()
    .map_err(|_| ToolError::InvalidPort)?;
    Ok(port)
}

fn installation(store: &Store) -> Result<std::fs::File, ToolError> {
    exclusive_lock(store.directory(), "telegram.lock").map_err(|_| ToolError::Unavailable)
}

/// Check and save every field, or change nothing. Returns the saved values.
pub fn save(store: &Store, form: &Form) -> Result<Form, ToolError> {
    let (port, options) = form.parse()?;
    let _installation = installation(store)?;
    let _writer = writer_lock(store.directory()).map_err(|_| ToolError::Storage)?;
    let Loaded::Current(mut state) = store.load_locked().map_err(|_| ToolError::Storage)? else {
        return Err(ToolError::Storage);
    };
    if configured_port(&state.settings) != port || state.settings.telegram != options {
        state.settings.telegram_port = Some(port);
        state.settings.telegram = options;
        store.save_locked(&state).map_err(|_| ToolError::Storage)?;
    }
    Ok(Form::new(&state.settings))
}

fn key(
    store: &Store,
    keys: impl KeyStore,
    rotate: bool,
) -> Result<Secret<Zeroizing<[u8; 16]>>, ToolError> {
    let _writer = writer_lock(store.directory()).map_err(|_| ToolError::Storage)?;
    let Loaded::Current(state) = store.load_locked().map_err(|_| ToolError::Storage)? else {
        return Err(ToolError::Storage);
    };
    #[cfg(target_os = "linux")]
    let keys = crate::profiles::key_file::select(store, keys, state.settings.linux_key_file);
    Vault::new(store, keys)
        .telegram_locked(rotate, !state.profiles.is_empty())
        .map_err(|_| ToolError::Storage)
}

pub(super) fn allowed(policy: SafetyPolicy) -> Result<(), ToolError> {
    policy
        .with_process()
        .ensure_allowed(GuardedAction::StartEngine)
        .map_err(|_| ToolError::Unavailable)
}

pub fn regenerate(store: &Store, policy: SafetyPolicy) -> Result<(), ToolError> {
    allowed(policy)?;
    let _installation = installation(store)?;
    key(store, OsKeyring, true).map(|_| ())
}

/// Problems of a running proxy. Before the first start there is nothing to report.
#[cfg(any(target_os = "android", test))]
#[derive(Clone)]
pub(super) struct Flags {
    client: Option<Arc<AtomicBool>>,
    domains: Option<Arc<AtomicBool>>,
}

#[cfg(any(target_os = "android", test))]
impl Flags {
    pub(super) const NONE: Self = Self {
        client: None,
        domains: None,
    };
    pub(super) fn client_failed(&self) -> bool {
        set(&self.client)
    }
    pub(super) fn domains_failed(&self) -> bool {
        set(&self.domains)
    }
}

#[cfg(any(target_os = "android", test))]
fn set(flag: &Option<Arc<AtomicBool>>) -> bool {
    flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed))
}

/// A warning stays only while the problem does. Returns whether a warning changed.
fn note(event: &Event, client: &AtomicBool, domains: &AtomicBool) -> bool {
    let (flag, failed) = match event {
        Event::Failed(Error::Domains) => (domains, true),
        Event::Domains => (domains, false),
        Event::Failed(_) => (client, true),
        Event::Connected => (client, false),
        Event::Ended(_) => return false,
    };
    flag.swap(failed, Ordering::Relaxed) != failed
}

#[allow(missing_debug_implementations)] // Contains the Telegram URI.
pub struct Telegram {
    stop: oneshot::Sender<()>,
    task: JoinHandle<super::Result<()>>,
    /// Closed when the proxy ends.
    changes: watch::Receiver<()>,
    link: Secret<Zeroizing<String>>,
    client_error: Arc<AtomicBool>,
    domains_error: Arc<AtomicBool>,
}

impl Telegram {
    /// Start with the saved settings. `domains` is used only with the user's permission.
    pub async fn start(
        store: Arc<Store>,
        policy: SafetyPolicy,
        log: RequestLog,
        domains: Option<DomainSource>,
    ) -> Result<Self, ToolError> {
        allowed(policy)?;
        let (lock, config, secret) = tokio::task::spawn_blocking(move || {
            let lock = installation(&store)?;
            let settings = store.settings().map_err(|_| ToolError::Storage)?;
            let secret = key(&store, OsKeyring, false)?;
            Ok::<_, ToolError>((lock, configuration(&settings), secret))
        })
        .await
        .map_err(|_| ToolError::Storage)??;
        let mut proxy = TgWsProxy::bind_with_config(&policy, config, secret)
            .await
            .map_err(start_error)?;
        if let Some(source) = domains {
            proxy = proxy.with_domain_source(source);
        }
        let link = proxy.link().map_err(start_error)?;
        let (stop, rx) = oneshot::channel();
        let client_error = Arc::new(AtomicBool::new(false));
        let domains_error = Arc::new(AtomicBool::new(false));
        let (failed, no_domains) = (client_error.clone(), domains_error.clone());
        let (changed, changes) = watch::channel(());
        let task = tokio::spawn(async move {
            let _lock = lock;
            proxy
                .serve(
                    async {
                        let _ = rx.await;
                    },
                    move |host| log.telegram(host),
                    move |event| {
                        if note(&event, &failed, &no_domains) {
                            changed.send_replace(());
                        }
                    },
                )
                .await
        });
        Ok(Self {
            stop,
            task,
            changes,
            link,
            client_error,
            domains_error,
        })
    }

    pub fn link(&self) -> Option<&str> {
        (!self.finished()).then(|| self.link.expose().as_str())
    }

    pub fn finished(&self) -> bool {
        self.task.is_finished() || self.changes.has_changed().is_err()
    }

    /// Notified about a new or cleared warning and closed at the end of the proxy.
    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.clone()
    }

    pub fn client_failed(&self) -> bool {
        self.client_error.load(Ordering::Relaxed)
    }

    /// The CF domain list could not be downloaded in this session.
    pub fn domains_failed(&self) -> bool {
        self.domains_error.load(Ordering::Relaxed)
    }

    #[cfg(any(target_os = "android", test))]
    pub(super) fn flags(&self) -> Flags {
        Flags {
            client: Some(self.client_error.clone()),
            domains: Some(self.domains_error.clone()),
        }
    }

    /// Serve until `stop` resolves. An earlier end is an error.
    #[cfg(any(target_os = "android", test))]
    pub(super) async fn until(mut self, stop: impl Future<Output = ()>) -> Result<(), ToolError> {
        tokio::select! {
            () = stop => {}
            _ = &mut self.task => return Err(ToolError::Stopped),
        }
        self.finish(true).await
    }

    pub async fn finish(self, requested: bool) -> Result<(), ToolError> {
        if requested {
            let _ = self.stop.send(());
        }
        match self.task.await {
            Ok(Ok(())) if requested => Ok(()),
            _ => Err(ToolError::Stopped),
        }
    }
}

fn start_error(error: Error) -> ToolError {
    match error {
        Error::InUse => ToolError::InUse,
        Error::Address => ToolError::Address,
        _ => ToolError::Unavailable,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::tg_ws::{bind_error, telegram_link};
    use bydlo_platform::KeyringUnavailable;
    use std::{cell::Cell, fs};

    // Fail on a selected keyring access, including the second load inside write_locked.
    #[derive(Default)]
    struct Keys(Cell<usize>);
    impl KeyStore for &Keys {
        fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
            let remaining = self.0.get();
            self.0.set(remaining.saturating_sub(1));
            if remaining == 1 {
                Err(KeyringUnavailable)
            } else {
                Ok(Some(vec![7; 32]))
            }
        }
        fn save(&self, _: &[u8]) -> Result<(), KeyringUnavailable> {
            Err(KeyringUnavailable)
        }
    }

    fn port(value: &str) -> Form {
        Form {
            port: value.into(),
            ..Form::new(&Settings::default())
        }
    }

    #[test]
    fn defaults_stay_on_loopback_and_bad_values_change_nothing() {
        let config = configuration(&Settings::default());
        assert_eq!(config.listen, Ipv4Addr::LOCALHOST);
        assert!(config.tcp_fallback && !config.refresh_domains);
        assert!(config.trusted_proxy.is_none() && config.fake_tls_domain.is_none());

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let form = Form {
            port: "2443".into(),
            listen: " 192.168.1.20 ".into(),
            node: "10.0.0.2".into(),
            tls: "Example.org".into(),
            workers: "b.example.net, a.example.net b.example.net".into(),
            domains: "example.com".into(),
            refresh: true,
            tcp: false,
        };
        let saved = save(&store, &form).unwrap();
        assert_eq!(saved.listen, "192.168.1.20");
        assert_eq!(saved.workers, "b.example.net, a.example.net");
        // The settings timer of the window does not know these fields and must keep them.
        store.save_desktop(Settings::default()).unwrap();
        let settings = store.settings().unwrap();
        assert_eq!(Form::new(&settings), saved);
        let config = configuration(&settings);
        assert!(config.validate().is_ok());
        assert_eq!(config.trusted_proxy, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(config.fake_tls_domain.as_deref(), Some("example.org"));
        assert!(config.refresh_domains && !config.tcp_fallback);

        type Edit = fn(&mut Form);
        let bad: [(Edit, ToolError); 9] = [
            (|f| f.port = "80".into(), ToolError::InvalidPort),
            (|f| f.listen = "0.0.0.0".into(), ToolError::InvalidListen),
            (|f| f.listen = "8.8.8.8".into(), ToolError::InvalidListen),
            (|f| f.listen = "home".into(), ToolError::InvalidListen),
            (|f| f.node = "203.0.113.1".into(), ToolError::InvalidNode),
            (
                |f| f.tls = "a.example, b.example".into(),
                ToolError::InvalidTls,
            ),
            (|f| f.tls = "1.1.1.1".into(), ToolError::InvalidTls),
            (
                |f| f.workers = "https://example.org/x".into(),
                ToolError::InvalidDomains,
            ),
            (
                |f| f.domains = "localhost".into(),
                ToolError::InvalidDomains,
            ),
        ];
        for (edit, error) in bad {
            let mut form = saved.clone();
            edit(&mut form);
            assert_eq!(save(&store, &form), Err(error));
        }
        assert_eq!(store.settings().unwrap(), settings);
        // Loopback typed by hand is the default.
        let mut form = saved;
        form.listen = "127.0.0.1".into();
        assert_eq!(save(&store, &form).unwrap().listen, "");
    }

    fn link(store: &Store, keys: &Keys) -> Secret<Zeroizing<String>> {
        let secret = key(store, keys, false).unwrap();
        telegram_link(
            &Config::default(),
            configured_port(&store.settings().unwrap()),
            secret.expose(),
        )
    }

    #[test]
    fn stable_link_across_reloads_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::at(dir.path().into());
        let keys = Keys::default();
        let old = serde_json::to_string(&Settings::default()).unwrap();
        assert!(!old.contains("telegram_port"));
        assert_eq!(
            configured_port(&serde_json::from_str(&old).unwrap()),
            Config::default().port
        );
        save(&open(), &port("23456")).unwrap();
        let first = link(&open(), &keys);
        let path = dir.path().join("secrets.bin");
        let before = fs::read(&path).unwrap();
        open().save_desktop(Settings::default()).unwrap();
        assert_eq!(open().settings().unwrap().telegram_port, Some(23456));
        assert!(first.expose().contains("port=23456&"));
        assert!(first.expose() == link(&open(), &keys).expose());
        assert!(before == fs::read(&path).unwrap());

        let secret = first.expose().split_once("secret=dd").unwrap().1;
        let public = fs::read_to_string(dir.path().join("state.json")).unwrap();
        let log = RequestLog::default();
        log.telegram(first.expose());
        for text in [
            public,
            format!("{log:?} {:?} {}", ToolError::Storage, Error::Socket),
        ] {
            assert!(!text.contains(secret) && !text.contains("tg://"));
        }
        let rotated = key(&open(), &keys, true).unwrap();
        let next = telegram_link(&Config::default(), 23456, rotated.expose());
        assert!(first.expose() != next.expose());
        assert!(next.expose() == link(&open(), &keys).expose());
    }

    #[test]
    fn vault_read_and_write_failures_preserve_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let first = link(&store, &keys);
        let path = dir.path().join("secrets.bin");
        let before = fs::read(&path).unwrap();
        for (nth, rotate) in [(1, false), (1, true), (2, true)] {
            keys.0.set(nth);
            assert!(matches!(
                key(&store, &keys, rotate),
                Err(ToolError::Storage)
            ));
            assert!(before == fs::read(&path).unwrap());
            assert!(first.expose() == link(&store, &keys).expose());
        }
    }

    #[test]
    fn invalid_or_busy_ports_never_fall_back() {
        for value in ["", "0", "1023", "-1", "+1234", "65536", "abc"] {
            assert_eq!(parse_port(value), Err(ToolError::InvalidPort));
        }
        assert_eq!(parse_port("65535"), Ok(65535));
        assert_eq!(
            start_error(bind_error(std::io::ErrorKind::AddrInUse.into())),
            ToolError::InUse
        );
        assert_eq!(
            start_error(bind_error(std::io::ErrorKind::AddrNotAvailable.into())),
            ToolError::Address
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let _running = installation(&store).unwrap();
        assert!(installation(&store).is_err());
        assert_eq!(save(&store, &port("23456")), Err(ToolError::Unavailable));
    }

    #[test]
    fn a_success_clears_only_its_own_warning() {
        let (client, domains) = (AtomicBool::new(false), AtomicBool::new(false));
        let after = |event: Event| {
            note(&event, &client, &domains);
            (
                client.load(Ordering::Relaxed),
                domains.load(Ordering::Relaxed),
            )
        };
        assert_eq!(after(Event::session(true, Error::Timeout)), (false, false));
        assert_eq!(after(Event::session(false, Error::Timeout)), (true, false));
        assert_eq!(after(Event::Failed(Error::Domains)), (true, true));
        assert_eq!(after(Event::Connected), (false, true));
        // An interrupted session is not a failed connection and does not hide one.
        assert_eq!(after(Event::Ended(Error::Socket)), (false, true));
        assert_eq!(after(Event::Failed(Error::Upstream)), (true, true));
        assert_eq!(after(Event::Ended(Error::Socket)), (true, true));
        assert_eq!(after(Event::Domains), (true, false));
    }

    pub(in crate::tg_ws) fn fake(crash: bool) -> Telegram {
        let (stop, rx) = oneshot::channel();
        let (changed, changes) = watch::channel(());
        Telegram {
            stop,
            changes,
            task: tokio::spawn(async move {
                let _changed = changed;
                if crash {
                    return Err(Error::Socket);
                }
                let _ = rx.await;
                Ok(())
            }),
            link: Secret::new(Zeroizing::new(String::from("fake"))),
            client_error: Arc::new(AtomicBool::new(true)),
            domains_error: Arc::default(),
        }
    }

    #[tokio::test]
    async fn failure_invalidates_link_and_restart_can_stop_cleanly() {
        let mut slot = Some(fake(true));
        let mut changes = slot.as_ref().unwrap().changes();
        assert!(changes.changed().await.is_err());
        let failed = slot.take_if(|t| t.finished()).unwrap();
        assert!(failed.link().is_none());
        assert_eq!(failed.finish(false).await, Err(ToolError::Stopped));
        assert!(slot.is_none());
        let restarted = fake(false);
        assert!(restarted.client_failed() && restarted.link().is_some());
        assert_eq!(restarted.finish(true).await, Ok(()));
    }
}
