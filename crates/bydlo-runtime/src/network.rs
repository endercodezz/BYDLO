//! One application HTTP entry point. No startup tasks or implicit redirects.
#[cfg(not(target_os = "android"))]
pub(crate) mod counters;
use crate::{
    safety::{EngineMode, SafetyPolicy},
    storage::Settings,
};
use bydlo_core::profile::Secret;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::SystemTime,
};
#[cfg(not(target_os = "android"))]
use std::{io::Read, time::Duration};
use thiserror::Error;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Subscription,
    UpdateCheck,
    ConnectionCheck,
    Latency,
    /// TgWsProxy CF domain list, only while `tg_ws::Config::refresh_domains` is on.
    ProxyDomains,
    Telegram,
    PeerLookup,
}
#[derive(Clone, Copy, Debug)]
pub enum Trigger {
    User(Purpose),
    ScheduledSubscription,
    /// Hourly refresh enabled by the explicit `tg_ws::Config::refresh_domains` setting.
    ScheduledProxyDomains,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub time: SystemTime,
    pub purpose: Purpose,
    pub host: String,
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RequestError {
    #[error("request disabled")]
    Disabled,
    #[error("expected an HTTPS URL without user information")]
    InvalidUrl,
    /// No connection, or an unusable answer where nothing else tells why.
    #[error("request failed")]
    Failed,
    #[error("the server answered with HTTP {0}")]
    Status(u16),
    #[error("the answer is too large")]
    TooLarge,
}
pub trait Transport {
    fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError>;
}

#[allow(missing_debug_implementations)] // A transport may retain authenticated URLs.
#[derive(Clone)]
pub struct Client<T> {
    transport: T,
    journal: RequestLog,
}

/// The UI and Telegram workers can access the log without waiting for HTTP I/O.
#[derive(Clone, Debug, Default)]
pub struct RequestLog(Arc<Mutex<Entries>>);

#[derive(Debug, Default)]
struct Entries {
    revision: u64,
    requests: VecDeque<Request>,
}

impl RequestLog {
    pub(crate) fn record(&self, purpose: Purpose, host: &str) {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if entries.requests.len() == 256 {
            entries.requests.pop_front();
        }
        entries.requests.push_back(Request {
            time: SystemTime::now(),
            purpose,
            host: bydlo_core::redaction::journal_host(host),
        });
        entries.revision = entries.revision.wrapping_add(1);
    }

    /// Resolve a peer only during an explicit device connection.
    #[cfg(not(target_os = "android"))]
    pub(crate) async fn peer_ip(&self, host: &str) -> Option<std::net::IpAddr> {
        crate::safety::ensure_process_allows(crate::safety::GuardedAction::StartEngine).ok()?;
        self.record(Purpose::PeerLookup, host);
        tokio::net::lookup_host((host, 0))
            .await
            .ok()?
            .next()
            .map(|addr| addr.ip())
    }

    /// Non-HTTP Telegram connections report only their destination host.
    pub fn telegram(&self, host: &str) {
        self.record(Purpose::Telegram, host);
    }

    pub fn snapshot_since(&self, revision: u64) -> Option<(u64, VecDeque<Request>)> {
        let entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        (entries.revision != revision).then(|| (entries.revision, entries.requests.clone()))
    }
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            journal: RequestLog::default(),
        }
    }
    pub fn request_log(&self) -> RequestLog {
        self.journal.clone()
    }
    pub fn journal(&self) -> VecDeque<Request> {
        self.journal
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requests
            .clone()
    }
    pub fn request(
        &mut self,
        trigger: Trigger,
        settings: &Settings,
        address: &str,
        limit: usize,
    ) -> Result<Secret<Vec<u8>>, RequestError> {
        let purpose = match trigger {
            Trigger::User(p) => p,
            Trigger::ScheduledSubscription if settings.auto_update_subscriptions => {
                Purpose::Subscription
            }
            Trigger::ScheduledSubscription => return Err(RequestError::Disabled),
            Trigger::ScheduledProxyDomains => Purpose::ProxyDomains,
        };
        let mut url = Url::parse(address).map_err(|_| RequestError::InvalidUrl)?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(RequestError::InvalidUrl);
        }
        url.set_fragment(None);
        self.record(purpose, &url)?;
        self.transport.get(&url, limit).map(Secret::new)
    }
    fn record(&mut self, purpose: Purpose, url: &Url) -> Result<(), RequestError> {
        self.journal
            .record(purpose, url.host_str().ok_or(RequestError::InvalidUrl)?);
        Ok(())
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Https {
    #[cfg(not(target_os = "android"))]
    client: reqwest::blocking::Client,
}
impl Client<Https> {
    pub fn online(policy: SafetyPolicy) -> Result<Self, RequestError> {
        let policy = policy.with_process();
        if policy.is_safe_dev() || policy.engine_mode() == EngineMode::Mock {
            return Err(RequestError::Disabled);
        }
        #[cfg(not(target_os = "android"))]
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("BYDLO/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RequestError::Failed)?;
        #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
        let mut client = Self::new(Https {
            #[cfg(not(target_os = "android"))]
            client,
        });
        #[cfg(target_os = "android")]
        {
            // TgWsProxy outlives the window, and the next window shows the same journal.
            static JOURNAL: std::sync::OnceLock<RequestLog> = std::sync::OnceLock::new();
            client.journal = JOURNAL.get_or_init(RequestLog::default).clone();
        }
        Ok(client)
    }
}
impl Transport for Https {
    #[cfg(target_os = "android")]
    fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError> {
        let (status, body) = bydlo_platform::android::https_get(url.as_str(), limit)
            .map_err(|_| RequestError::Failed)?;
        checked(status, body, limit)
    }

    #[cfg(not(target_os = "android"))]
    /// Redirects are never followed: a 3xx response is a failure.
    fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError> {
        let response = self
            .client
            .get(url.clone())
            .timeout(Duration::from_secs(60))
            .send()
            .map_err(|_| RequestError::Failed)?;
        let status = response.status();
        // The body of an error is of no use.
        let body = if status.is_success() {
            read_body(response, limit)?
        } else {
            Vec::new()
        };
        checked(status.as_u16(), body, limit)
    }
}

fn checked(status: u16, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, RequestError> {
    if !(200..300).contains(&status) {
        return Err(RequestError::Status(status));
    }
    if body.len() > limit {
        return Err(RequestError::TooLarge);
    }
    Ok(body)
}

/// At most one byte more than `limit`.
#[cfg(not(target_os = "android"))]
fn read_body(response: impl Read, limit: usize) -> Result<Vec<u8>, RequestError> {
    // Read one extra byte to reject oversized bodies even without Content-Length.
    let mut bytes = Vec::new();
    response
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| RequestError::Failed)?;
    Ok(bytes)
}

/// In-memory transport for tests and Mock Mode.
#[derive(Debug)]
pub struct MockTransport;
impl Transport for MockTransport {
    fn get(&mut self, _: &Url, _: usize) -> Result<Vec<u8>, RequestError> {
        Ok(Vec::new())
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use super::*;

    #[test]
    fn response_stops_at_first_excess_byte() {
        const LIMIT: usize = 64 * 1024;
        let body = vec![0; LIMIT];
        assert_eq!(read_body(body.as_slice(), LIMIT).unwrap(), body);
        let mut stream = std::io::repeat(0).take(4 * LIMIT as u64);
        let excess = read_body(&mut stream, LIMIT).unwrap();
        assert_eq!(stream.limit(), 3 * LIMIT as u64 - 1);
        assert_eq!(checked(200, excess, LIMIT), Err(RequestError::TooLarge));
        assert_eq!(checked(204, Vec::new(), LIMIT), Ok(Vec::new()));
        // Redirects are not followed.
        for status in [302, 404, 503] {
            assert_eq!(
                checked(status, vec![0; 9], 1),
                Err(RequestError::Status(status))
            );
        }
    }
}
