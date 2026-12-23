//! Render only recognized engine events. Free text can contain arbitrary config fragments,
//! credentials split across chunks or previously unknown token formats.
use crate::profile::Secret;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Started,
    Stopped,
    Connected,
    Disconnected,
    Warning,
    Error,
    Redacted,
}

pub fn engine_event(line: &str, active: &[Secret<String>]) -> Event {
    let line = line.trim();
    if active
        .iter()
        .any(|s| !s.expose().is_empty() && line.contains(s.expose()))
    {
        return Event::Redacted;
    }
    let level = line.split_ascii_whitespace().next().unwrap_or_default();
    match line {
        "started" => Event::Started,
        "stopped" => Event::Stopped,
        "connected" => Event::Connected,
        "disconnected" => Event::Disconnected,
        _ if matches!(level, "[ERROR]" | "ERROR" | "FATAL") => Event::Error,
        _ if matches!(level, "[WARN]" | "WARN" | "WARNING") => Event::Warning,
        _ => Event::Redacted,
    }
}

/// A subscription host may itself contain a credential, e.g. a UUID subdomain.
pub fn journal_host(host: &str) -> String {
    // Providers can add a prefix or suffix to a compact or hyphenated UUID.
    if [32, 36].into_iter().any(|len| {
        host.as_bytes()
            .windows(len)
            .any(|part| uuid::Uuid::try_parse_ascii(part).is_ok())
    }) {
        "[redacted]".to_owned()
    } else {
        host.to_owned()
    }
}
