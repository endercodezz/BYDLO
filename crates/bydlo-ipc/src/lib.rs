//! Versioned messages between the BYDLO app and the privileged helper (ADR-0004).
//!
//! The helper accepts only the operations defined here. Requests never carry executable paths,
//! arguments or shell commands: the helper derives everything else from the component id.
//! A frame is a little-endian `u32` length followed by that many bytes of JSON.
use bydlo_core::zapret::Settings as ZapretSettings;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fmt, io};
use thiserror::Error;

pub mod limits;

/// Protocol version. Bumped on every incompatible message change; app and helper must match.
pub const PROTOCOL_VERSION: u32 = 8;
/// Largest accepted frame body. Generated configs and Zapret lists fit well below it.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Name of the Windows service that hosts the helper.
pub const WINDOWS_SERVICE: &str = "BYDLOHelper";
/// Named pipe the Windows helper listens on.
pub const WINDOWS_PIPE: &str = r"\\.\pipe\bydlo-helper";
/// Unix socket of the helper, in a root-owned runtime directory.
#[cfg(target_os = "macos")]
pub const UNIX_SOCKET: &str = "/var/run/bydlo-helper.sock";
/// Unix socket of the helper, in a root-owned runtime directory.
#[cfg(not(target_os = "macos"))]
pub const UNIX_SOCKET: &str = "/run/bydlo-helper.sock";

/// Engines the helper may start for device mode: a closed subset of the component catalog.
/// Wire names equal the catalog identifiers (checked by a runtime test).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunEngine {
    SingBox,
    Xray,
    /// AmneziaWG via amneziawg-go and UAPI on Windows.
    #[serde(rename = "amneziawg")]
    AmneziaWg,
    /// OpenVPN 2.7 with DCO on Windows. Other platforms refuse it.
    #[serde(rename = "openvpn")]
    OpenVpn,
}

/// A generated engine configuration. It may hold credentials, so it has no `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Config(pub String);

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Config(<redacted>)")
    }
}

/// The closed list of operations. Variants without data are empty structs so that
/// `deny_unknown_fields` also rejects extra fields on them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// First message of every connection.
    Hello {
        protocol: u32,
    },
    Status {},
    /// Start an installed component in device mode with a generated configuration.
    StartTun {
        engine: TunEngine,
        version: String,
        config: Config,
    },
    StopTun {},
    /// The helper selects the network service and fixes the address to loopback.
    StartProxy {
        port: std::num::NonZeroU16,
    },
    StopProxy {},
    /// One-time driver setup for an engine, after explicit consent in the app. Only
    /// OpenVPN DCO on Windows exists; every other engine and platform refuses it.
    InstallDriver {
        engine: TunEngine,
    },
    StartZapret {
        settings: ZapretSettings,
    },
    StopZapret {},
    /// Roll back unfinished helper sessions from the journal.
    RestoreNetwork {},
    /// Put a journal that the helper cannot read aside and start a new one, after explicit
    /// consent in the app. A copy of the file stays in the helper's state directory.
    ArchiveJournal {},
}

/// Why the helper refused or failed a request. Never carries user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    #[error("protocol version mismatch")]
    VersionMismatch,
    #[error("hello expected first")]
    HelloRequired,
    #[error("caller is not the owner of this helper")]
    Unauthorized,
    #[error("refused by the development safety policy")]
    Safety,
    #[error("a session is already active")]
    Busy,
    #[error("nothing to stop")]
    NotRunning,
    #[error("component is not installed or failed verification")]
    Component,
    #[error("invalid configuration")]
    InvalidConfig,
    #[error("operation not supported on this platform")]
    Unsupported,
    #[error("the engine driver is not installed")]
    Driver,
    #[error("the recovery journal is damaged")]
    Journal,
    #[error("strict reverse path filtering on the Linux uplink")]
    StrictReversePath,
    #[error("the server refused the login")]
    Authentication,
    #[error("the server does not answer")]
    Unreachable,
    #[error("no secure connection to the server")]
    Tls,
    #[error("the engine could not create its network interface")]
    Adapter,
    /// The answer to [`Request::Status`] after the session ended for this reason.
    #[error("another program keeps changing the routes or DNS")]
    NetworkConflict,
    #[error("operation failed")]
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Activity {
    Idle,
    Tun,
    Proxy,
    Zapret,
    Recovering,
    /// The rollback journal cannot be read. Nothing starts until [`Request::ArchiveJournal`].
    JournalDamaged,
    /// Another operation is running; its result is not known yet.
    Working,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Response {
    Hello {
        protocol: u32,
        version: String,
    },
    Status {
        activity: Activity,
    },
    Done,
    /// Device mode started, but another program manages the system DNS and it stays unchanged.
    DnsUnchanged,
    Refused {
        reason: Refusal,
    },
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame exceeds {MAX_FRAME} bytes")]
    TooLarge,
    #[error("malformed message")]
    Malformed,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Encode one message as a complete frame.
pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(message).map_err(|_| FrameError::Malformed)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_FRAME)
        .ok_or(FrameError::TooLarge)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Body length from a frame header, checked against [`MAX_FRAME`] before reading the body.
pub fn body_len(header: [u8; 4]) -> Result<usize, FrameError> {
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    Ok(len)
}

/// Decode a frame body. Unknown operations and fields are rejected.
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    serde_json::from_slice(body).map_err(|_| FrameError::Malformed)
}

#[cfg(test)]
mod tests;
