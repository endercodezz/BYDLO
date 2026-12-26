//! Why an engine did not start (#909). Engine output can hold addresses, logins and keys, so
//! it never leaves this module: each line only selects one [`Cause`] from a closed list.
//!
//! Like in [`cancel`](crate::cancel), a start runs on one worker thread, and every engine it
//! launches there reports to the [`Output`] of that thread.
use bydlo_ipc::Refusal;
use std::{
    cell::RefCell,
    io::{self, Read},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU8, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Engine messages name the problem at the start of a line. The rest is dropped unread.
const MAX_LINE: usize = 1024;
/// The engine has ended when the cause is asked for, so its last lines arrive at once.
const LAST_LINES: Duration = Duration::from_millis(500);

/// Ordered by how exact the reason is: a later, more exact line replaces a general one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Cause {
    Unreachable = 1,
    Adapter,
    Config,
    Tls,
    Authentication,
}
impl Cause {
    const ALL: [Self; 5] = [
        Self::Unreachable,
        Self::Adapter,
        Self::Config,
        Self::Tls,
        Self::Authentication,
    ];
}
impl From<Cause> for Refusal {
    fn from(cause: Cause) -> Self {
        match cause {
            Cause::Unreachable => Self::Unreachable,
            Cause::Adapter => Self::Adapter,
            Cause::Config => Self::InvalidConfig,
            Cause::Tls => Self::Tls,
            Cause::Authentication => Self::Authentication,
        }
    }
}

/// Messages of the pinned sing-box, Xray, amneziawg-go and OpenVPN. All parts must occur.
const MESSAGES: &[(&[&str], Cause)] = &[
    (&["AUTH_FAILED"], Cause::Authentication),
    (&["VERIFY", "ERROR"], Cause::Tls),
    (&["certificate verify failed"], Cause::Tls),
    (&["OpenSSL: error"], Cause::Tls),
    (&["Cannot load", "certificate"], Cause::Tls),
    (&["Cannot load", "private key"], Cause::Tls),
    (&["cannot locate HMAC"], Cause::Tls),
    (&["tls-crypt unwrap"], Cause::Tls),
    (&["Options error"], Cause::Config),
    (&["FATAL", "decode config"], Cause::Config),
    (&["failed to load config"], Cause::Config),
    (&["Cannot open TUN/TAP"], Cause::Adapter),
    (&["Cannot allocate TUN/TAP"], Cause::Adapter),
    (&["Cannot ioctl TUNSETIFF"], Cause::Adapter),
    (
        &["adapters on this system are currently in use"],
        Cause::Adapter,
    ),
    (&["Failed to create TUN device"], Cause::Adapter),
    (&["FATAL", "inbound/tun"], Cause::Adapter),
    (&["Failed to start", "/tun"], Cause::Adapter),
    (&["Cannot resolve host address"], Cause::Unreachable),
    (&["TLS key negotiation failed"], Cause::Unreachable),
    (&["Connection refused"], Cause::Unreachable),
    (&["Network is unreachable"], Cause::Unreachable),
    (&["No route to host"], Cause::Unreachable),
];

fn classify(line: &[u8]) -> Option<Cause> {
    let contains = |part: &&str| line.windows(part.len()).any(|w| w == part.as_bytes());
    MESSAGES
        .iter()
        .find(|(parts, _)| parts.iter().all(contains))
        .map(|(_, cause)| *cause)
}

/// Read until the engine closes its end. Memory stays fixed for any amount of output.
fn drain(mut output: impl Read, found: impl Fn(Cause)) {
    let mut chunk = [0; 4096];
    let mut line = Vec::with_capacity(MAX_LINE);
    let finish = |line: &mut Vec<u8>| {
        if let Some(cause) = classify(line) {
            found(cause);
        }
        line.clear();
    };
    loop {
        let bytes = match output.read(&mut chunk) {
            Ok(0) => break,
            Ok(len) => &chunk[..len],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            let room = MAX_LINE - line.len();
            line.extend_from_slice(&part[..part.len().min(room)]);
            if part.ends_with(b"\n") {
                finish(&mut line);
            }
        }
    }
    finish(&mut line);
}

#[derive(Debug, Default)]
struct Shared {
    cause: AtomicU8,
    readers: Mutex<Vec<JoinHandle<()>>>,
}
impl Shared {
    fn found(&self, cause: Cause) {
        self.cause.fetch_max(cause as u8, Ordering::SeqCst);
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Shared>>> = const { RefCell::new(None) };
}

/// What the engines of one start reported.
#[derive(Debug, Default)]
pub struct Output(Arc<Shared>);
impl Output {
    /// Engines launched by `operation` on this thread report here.
    pub fn scope<R>(&self, operation: impl FnOnce() -> R) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                CURRENT.with(|current| current.replace(None));
            }
        }
        CURRENT.with(|current| current.replace(Some(self.0.clone())));
        let _reset = Reset;
        operation()
    }
    /// The best known reason. Call after the engine was stopped.
    pub fn cause(&self) -> Option<Cause> {
        let readers = std::mem::take(
            &mut *self
                .0
                .readers
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let deadline = Instant::now() + LAST_LINES;
        while readers.iter().any(|reader| !reader.is_finished()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let value = self.0.cause.load(Ordering::SeqCst);
        Cause::ALL.into_iter().find(|cause| *cause as u8 == value)
    }
}

/// Read both outputs of a just started engine until it ends. The caller owns the child first,
/// so that a rollback can stop it even if this fails.
pub fn watch(
    stdout: Option<impl Read + Send + 'static>,
    stderr: Option<impl Read + Send + 'static>,
) -> io::Result<()> {
    let shared = CURRENT
        .with(|current| current.borrow().clone())
        .unwrap_or_default();
    let mut readers = Vec::new();
    if let Some(output) = stdout {
        let shared = shared.clone();
        readers.push(
            std::thread::Builder::new()
                .spawn(move || drain(output, |cause| shared.found(cause)))?,
        );
    }
    if let Some(output) = stderr {
        let shared = shared.clone();
        readers.push(
            std::thread::Builder::new()
                .spawn(move || drain(output, |cause| shared.found(cause)))?,
        );
    }
    shared
        .readers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend(readers);
    Ok(())
}

/// The result of waiting for an engine that connects before its start is complete. Running out
/// of time means a silent server. Once connected, complaints about other servers are obsolete.
pub fn connected<T>(result: io::Result<T>) -> io::Result<T> {
    CURRENT.with(|current| {
        if let Some(shared) = &*current.borrow() {
            match &result {
                Ok(_) => shared.cause.store(0, Ordering::SeqCst),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    shared.found(Cause::Unreachable);
                }
                Err(_) => {}
            }
        }
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cause(output: &'static str) -> Option<Cause> {
        let seen = Output::default();
        seen.scope(|| watch(Some(output.as_bytes()), None::<io::Empty>))
            .unwrap();
        seen.cause()
    }

    #[test]
    fn frequent_messages_have_their_own_cause() {
        for (output, expected) in [
            (
                "2026-12-26 10:00:00 AUTH: Received control message: AUTH_FAILED\n",
                Cause::Authentication,
            ),
            (
                "VERIFY ERROR: depth=0, error=certificate has expired: CN=vpn.example.org\r\n\
                 TLS Error: TLS handshake failed\r\n",
                Cause::Tls,
            ),
            (
                "RESOLVE: Cannot resolve host address: vpn.example.org:1194 (unknown)\n",
                Cause::Unreachable,
            ),
            (
                "TLS Error: TLS key negotiation failed to occur within 60 seconds\n\
                 TLS Error: TLS handshake failed\n",
                Cause::Unreachable,
            ),
            // The first server does not answer, the next one refuses the password.
            (
                "read UDPv4 [ECONNREFUSED]: Connection refused\nAUTH_FAILED\n",
                Cause::Authentication,
            ),
            (
                "\u{1b}[31mFATAL\u{1b}[0m[0000] start service: start inbound/tun[in]: denied",
                Cause::Adapter,
            ),
            (
                "ERROR: (bydlo1) Failed to create TUN device: operation not permitted\n",
                Cause::Adapter,
            ),
            ("Options error: Unrecognized option\n", Cause::Config),
        ] {
            assert_eq!(cause(output), Some(expected), "{output}");
        }
        for output in [
            "",
            "TLS Error: TLS handshake failed\n",
            "ovpn-dco device [BYDLO-OpenVPN] opened\n",
        ] {
            assert_eq!(cause(output), None, "{output}");
        }
    }

    /// Endless lines with a message at the end.
    struct Flood(usize);
    impl Read for Flood {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Ok(0);
            }
            self.0 -= 1;
            if self.0 == 0 {
                let end = b"\nAUTH_FAILED\n";
                buffer[..end.len()].copy_from_slice(end);
                return Ok(end.len());
            }
            buffer.fill(b'x');
            Ok(buffer.len())
        }
    }

    #[test]
    fn a_flood_is_read_to_the_end() {
        let output = Output::default();
        // 64 MB without a line break.
        drain(Flood(16 * 1024), |cause| output.0.found(cause));
        assert_eq!(output.cause(), Some(Cause::Authentication));
    }

    #[test]
    fn a_start_sees_only_its_own_engine() {
        let first = Output::default();
        first
            .scope(|| connected::<()>(Err(io::ErrorKind::TimedOut.into())))
            .unwrap_err();
        assert_eq!(first.cause(), Some(Cause::Unreachable));
        first.scope(|| connected(Ok(()))).unwrap();
        assert_eq!(first.cause(), None);
        let second = Output::default();
        second
            .scope(|| connected::<()>(Err(io::ErrorKind::BrokenPipe.into())))
            .unwrap_err();
        // Without a scope the output is still read, but belongs to no start.
        watch(Some("AUTH_FAILED\n".as_bytes()), None::<io::Empty>).unwrap();
        assert_eq!(second.cause(), None);
    }
}
