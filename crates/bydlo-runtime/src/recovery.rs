//! One exclusive lease per network namespace. The journal and lock belong
//! to the actor making the change. Never consume a user journal as root.
use crate::{
    safety::{GuardedAction, SafetyPolicy},
    storage::{Store, atomic, exclusive_lock},
};
pub use bydlo_platform::mac_proxy;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resource {
    Proxy,
    Dns,
    Route,
    Tun,
}

#[derive(Default, Debug)]
pub struct Report {
    pub helper_busy: bool,
    /// The helper cannot read its journal and waits for [`archive_damaged`].
    pub helper_damaged: bool,
    pub restored: Vec<Resource>,
    pub skipped: Vec<Resource>,
    pub retry: Vec<Resource>,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("active session")]
    Active,
    #[error("cannot access recovery data")]
    Storage,
    #[error("invalid or unsupported journal")]
    Invalid,
    #[error("pending recovery")]
    Pending,
    #[error("operation unavailable")]
    Unavailable,
    #[error("unsupported network settings")]
    Unsupported,
}

fn backend_error(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::Unsupported => Error::Unsupported,
        _ => Error::Unavailable,
    }
}

/// A backend owns its typed snapshots, including adapter/route identities.
/// A failed replace may have committed; the journal must survive that case.
pub trait Backend {
    type Snapshot: Serialize + DeserializeOwned + Eq;
    fn resource(value: &Self::Snapshot) -> Resource;
    fn capture(&self, target: &Self::Snapshot) -> io::Result<Self::Snapshot>;
    /// One additional batch for settings learned during startup (e.g. OpenVPN).
    /// Read-only with respect to the OS. Each change uses the same durable journal.
    fn negotiated(&mut self) -> Vec<Self::Snapshot> {
        Vec::new()
    }
    /// The present state of an applied change, read again during the session. Only for a
    /// backend that calls [`Lease::reapply`].
    fn current(&self, _applied: &Self::Snapshot) -> io::Result<Self::Snapshot> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Return false on ownership mismatch. Compare again immediately before writing.
    fn replace(&mut self, expected: &Self::Snapshot, desired: &Self::Snapshot) -> io::Result<bool>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Change<T> {
    before: T,
    applied: T,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal<T> {
    version: u8,
    changes: Vec<Change<T>>,
}
impl<T> Journal<T> {
    fn new() -> Self {
        Self {
            version: 1,
            changes: vec![],
        }
    }
}

/// Nothing in this directory is left to undo. Only while no process uses the journal.
pub fn rolled_back(dir: &Path) -> io::Result<bool> {
    match fs::read(dir.join("rollback.json")) {
        Ok(bytes) => Ok(
            serde_json::from_slice::<Journal<serde::de::IgnoredAny>>(&bytes)
                .is_ok_and(|journal| journal.version == 1 && journal.changes.is_empty()),
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

#[allow(missing_debug_implementations)]
pub struct Lease<B: Backend> {
    _lock: fs::File,
    path: PathBuf,
    journal: Journal<B::Snapshot>,
    // A failed checkpoint must not make completed operations eligible for replay
    // in this process, or allow the next session to start with a stale disk copy.
    checkpoint_pending: bool,
    // The file on disk is not a journal of this version. Nothing changes until the user
    // agrees to put it aside: it may name changes that were never undone.
    damaged: bool,
    backend: B,
}

impl<B: Backend> Lease<B> {
    /// Fails with [`Error::Invalid`] when the journal cannot be read.
    pub fn open(dir: &Path, backend: B) -> Result<Self, Error> {
        let lease = Self::open_any(dir, backend)?;
        if lease.damaged {
            return Err(Error::Invalid);
        }
        Ok(lease)
    }
    /// Also takes the lease of a damaged journal. It refuses every change until
    /// [`Self::archive_damaged`].
    pub fn open_any(dir: &Path, backend: B) -> Result<Self, Error> {
        let lock = exclusive_lock(dir, "session.lock").map_err(|e| match e {
            fs::TryLockError::WouldBlock => Error::Active,
            _ => Error::Storage,
        })?;
        let path = dir.join("rollback.json");
        let journal: Option<Journal<B::Snapshot>> = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).ok(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(Journal::new()),
            Err(_) => return Err(Error::Storage),
        };
        let journal = journal.filter(|journal| {
            journal.version == 1
                && journal
                    .changes
                    .iter()
                    .all(|c| B::resource(&c.before) == B::resource(&c.applied))
        });
        Ok(Self {
            _lock: lock,
            path,
            damaged: journal.is_none(),
            journal: journal.unwrap_or_else(Journal::new),
            checkpoint_pending: false,
            backend,
        })
    }
    pub fn damaged(&self) -> bool {
        self.damaged
    }
    /// Keep a copy of the damaged file next to the journal and start a new one. Only after
    /// the user agreed: changes named only in that file are not undone.
    pub fn archive_damaged(&mut self) -> Result<(), Error> {
        if !self.damaged {
            return Ok(());
        }
        let copy = || {
            let dir = self.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            let mut copy = tempfile::Builder::new()
                .prefix("rollback-damaged-")
                .suffix(".json")
                .tempfile_in(dir)?;
            io::Write::write_all(&mut copy, &fs::read(&self.path)?)?;
            copy.as_file().sync_all()?;
            copy.keep().map_err(|e| e.error).map(drop)
        };
        copy().map_err(|_| Error::Storage)?;
        self.journal.changes.clear();
        self.save()?;
        self.damaged = false;
        Ok(())
    }
    /// Read-only liveness checks must not bypass the journal for mutations.
    pub fn backend(&self) -> &B {
        &self.backend
    }
    fn save(&self) -> Result<(), Error> {
        let bytes = serde_json::to_vec(&self.journal).map_err(|_| Error::Invalid)?;
        atomic(&self.path, &bytes).map_err(|_| Error::Storage)
    }

    fn checkpoint(&mut self) -> Result<(), Error> {
        self.checkpoint_pending = true;
        self.save()?;
        self.checkpoint_pending = false;
        Ok(())
    }

    /// The caller holds this lease until the engine and all mutations finish.
    /// No detached writes can race a replacement session.
    pub fn apply(&mut self, targets: Vec<B::Snapshot>) -> Result<(), Error> {
        if self.damaged {
            return Err(Error::Invalid);
        }
        if self.checkpoint_pending || !self.journal.changes.is_empty() {
            return Err(Error::Pending);
        }
        self.apply_batch(targets)?;
        let negotiated = self.backend.negotiated();
        self.apply_batch(negotiated)
    }
    fn apply_batch(&mut self, targets: Vec<B::Snapshot>) -> Result<(), Error> {
        for applied in targets {
            if let Err(error) = self.apply_one(applied) {
                self.restore()?;
                return Err(error);
            }
        }
        Ok(())
    }
    fn apply_one(&mut self, applied: B::Snapshot) -> Result<(), Error> {
        let before = self.backend.capture(&applied).map_err(backend_error)?;
        if before == applied {
            return Ok(());
        }
        if B::resource(&before) != B::resource(&applied) {
            return Err(Error::Invalid);
        }
        self.journal.changes.push(Change { before, applied });
        if let Err(e) = self.checkpoint() {
            self.journal.changes.pop();
            return Err(e);
        }
        let c = self.journal.changes.last().ok_or(Error::Invalid)?;
        match self.backend.replace(&c.before, &c.applied) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.journal.changes.pop();
                self.checkpoint()?;
                Err(Error::Unavailable)
            }
            Err(error) => Err(backend_error(error)),
        }
    }

    /// Put back the changes that another program undid during the session and return their
    /// number. What that program left becomes the state to restore at the end.
    pub fn reapply(&mut self) -> Result<usize, Error> {
        if self.damaged {
            return Err(Error::Invalid);
        }
        if self.checkpoint_pending {
            return Err(Error::Pending);
        }
        let mut changed = 0;
        for index in 0..self.journal.changes.len() {
            let applied = &self.journal.changes[index].applied;
            let current = self.backend.current(applied).map_err(backend_error)?;
            if current == *applied {
                continue;
            }
            changed += 1;
            self.journal.changes[index].before = current;
            self.checkpoint()?;
            let c = &self.journal.changes[index];
            // False: changed once more in between. The next check sees that.
            self.backend
                .replace(&c.before, &c.applied)
                .map_err(backend_error)?;
        }
        Ok(changed)
    }

    /// Keep every applied change, for example a driver the user chose to install.
    /// Sessions never commit: their changes are always rolled back.
    pub fn commit(&mut self) -> Result<(), Error> {
        if self.damaged {
            return Err(Error::Invalid);
        }
        if self.checkpoint_pending {
            return Err(Error::Pending);
        }
        let changes = std::mem::take(&mut self.journal.changes);
        if let Err(error) = self.save() {
            self.journal.changes = changes;
            return Err(error);
        }
        Ok(())
    }

    pub fn restore(&mut self) -> Result<Report, Error> {
        if self.damaged {
            return Err(Error::Invalid);
        }
        let mut report = Report::default();
        let mut checkpoint = Ok(());
        for index in (0..self.journal.changes.len()).rev() {
            let c = &self.journal.changes[index];
            let resource = B::resource(&c.applied);
            match self.backend.replace(&c.applied, &c.before) {
                Ok(true) => report.restored.push(resource),
                Ok(false) => report.skipped.push(resource),
                Err(_) => {
                    report.retry.push(resource);
                    continue;
                }
            }
            self.journal.changes.remove(index);
            // A full disk must not prevent the remaining network rollback.
            // Each later checkpoint covers all previous removals too.
            checkpoint = self.checkpoint();
        }
        checkpoint?;
        if self.checkpoint_pending {
            self.checkpoint()?;
        }
        Ok(report)
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Proxy {
    flags: u32,
    server: String,
}
// WinINet PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY.
#[cfg(not(target_os = "linux"))]
const DIRECT_AND_PROXY: u32 = 0x01 | 0x02;
#[cfg(not(target_os = "linux"))]
const LOOPBACK_PREFIX: &str = "127.0.0.1:";
#[cfg(not(target_os = "linux"))]
impl Proxy {
    fn loopback(port: std::num::NonZeroU16) -> Result<Self, Error> {
        Ok(Self {
            flags: DIRECT_AND_PROXY,
            server: format!("{LOOPBACK_PREFIX}{port}"),
        })
    }
    fn is_loopback(&self) -> bool {
        self.flags == DIRECT_AND_PROXY
            && self
                .server
                .strip_prefix(LOOPBACK_PREFIX)
                .and_then(|port| port.parse::<std::num::NonZeroU16>().ok())
                .is_some()
    }
}

#[cfg(target_os = "linux")]
use bydlo_platform::desktop_proxy::{self, Desktop};

/// The full loopback template validates the destination, but a change owns
/// just one key. Older journals contained one change for the whole desktop.
#[cfg(target_os = "linux")]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Proxy {
    desktop: String,
    values: Vec<String>,
    #[serde(default)]
    key: Option<usize>,
}
#[cfg(target_os = "linux")]
impl Proxy {
    fn desktop(&self) -> io::Result<Desktop> {
        Desktop::parse(&self.desktop).ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
    fn keys(&self) -> impl Iterator<Item = usize> + use<> {
        // Mode last on enable, first on rollback.
        (1..self.values.len()).chain([0])
    }
    fn targets(desktop: Desktop, port: std::num::NonZeroU16) -> Vec<Self> {
        let target = Self {
            desktop: desktop.as_str().into(),
            values: desktop_proxy::loopback(desktop, port),
            key: None,
        };
        target
            .keys()
            .map(|key| Self {
                key: Some(key),
                ..target.clone()
            })
            .collect()
    }
}

#[cfg(target_os = "linux")]
struct LinuxUser<T> {
    tool: std::cell::RefCell<T>,
    notify: bool,
}

#[cfg(target_os = "linux")]
type User = LinuxUser<desktop_proxy::System>;

#[cfg(target_os = "linux")]
impl<T: desktop_proxy::Tool> Backend for LinuxUser<T> {
    type Snapshot = Proxy;
    fn resource(_: &Proxy) -> Resource {
        Resource::Proxy
    }
    fn capture(&self, target: &Proxy) -> io::Result<Proxy> {
        let desktop = target.desktop()?;
        let index = target.key.ok_or(io::ErrorKind::InvalidData)?;
        let mut current = target.clone();
        *current
            .values
            .get_mut(index)
            .ok_or(io::ErrorKind::InvalidData)? =
            desktop_proxy::read_key(&mut *self.tool.borrow_mut(), desktop, index)?;
        desktop_proxy::validate(desktop, &current.values)?;
        Ok(current)
    }
    fn replace(&mut self, expected: &Proxy, desired: &Proxy) -> io::Result<bool> {
        let desktop = expected.desktop()?;
        let index = expected.key.ok_or(io::ErrorKind::InvalidData)?;
        let tool = self.tool.get_mut();
        let current = desktop_proxy::read_key(tool, desktop, index)?;
        if expected.values.get(index) != Some(&current) {
            return Ok(false);
        }
        self.notify |= desktop == Desktop::Kde;
        desktop_proxy::write_key(tool, desktop, &desired.values, index)?;
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
impl<T: desktop_proxy::Tool> Lease<LinuxUser<T>> {
    fn validate_proxy_journal(&mut self) -> Result<(), Error> {
        let changes = &mut self.journal.changes;
        let Some(first) = changes.first() else {
            return Ok(());
        };
        let target = &first.applied;
        let desktop = target.desktop().map_err(|_| Error::Invalid)?;
        if !desktop_proxy::is_loopback(desktop, &target.values) {
            return Err(Error::Invalid);
        }
        let mut keys = target.keys();
        for change in changes.iter() {
            if change.before.desktop != target.desktop
                || change.applied.desktop != target.desktop
                || change.applied.values != target.values
                || change.before.key != change.applied.key
                || desktop_proxy::validate(desktop, &change.before.values).is_err()
                || match change.applied.key {
                    Some(key) => !keys.any(|k| k == key),
                    None => changes.len() != 1,
                }
            {
                return Err(Error::Invalid);
            }
        }
        // Migrate in memory. Even a crash before the first checkpoint can
        // replay the old record, because each key is compared independently.
        if first.applied.key.is_none() {
            let expanded = target
                .keys()
                .filter(|&key| first.before.values[key] != target.values[key])
                .map(|key| Change {
                    before: Proxy {
                        key: Some(key),
                        ..first.before.clone()
                    },
                    applied: Proxy {
                        key: Some(key),
                        ..target.clone()
                    },
                })
                .collect();
            *changes = expanded;
            self.checkpoint()?;
        }
        Ok(())
    }

    fn notify(&mut self) {
        if std::mem::take(&mut self.backend.notify) {
            desktop_proxy::notify_kde(self.backend.tool.get_mut());
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct User;
#[cfg(not(target_os = "linux"))]
impl User {
    #[cfg(windows)]
    fn current(_: &Proxy) -> io::Result<Proxy> {
        let (flags, server) = bydlo_platform::user_proxy::read()?;
        bydlo_platform::user_proxy::validate(flags, &server)?;
        Ok(Proxy { flags, server })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    fn current(_: &Proxy) -> io::Result<Proxy> {
        Err(io::ErrorKind::Unsupported.into())
    }
    #[cfg(windows)]
    fn write(desired: &Proxy) -> io::Result<()> {
        bydlo_platform::user_proxy::write(desired.flags, &desired.server)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    fn write(_: &Proxy) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[cfg(not(target_os = "linux"))]
impl Backend for User {
    type Snapshot = Proxy;
    fn resource(_: &Proxy) -> Resource {
        Resource::Proxy
    }
    fn capture(&self, target: &Proxy) -> io::Result<Proxy> {
        Self::current(target)
    }
    fn replace(&mut self, expected: &Proxy, desired: &Proxy) -> io::Result<bool> {
        if Self::current(expected)? != *expected {
            return Ok(false);
        }
        Self::write(desired)?;
        Ok(true)
    }
}

pub(crate) struct ProxyLease(Lease<User>);
impl ProxyLease {
    pub(crate) fn open(policy: SafetyPolicy) -> Result<Self, Error> {
        let lease = Self::open_any(policy)?;
        if lease.0.damaged {
            return Err(Error::Invalid);
        }
        Ok(lease)
    }
    fn open_any(policy: SafetyPolicy) -> Result<Self, Error> {
        policy
            .with_process()
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(|_| Error::Unavailable)?;
        let store = Store::local().map_err(|_| Error::Storage)?;
        let dir = store.directory().join("user-network");
        #[cfg(target_os = "linux")]
        let lease = {
            let mut lease = Lease::open_any(
                &dir,
                User {
                    tool: Default::default(),
                    notify: false,
                },
            )?;
            match lease.validate_proxy_journal() {
                Err(Error::Invalid) => lease.damaged = true,
                result => result?,
            }
            lease
        };
        #[cfg(not(target_os = "linux"))]
        let mut lease = Lease::open_any(&dir, User)?;
        #[cfg(not(target_os = "linux"))]
        if lease.journal.changes.len() > 1
            || lease
                .journal
                .changes
                .iter()
                .any(|change| !change.applied.is_loopback())
        {
            lease.damaged = true;
        }
        Ok(Self(lease))
    }
    pub(crate) fn enable(&mut self, port: std::num::NonZeroU16) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            let desktop = Desktop::detect().ok_or(Error::Unavailable)?;
            *self.0.backend.tool.get_mut() = desktop_proxy::System::default();
            let result = self.0.apply(Proxy::targets(desktop, port));
            self.0.notify();
            result
        }
        #[cfg(not(target_os = "linux"))]
        self.0.apply(vec![Proxy::loopback(port)?])
    }
    pub(crate) fn restore(&mut self) -> Result<Report, Error> {
        #[cfg(target_os = "linux")]
        {
            *self.0.backend.tool.get_mut() = desktop_proxy::System::default();
            let result = self.0.restore();
            self.0.notify();
            let mut report = result?;
            report.restored.dedup();
            report.skipped.dedup();
            report.retry.dedup();
            Ok(report)
        }
        #[cfg(not(target_os = "linux"))]
        self.0.restore()
    }
}

/// Windows always has a user proxy; Linux only in a desktop with a known proxy store.
pub fn system_proxy_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        Desktop::detect().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        cfg!(any(windows, target_os = "macos"))
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn merge_helper(
    report: &mut Report,
    resource: Resource,
    result: Option<Result<bool, crate::engines::Error>>,
) {
    match result {
        Some(Ok(true)) => report.restored.push(resource),
        Some(Ok(false)) => (),
        Some(Err(crate::engines::Error::Busy)) => report.helper_busy = true,
        Some(Err(crate::engines::Error::Journal)) => report.helper_damaged = true,
        _ => report.retry.push(resource),
    }
}

/// [`restore_network`] before "Connect at launch": waits a little for an installed helper.
pub fn restore_at_start(policy: SafetyPolicy) -> Result<Report, Error> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    if let Ok(task) = std::thread::Builder::new().spawn(crate::engines::helper::wait_started) {
        let _ = task.join();
    }
    restore_network(policy)
}

/// Settings → Restore network. Never stop an active engine or reset the OS.
pub fn restore_network(policy: SafetyPolicy) -> Result<Report, Error> {
    let report = ProxyLease::open(policy)?.restore()?;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        use crate::engines::helper;
        let mut report = report;
        let resource = if cfg!(target_os = "macos") {
            Resource::Proxy
        } else {
            Resource::Tun
        };
        let result = std::thread::Builder::new()
            .spawn(helper::restore)
            .ok()
            .and_then(|task| task.join().ok());
        merge_helper(&mut report, resource, result);
        Ok(report)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Ok(report)
}

/// Settings → Start a new journal, after the user confirmed it. Copies of the damaged files
/// stay next to the journals of this user and of the helper. Intact journals are not touched.
pub fn archive_damaged(policy: SafetyPolicy) -> Result<(), Error> {
    ProxyLease::open_any(policy)?.0.archive_damaged()?;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let result = std::thread::Builder::new()
            .spawn(crate::engines::helper::archive_journal)
            .ok()
            .and_then(|task| task.join().ok());
        match result {
            Some(Ok(())) => Ok(()),
            Some(Err(crate::engines::Error::Busy)) => Err(Error::Active),
            _ => Err(Error::Storage),
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Resource::*, *};
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn busy_helper_keeps_the_partial_user_report() {
        let mut report = Report {
            restored: vec![Proxy],
            retry: vec![Dns],
            ..Report::default()
        };
        merge_helper(&mut report, Tun, Some(Err(crate::engines::Error::Busy)));
        assert!(report.helper_busy);
        assert_eq!(report.restored, [Proxy]);
        assert_eq!(report.retry, [Dns]);
        merge_helper(&mut report, Tun, Some(Err(crate::engines::Error::Journal)));
        assert!(report.helper_damaged);
        assert_eq!(report.retry, [Dns]);
    }

    type Value = (Resource, u8);
    struct Fake {
        values: [u8; 4],
        fail: Option<Value>,
        deny_write: bool,
        path: PathBuf,
    }
    impl Fake {
        fn new(dir: &Path) -> Self {
            Self {
                values: [7, 8, 0, 0],
                fail: None,
                deny_write: false,
                path: dir.join("rollback.json"),
            }
        }
    }
    impl Backend for &mut Fake {
        type Snapshot = Value;
        fn resource(value: &Value) -> Resource {
            value.0
        }
        fn capture(&self, target: &Value) -> io::Result<Value> {
            Ok((target.0, self.values[target.0 as usize]))
        }
        fn replace(&mut self, expected: &Value, desired: &Value) -> io::Result<bool> {
            if self.capture(expected)? != *expected {
                return Ok(false);
            }
            let journal: Journal<Value> = serde_json::from_slice(&fs::read(&self.path)?)?;
            assert!(
                journal
                    .changes
                    .iter()
                    .any(|c| c.applied == *desired || c.applied == *expected)
            );
            if self.deny_write {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.values[desired.0 as usize] = desired.1;
            if self.fail == Some(*desired) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(true)
        }
    }

    #[test]
    fn restart_skips_newer_dns_restores_foreign_proxy_and_retries_only_pending() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        {
            let mut active = Lease::open(dir.path(), &mut os).unwrap();
            assert!(active.restore().unwrap().restored.is_empty());
            assert!(!active.path.exists());
            active
                .apply(vec![(Tun, 1), (Route, 1), (Dns, 1), (Proxy, 1)])
                .unwrap();
            assert!(matches!(
                Lease::open(dir.path(), &mut Fake::new(dir.path())),
                Err(Error::Active)
            ));
            // Abrupt loss of the actor, no shutdown callback.
        }
        os.values[Dns as usize] = 9;
        os.fail = Some((Route, 0));
        {
            let mut lease = Lease::open(dir.path(), &mut os).unwrap();
            assert!(matches!(lease.apply(vec![(Proxy, 2)]), Err(Error::Pending)));
            let report = lease.restore().unwrap();
            assert_eq!(report.restored, [Proxy, Tun]);
            assert_eq!(report.skipped, [Dns]);
            assert_eq!(report.retry, [Route]);
        }
        assert_eq!(os.values, [7, 9, 0, 0]);
        os.fail = None;
        let mut retry = Lease::open(dir.path(), &mut os).unwrap();
        assert_eq!(retry.restore().unwrap().skipped, [Route]);
        assert!(retry.restore().unwrap().restored.is_empty());
        assert!(retry.journal.changes.is_empty());
    }
    #[test]
    fn restart_between_journaling_and_each_mutation_restores_only_owned_values() {
        let steps = [(Tun, 1), (Route, 1), (Dns, 1), (Proxy, 1)];
        for (index, &target) in steps.iter().enumerate() {
            for applied in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let mut os = Fake::new(dir.path());
                let original = os.values;
                {
                    let mut lease = Lease::open(dir.path(), &mut os).unwrap();
                    lease.apply(steps[..=index].to_vec()).unwrap();
                    // Same durable record on either side of the OS write.
                    if !applied {
                        lease.backend.values[target.0 as usize] = original[target.0 as usize];
                    }
                }
                let mut reboot = Lease::open(dir.path(), &mut os).unwrap();
                let report = reboot.restore().unwrap();
                let expected: Vec<_> = steps[..index + usize::from(applied)]
                    .iter()
                    .rev()
                    .map(|step| step.0)
                    .collect();
                assert_eq!(report.restored, expected);
                assert_eq!(
                    report.skipped,
                    if applied { vec![] } else { vec![target.0] }
                );
                assert_eq!(reboot.backend.values, original);
                assert!(reboot.restore().unwrap().restored.is_empty());
            }
        }
    }

    #[test]
    fn failed_restore_reopens_only_the_pending_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        {
            let mut active = Lease::open(dir.path(), &mut os).unwrap();
            active.apply(vec![(Proxy, 1)]).unwrap();
            active.backend.deny_write = true;
            assert_eq!(active.restore().unwrap().retry, [Proxy]);
        }
        assert_eq!(os.values[Proxy as usize], 1);
        os.deny_write = false;
        let mut next = Lease::open(dir.path(), &mut os).unwrap();
        assert_eq!(next.restore().unwrap().restored, [Proxy]);
        assert_eq!(next.backend.values[Proxy as usize], 7);
        assert!(next.restore().unwrap().restored.is_empty());
    }
    #[test]
    fn partial_commit_is_rolled_back_before_next_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        os.fail = Some((Dns, 1));
        let mut lease = Lease::open(dir.path(), &mut os).unwrap();
        assert!(lease.apply(vec![(Proxy, 1), (Dns, 1)]).is_err());
        assert_eq!(lease.backend.values, [7, 8, 0, 0]);
        lease.apply(vec![(Proxy, 2)]).unwrap();
        lease.backend.values[Proxy as usize] = 3;
        assert_eq!(lease.restore().unwrap().skipped, [Proxy]);
        assert_eq!(lease.backend.values, [3, 8, 0, 0]);
    }
    #[test]
    fn failed_journal_checkpoint_blocks_reuse_until_retry() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        let mut lease = Lease::open(dir.path(), &mut os).unwrap();
        lease.apply(vec![(Tun, 1), (Route, 1), (Dns, 1)]).unwrap();
        // Force persist to fail after the backend has restored the old value.
        let path = std::mem::replace(&mut lease.path, dir.path().to_owned());
        assert!(matches!(lease.restore(), Err(Error::Storage)));
        assert_eq!(lease.backend.values, [7, 8, 0, 0]);
        assert!(matches!(lease.apply(vec![(Dns, 2)]), Err(Error::Pending)));
        assert!(matches!(lease.commit(), Err(Error::Pending)));
        // A different client can reuse our old value during the disk failure.
        lease.backend.values[Dns as usize] = 1;
        lease.path = path;
        assert!(lease.restore().unwrap().restored.is_empty());
        assert_eq!(lease.backend.values[Dns as usize], 1);
        assert!(lease.journal.changes.is_empty());
        drop(lease);
        let mut reopened = Lease::open(dir.path(), &mut os).unwrap();
        assert!(reopened.restore().unwrap().restored.is_empty());
        assert_eq!(reopened.backend.values[Dns as usize], 1);
    }

    #[test]
    fn failed_write_ahead_never_reaches_backend_or_allows_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        let mut lease = Lease::open(dir.path(), &mut os).unwrap();
        let path = std::mem::replace(&mut lease.path, dir.path().to_owned());
        assert!(matches!(lease.apply(vec![(Dns, 1)]), Err(Error::Storage)));
        assert_eq!(lease.backend.values, [7, 8, 0, 0]);
        assert!(matches!(lease.apply(vec![(Dns, 2)]), Err(Error::Pending)));
        lease.path = path;
        lease.restore().unwrap();
        lease.apply(vec![(Dns, 2)]).unwrap();
        assert_eq!(lease.restore().unwrap().restored, [Dns]);
    }
    #[test]
    fn a_damaged_journal_is_copied_before_a_new_one_starts() {
        let other = r#"{"version":2,"changes":[]}"#;
        let mixed = r#"{"version":1,"changes":[{"before":["Dns",1],"applied":["Tun",1]}]}"#;
        for bytes in ["bad", "", other, mixed] {
            let dir = tempfile::tempdir().unwrap();
            let mut os = Fake::new(dir.path());
            fs::write(&os.path, bytes).unwrap();
            let mut lease = Lease::open_any(dir.path(), &mut os).unwrap();
            assert!(lease.damaged());
            assert!(matches!(lease.apply(vec![(Dns, 1)]), Err(Error::Invalid)));
            assert!(matches!(lease.restore(), Err(Error::Invalid)));
            assert!(matches!(lease.commit(), Err(Error::Invalid)));
            assert_eq!(fs::read(&lease.path).unwrap(), bytes.as_bytes());
            lease.archive_damaged().unwrap();
            lease.archive_damaged().unwrap();
            lease.apply(vec![(Dns, 1)]).unwrap();
            assert_eq!(lease.restore().unwrap().restored, [Dns]);
            drop(lease);
            let copies: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    name.starts_with("rollback-damaged-") && name.ends_with(".json")
                })
                .collect();
            assert_eq!(copies.len(), 1);
            assert_eq!(fs::read(&copies[0]).unwrap(), bytes.as_bytes());
            assert!(Lease::open(dir.path(), &mut os).is_ok());
        }
        assert!(matches!(
            archive_damaged(SafetyPolicy::from_sources(|_| None, ["--mock"])),
            Err(Error::Unavailable)
        ));
    }
    #[test]
    fn invalid_journal_is_preserved_and_mock_denied() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        fs::write(&os.path, b"bad").unwrap();
        assert!(matches!(
            Lease::open(dir.path(), &mut os),
            Err(Error::Invalid)
        ));
        assert_eq!(fs::read(&os.path).unwrap(), b"bad");
        assert!(matches!(
            restore_network(SafetyPolicy::from_sources(|_| None, ["--mock"])),
            Err(Error::Unavailable)
        ));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_proxy_tests {
    use super::*;
    use std::{cell::RefCell, num::NonZeroU16, rc::Rc};

    #[derive(Clone)]
    struct Tools {
        values: Rc<RefCell<Vec<String>>>,
        remaining: Option<usize>,
    }

    impl desktop_proxy::Tool for Tools {
        fn run(&mut self, program: &str, args: &[&str]) -> io::Result<String> {
            if self.remaining == Some(0) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let (index, value) = if program == "gsettings" {
                let index = match (args[1], args[2]) {
                    (_, "mode") => 0,
                    ("org.gnome.system.proxy.http", "host") => 1,
                    ("org.gnome.system.proxy.http", "port") => 2,
                    ("org.gnome.system.proxy.https", "host") => 3,
                    ("org.gnome.system.proxy.https", "port") => 4,
                    _ => unreachable!(),
                };
                (index, args.get(3))
            } else if program == "dbus-send" {
                return Err(io::ErrorKind::TimedOut.into());
            } else {
                let index = match args[5] {
                    "ProxyType" => 0,
                    "httpProxy" => 1,
                    "httpsProxy" => 2,
                    _ => unreachable!(),
                };
                (index, args.get(6))
            };
            if let Some(value) = value {
                self.values.borrow_mut()[index] = (*value).to_owned();
                if let Some(left) = &mut self.remaining {
                    *left -= 1;
                    if *left == 0 {
                        // The command committed but never returned its acknowledgement.
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
            }
            Ok(self.values.borrow()[index].clone())
        }
    }

    fn open(
        path: &Path,
        values: &Rc<RefCell<Vec<String>>>,
        remaining: Option<usize>,
    ) -> Result<Lease<LinuxUser<Tools>>, super::Error> {
        let tool = RefCell::new(Tools {
            values: values.clone(),
            remaining,
        });
        let mut lease = Lease::open(
            path,
            LinuxUser {
                tool,
                notify: false,
            },
        )?;
        lease.validate_proxy_journal()?;
        Ok(lease)
    }

    #[test]
    fn restart_recovers_each_interrupted_key_without_overwriting_user_changes() {
        for desktop in [Desktop::Gnome, Desktop::Kde] {
            for manual in [false, true] {
                let mut original = desktop_proxy::loopback(desktop, NonZeroU16::new(8080).unwrap());
                for value in &mut original {
                    *value = value.replace("127.0.0.1", "proxy.lan");
                }
                if !manual {
                    original[0] = if desktop == Desktop::Gnome {
                        "'none'"
                    } else {
                        "0"
                    }
                    .into();
                }
                let writes = original.len() - usize::from(manual);
                for interrupted in 1..=writes {
                    for rollback in [false, true] {
                        let dir = tempfile::tempdir().unwrap();
                        let values = Rc::new(RefCell::new(original.clone()));
                        let targets = Proxy::targets(desktop, NonZeroU16::new(2080).unwrap());
                        {
                            let mut lease =
                                open(dir.path(), &values, (!rollback).then_some(interrupted))
                                    .unwrap();
                            if rollback {
                                lease.apply(targets).unwrap();
                                lease.notify();
                                lease.backend.tool.get_mut().remaining = Some(interrupted);
                                assert!(!lease.restore().unwrap().retry.is_empty());
                            } else {
                                assert!(lease.apply(targets).is_err());
                            }
                        }
                        let mut reopened = open(dir.path(), &values, None).unwrap();
                        assert!(reopened.restore().unwrap().retry.is_empty());
                        assert_eq!(*values.borrow(), original);
                        assert!(reopened.journal.changes.is_empty());
                    }
                }
                let dir = tempfile::tempdir().unwrap();
                let values = Rc::new(RefCell::new(original.clone()));
                let mut lease = open(dir.path(), &values, None).unwrap();
                lease
                    .apply(Proxy::targets(desktop, NonZeroU16::new(2080).unwrap()))
                    .unwrap();
                original[1] = original[1].replace("proxy.lan", "other.lan");
                values.borrow_mut()[1].clone_from(&original[1]);
                assert_eq!(lease.restore().unwrap().skipped, [Resource::Proxy]);
                assert_eq!(*values.borrow(), original);
            }
        }
    }

    #[test]
    fn legacy_partial_write_is_split_before_retry() {
        let dir = tempfile::tempdir().unwrap();
        let desktop = Desktop::Kde;
        let mut applied = Proxy::targets(desktop, NonZeroU16::new(2080).unwrap()).remove(0);
        applied.key = None;
        let before = Proxy {
            values: vec![
                "1".into(),
                "http://one 1111".into(),
                "http://two 2222".into(),
            ],
            ..applied.clone()
        };
        let values = Rc::new(RefCell::new(before.values.clone()));
        values.borrow_mut()[1].clone_from(&applied.values[1]);
        let mut lease = open(dir.path(), &values, None).unwrap();
        lease.journal.changes.push(Change {
            before: before.clone(),
            applied,
        });
        lease.save().unwrap();
        drop(lease);
        let mut restarted = open(dir.path(), &values, Some(0)).unwrap();
        assert_eq!(restarted.restore().unwrap().retry.len(), 2);
        drop(restarted);
        open(dir.path(), &values, None).unwrap().restore().unwrap();
        assert_eq!(*values.borrow(), before.values);
    }
}
