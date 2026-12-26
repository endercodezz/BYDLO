//! Windows device sessions use one disposable, randomly named adapter per job.
//! Never change the configuration of an existing interface or kill a stored PID.
//! OpenVPN sessions use the dedicated adapter created by the explicit driver setup.
use crate::windows_awg::{Uplink, WindowsAwg};
use crate::windows_dns::{self, Protection};
use crate::windows_openvpn;
use bydlo_core::{
    generate::{self, Prefix},
    profile::Secret,
};
use bydlo_helper::awg::Os as _;
use bydlo_helper::{
    awg::{self, Awg, Step},
    cancel, failure,
    network::{Network, Platform},
};
use bydlo_ipc::{Config, Refusal, TunEngine, limits};
use bydlo_runtime::{
    components::{Id, Package},
    recovery::{Backend, Resource},
    safety::{GuardedAction, SafetyPolicy, ensure_process_allows},
};
use process_wrap::std::{ChildWrapper, CommandWrap};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

pub(super) fn open(policy: SafetyPolicy) -> io::Result<Network<Windows>> {
    policy
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .map_err(io::Error::other)?;
    let exe = std::env::current_exe()?;
    let root = std::env::var_os("ProgramFiles").ok_or(io::ErrorKind::NotFound)?;
    crate::install::ensure_protected_location(&exe, Path::new(&root))?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
    let state = dir.join("helper-state");
    // Only the protected installation tree, never BYDLO_DATA_DIR or the client's component cache.
    for path in [
        dir.as_path(),
        &state,
        &state.join("session.lock"),
        &state.join("rollback.json"),
        &dir.join("components"),
    ] {
        use std::os::windows::fs::MetadataExt;
        match path.symlink_metadata() {
            Ok(meta) if meta.file_attributes() & 0x400 != 0 => {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    crate::windows_state::protect(&state)?;
    let awg = Awg {
        os: WindowsAwg::new(dir.clone()),
    };
    Network::open(
        &state,
        Windows {
            dir,
            running: None,
            awg,
        },
        policy,
    )
    .map_err(io::Error::other)
}

/// What a journal entry owns. Entries written before OpenVPN support are sing-box.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Kind {
    #[default]
    SingBox,
    Xray,
    /// An OpenVPN process on the dedicated adapter.
    #[serde(rename = "openvpn")]
    OpenVpn,
    /// The dedicated OpenVPN DCO adapter itself, created by the explicit driver setup.
    #[serde(rename = "openvpn-adapter")]
    OpenVpnAdapter,
}
impl Kind {
    fn is_sing_box(&self) -> bool {
        *self == Self::SingBox
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Adapter {
    session: u64,
    up: bool,
    #[serde(default, skip_serializing_if = "Kind::is_sing_box")]
    kind: Kind,
    #[serde(skip)]
    config: RefCell<Option<Secret<String>>>,
}
impl PartialEq for Adapter {
    fn eq(&self, other: &Self) -> bool {
        self.session == other.session && self.up == other.up && self.kind == other.kind
    }
}
impl Eq for Adapter {}

/// One journal entry. Untagged so sing-box entries keep their original shape.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Change {
    /// sing-box, Xray or OpenVPN process, or the dedicated OpenVPN adapter.
    Adapter(Adapter),
    Awg(Step),
}
struct Running {
    full_openvpn: bool,
    session: u64,
    kind: Kind,
    child: Box<dyn ChildWrapper>,
    /// The program of `child`, only for sing-box and Xray.
    engine: PathBuf,
    dns: Protection,
    /// The interface Xray is bound to. sing-box and OpenVPN follow the system themselves.
    uplink: Option<Uplink>,
    control: Option<std::net::TcpStream>,
    /// Ends when OpenVPN starts to reconnect (#901).
    monitor: Option<std::thread::JoinHandle<()>>,
    _files: tempfile::TempDir,
}
pub(super) struct Windows {
    dir: PathBuf,
    running: Option<Running>,
    awg: Awg<WindowsAwg>,
}

// Same adapter name as AmneziaWG sessions, so neither engine reuses the other's adapter.
fn present(session: u64) -> io::Result<bool> {
    exists(&awg::adapter(session))
}
#[allow(unsafe_code)]
fn exists(alias: &str) -> io::Result<bool> {
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_SUCCESS},
        NetworkManagement::{IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH},
    };
    let alias: Vec<_> = alias.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: alias is NUL terminated, luid is a valid out parameter. No mutation.
    match unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_INVALID_PARAMETER | ERROR_NOT_FOUND => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
fn xray_plan(config: &Config, session: u64, uplink: &str) -> Result<Adapter, Refusal> {
    let checked =
        generate::windows_xray(&config.0, session, uplink).map_err(|_| Refusal::InvalidConfig)?;
    Ok(Adapter {
        session,
        up: true,
        kind: Kind::Xray,
        config: RefCell::new(Some(checked)),
    })
}

// The adapter is the unit of rollback: it owns every address, route and DNS
// setting below. Split defaults leave the original default routes untouched.
fn configure_xray(os: &mut impl Device, session: u64, dns: std::net::Ipv4Addr) -> io::Result<()> {
    let addresses = [
        Prefix {
            ip: [172, 19, 0, 1].into(),
            bits: 30,
        },
        Prefix {
            ip: [0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1].into(),
            bits: 126,
        },
    ];
    let routes = [
        Prefix {
            ip: [0; 4].into(),
            bits: 1,
        },
        Prefix {
            ip: [128, 0, 0, 0].into(),
            bits: 1,
        },
        Prefix {
            ip: [0; 8].into(),
            bits: 1,
        },
        Prefix {
            ip: [0x8000, 0, 0, 0, 0, 0, 0, 0].into(),
            bits: 1,
        },
    ];
    os.configure(&awg::adapter(session), &addresses, &routes, &[dns.into()])
}

trait Device {
    fn busy(&self, session: u64) -> io::Result<bool>;
    fn start(&mut self, session: u64, kind: Kind, config: Secret<String>) -> io::Result<()>;
    fn configure(
        &mut self,
        name: &str,
        addresses: &[Prefix],
        routes: &[Prefix],
        dns: &[std::net::IpAddr],
    ) -> io::Result<()>;
    fn stop(&mut self, expected: &Adapter) -> io::Result<()>;
}

fn replace_device(os: &mut impl Device, expected: &Adapter, desired: &Adapter) -> io::Result<bool> {
    if !desired.up {
        os.stop(expected)?;
        return Ok(true);
    }
    if os.busy(desired.session)? {
        return Ok(false);
    }
    let config = desired.config.take().ok_or(io::ErrorKind::InvalidData)?;
    let dns = match desired.kind {
        Kind::Xray => Some(generate::device_dns(&config).map_err(io::Error::other)?),
        _ => None,
    };
    os.start(desired.session, desired.kind, config)?;
    if let Some(dns) = dns {
        configure_xray(os, desired.session, dns)?;
    }
    Ok(true)
}

impl Platform for Windows {
    fn alive(&self) -> bool {
        if self.awg.os.running() {
            return self.awg.alive() && !self.awg.os.network_changed();
        }
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject,
        };
        let Some(job) = self.running.as_ref() else {
            return false;
        };
        let Some(child) = job.child.try_inner_child() else {
            return false;
        };
        // SAFETY: the live child owns this handle, and a zero timeout never blocks.
        #[allow(unsafe_code)]
        let running = unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } == WAIT_TIMEOUT;
        let connected = job.monitor.as_ref().is_none_or(|m| !m.is_finished());
        running
            && connected
            && !job.uplink.as_ref().is_some_and(Uplink::changed)
            && match job.kind {
                Kind::OpenVpn if job.full_openvpn => {
                    crate::windows_awg::check_openvpn_routes(windows_openvpn::ADAPTER).is_ok()
                }
                Kind::OpenVpn => matches!(exists(windows_openvpn::ADAPTER), Ok(true)),
                _ => matches!(present(job.session), Ok(true)),
            }
    }
    fn dns_unchanged(&self) -> bool {
        self.awg.os.dns_unprotected() || self.running.as_ref().is_some_and(|job| job.dns.missing)
    }
    fn plan_driver(engine: TunEngine) -> Result<Vec<Change>, Refusal> {
        if engine != TunEngine::OpenVpn {
            return Err(Refusal::Unsupported);
        }
        Ok(vec![Change::Adapter(Adapter {
            session: 0,
            up: true,
            kind: Kind::OpenVpnAdapter,
            config: RefCell::default(),
        })])
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Change>, Refusal> {
        match engine {
            TunEngine::SingBox => (),
            TunEngine::Xray => {
                let package = Package::current(Id::Xray).map_err(|_| Refusal::Component)?;
                if version != package.version() {
                    return Err(Refusal::VersionMismatch);
                }
                let session = getrandom::u64().map_err(|_| Refusal::Failed)?;
                let uplink = self
                    .awg
                    .os
                    .uplink(generate::DEVICE_DNS.into())
                    .map_err(|_| Refusal::Failed)?;
                return Ok(vec![Change::Adapter(xray_plan(config, session, &uplink)?)]);
            }
            TunEngine::AmneziaWg => {
                let steps = self.awg.plan(engine, version, config)?;
                return Ok(steps.into_iter().map(Change::Awg).collect());
            }
            TunEngine::OpenVpn => {
                let installed = exists(windows_openvpn::ADAPTER).map_err(|_| Refusal::Failed)?;
                let checked = windows_openvpn::plan(version, config, installed)?;
                return Ok(vec![Change::Adapter(Adapter {
                    session: getrandom::u64().map_err(|_| Refusal::Failed)?,
                    up: true,
                    kind: Kind::OpenVpn,
                    config: RefCell::new(Some(checked)),
                })]);
            }
        }
        let component = Package::current(Id::SingBox).map_err(|_| Refusal::Component)?;
        if version != component.version() {
            return Err(Refusal::VersionMismatch);
        }
        let session = getrandom::u64().map_err(|_| Refusal::Failed)?;
        let mut checked =
            generate::windows_tun(&config.0, session).map_err(|_| Refusal::InvalidConfig)?;
        if !crate::windows_awg::ipv6_available() {
            checked = generate::without_ipv6(&checked).map_err(|_| Refusal::InvalidConfig)?;
        }
        Ok(vec![Change::Adapter(Adapter {
            session,
            up: true,
            kind: Kind::SingBox,
            config: RefCell::new(Some(checked)),
        })])
    }
}
impl Backend for Windows {
    type Snapshot = Change;
    fn resource(change: &Change) -> Resource {
        match change {
            Change::Adapter(_) => Resource::Tun,
            Change::Awg(step) => Awg::<WindowsAwg>::resource(step),
        }
    }
    fn capture(&self, target: &Change) -> io::Result<Change> {
        let target = match target {
            Change::Adapter(adapter) => adapter,
            Change::Awg(step) => {
                if self.running.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                return self.awg.capture(step).map(Change::Awg);
            }
        };
        let busy = self.running.is_some() || self.awg.os.running();
        let up = match target.kind {
            // An existing adapter, ours or not, is kept as it is and never journaled.
            Kind::OpenVpnAdapter => exists(windows_openvpn::ADAPTER)?,
            Kind::OpenVpn if busy => return Err(io::ErrorKind::AlreadyExists.into()),
            Kind::OpenVpn => false,
            Kind::SingBox | Kind::Xray => {
                if busy || present(target.session)? {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                false
            }
        };
        Ok(Change::Adapter(Adapter {
            session: target.session,
            up,
            kind: target.kind,
            config: RefCell::default(),
        }))
    }
    fn replace(&mut self, expected: &Change, desired: &Change) -> io::Result<bool> {
        match (expected, desired) {
            (Change::Adapter(expected), Change::Adapter(desired)) => {
                self.replace_adapter(expected, desired)
            }
            (Change::Awg(expected), Change::Awg(desired)) => self.awg.replace(expected, desired),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
impl Windows {
    fn replace_adapter(&mut self, expected: &Adapter, desired: &Adapter) -> io::Result<bool> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        if expected.session != desired.session
            || expected.kind != desired.kind
            || expected.up == desired.up
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if desired.kind == Kind::OpenVpnAdapter {
            if exists(windows_openvpn::ADAPTER)? != expected.up {
                return Ok(false);
            }
            if desired.up {
                windows_openvpn::install(&self.dir)?;
            } else {
                windows_openvpn::remove(&self.dir)?;
            }
            // A write was attempted. An unconfirmed result must remain journaled,
            // not be treated as an ownership mismatch before the write.
            if exists(windows_openvpn::ADAPTER)? != desired.up {
                return Err(io::Error::other("adapter change not confirmed"));
            }
            return Ok(true);
        }
        if desired.kind == Kind::OpenVpn && desired.up {
            if self.running.is_some() {
                return Ok(false);
            }
            let config = desired.config.take().ok_or(io::ErrorKind::InvalidData)?;
            let full_openvpn = !config
                .expose()
                .lines()
                .take_while(|line| !line.starts_with('<'))
                .any(|line| line == "route-nopull");
            let windows_openvpn::Session {
                child,
                files,
                control,
                monitor,
            } = windows_openvpn::start(&self.dir, config)?;
            self.running = Some(Running {
                full_openvpn,
                session: desired.session,
                kind: Kind::OpenVpn,
                child,
                engine: PathBuf::new(),
                dns: Protection::default(),
                uplink: None,
                control: Some(control),
                monitor: Some(monitor),
                _files: files,
            });
            if full_openvpn {
                // Keep the child under journal ownership even if verification fails.
                crate::windows_awg::check_openvpn_routes(windows_openvpn::ADAPTER)?;
            }
            return Ok(true);
        }
        replace_device(self, expected, desired)
    }
}

impl Device for Windows {
    fn busy(&self, session: u64) -> io::Result<bool> {
        Ok(self.running.is_some() || self.awg.os.running() || present(session)?)
    }
    fn configure(
        &mut self,
        name: &str,
        addresses: &[Prefix],
        routes: &[Prefix],
        dns: &[std::net::IpAddr],
    ) -> io::Result<()> {
        // Only Xray sessions come here. Its sockets name the interface and not the gateway.
        let job = self.running.as_mut().ok_or(io::ErrorKind::NotFound)?;
        job.uplink = Uplink::current(true, false);
        WindowsAwg::configure_adapter(name, addresses, routes, dns, None)?;
        job.dns = windows_dns::protect(name, &job.engine, routes, dns);
        Ok(())
    }
    fn stop(&mut self, expected: &Adapter) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        // Only a live handle proves ownership. After a service crash the kernel
        // closes the last job handle. Retain the journal while the adapter exists.
        if let Some(job) = self.running.as_mut() {
            if job.session != expected.session || job.kind != expected.kind {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if job.child.try_wait()?.is_none() {
                if let Some(mut control) = job.control.take() {
                    // Give OpenVPN time to restore its routes before the job fallback.
                    let _ = control.write_all(b"signal SIGTERM\n");
                    let until = Instant::now() + limits::GRACEFUL_EXIT;
                    while Instant::now() < until && job.child.try_wait()?.is_none() {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
                if job.child.try_wait()?.is_none() {
                    job.child.start_kill()?;
                }
            }
            let deadline = Instant::now() + limits::KILLED_EXIT;
            while job.child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            self.running.take();
        }
        if expected.kind == Kind::OpenVpn {
            // The dedicated adapter outlives sessions; the process tree is gone.
            return Ok(());
        }
        let deadline = Instant::now() + limits::LINK_DOWN;
        while present(expected.session)? {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }
    fn start(&mut self, session: u64, kind: Kind, config: Secret<String>) -> io::Result<()> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let (id, args) = match kind {
            Kind::SingBox => (Id::SingBox, ["run", "-c", "stdin"]),
            Kind::Xray => (Id::Xray, ["run", "-config", "stdin:"]),
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let component = Package::current(id).map_err(io::Error::other)?;
        // A fresh directory prevents reuse of an unverified extracted binary.
        let files = tempfile::tempdir_in(self.dir.join("helper-state"))?;
        let binary = component
            .install_offline(files.path(), &self.dir)
            .map_err(io::Error::other)?;
        let cwd = binary.path().parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut cmd = CommandWrap::with_new(binary.path(), |c| {
            c.args(args)
                .current_dir(cwd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        });
        crate::windows_process::hide(&mut cmd);
        if present(session)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut child = cmd.spawn()?;
        let mut input = child.stdin().take().ok_or(io::ErrorKind::BrokenPipe)?;
        let output = (child.stdout().take(), child.stderr().take());
        self.running = Some(Running {
            full_openvpn: false,
            session,
            kind,
            child,
            engine: binary.path().to_owned(),
            dns: Protection::default(),
            uplink: None,
            control: None,
            monitor: None,
            _files: files,
        });
        failure::watch(output.0, output.1)?;
        // Bound pipe writes even if the child dies or never reads its input.
        let writer = std::thread::Builder::new()
            .spawn(move || input.write_all(config.expose().as_bytes()))?;
        let deadline = Instant::now() + limits::LINK_UP;
        let job = self.running.as_mut().ok_or(io::ErrorKind::NotFound)?;
        loop {
            cancel::check()?;
            if job.child.try_wait()?.is_some() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if writer.is_finished() && present(session)? {
                writer.join().map_err(|_| io::ErrorKind::BrokenPipe)??;
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bydlo_runtime::components::Engine;
    #[derive(Default)]
    struct Fake {
        session: Option<u64>,
        routes: Vec<Prefix>,
        dns: Vec<std::net::IpAddr>,
        fail_dns: bool,
        fail_stop: bool,
    }

    impl Device for Fake {
        fn busy(&self, _: u64) -> io::Result<bool> {
            Ok(self.session.is_some())
        }
        fn start(&mut self, session: u64, kind: Kind, config: Secret<String>) -> io::Result<()> {
            assert_eq!(kind, Kind::Xray);
            assert!(config.expose().contains(&awg::adapter(session)));
            self.session = Some(session);
            Ok(())
        }
        fn configure(
            &mut self,
            name: &str,
            addresses: &[Prefix],
            routes: &[Prefix],
            dns: &[std::net::IpAddr],
        ) -> io::Result<()> {
            assert_eq!(name, awg::adapter(self.session.unwrap()));
            assert_eq!(addresses.len(), 2);
            self.routes = routes.to_vec();
            if self.fail_dns {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.dns = dns.to_vec();
            Ok(())
        }
        fn stop(&mut self, expected: &Adapter) -> io::Result<()> {
            assert_eq!(self.session, Some(expected.session));
            if self.fail_stop {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.session = None;
            self.routes.clear();
            self.dns.clear();
            Ok(())
        }
    }

    impl Backend for Fake {
        type Snapshot = Adapter;
        fn resource(_: &Adapter) -> Resource {
            Resource::Tun
        }
        fn capture(&self, target: &Adapter) -> io::Result<Adapter> {
            Ok(Adapter {
                session: target.session,
                up: false,
                kind: target.kind,
                config: RefCell::default(),
            })
        }
        fn replace(&mut self, before: &Adapter, after: &Adapter) -> io::Result<bool> {
            replace_device(self, before, after)
        }
    }

    fn xray() -> Adapter {
        let p = bydlo_core::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        let config = generate::generate(
            Engine::Xray,
            &p,
            generate::Mode::Tun,
            generate::Routing::All,
        )
        .unwrap();
        xray_plan(&Config(config.expose().clone()), 42, "Ethernet 2").unwrap()
    }

    #[test]
    fn xray_preserves_an_existing_adapter_and_removes_only_its_own_settings() {
        use bydlo_runtime::recovery::Lease;
        let dir = tempfile::tempdir().unwrap();
        let mut lease = Lease::open(
            dir.path(),
            Fake {
                session: Some(7),
                ..Fake::default()
            },
        )
        .unwrap();
        assert!(lease.apply(vec![xray()]).is_err());
        assert_eq!(lease.backend().session, Some(7));
        drop(lease);
        let mut lease = Lease::open(dir.path(), Fake::default()).unwrap();
        lease.apply(vec![xray()]).unwrap();
        assert_eq!(lease.restore().unwrap().restored, [Resource::Tun]);
        let os = lease.backend();
        assert!(os.session.is_none() && os.routes.is_empty() && os.dns.is_empty());
    }

    #[test]
    fn xray_rollback_covers_partial_dns_failure_and_retry_after_restart() {
        use bydlo_runtime::recovery::Lease;
        let dir = tempfile::tempdir().unwrap();
        let mut lease = Lease::open(
            dir.path(),
            Fake {
                fail_dns: true,
                ..Fake::default()
            },
        )
        .unwrap();
        assert!(lease.apply(vec![xray()]).is_err());
        assert!(lease.backend().session.is_none() && lease.backend().routes.is_empty());
        drop(lease);

        let mut lease = Lease::open(
            dir.path(),
            Fake {
                fail_stop: true,
                ..Fake::default()
            },
        )
        .unwrap();
        lease.apply(vec![xray()]).unwrap();
        let os = lease.backend();
        assert_eq!(os.routes.len(), 4);
        assert!(os.routes.iter().all(|r| r.bits == 1));
        assert_eq!(os.dns, [std::net::IpAddr::from(generate::DEVICE_DNS)]);
        let journal = std::fs::read_to_string(dir.path().join("rollback.json")).unwrap();
        assert!(
            journal.contains("xray")
                && !journal.contains("fake-secret")
                && !journal.contains("Ethernet")
        );
        assert_eq!(lease.restore().unwrap().retry, [Resource::Tun]);
        drop(lease);
        let mut restarted = Lease::open(
            dir.path(),
            Fake {
                session: Some(42),
                ..Fake::default()
            },
        )
        .unwrap();
        assert_eq!(restarted.restore().unwrap().restored, [Resource::Tun]);
        assert!(restarted.backend().session.is_none());
    }

    #[test]
    fn journal_never_contains_credentials_and_cannot_replay_a_start() {
        let p = bydlo_core::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        let config = generate::generate(
            Engine::SingBox,
            &p,
            generate::Mode::Tun,
            generate::Routing::All,
        )
        .unwrap();
        let request = Config(config.expose().clone());
        let version = Engine::SingBox.schema();
        let dir = tempfile::tempdir().unwrap();
        let windows = Windows {
            dir: dir.path().into(),
            running: None,
            awg: Awg {
                os: WindowsAwg::new(dir.path().into()),
            },
        };
        assert!(matches!(
            windows.plan(TunEngine::Xray, "wrong", &request),
            Err(Refusal::VersionMismatch)
        ));
        assert!(matches!(
            windows.plan(TunEngine::SingBox, "wrong", &request),
            Err(Refusal::VersionMismatch)
        ));
        let plan = windows.plan(TunEngine::SingBox, version, &request).unwrap();
        let bytes = serde_json::to_string(&plan).unwrap();
        assert!(!bytes.contains("fake-secret"));
        // Journals written before AmneziaWG existed still parse as sing-box entries.
        let restored: Vec<Change> = serde_json::from_str(&bytes).unwrap();
        assert!(matches!(
            &restored[0],
            Change::Adapter(a) if a.config.borrow().is_none() && a.kind == Kind::SingBox
        ));
        let step: Change =
            serde_json::from_str(r#"{"awg":"device","session":1,"up":true}"#).unwrap();
        assert!(matches!(step, Change::Awg(Step::Device { .. })));
        // Journals written before OpenVPN support stay readable as sing-box entries.
        let old: Change = serde_json::from_str(r#"{"session":7,"up":true}"#).unwrap();
        assert!(matches!(old, Change::Adapter(a) if a.kind == Kind::SingBox));
        assert!(serde_json::from_str::<Adapter>(r#"{"session":7,"up":true,"kind":"x"}"#).is_err());
    }
    #[test]
    fn openvpn_journal_entries_never_contain_keys_or_logins() {
        let version =
            bydlo_runtime::components::Package::current(bydlo_runtime::components::Id::OpenVpn)
                .unwrap()
                .version()
                .to_owned();
        let request = Config(
            "client\ndev tun\nremote vpn.example.org 1194\n<ca>\n-----BEGIN CERTIFICATE-----\n\
             YWJj\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nalice\nfake-secret\n\
             </auth-user-pass>\n"
                .into(),
        );
        let checked = windows_openvpn::plan(&version, &request, true).unwrap();
        let entry = Adapter {
            session: 1,
            up: true,
            kind: Kind::OpenVpn,
            config: RefCell::new(Some(checked)),
        };
        let driver = Windows::plan_driver(TunEngine::OpenVpn).unwrap();
        assert!(matches!(&driver[0], Change::Adapter(a) if a.kind == Kind::OpenVpnAdapter));
        assert!(Windows::plan_driver(TunEngine::SingBox).is_err());
        let bytes = serde_json::to_string(&(entry, driver)).unwrap();
        assert!(
            !bytes.contains("fake-secret") && !bytes.contains("alice") && !bytes.contains("YWJj")
        );
        assert!(bytes.contains(r#""kind":"openvpn""#));
    }
}
