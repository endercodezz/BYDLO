mod awg;
mod openvpn;
use super::*;
use bydlo_core::{engine::Engine, generate};
use bydlo_helper::{cancel, failure};
use bydlo_ipc::limits;
use bydlo_runtime::{
    components::Package,
    recovery::mac_proxy::System,
    safety::{GuardedAction, ensure_process_allows},
};
use std::{
    fs,
    io::Write,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Instant,
};

#[allow(unsafe_code)]
fn peer(socket: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: socket remains live. The out pointers reference a writable pid_t
    // and its initialized size, as required by Darwin LOCAL_PEERPID.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::pid_t>() || pid <= 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(pid as u32)
}

fn command(path: &str, args: &[&str]) -> io::Result<String> {
    ensure_process_allows(GuardedAction::PrivilegedOperation)?;
    let out = Command::new(path).env_clear().args(args).output()?;
    if !out.status.success() {
        return Err(io::Error::other("Darwin network operation failed"));
    }
    String::from_utf8(out.stdout).map_err(io::Error::other)
}
fn links() -> io::Result<String> {
    command("/sbin/ifconfig", &["-l"])
}
fn uplink() -> io::Result<(String, String)> {
    let route = command("/sbin/route", &["-n", "get", "default"])
        .or_else(|_| command("/sbin/route", &["-n", "get", "-inet6", "default"]))?;
    let name = route
        .lines()
        .find_map(|s| s.trim().strip_prefix("interface: "))
        .ok_or(io::ErrorKind::NotConnected)?;
    let gateway = route
        .lines()
        .find_map(|s| s.trim().strip_prefix("gateway: "))
        .unwrap_or_default();
    Ok((name.into(), format!("{}:{gateway}", System.primary()?)))
}

/// The routing socket of the kernel. Reading it needs no program and no rights.
struct Events(UnixDatagram);
impl Events {
    fn open() -> io::Result<Self> {
        use rustix::{
            io::{FdFlags, fcntl_setfd},
            net::{AddressFamily, SocketType, socket},
        };
        let fd = socket(AddressFamily::ROUTE, SocketType::RAW, None)?;
        fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        let events = UnixDatagram::from(fd);
        events.set_nonblocking(true)?;
        Ok(Self(events))
    }
    fn disturbed(&self) -> bool {
        // The kernel drops messages of a full queue without a word.
        const MANY: usize = 32;
        let mut disturbed = false;
        let mut buffer = [0; 2048];
        for count in 0..1024 {
            match self.0.recv(&mut buffer) {
                Ok(len) => {
                    disturbed |= count >= MANY || changes_network(&buffer[..len]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return disturbed,
                Err(_) => return true,
            }
        }
        true
    }
}

fn directory(id: u64) -> PathBuf {
    Path::new(crate::mac_proxy::STATE_DIR).join(format!("tun-{id:016x}"))
}
fn cleanup(id: u64) -> io::Result<()> {
    match fs::remove_dir_all(directory(id)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

struct Session {
    id: u64,
    dir: PathBuf,
    link: String,
    child: Option<Child>,
    control: Option<std::thread::JoinHandle<()>>,
    network: (String, String),
    service: String,
    /// Without it every check is a full one.
    events: Option<Events>,
    dns: Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)>,
    last: std::cell::Cell<std::time::SystemTime>,
}
impl Probe for Session {
    fn running(&mut self) -> bool {
        Session::running(self)
    }
    fn same_service(&self) -> bool {
        System.primary().is_ok_and(|id| id == self.service)
    }
    fn disturbed(&self) -> bool {
        self.events.as_ref().is_none_or(Events::disturbed)
    }
    fn intact(&self) -> bool {
        uplink().is_ok_and(|now| now == self.network)
            && links().is_ok_and(|all| all.split_whitespace().any(|link| link == self.link))
    }
}
impl Session {
    fn launch(&mut self, cmd: &mut Command) -> io::Result<()> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        if self.child.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let child = self.child.insert(cmd.spawn()?);
        failure::watch(child.stdout.take(), child.stderr.take())
    }
    fn running(&mut self) -> bool {
        self.control
            .as_ref()
            .is_none_or(|worker| !worker.is_finished())
            && self
                .child
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }
    fn stop(&mut self) -> io::Result<()> {
        if let Some((tx, worker)) = self.dns.take() {
            drop(tx);
            worker
                .join()
                .map_err(|_| io::Error::other("DNS session failed"))?;
        }
        if let Some(child) = &mut self.child {
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            child.wait()?;
        }
        self.child = None;
        if let Some(worker) = self.control.take() {
            let _ = worker.join();
        }
        Ok(())
    }
    fn configure(&mut self, net: Net) -> io::Result<()> {
        if !self
            .link
            .strip_prefix("utun")
            .is_some_and(|n| n.parse::<u16>().is_ok())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let deadline = Instant::now() + limits::LINK_UP;
        loop {
            cancel::check()?;
            if !self.running() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if command("/sbin/ifconfig", &[&self.link])
                .is_ok_and(|s| s.contains("UP") && (s.contains("inet ") || s.contains("inet6 ")))
            {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for (ip, n) in net.prefixes()? {
            if !self.running() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let family = if ip.is_ipv4() { "-inet" } else { "-inet6" };
            command(
                "/sbin/route",
                &[
                    "-n",
                    "add",
                    family,
                    "-net",
                    &format!("{ip}/{n}"),
                    "-interface",
                    &self.link,
                ],
            )?;
        }
        if !net.dns.is_empty() {
            let id = self.id;
            let (tx, rx) = mpsc::channel();
            let (ready, status) = mpsc::channel();
            let worker = std::thread::Builder::new().spawn(move || {
                let store = System::tunnel_dns(id, &net.dns);
                match store {
                    Ok(_session) => {
                        let _ = ready.send(Ok(()));
                        let _ = rx.recv();
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e));
                    }
                }
            })?;
            self.dns = Some((tx, worker));
            status.recv().map_err(io::Error::other)??;
        }
        if uplink()? != self.network || !self.running() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Default)]
pub(crate) struct Darwin(std::cell::RefCell<Option<Session>>);

fn package(engine: TunEngine) -> Result<Package, Refusal> {
    if engine == TunEngine::OpenVpn {
        return Package::current(bydlo_runtime::components::Id::OpenVpn)
            .map_err(|_| Refusal::Component);
    }
    if engine == TunEngine::AmneziaWg {
        return Package::current(bydlo_runtime::components::Id::AmneziaWg)
            .map_err(|_| Refusal::Component);
    }
    let kind = match engine {
        TunEngine::SingBox => Engine::SingBox,
        TunEngine::Xray => Engine::Xray,
        _ => return Err(Refusal::Unsupported),
    };
    Package::current(kind.into()).map_err(|_| Refusal::Component)
}
fn bundle(package: &Package) -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    crate::install::ensure_root_owned(&exe)?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let archive = dir.join("components").join(package.filename());
    crate::install::ensure_root_owned(&archive)?;
    if !archive.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(dir.into())
}
impl Driver for Darwin {
    fn prepare(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Device, Refusal> {
        let package = package(engine)?;
        if package.version() != version {
            return Err(Refusal::VersionMismatch);
        }
        bundle(&package).map_err(|_| Refusal::Component)?;
        let uplink = uplink().map_err(|_| Refusal::Failed)?.0;
        if engine == TunEngine::AmneziaWg {
            let input = Secret::new(config.0.clone());
            awg::plan(&input).map_err(|_| Refusal::InvalidConfig)?;
            return Ok(Device {
                id: getrandom::u64().map_err(|_| Refusal::Failed)?,
                engine,
                link: String::new(),
                uplink,
                up: true,
                input: RefCell::new(Some(input)),
            });
        }
        let used = links().map_err(|_| Refusal::Failed)?;
        let link = (0..256)
            .map(|i| format!("utun{i}"))
            .find(|s| !used.split_whitespace().any(|l| l == s))
            .ok_or(Refusal::Busy)?;
        let checked = if engine == TunEngine::OpenVpn {
            bydlo_helper::openvpn::validate(&config.0)?
        } else {
            let kind = match engine {
                TunEngine::SingBox => Engine::SingBox,
                TunEngine::Xray => Engine::Xray,
                _ => return Err(Refusal::Unsupported),
            };
            generate::mac_tun(kind, &config.0, &link, &uplink)
                .map_err(|_| Refusal::InvalidConfig)?
        };
        Ok(Device {
            id: getrandom::u64().map_err(|_| Refusal::Failed)?,
            engine,
            link,
            uplink,
            up: true,
            input: RefCell::new(Some(checked)),
        })
    }
    fn start(&mut self, device: &Device, config: Secret<String>) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        // Before the first look at the network, so no later change is missed.
        let events = Events::open().ok();
        let service = System.primary()?;
        let network = uplink()?;
        if self.0.get_mut().is_some()
            || network.0 != device.uplink
            || links()?.split_whitespace().any(|l| l == device.link)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let dir = directory(device.id);
        fs::create_dir(&dir)?;
        let package = package(device.engine).map_err(io::Error::other)?;
        let binary = package
            .install_offline(&dir, &bundle(&package)?)
            .map_err(io::Error::other)?;
        crate::install::ensure_root_owned(binary.path())?;
        let s = self.0.get_mut().insert(Session {
            id: device.id,
            dir,
            network,
            service,
            events,
            link: device.link.clone(),
            child: None,
            control: None,
            dns: None,
            last: std::cell::Cell::new(std::time::SystemTime::now()),
        });
        let mut cmd = Command::new(binary.path());
        cmd.env_clear()
            .current_dir(&s.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if device.engine == TunEngine::OpenVpn {
            let net = openvpn::start(s, &mut cmd, config)?;
            return s.configure(net);
        }
        if device.engine == TunEngine::AmneziaWg {
            let net = awg::start(s, &mut cmd, config)?;
            return s.configure(net);
        }
        let args = match device.engine {
            TunEngine::SingBox => ["run", "-c", "stdin"],
            TunEngine::Xray => ["run", "-config", "stdin:"],
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        let dns = generate::device_dns(&config).map_err(io::Error::other)?;
        s.launch(cmd.args(args))?;
        let mut pipe = s
            .child
            .as_mut()
            .and_then(|c| c.stdin.take())
            .ok_or(io::ErrorKind::BrokenPipe)?;
        pipe.write_all(config.expose().as_bytes())?;
        drop(pipe);
        s.configure(Net {
            routes: vec![(IpAddr::from([0; 4]), 0), (IpAddr::from([0u16; 8]), 0)],
            dns: vec![dns.into()],
            exclude: vec![],
        })
    }
    fn stop(&mut self, id: u64) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        if let Some(s) = self.0.get_mut() {
            if s.id != id {
                return Err(io::ErrorKind::InvalidData.into());
            }
            s.stop()?;
        }
        self.0.take();
        if directory(id).join("awg").try_exists()? {
            awg::cleanup()?;
        }
        cleanup(id)
    }
    fn healthy(&self) -> bool {
        self.0.borrow_mut().as_mut().is_some_and(|s| {
            let now = std::time::SystemTime::now();
            let gap = now.duration_since(s.last.replace(now)).ok();
            healthy(gap, s)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only listens. Another program of the test machine may change its network meanwhile, so
    /// the content is not checked.
    #[test]
    fn the_routing_socket_opens_and_never_blocks() {
        let events = Events::open().unwrap();
        let start = Instant::now();
        let _ = events.disturbed();
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
