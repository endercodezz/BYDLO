//! The real Linux host of device mode: rtnetlink for links, addresses, routes and rules,
//! systemd-resolved over D-Bus, `/etc/resolv.conf`, and the one engine child.
//! Every write checks the process safety policy again, so a development shell with
//! `BYDLO_SAFE_DEV=1` cannot change anything even through a misconfigured caller.
use bydlo_core::profile::Secret;
use bydlo_helper::{
    cancel, failure,
    linux_net::{Cidr, DnsMode, Family, LinkDns, MAX_RESOLV_CONF, Net, Route, Rule, System},
    linux_tun::{Environment, Launcher, Linux, POLICY, vpn},
    network::Network,
};
use bydlo_ipc::{TunEngine, limits};
use bydlo_runtime::{
    components::{Id, Package},
    safety::{GuardedAction, SafetyPolicy, ensure_process_allows},
};
use netlink_packet_core::{
    Emitable, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, NetlinkHeader,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    address::{AddressAttribute, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkMessage},
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType},
    rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    cell::Cell,
    io::{self, Write},
    net::IpAddr,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

/// Root-only state: the journal, its lock and extracted components. Created by systemd
/// (`StateDirectory=`), never the desktop data directory.
pub(super) const STATE_DIR: &str = "/var/lib/bydlo-helper";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLVED: &str = "org.freedesktop.resolve1";

pub(super) fn open(policy: SafetyPolicy) -> io::Result<Network<Linux<Host>>> {
    policy
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .map_err(io::Error::other)?;
    let exe = std::env::current_exe()?;
    crate::install::ensure_root_owned(&exe)?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
    let state = Path::new(STATE_DIR);
    if let Err(error) = std::fs::create_dir(state)
        && error.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(error);
    }
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = state.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700))?;
    }
    let host = Host {
        netlink: Netlink::open()?,
        dir,
        state: state.to_owned(),
        running: None,
    };
    Network::open(state, Linux::new(host, policy), policy).map_err(io::Error::other)
}

/// Notices changes without waking up: the kernel queues its events, and they are read only
/// when the app asks for the state of the session.
struct Watch {
    events: Socket,
    resolv_conf: Cell<Option<Stamp>>,
}
/// Device, inode, time and size: another file or another content.
type Stamp = (u64, u64, i64, i64, u64);
impl Watch {
    fn open() -> io::Result<Self> {
        // RTNLGRP_IPV4_IFADDR, IPV4_ROUTE, IPV4_RULE, IPV6_IFADDR, IPV6_ROUTE and IPV6_RULE.
        const GROUPS: [u32; 6] = [5, 7, 8, 9, 11, 19];
        let mut events = Socket::new(NETLINK_ROUTE)?;
        events.bind_auto()?;
        for group in GROUPS {
            events.add_membership(group)?;
        }
        events.set_non_blocking(true)?;
        Ok(Self {
            events,
            resolv_conf: Cell::new(None),
        })
    }
    fn stamp() -> Option<Stamp> {
        use std::os::unix::fs::MetadataExt;
        let meta = Path::new(RESOLV_CONF).symlink_metadata().ok()?;
        Some((
            meta.dev(),
            meta.ino(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.size(),
        ))
    }
    fn disturbed(&self) -> bool {
        let stamp = Self::stamp();
        let mut disturbed = self.resolv_conf.replace(stamp) != stamp;
        let mut buffer = [0; 8192];
        // The content does not matter: a full check follows. The rest of a long queue is
        // left for the next call. An overflow (ENOBUFS) also means changes.
        for _ in 0..256 {
            match self.events.recv(&mut &mut buffer[..], 0) {
                Ok(_) => disturbed = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    disturbed = true;
                    break;
                }
            }
        }
        disturbed
    }
}

struct Running {
    link: String,
    watch: Watch,
    child: Mutex<Child>,
    _files: tempfile::TempDir,
    control: Option<std::thread::JoinHandle<()>>,
}

pub(super) struct Host {
    netlink: Netlink,
    dir: PathBuf,
    state: PathBuf,
    running: Option<Running>,
}

// The kernel uses max(all, interface). Ignore loopback and interfaces
// without an active IPv4 default route (e.g. container bridges).
fn strict_uplink(routes: &str, conf: &Path) -> io::Result<bool> {
    let read = |dir: &str| -> io::Result<u8> {
        std::fs::read_to_string(conf.join(dir).join("rp_filter"))?
            .trim()
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData.into())
    };
    let all = read("all")?;
    for line in routes.lines().skip(1) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if let [name, "00000000", _, flags, _, _, _, "00000000", ..] = fields.as_slice()
            && *name != "lo"
            && u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & 1 != 0)
            && all.max(read(name)?) == 1
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The file is missing in a kernel without IPv6. After any other error IPv6 counts as
/// available: a failed start is better than traffic past the VPN.
fn ipv6(disabled: io::Result<String>) -> bool {
    match disabled {
        Ok(value) => value.trim() != "1",
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

impl Launcher for Host {
    fn check_uplink() -> Result<(), bydlo_ipc::Refusal> {
        use bydlo_ipc::Refusal;
        let routes = std::fs::read_to_string("/proc/net/route").map_err(|_| Refusal::Failed)?;
        match strict_uplink(&routes, Path::new("/proc/sys/net/ipv4/conf")) {
            Ok(false) => Ok(()),
            Ok(true) => Err(Refusal::StrictReversePath),
            Err(_) => Err(Refusal::Failed),
        }
    }

    fn version(engine: TunEngine) -> Option<String> {
        if engine == TunEngine::OpenVpn {
            return openvpn_binary().ok().map(|_| "system".to_owned());
        }
        Package::current(kind(engine)?)
            .ok()
            .map(|c| c.version().to_owned())
    }
    fn environment() -> Environment {
        let ipv6 = ipv6(std::fs::read_to_string(
            "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        ));
        let dns = match Path::new(RESOLV_CONF).symlink_metadata() {
            Ok(meta) if meta.is_file() => DnsMode::File,
            Ok(meta) if meta.is_symlink() => match std::fs::read_link(RESOLV_CONF) {
                Ok(target) if target.to_string_lossy().contains("/run/systemd/resolve/") => {
                    DnsMode::Resolved
                }
                _ => DnsMode::Untouched,
            },
            _ => DnsMode::Untouched,
        };
        Environment { ipv6, dns }
    }
    fn spawn(
        &mut self,
        engine: TunEngine,
        link: &str,
        config: Secret<String>,
    ) -> io::Result<Vec<Net>> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        if self.running.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let files = bydlo_helper::files::session_dir(&self.state)?;
        if engine == TunEngine::OpenVpn {
            return self.openvpn(link, config, files);
        }
        let component = Package::current(kind(engine).ok_or(io::ErrorKind::Unsupported)?)
            .map_err(io::Error::other)?;
        let binary = component
            .install_offline(files.path(), &self.dir)
            .map_err(io::Error::other)?;
        let cwd = binary.path().parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut cmd = Command::new(binary.path());
        cmd.current_dir(cwd);
        let args: &[&str] = match engine {
            TunEngine::SingBox => &["run", "-c", "stdin"],
            TunEngine::Xray => &["run", "-config", "stdin:"],
            TunEngine::AmneziaWg => &["-f", link],
            TunEngine::OpenVpn => return Err(io::ErrorKind::InvalidInput.into()),
        };
        cmd.args(args);
        if engine == TunEngine::AmneziaWg {
            let path = Path::new("/var/run/amneziawg").join(format!("{link}.sock"));
            if path.try_exists()? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let pid = self.launch(cmd, link, files, None)?;
            let mut socket = self.channel(pid, || UnixStream::connect(&path))?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            ensure_process_allows(GuardedAction::PrivilegedOperation)?;
            socket.write_all(config.expose().as_bytes())?;
            bydlo_helper::awg::read_set_reply(socket)?;
        } else {
            self.launch(cmd, link, files, Some(config))?;
        }
        Ok(Vec::new())
    }
    fn child(&self) -> Option<String> {
        self.running.as_ref().map(|r| r.link.clone())
    }
    fn exited(&self) -> io::Result<bool> {
        let Some(running) = &self.running else {
            return Ok(true);
        };
        let mut child = running.child.lock().map_err(|_| io::ErrorKind::Other)?;
        Ok(child.try_wait()?.is_some()
            || running
                .control
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished))
    }
    fn disturbed(&self) -> bool {
        self.running.as_ref().is_some_and(|r| r.watch.disturbed())
    }
    fn kill(&mut self) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let Some(running) = &self.running else {
            return Ok(());
        };
        {
            let mut child = running.child.lock().map_err(|_| io::ErrorKind::Other)?;
            // SIGTERM first: sing-box removes the policy rules it adds for its own link
            // only on a graceful exit. SIGKILL is the fallback for a stuck engine.
            if child.try_wait()?.is_none() {
                use rustix::process::{Pid, Signal, kill_process};
                let _ = kill_process(Pid::from_child(&child), Signal::TERM);
                if !exited(&mut child, limits::GRACEFUL_EXIT)? {
                    child.kill()?;
                }
            }
            if !exited(&mut child, limits::KILLED_EXIT)? {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        self.running = None;
        Ok(())
    }
}

fn exited(child: &mut Child, limit: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + limit;
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(true)
}

fn kind(engine: TunEngine) -> Option<Id> {
    match engine {
        TunEngine::SingBox => Some(Id::SingBox),
        TunEngine::Xray => Some(Id::Xray),
        TunEngine::AmneziaWg => Some(Id::AmneziaWg),
        TunEngine::OpenVpn => None,
    }
}

/// The distribution's OpenVPN. A package that keeps it elsewhere (NixOS) names the path in
/// `openvpn-path` beside the helper; only a file that `trusted` accepts can do that.
fn openvpn_path(
    dir: &Path,
    system_dir: &Path,
    trusted: fn(&Path) -> io::Result<()>,
) -> io::Result<PathBuf> {
    use std::io::Read;
    let setting = dir.join("openvpn-path");
    match setting.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Merged /usr: resolve the distribution directory only. Keep refusing
            // symlinks for the executable itself and for package overrides.
            return Ok(system_dir.canonicalize()?.join("openvpn"));
        }
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    trusted(&setting)?;
    let mut text = String::new();
    std::fs::File::open(&setting)?
        .take(4096)
        .read_to_string(&mut text)?;
    let path = PathBuf::from(text.trim_end());
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(path)
}

fn openvpn_binary() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or(io::ErrorKind::NotFound)?;
    checked_binary(openvpn_path(
        dir,
        Path::new("/usr/sbin"),
        crate::install::ensure_root_owned,
    )?)
}

fn checked_binary(path: PathBuf) -> io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    crate::install::ensure_root_owned(&path)?;
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

impl Host {
    fn launch(
        &mut self,
        mut cmd: Command,
        link: &str,
        files: tempfile::TempDir,
        config: Option<Secret<String>>,
    ) -> io::Result<rustix::process::Pid> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let watch = Watch::open()?;
        let mut child = cmd
            .env_clear()
            .stdin(if config.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = rustix::process::Pid::from_child(&child);
        let input = child.stdin.take();
        let output = (child.stdout.take(), child.stderr.take());
        // Publish the child before any fallible handshake so rollback can always reap it.
        self.running = Some(Running {
            link: link.to_owned(),
            watch,
            child: Mutex::new(child),
            _files: files,
            control: None,
        });
        failure::watch(output.0, output.1)?;
        if let Some(config) = config {
            let mut input = input.ok_or(io::ErrorKind::BrokenPipe)?;
            std::thread::Builder::new()
                .spawn(move || input.write_all(config.expose().as_bytes()))?;
        }
        Ok(pid)
    }

    fn channel(
        &self,
        pid: rustix::process::Pid,
        connect: impl Fn() -> io::Result<UnixStream>,
    ) -> io::Result<UnixStream> {
        let deadline = Instant::now() + limits::CONTROL_CHANNEL;
        while Instant::now() < deadline {
            cancel::check()?;
            if self.exited()? {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            match connect() {
                Ok(socket) => {
                    let cred = rustix::net::sockopt::socket_peercred(&socket)?;
                    if cred.pid != pid || !cred.uid.is_root() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    socket.set_nonblocking(false)?;
                    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                    return Ok(socket);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(25))
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    fn openvpn(
        &mut self,
        link: &str,
        config: Secret<String>,
        files: tempfile::TempDir,
    ) -> io::Result<Vec<Net>> {
        let path = files.path().join("management.sock");
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let full = !config
            .expose()
            .lines()
            .take_while(|line| !line.starts_with('<'))
            .any(|line| line == "route-nopull");
        let mut cmd = Command::new(openvpn_binary()?);
        cmd.current_dir(files.path())
            .args([
                "--config",
                "stdin",
                "--dev",
                link,
                "--dev-type",
                "tun",
                "--disable-dco",
                "--ifconfig-noexec",
                "--route-noexec",
                "--script-security",
                "0",
                "--mark",
                &POLICY.mark.to_string(),
                "--management",
            ])
            .arg(&path)
            .args([
                "unix",
                "--management-client",
                "--management-hold",
                "--management-up-down",
                "--auth-retry",
                "none",
            ]);
        let pid = self.launch(cmd, link, files, Some(config))?;
        let mut socket = self.channel(pid, || listener.accept().map(|(s, _)| s))?;
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        socket.write_all(b"state on\nhold release\n")?;
        let (tx, rx) = mpsc::sync_channel(1);
        let name = link.to_owned();
        let env = Self::environment();
        let reader = std::thread::Builder::new().spawn(move || {
            use std::io::BufReader;
            let mut input = BufReader::new(socket);
            let result = vpn::management(&mut input, &name, env, full);
            let ok = result.is_ok();
            if tx.send(result).is_err() || !ok {
                return;
            }
            bydlo_helper::openvpn::monitor(input);
        })?;
        self.running
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .control = Some(reader);
        failure::connected(cancel::receive(&rx, limits::OPENVPN_CONNECT).flatten())
    }
}

impl System for Host {
    fn link_exists(&self, link: &str) -> io::Result<bool> {
        Ok(self.netlink.index(link)?.is_some())
    }
    fn link_up(&self, link: &str) -> io::Result<bool> {
        const IFF_UP: u32 = 1;
        if self.netlink.index(link)?.is_none() {
            return Ok(false);
        }
        let path = Path::new("/sys/class/net").join(link).join("flags");
        let text = match std::fs::read_to_string(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            text => text?,
        };
        let flags = u32::from_str_radix(text.trim().trim_start_matches("0x"), 16)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(flags & IFF_UP != 0)
    }
    fn address(&self, link: &str, cidr: &Cidr) -> io::Result<bool> {
        let Some(index) = self.netlink.index(link)? else {
            return Ok(false);
        };
        let mut request = AddressMessage::default();
        request.header.family = family(cidr.family());
        Ok(self
            .netlink
            .dump(RouteNetlinkMessage::GetAddress(request))?
            .into_iter()
            .any(|m| match m {
                RouteNetlinkMessage::NewAddress(a) => {
                    a.header.index == index
                        && a.header.prefix_len == cidr.prefix
                        && a.attributes.contains(&AddressAttribute::Address(cidr.addr))
                }
                _ => false,
            }))
    }
    fn set_mtu(&mut self, link: &str, mtu: u16) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let index = self.netlink.index(link)?.ok_or(io::ErrorKind::NotFound)?;
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.attributes.push(LinkAttribute::Mtu(mtu.into()));
        self.netlink
            .change(RouteNetlinkMessage::SetLink(message), 0)
    }
    fn set_address(&mut self, link: &str, cidr: &Cidr, present: bool) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let index = self.netlink.index(link)?.ok_or(io::ErrorKind::NotFound)?;
        let mut message = AddressMessage::default();
        message.header.family = family(cidr.family());
        message.header.prefix_len = cidr.prefix;
        message.header.index = index;
        message
            .attributes
            .push(AddressAttribute::Address(cidr.addr));
        if cidr.addr.is_ipv4() {
            message.attributes.push(AddressAttribute::Local(cidr.addr));
        }
        if present {
            self.netlink.change(
                RouteNetlinkMessage::NewAddress(message),
                NLM_F_CREATE | NLM_F_EXCL,
            )?;
            let mut up = LinkMessage::default();
            up.header.index = index;
            up.header.flags = LinkFlags::Up;
            up.header.change_mask = LinkFlags::Up;
            ensure_process_allows(GuardedAction::PrivilegedOperation)?;
            self.netlink.change(RouteNetlinkMessage::SetLink(up), 0)
        } else {
            self.netlink
                .change(RouteNetlinkMessage::DelAddress(message), 0)
        }
    }
    fn route(&self, route: &Route) -> io::Result<bool> {
        let Some(index) = self.netlink.index(&route.link)? else {
            return Ok(false);
        };
        Ok(self
            .routes(route.destination.family(), route.table)?
            .iter()
            .any(|m| {
                m.header.destination_prefix_length == route.destination.prefix
                    && m.attributes.contains(&RouteAttribute::Oif(index))
                    && destination(m) == Some(route.destination.addr)
            }))
    }
    fn foreign_routes(&self, family: Family, table: u32, link: &str) -> io::Result<bool> {
        let index = self.netlink.index(link)?.ok_or(io::ErrorKind::NotFound)?;
        Ok(self
            .routes(family, table)?
            .iter()
            .any(|m| !m.attributes.contains(&RouteAttribute::Oif(index))))
    }
    fn set_route(&mut self, route: &Route) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let index = self
            .netlink
            .index(&route.link)?
            .ok_or(io::ErrorKind::NotFound)?;
        let mut message = RouteMessage::default();
        message.header.address_family = family(route.destination.family());
        message.header.destination_prefix_length = route.destination.prefix;
        message.header.table = 0; // RT_TABLE_UNSPEC: the table attribute carries it.
        message.header.protocol = RouteProtocol::Static;
        message.header.scope = RouteScope::Link;
        message.header.kind = RouteType::Unicast;
        message.attributes.push(RouteAttribute::Table(route.table));
        message.attributes.push(RouteAttribute::Oif(index));
        if route.destination.prefix != 0 {
            message
                .attributes
                .push(RouteAttribute::Destination(RouteAddress::from(
                    route.destination.addr,
                )));
        }
        if route.present {
            self.netlink.change(
                RouteNetlinkMessage::NewRoute(message),
                NLM_F_CREATE | NLM_F_EXCL,
            )
        } else {
            self.netlink
                .change(RouteNetlinkMessage::DelRoute(message), 0)
        }
    }
    fn rule(&self, rule: &Rule) -> io::Result<bool> {
        let mut request = RuleMessage::default();
        request.header.family = family(rule.family);
        let wanted = rule_message(rule);
        Ok(self
            .netlink
            .dump(RouteNetlinkMessage::GetRule(request))?
            .into_iter()
            .any(|m| match m {
                RouteNetlinkMessage::NewRule(found) => same_rule(&found, &wanted),
                _ => false,
            }))
    }
    fn set_rule(&mut self, rule: &Rule) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let message = rule_message(rule);
        if rule.present {
            self.netlink.change(
                RouteNetlinkMessage::NewRule(message),
                NLM_F_CREATE | NLM_F_EXCL,
            )
        } else {
            self.netlink
                .change(RouteNetlinkMessage::DelRule(message), 0)
        }
    }
    fn link_dns(&self, link: &str) -> io::Result<LinkDns> {
        let Some(index) = self.netlink.index(link)? else {
            return Ok(LinkDns::default());
        };
        resolved::read(index).map_err(io::Error::other)
    }
    fn set_link_dns(&mut self, link: &str, settings: &LinkDns) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let index = self.netlink.index(link)?.ok_or(io::ErrorKind::NotFound)?;
        resolved::write(index, settings).map_err(io::Error::other)
    }
    fn resolv_conf(&self) -> io::Result<String> {
        let meta = Path::new(RESOLV_CONF).symlink_metadata()?;
        if !meta.is_file() || meta.len() > MAX_RESOLV_CONF as u64 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        std::fs::read_to_string(RESOLV_CONF)
    }
    fn set_resolv_conf(&mut self, contents: &str) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        // Atomic: a reader sees the old or the new file, never a partial one.
        let mut file = tempfile::NamedTempFile::new_in("/etc")?;
        file.write_all(contents.as_bytes())?;
        file.as_file().sync_all()?;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
        if !Path::new(RESOLV_CONF).symlink_metadata()?.is_file() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        file.persist(RESOLV_CONF).map_err(|e| e.error)?;
        Ok(())
    }
}

impl Host {
    fn routes(&self, family_: Family, table: u32) -> io::Result<Vec<RouteMessage>> {
        let mut request = RouteMessage::default();
        request.header.address_family = family(family_);
        Ok(self
            .netlink
            .dump(RouteNetlinkMessage::GetRoute(request))?
            .into_iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewRoute(r) if route_table(&r) == table => Some(r),
                _ => None,
            })
            .collect())
    }
}

fn family(family: Family) -> AddressFamily {
    match family {
        Family::V4 => AddressFamily::Inet,
        Family::V6 => AddressFamily::Inet6,
    }
}

fn route_table(m: &RouteMessage) -> u32 {
    m.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(u32::from(m.header.table))
}

fn destination(m: &RouteMessage) -> Option<IpAddr> {
    let found = m.attributes.iter().find_map(|a| match a {
        RouteAttribute::Destination(RouteAddress::Inet(v4)) => Some(IpAddr::V4(*v4)),
        RouteAttribute::Destination(RouteAddress::Inet6(v6)) => Some(IpAddr::V6(*v6)),
        _ => None,
    });
    match (found, m.header.address_family) {
        (Some(addr), _) => Some(addr),
        (None, AddressFamily::Inet) => Some(IpAddr::from([0, 0, 0, 0])),
        (None, AddressFamily::Inet6) => Some(IpAddr::from([0u16; 8])),
        _ => None,
    }
}

fn rule_message(rule: &Rule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family(rule.family);
    message.header.action = RuleAction::ToTable;
    if rule.table < 256 {
        message.header.table = rule.table as u8;
    }
    message
        .attributes
        .push(RuleAttribute::Priority(rule.priority));
    message.attributes.push(RuleAttribute::Table(rule.table));
    if let Some(mark) = rule.not_fwmark {
        message.header.flags = RuleFlags::Invert;
        message.attributes.push(RuleAttribute::FwMark(mark));
        message.attributes.push(RuleAttribute::FwMask(u32::MAX));
    }
    if let Some(len) = rule.suppress_prefixlength {
        message
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::from(len)));
    }
    message
}

/// The kernel reports an unset suppress_prefixlength as -1 in every dump.
const SUPPRESS_UNSET: u32 = u32::MAX;

/// Compare selector, action and target; ignore kernel-added attributes such as protocol
/// and the unset suppress_prefixlength the kernel always reports.
fn same_rule(found: &RuleMessage, wanted: &RuleMessage) -> bool {
    let relevant = |m: &RuleMessage| {
        let mut attrs: Vec<String> = m
            .attributes
            .iter()
            .filter(|a| !matches!(a, RuleAttribute::SuppressPrefixLen(SUPPRESS_UNSET)))
            .filter(|a| {
                matches!(
                    a,
                    RuleAttribute::Priority(_)
                        | RuleAttribute::Table(_)
                        | RuleAttribute::FwMark(_)
                        | RuleAttribute::FwMask(_)
                        | RuleAttribute::SuppressPrefixLen(_)
                        | RuleAttribute::Destination(_)
                        | RuleAttribute::Source(_)
                        | RuleAttribute::IifName(_)
                        | RuleAttribute::OifName(_)
                        | RuleAttribute::UidRange(_)
                        | RuleAttribute::IpProtocol(_)
                        | RuleAttribute::SourcePortRange(_)
                        | RuleAttribute::DestinationPortRange(_)
                )
            })
            .map(|a| format!("{a:?}"))
            .collect();
        attrs.sort();
        attrs
    };
    let invert = |m: &RuleMessage| m.header.flags.contains(RuleFlags::Invert);
    found.header.family == wanted.header.family
        && found.header.action == wanted.header.action
        && found.header.src_len == 0
        && found.header.dst_len == 0
        && invert(found) == invert(wanted)
        && relevant(found) == relevant(wanted)
}

/// One request/acknowledge or dump exchange per call on a private rtnetlink socket.
struct Netlink {
    socket: Socket,
    sequence: Cell<u32>,
}
impl Netlink {
    fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            sequence: Cell::new(0),
        })
    }
    fn index(&self, link: &str) -> io::Result<Option<u32>> {
        // Read-only and race-free enough for checks; the kernel resolves names again.
        let path = Path::new("/sys/class/net").join(link);
        if link.is_empty() || link.contains('/') || !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(path.join("ifindex"))?;
        text.trim()
            .parse()
            .map(Some)
            .map_err(|_| io::ErrorKind::InvalidData.into())
    }
    fn dump(&self, message: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
        self.exchange(message, NLM_F_DUMP)
    }
    fn change(&self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.exchange(message, NLM_F_ACK | flags).map(drop)
    }
    fn exchange(
        &self,
        message: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        let sequence = self.sequence.get().wrapping_add(1);
        self.sequence.set(sequence);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = sequence;
        let packet = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(message));
        let mut buffer = Vec::new();
        packet.emit(&mut buffer).map_err(io::Error::other)?;
        self.socket.send(&buffer, 0)?;
        let mut replies = Vec::new();
        loop {
            let (bytes, _) = self.socket.recv_from_full()?;
            let mut offset = 0;
            while offset < bytes.len() {
                let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes[offset..])
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                let length = reply.header.length as usize;
                if length == 0 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                offset += (length + 3) & !3;
                if reply.header.sequence_number != sequence {
                    continue;
                }
                match reply.payload {
                    NetlinkPayload::Done(_) => return Ok(replies),
                    NetlinkPayload::Error(error) => {
                        return match error.code {
                            0 => Ok(replies), // A plain acknowledgement.
                            _ => Err(error.to_io()),
                        };
                    }
                    NetlinkPayload::InnerMessage(inner) => replies.push(inner),
                    _ => (),
                }
            }
        }
    }
}

/// systemd-resolved per-link settings over the system bus.
mod resolved {
    use super::RESOLVED;
    use bydlo_helper::linux_net::LinkDns;
    use std::net::IpAddr;
    use zbus::{blocking::Connection, blocking::Proxy, zvariant::OwnedObjectPath};

    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;

    fn manager(bus: &Connection) -> zbus::Result<Proxy<'_>> {
        Proxy::new(
            bus,
            RESOLVED,
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
        )
    }

    pub(super) fn read(index: u32) -> zbus::Result<LinkDns> {
        let bus = Connection::system()?;
        let path: OwnedObjectPath = manager(&bus)?.call("GetLink", &(index as i32,))?;
        let link = Proxy::new(&bus, RESOLVED, path, "org.freedesktop.resolve1.Link")?;
        let servers: Vec<(i32, Vec<u8>)> = link.get_property("DNS")?;
        let domains: Vec<(String, bool)> = link.get_property("Domains")?;
        let servers = servers
            .into_iter()
            .filter_map(|(family, bytes)| match (family, bytes.len()) {
                (AF_INET, 4) => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
                (AF_INET6, 16) => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
                _ => None,
            })
            .collect();
        Ok(LinkDns { servers, domains })
    }

    pub(super) fn write(index: u32, settings: &LinkDns) -> zbus::Result<()> {
        let bus = Connection::system()?;
        let manager = manager(&bus)?;
        let index = index as i32;
        if *settings == LinkDns::default() {
            manager.call_method("RevertLink", &(index,))?;
            return Ok(());
        }
        let servers: Vec<(i32, Vec<u8>)> = settings
            .servers
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
                IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
            })
            .collect();
        manager.call_method("SetLinkDNS", &(index, servers))?;
        manager.call_method("SetLinkDomains", &(index, settings.domains.clone()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_path_check_uses_effective_mode_on_the_uplink() {
        let dir = tempfile::tempdir().unwrap();
        let routes = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth1 00000000 0 0000 0 0 0 00000000\neth0 00000000 0 0003 0 0 0 00000000\n";
        for name in ["all", "eth0"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        for (global, local, strict) in [
            (0, 1, true),
            (1, 0, true),
            (2, 1, false),
            (1, 2, false),
            (0, 0, false),
        ] {
            std::fs::write(dir.path().join("all/rp_filter"), global.to_string()).unwrap();
            std::fs::write(dir.path().join("eth0/rp_filter"), local.to_string()).unwrap();
            assert_eq!(strict_uplink(routes, dir.path()).unwrap(), strict);
        }
    }

    #[test]
    fn merged_system_directory_resolves_before_checking_the_binary() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        let system = dir.path().join("sbin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink("bin", &system).unwrap();
        let file = bin.join("openvpn");
        std::fs::write(&file, "").unwrap();
        let resolved = openvpn_path(dir.path(), &system, |_| panic!("no override")).unwrap();
        assert_eq!(resolved, file.canonicalize().unwrap());

        // Simulate UID 0 only for the fixture. Use real modes and file types,
        // independent of the runner's /usr layout and without requiring root.
        for (mode, expected) in [(0o755, true), (0o775, false), (0o757, false)] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let trusted = resolved.ancestors().take(2).all(|path| {
                let meta = path.symlink_metadata().unwrap();
                crate::install::root_controlled(
                    0,
                    meta.mode(),
                    meta.is_symlink(),
                    path != resolved && meta.is_dir(),
                )
            });
            assert_eq!(trusted, expected);
            if !expected {
                assert!(checked_binary(resolved.clone()).is_err());
            }
        }
    }

    #[test]
    fn a_package_names_openvpn_only_through_a_trusted_file() {
        let dir = tempfile::tempdir().unwrap();
        let trusted = |_: &Path| Ok(());
        let denied = |_: &Path| Err(io::ErrorKind::PermissionDenied.into());
        let system = dir.path().join("sbin");
        let setting = dir.path().join("openvpn-path");
        std::fs::write(&setting, "/nix/store/x-openvpn/bin/openvpn\n").unwrap();
        assert_eq!(
            openvpn_path(dir.path(), &system, trusted).unwrap(),
            Path::new("/nix/store/x-openvpn/bin/openvpn")
        );
        assert!(openvpn_path(dir.path(), &system, denied).is_err());
        // The real rule refuses a file that others can replace, whoever runs the test.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&setting, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(openvpn_path(dir.path(), &system, crate::install::ensure_root_owned).is_err());
        for bad in ["", "openvpn", "../openvpn"] {
            std::fs::write(&setting, bad).unwrap();
            assert!(
                openvpn_path(dir.path(), &system, trusted).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_kernel_dump_of_our_rules_matches_them() {
        for not_fwmark in [None, Some(0x6279)] {
            let rule = Rule {
                family: Family::V4,
                priority: 30991,
                table: 0x6279,
                not_fwmark,
                suppress_prefixlength: not_fwmark.is_none().then_some(0),
                present: true,
            };
            let wanted = rule_message(&rule);
            // What the kernel returns: compat table in the header, protocol, and
            // suppress_prefixlength even when it is unset.
            let mut found = wanted.clone();
            found.header.table = 252;
            found.attributes.push(RuleAttribute::Protocol(
                netlink_packet_route::route::RouteProtocol::Boot,
            ));
            if not_fwmark.is_some() {
                found
                    .attributes
                    .push(RuleAttribute::SuppressPrefixLen(SUPPRESS_UNSET));
            }
            assert!(same_rule(&found, &wanted), "{not_fwmark:?}");
            let mut other = found.clone();
            other.attributes.push(RuleAttribute::Priority(1));
            assert!(!same_rule(&other, &wanted));
        }
    }
}
