//! Linux device mode: one disposable, randomly named TUN link per session.
//!
//! The engine only creates the link and moves packets; it never
//! routes. The helper adds the routes, policy rules and DNS itself through
//! [`crate::linux_net`], each change journaled before it is made. Engine sockets carry
//! the policy mark, so the helper's `not fwmark` rule lets them bypass the tunnel.
//!
//! Like the network module, this is generic over the OS ([`Host`]) and compiled on every
//! helper platform so the fake-backed tests run everywhere. The real host is Linux-only.
use crate::{
    cancel,
    linux_net::{self, Address, Cidr, DnsMode, Family, Net, Policy, System},
    network::Platform,
};
use bydlo_core::{engine::Engine, generate, profile::Secret};
use bydlo_ipc::{Config, Refusal, TunEngine, limits};
use bydlo_runtime::{
    recovery::{Backend, Resource},
    safety::{GuardedAction, SafetyPolicy},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    io,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

#[path = "linux_vpn.rs"]
pub mod vpn;

/// Table, mark and priorities of device mode. The mark doubles as the table id.
pub const POLICY: Policy = Policy {
    table: 0x6279,
    mark: 0x6279,
    priority: 30990,
};

/// The generator's TUN addresses. sing-box assigns them itself; Xray does not.
fn tun_addresses(family: Family) -> Cidr {
    match family {
        Family::V4 => Cidr {
            addr: IpAddr::from([172, 19, 0, 1]),
            prefix: 30,
        },
        Family::V6 => Cidr {
            addr: IpAddr::from([0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1]),
            prefix: 126,
        },
    }
}

/// The engine process and the link it owns. The journal only holds the engine kind,
/// the random link name and the activity flag; the configuration is never serialized.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_debug_implementations)]
pub struct Device {
    engine: TunEngine,
    link: String,
    up: bool,
    #[serde(skip)]
    config: RefCell<Option<Secret<String>>>,
}
impl PartialEq for Device {
    fn eq(&self, other: &Self) -> bool {
        self.engine == other.engine && self.link == other.link && self.up == other.up
    }
}
impl Eq for Device {}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[allow(missing_debug_implementations)]
pub enum Snapshot {
    Device(Device),
    Net(Net),
}

/// Facts read once while planning. Planning never changes the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Environment {
    pub ipv6: bool,
    pub dns: DnsMode,
}

/// Starts and stops the one engine child of this helper.
pub trait Launcher {
    /// Version of the verified component the helper would start, if it is installed.
    fn version(engine: TunEngine) -> Option<String>;
    fn environment() -> Environment;
    fn check_uplink() -> Result<(), Refusal> {
        Ok(())
    }
    /// Start the engine that creates `link`. Return any negotiated network settings.
    fn spawn(
        &mut self,
        engine: TunEngine,
        link: &str,
        config: Secret<String>,
    ) -> io::Result<Vec<Net>>;
    /// The link of the child this helper started and has not stopped yet.
    fn child(&self) -> Option<String>;
    fn exited(&self) -> io::Result<bool>;
    /// Routes, rules or `/etc/resolv.conf` may have changed since the last call.
    fn disturbed(&self) -> bool;
    /// Stop and reap the own child. No-op without one. Never signals a stored PID.
    fn kill(&mut self) -> io::Result<()>;
}

pub trait Host: System + Launcher {}
impl<T: System + Launcher> Host for T {}

#[allow(missing_debug_implementations)]
pub struct Linux<H> {
    pub host: H,
    negotiated: Vec<Net>,
    /// Checked before every change. The real host also checks the process policy.
    pub policy: SafetyPolicy,
    /// How long to wait for the engine to create or release its link.
    pub start_limit: Duration,
    pub stop_limit: Duration,
}
impl<H: Host> Linux<H> {
    pub fn new(host: H, policy: SafetyPolicy) -> Self {
        Self {
            host,
            negotiated: Vec::new(),
            policy,
            start_limit: limits::LINK_UP,
            stop_limit: limits::LINK_DOWN,
        }
    }
    /// Wait until the started engine has prepared its link. sing-box creates the link first and
    /// brings it up in a later step; until then the kernel refuses routes with ENETDOWN. For the
    /// other engines the helper brings the link up itself, together with the address.
    fn wait_started(&self, engine: TunEngine, link: &str) -> io::Result<()> {
        self.wait(true, self.start_limit, || match engine {
            TunEngine::SingBox => self.host.link_up(link),
            _ => self.host.link_exists(link),
        })
    }
    fn wait_removed(&self, link: &str) -> io::Result<()> {
        self.wait(false, self.stop_limit, || {
            Ok(!self.host.link_exists(link)?)
        })
    }
    fn wait(
        &self,
        starting: bool,
        limit: Duration,
        ready: impl Fn() -> io::Result<bool>,
    ) -> io::Result<()> {
        let deadline = Instant::now() + limit;
        loop {
            if ready()? {
                return Ok(());
            }
            if starting {
                cancel::check()?;
                if self.host.exited()? {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    fn replace_device(&mut self, expected: &Device, desired: &Device) -> io::Result<bool> {
        if expected.link != desired.link
            || expected.engine != desired.engine
            || expected.up == desired.up
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if desired.up {
            if self.host.child().is_some() || self.host.link_exists(&desired.link)? {
                return Ok(false);
            }
            let config = desired.config.take().ok_or(io::ErrorKind::InvalidData)?;
            self.policy
                .ensure_allowed(GuardedAction::StartEngine)
                .map_err(io::Error::other)?;
            self.negotiated = self.host.spawn(desired.engine, &desired.link, config)?;
            self.wait_started(desired.engine, &desired.link)?;
            return Ok(true);
        }
        self.negotiated.clear();
        // Only the own child is stopped. After a helper crash systemd has already ended
        // the whole service cgroup; keep the journal while the link still exists.
        match self.host.child() {
            Some(link) if link != expected.link => return Err(io::ErrorKind::InvalidData.into()),
            Some(_) => self.host.kill()?,
            None => (),
        }
        self.wait_removed(&expected.link)?;
        Ok(true)
    }
}

impl<H: Host> Backend for Linux<H> {
    type Snapshot = Snapshot;
    fn negotiated(&mut self) -> Vec<Snapshot> {
        self.negotiated.drain(..).map(Snapshot::Net).collect()
    }
    fn resource(value: &Snapshot) -> Resource {
        match value {
            Snapshot::Device(_) => Resource::Tun,
            Snapshot::Net(net) => linux_net::resource(net),
        }
    }
    fn capture(&self, target: &Snapshot) -> io::Result<Snapshot> {
        match target {
            Snapshot::Device(device) => {
                if self.host.child().is_some() || self.host.link_exists(&device.link)? {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                Ok(Snapshot::Device(Device {
                    engine: device.engine,
                    link: device.link.clone(),
                    up: false,
                    config: RefCell::default(),
                }))
            }
            Snapshot::Net(net) => Ok(Snapshot::Net(linux_net::capture(&self.host, net)?)),
        }
    }
    fn current(&self, applied: &Snapshot) -> io::Result<Snapshot> {
        Ok(match applied {
            Snapshot::Device(device) => Snapshot::Device(Device {
                engine: device.engine,
                link: device.link.clone(),
                up: self.host.link_exists(&device.link)?,
                config: RefCell::default(),
            }),
            Snapshot::Net(net) => Snapshot::Net(linux_net::observe(&self.host, net)?),
        })
    }
    fn replace(&mut self, expected: &Snapshot, desired: &Snapshot) -> io::Result<bool> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(io::Error::other)?;
        let result = match (expected, desired) {
            (Snapshot::Device(e), Snapshot::Device(d)) => self.replace_device(e, d),
            (Snapshot::Net(e), Snapshot::Net(d)) => linux_net::replace(&mut self.host, e, d),
            _ => Err(io::ErrorKind::InvalidData.into()),
        };
        // The service log (journald) says which step failed. Only the resource kind and
        // the OS error: no addresses, link names or configuration.
        if let Err(error) = &result {
            eprintln!(
                "bydlo-helper: cannot change {:?}: {}",
                Self::resource(desired),
                error.kind()
            );
        }
        result
    }
}

/// Random link name, 13 bytes: within the 15-byte Linux limit.
fn link_name(session: u32) -> String {
    format!("bydlo{session:08x}")
}

/// Targets of one session in apply order: link, its addresses, routes, rules, DNS.
fn targets(
    engine: TunEngine,
    link: String,
    config: Secret<String>,
    environment: Environment,
    dns: Ipv4Addr,
) -> Vec<Snapshot> {
    let families: &[Family] = if environment.ipv6 {
        &[Family::V4, Family::V6]
    } else {
        &[Family::V4]
    };
    let mut nets = Vec::new();
    if engine == TunEngine::Xray {
        nets.extend(families.iter().map(|&family| {
            Net::Address(Address {
                link: link.clone(),
                cidr: tun_addresses(family),
                mtu: None,
                present: true,
            })
        }));
    }
    nets.extend(linux_net::full_tunnel(&link, POLICY, families));
    nets.extend(linux_net::dns(environment.dns, &link, &[IpAddr::V4(dns)]));
    session(engine, link, config, nets)
}

fn session(
    engine: TunEngine,
    link: String,
    config: Secret<String>,
    nets: Vec<Net>,
) -> Vec<Snapshot> {
    let device = Snapshot::Device(Device {
        engine,
        link,
        up: true,
        config: RefCell::new(Some(config)),
    });
    std::iter::once(device)
        .chain(nets.into_iter().map(Snapshot::Net))
        .collect()
}

impl<H: Host> Platform for Linux<H> {
    fn alive(&self) -> bool {
        match self.host.child() {
            Some(link) => {
                matches!(self.host.exited(), Ok(false))
                    && matches!(self.host.link_exists(&link), Ok(true))
            }
            None => false,
        }
    }
    fn disturbed(&self) -> bool {
        self.host.disturbed()
    }
    fn dns_unchanged(&self) -> bool {
        H::environment().dns == DnsMode::Untouched
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Snapshot>, Refusal> {
        H::check_uplink()?;
        if H::version(engine).ok_or(Refusal::Component)? != version {
            return Err(Refusal::VersionMismatch);
        }
        let link = link_name(getrandom::u32().map_err(|_| Refusal::Failed)?);
        let kind = match engine {
            TunEngine::SingBox => Engine::SingBox,
            TunEngine::Xray => Engine::Xray,
            TunEngine::AmneziaWg => {
                let (request, nets) = vpn::amnezia(&config.0, &link, H::environment())?;
                return Ok(session(engine, link, request, nets));
            }
            TunEngine::OpenVpn => {
                let checked = vpn::openvpn(&config.0)?;
                return Ok(session(engine, link, checked, Vec::new()));
            }
        };
        let environment = H::environment();
        let mut checked = generate::linux_tun(kind, &config.0, &link, POLICY.mark)
            .map_err(|_| Refusal::InvalidConfig)?;
        if !environment.ipv6 {
            checked = generate::without_ipv6(&checked).map_err(|_| Refusal::InvalidConfig)?;
        }
        let dns = generate::device_dns(&checked).map_err(|_| Refusal::InvalidConfig)?;
        Ok(targets(engine, link, checked, environment, dns))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dispatch::Services,
        linux_net::{LinkDns, fake::Fake},
        network::Network,
    };
    use bydlo_core::generate::{Mode, Routing};
    use bydlo_ipc::Activity;
    use bydlo_runtime::recovery::Lease;
    use std::{cell::Cell, rc::Rc};

    #[derive(Default)]
    struct World {
        net: Fake,
        child: Option<String>,
        exited: bool,
        /// Simulate an engine that never creates its link.
        silent: bool,
        /// Checks that still find the new link down, as between sing-box's create and start.
        down_checks: Cell<usize>,
        bad_reply: bool,
        /// No events, so nothing is checked.
        quiet: bool,
        spawned: Vec<String>,
    }
    #[derive(Clone, Default)]
    struct FakeHost(Rc<RefCell<World>>);
    thread_local! {
        static ENVIRONMENT: Cell<Environment> = const { Cell::new(Environment {
            ipv6: true,
            dns: DnsMode::Resolved,
        }) };
    }
    impl System for FakeHost {
        fn link_exists(&self, link: &str) -> io::Result<bool> {
            self.0.borrow().net.link_exists(link)
        }
        fn link_up(&self, link: &str) -> io::Result<bool> {
            let world = self.0.borrow();
            match world.down_checks.get() {
                0 => world.net.link_up(link),
                left => {
                    world.down_checks.set(left - 1);
                    Ok(false)
                }
            }
        }
        fn address(&self, link: &str, cidr: &Cidr) -> io::Result<bool> {
            self.0.borrow().net.address(link, cidr)
        }
        fn set_address(&mut self, link: &str, cidr: &Cidr, present: bool) -> io::Result<()> {
            self.0.borrow_mut().net.set_address(link, cidr, present)
        }
        fn set_mtu(&mut self, link: &str, mtu: u16) -> io::Result<()> {
            self.0.borrow_mut().net.set_mtu(link, mtu)
        }
        fn route(&self, route: &linux_net::Route) -> io::Result<bool> {
            self.0.borrow().net.route(route)
        }
        fn foreign_routes(&self, family: Family, table: u32, link: &str) -> io::Result<bool> {
            self.0.borrow().net.foreign_routes(family, table, link)
        }
        fn set_route(&mut self, route: &linux_net::Route) -> io::Result<()> {
            let mut world = self.0.borrow_mut();
            if route.present && world.down_checks.get() > 0 {
                return Err(io::ErrorKind::NetworkDown.into());
            }
            world.net.set_route(route)
        }
        fn rule(&self, rule: &linux_net::Rule) -> io::Result<bool> {
            self.0.borrow().net.rule(rule)
        }
        fn set_rule(&mut self, rule: &linux_net::Rule) -> io::Result<()> {
            self.0.borrow_mut().net.set_rule(rule)
        }
        fn link_dns(&self, link: &str) -> io::Result<LinkDns> {
            self.0.borrow().net.link_dns(link)
        }
        fn set_link_dns(&mut self, link: &str, settings: &LinkDns) -> io::Result<()> {
            self.0.borrow_mut().net.set_link_dns(link, settings)
        }
        fn resolv_conf(&self) -> io::Result<String> {
            self.0.borrow().net.resolv_conf()
        }
        fn set_resolv_conf(&mut self, contents: &str) -> io::Result<()> {
            self.0.borrow_mut().net.set_resolv_conf(contents)
        }
    }
    impl Launcher for FakeHost {
        fn version(_: TunEngine) -> Option<String> {
            Some("test".into())
        }
        fn environment() -> Environment {
            ENVIRONMENT.with(Cell::get)
        }
        fn spawn(
            &mut self,
            engine: TunEngine,
            link: &str,
            config: Secret<String>,
        ) -> io::Result<Vec<Net>> {
            let mut world = self.0.borrow_mut();
            world.spawned.push(config.expose().clone());
            world.child = Some(link.to_owned());
            world.exited = false;
            if !world.silent {
                world.net.links.insert(link.to_owned());
            }
            if engine == TunEngine::AmneziaWg {
                let reply: &[u8] = if world.bad_reply {
                    b"errno=1\n\n"
                } else {
                    b"errno=0\n\n"
                };
                crate::awg::read_set_reply(reply)?;
            }
            if engine == TunEngine::OpenVpn {
                let transcript = if world.bad_reply {
                    crate::failure::watch(
                        Some(
                            "AUTH: Received control message: AUTH_FAILED,fake-secret\n".as_bytes(),
                        ),
                        None::<io::Empty>,
                    )?;
                    ">FATAL:fake-secret\n"
                } else {
                    UP
                };
                return vpn::management(
                    &mut transcript.as_bytes(),
                    link,
                    Self::environment(),
                    kind(true),
                );
            }
            Ok(Vec::new())
        }
        fn child(&self) -> Option<String> {
            self.0.borrow().child.clone()
        }
        fn exited(&self) -> io::Result<bool> {
            Ok(self.0.borrow().exited)
        }
        fn disturbed(&self) -> bool {
            !self.0.borrow().quiet
        }
        fn kill(&mut self) -> io::Result<()> {
            let mut world = self.0.borrow_mut();
            if let Some(link) = world.child.take() {
                world.net.remove_link(&link);
            }
            Ok(())
        }
    }

    const UP: &str = ">INFO:control\r\n>UPDOWN:UP\r\n\
        >UPDOWN:ENV,ifconfig_local=10.8.0.2\r\n\
        >UPDOWN:ENV,route_network_1=10.42.0.0\r\n\
        >UPDOWN:ENV,route_netmask_1=255.255.0.0\r\n\
        >UPDOWN:ENV,foreign_option_1=dhcp-option DNS 10.8.0.1\r\n\
        >UPDOWN:ENV,unrelated=fake-secret\r\n\
        >UPDOWN:ENV,END\r\n>STATE:1,CONNECTED,SUCCESS,10.8.0.2,\r\n";
    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    fn kind(full: bool) -> crate::openvpn::Kind {
        crate::openvpn::Kind {
            full,
            several: false,
        }
    }
    const NATIVE: [TunEngine; 2] = [TunEngine::AmneziaWg, TunEngine::OpenVpn];
    fn profile(engine: TunEngine) -> Config {
        if engine == TunEngine::AmneziaWg {
            Config(format!(
                "[Interface]\nPrivateKey={KEY}\nAddress=10.8.0.2/32\nDNS=10.8.0.1\nMTU=1380\nJc=4\nH4=12345\n\
                [Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint=203.0.113.7:51820\nAllowedIPs=0.0.0.0/0\n"
            ))
        } else {
            Config("client\ndev tun\nremote vpn.example.org 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nalice\nfake-secret\n</auth-user-pass>\n".into())
        }
    }

    #[test]
    fn native_sessions_journal_network_only_and_restore_after_exit() {
        for engine in NATIVE {
            let host = FakeHost::default();
            let dir = tempfile::tempdir().unwrap();
            let mut network = Network::open(dir.path(), backend(&host), policy()).unwrap();
            network.start_tun(engine, "test", &profile(engine)).unwrap();
            assert!(network.alive());
            let journal = std::fs::read_to_string(dir.path().join("rollback.json")).unwrap();
            for private in [
                KEY,
                "fake-secret",
                "alice",
                "private_key",
                "010101010101",
                "vpn.example.org",
                "203.0.113.7",
                "YWJj",
            ] {
                assert!(!journal.contains(private));
            }
            {
                let mut world = host.0.borrow_mut();
                let link = world.child.clone().unwrap();
                assert!(link.starts_with("bydlo"));
                assert_eq!(world.net.addresses.len(), 1);
                let openvpn = engine == TunEngine::OpenVpn;
                assert_eq!(world.net.routes.len(), if openvpn { 3 } else { 2 });
                assert_eq!(world.net.rules.len(), if openvpn { 4 } else { 2 });
                if openvpn {
                    assert!(world.net.routes.iter().any(|route| route.link == link
                        && route.destination.addr == IpAddr::from([0u16; 8])
                        && route.destination.prefix == 0));
                }
                assert_eq!(world.net.rules[1].not_fwmark, Some(POLICY.mark));
                assert_eq!(world.net.dns[0].1.servers, [IpAddr::from([10, 8, 0, 1])]);
                if engine == TunEngine::AmneziaWg {
                    let body = &world.spawned[0];
                    assert!(body.starts_with("set=1\nfwmark=25209\n"));
                    assert!(body.contains("jc=4\n") && body.contains("h4=12345\n"));
                    assert!(body.contains("endpoint=203.0.113.7:51820\n"));
                    assert!(body.ends_with("\n\n"));
                    assert_eq!(world.net.mtu, [(link.clone(), 1380)]);
                }
                world.exited = true;
                world.net.remove_link(&link);
            }
            assert!(!network.alive());
            network.stop_tun().unwrap();
            network.restore_network().unwrap();
            assert!(clean(&host.0.borrow()));
        }
    }

    #[test]
    fn failed_native_handshake_and_every_lost_ack_roll_back() {
        for engine in NATIVE {
            let changes = if engine == TunEngine::OpenVpn { 9 } else { 6 };
            for fail in 0..=changes {
                let host = FakeHost::default();
                {
                    let mut world = host.0.borrow_mut();
                    world.bad_reply = fail == 0;
                    world.net.fail_after = Some(fail);
                    world.net.links.insert("eth0".into());
                    world.net.routes.push(linux_net::Route {
                        table: 254,
                        destination: tun_addresses(Family::V4),
                        link: "eth0".into(),
                        present: true,
                    });
                }
                let dir = tempfile::tempdir().unwrap();
                let mut network = Network::open(dir.path(), backend(&host), policy()).unwrap();
                // #909: only the code of the reason leaves the helper.
                let reason = if engine == TunEngine::OpenVpn && fail == 0 {
                    Refusal::Authentication
                } else {
                    Refusal::Failed
                };
                assert_eq!(
                    network.start_tun(engine, "test", &profile(engine)),
                    Err(reason)
                );
                let answer = bydlo_ipc::encode(&bydlo_ipc::Response::Refused { reason }).unwrap();
                assert!(!String::from_utf8_lossy(&answer).contains("fake-secret"));
                assert_eq!(network.activity(), Activity::Idle);
                network.restore_network().unwrap();
                let world = host.0.borrow();
                assert!(world.child.is_none() && clean(&world));
                assert!(world.net.links.contains("eth0"));
                assert_eq!(world.net.routes.len(), 1);
                assert!(world.net.addresses.is_empty());
                assert!(world.net.writes >= fail);
            }
        }
    }

    /// A session of sing-box on a system with a plain `/etc/resolv.conf`.
    fn file_session(host: &FakeHost, dir: &std::path::Path) -> Network<Linux<FakeHost>> {
        host.0.borrow_mut().net.resolv_conf = "nameserver 192.0.2.1\n".into();
        let original = ENVIRONMENT.with(|e| {
            e.replace(Environment {
                ipv6: true,
                dns: DnsMode::File,
            })
        });
        let mut network = Network::open(dir, backend(host), policy()).unwrap();
        network
            .start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox))
            .unwrap();
        ENVIRONMENT.with(|e| e.set(original));
        network
    }

    /// #939: networkd removes foreign rules, NetworkManager rewrites resolv.conf.
    #[test]
    fn settings_removed_by_another_program_are_put_back() {
        let host = FakeHost::default();
        let dir = tempfile::tempdir().unwrap();
        let mut network = file_session(&host, dir.path());
        let applied = host.0.borrow().net.clone();
        assert!(network.alive());
        assert_eq!(host.0.borrow().net.writes, applied.writes);
        {
            let mut world = host.0.borrow_mut();
            world.net.rules.clear();
            world.net.routes.pop();
            world.net.resolv_conf = "nameserver 192.0.2.2\n".into();
            world.quiet = true;
        }
        // Without an event nothing is read or written.
        assert!(network.alive());
        assert!(host.0.borrow().net.rules.is_empty());
        host.0.borrow_mut().quiet = false;
        assert!(network.alive());
        {
            let world = host.0.borrow();
            assert_eq!(world.net.rules.len(), applied.rules.len());
            assert!(applied.rules.iter().all(|r| world.net.rules.contains(r)));
            assert_eq!(world.net.routes.len(), applied.routes.len());
            assert_eq!(world.net.resolv_conf, applied.resolv_conf);
        }
        network.stop_tun().unwrap();
        let world = host.0.borrow();
        assert!(clean(&world));
        // The latest file of the other program, not the one from before the session.
        assert_eq!(world.net.resolv_conf, "nameserver 192.0.2.2\n");
    }

    #[test]
    fn a_conflict_with_another_program_ends_the_session() {
        use crate::dispatch::Connection;
        use bydlo_ipc::{Request, Response};
        let refused = |reason| Response::Refused { reason };
        // Another program undoes every repair, or takes resolv.conf over.
        for (repeated, writes_allowed) in [(true, 3), (false, 0)] {
            let host = FakeHost::default();
            let dir = tempfile::tempdir().unwrap();
            host.0.borrow_mut().net.resolv_conf = "nameserver 192.0.2.1\n".into();
            let original = ENVIRONMENT.with(|e| {
                e.replace(Environment {
                    ipv6: true,
                    dns: DnsMode::File,
                })
            });
            let mut network = Network::open(dir.path(), backend(&host), policy()).unwrap();
            let mut connection = Connection::default();
            let mut ask = |request| connection.handle(&policy(), &mut network, &request).0;
            ask(Request::Hello {
                protocol: bydlo_ipc::PROTOCOL_VERSION,
            });
            let start = Request::StartTun {
                engine: TunEngine::SingBox,
                version: "test".into(),
                config: config(Engine::SingBox),
            };
            assert_eq!(ask(start), Response::Done);
            ENVIRONMENT.with(|e| e.set(original));
            let mut repairs = 0;
            let answer = loop {
                {
                    let mut world = host.0.borrow_mut();
                    if repeated {
                        world.net.rules.clear();
                    } else {
                        world.net.resolv_error = Some(io::ErrorKind::Unsupported);
                    }
                }
                match ask(Request::Status {}) {
                    Response::Status {
                        activity: Activity::Tun,
                    } => repairs += 1,
                    answer => break answer,
                }
                assert!(repairs < 10, "endless repairs");
            };
            assert_eq!(answer, refused(Refusal::NetworkConflict));
            assert_eq!(repairs, writes_allowed);
            // The reason is told once. The rollback is complete.
            assert_eq!(
                ask(Request::Status {}),
                Response::Status {
                    activity: Activity::Idle
                }
            );
            assert!(clean(&host.0.borrow()));
        }
    }

    #[test]
    fn native_crash_recovery_does_not_overwrite_foreign_dns() {
        for engine in NATIVE {
            let host = FakeHost::default();
            let dir = tempfile::tempdir().unwrap();
            let original = ENVIRONMENT.with(|e| {
                e.replace(Environment {
                    ipv6: false,
                    dns: DnsMode::File,
                })
            });
            let plan = backend(&host)
                .plan(engine, "test", &profile(engine))
                .unwrap();
            let mut lease = Lease::open(dir.path(), backend(&host)).unwrap();
            lease.apply(plan).unwrap();
            drop(lease);
            ENVIRONMENT.with(|e| e.set(original));
            {
                let mut world = host.0.borrow_mut();
                assert!(world.net.resolv_conf.contains("10.8.0.1"));
                world.net.resolv_conf = "nameserver 192.0.2.1\n".into();
                let link = world.child.take().unwrap();
                world.net.remove_link(&link);
            }
            let mut network = Network::open(dir.path(), backend(&host), policy()).unwrap();
            let writes = host.0.borrow().net.writes;
            network.restore_network().unwrap();
            let world = host.0.borrow();
            assert_eq!(world.net.writes, writes);
            assert!(clean(&world));
            assert_eq!(world.net.resolv_conf, "nameserver 192.0.2.1\n");
        }
    }

    #[test]
    fn native_plans_enforce_safety_and_revalidate_ipc() {
        let host = FakeHost::default();
        let mut linux = backend(&host);
        linux.policy = SafetyPolicy::from_sources(
            |key| (key == "BYDLO_SAFE_DEV").then(|| "1".into()),
            Vec::<String>::new(),
        );
        let dir = tempfile::tempdir().unwrap();
        let mut network = Network::open(dir.path(), linux, policy()).unwrap();
        for engine in NATIVE {
            assert!(network.start_tun(engine, "test", &profile(engine)).is_err());
            assert!(host.0.borrow().spawned.is_empty());
            assert_eq!(host.0.borrow().net.writes, 0);
        }
        for option in [
            "up run",
            "plugin bad",
            "management /tmp/socket unix",
            "ca /tmp/file",
            "script-security 2",
            "dev eth0",
        ] {
            let text = format!("{}{option}\n", profile(TunEngine::OpenVpn).0);
            assert!(matches!(vpn::openvpn(&text), Err(Refusal::InvalidConfig)));
        }
    }

    #[test]
    fn management_requires_complete_and_validated_events() {
        for input in [
            UP.replace("CONNECTED,SUCCESS", "CONNECTED,SUCCESSFUL"),
            UP.replace("ENV,END", "ENV,other=x"),
            UP.replace("10.8.0.1", "bad"),
            UP.replace("255.255.0.0", "255.0.255.0"),
            format!(">PASSWORD:fake-secret\n{UP}"),
            "x".repeat(8192),
        ] {
            let err = vpn::management(
                &mut input.as_bytes(),
                "bydlo0",
                FakeHost::environment(),
                kind(true),
            )
            .unwrap_err();
            assert!(!err.to_string().contains("fake-secret"));
        }
        let split = vpn::management(
            &mut UP.as_bytes(),
            "bydlo0",
            FakeHost::environment(),
            kind(false),
        )
        .unwrap();
        assert_eq!(
            split.iter().filter(|n| matches!(n, Net::Route(_))).count(),
            1
        );
    }

    #[test]
    fn negotiated_openvpn_mtu_reaches_the_interface() {
        let mtu = |line: &str, full: bool| {
            let text = UP.replace(">UPDOWN:ENV,END", &format!("{line}>UPDOWN:ENV,END"));
            let nets = vpn::management(
                &mut text.as_bytes(),
                "bydlo0",
                FakeHost::environment(),
                kind(full),
            )
            .unwrap();
            let mut found = nets.iter().filter_map(|net| match net {
                Net::Address(address) => Some(address.mtu),
                _ => None,
            });
            let mtu = found.next().unwrap();
            assert!(found.all(|other| other == mtu));
            mtu
        };
        assert_eq!(mtu("", true), None);
        assert_eq!(mtu(">UPDOWN:ENV,tun_mtu=1400\r\n", true), Some(1400));
        // The whole device also needs the IPv6 route; a split tunnel here is IPv4 only.
        assert_eq!(mtu(">UPDOWN:ENV,tun_mtu=1200\r\n", true), Some(1280));
        assert_eq!(mtu(">UPDOWN:ENV,tun_mtu=1200\r\n", false), Some(1200));
        assert_eq!(mtu(">UPDOWN:ENV,tun_mtu=100\r\n", false), Some(576));
    }

    fn config(engine: Engine) -> Config {
        let p = bydlo_core::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        let config = generate::generate(engine, &p, Mode::Tun, Routing::All).unwrap();
        Config(config.expose().clone())
    }
    fn config_with_dns(engine: Engine, dns: Ipv4Addr) -> Config {
        let p = bydlo_core::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        let rules = generate::Rules {
            dns: Some(dns),
            ..Default::default()
        };
        let config = generate::generate(engine, &p, Mode::Tun, Routing::Custom(&rules)).unwrap();
        Config(config.expose().clone())
    }
    #[test]
    fn chosen_dns_is_applied_and_rolled_back() {
        for (engine, tun) in [
            (Engine::SingBox, TunEngine::SingBox),
            (Engine::Xray, TunEngine::Xray),
        ] {
            let host = FakeHost::default();
            let dir = tempfile::tempdir().unwrap();
            let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
            let request = config_with_dns(engine, [9, 9, 9, 9].into());
            // The same document with an address the application refuses never starts.
            let bad = Config(request.0.replace("9.9.9.9", "127.0.0.1"));
            assert_eq!(
                net.start_tun(tun, "test", &bad),
                Err(Refusal::InvalidConfig)
            );
            assert!(host.0.borrow().spawned.is_empty());
            net.start_tun(tun, "test", &request).unwrap();
            assert_eq!(
                host.0.borrow().net.dns[0].1.servers,
                [IpAddr::from([9, 9, 9, 9])]
            );
            // DNS is the last change of a start.
            let dns_write = host.0.borrow().net.writes;
            net.stop_tun().unwrap();
            assert!(clean(&host.0.borrow()));

            // A failed DNS write also leaves nothing behind.
            let host = FakeHost::default();
            host.0.borrow_mut().net.fail_after = Some(dns_write);
            let dir = tempfile::tempdir().unwrap();
            let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
            assert_eq!(net.start_tun(tun, "test", &request), Err(Refusal::Failed));
            assert!(clean(&host.0.borrow()));
        }
    }
    fn backend(host: &FakeHost) -> Linux<FakeHost> {
        let mut linux = Linux::new(host.clone(), policy());
        linux.start_limit = Duration::from_millis(100);
        linux.stop_limit = Duration::from_millis(100);
        linux
    }
    fn policy() -> SafetyPolicy {
        SafetyPolicy::default()
    }
    fn clean(world: &World) -> bool {
        world.net.links.iter().all(|l| l == "eth0")
            && world.net.routes.iter().all(|r| r.link == "eth0")
            && world.net.rules.is_empty()
            && world.net.dns.is_empty()
    }

    #[test]
    fn plan_refuses_unknown_versions_and_never_serializes_the_config() {
        let request = config(Engine::SingBox);
        let host = FakeHost::default();
        let linux = backend(&host);
        assert!(matches!(
            linux.plan(TunEngine::SingBox, "other", &request),
            Err(Refusal::VersionMismatch)
        ));
        assert!(matches!(
            linux.plan(TunEngine::Xray, "test", &request),
            Err(Refusal::InvalidConfig)
        ));
        let plan = linux.plan(TunEngine::SingBox, "test", &request).unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        assert!(!text.contains("fake-secret"));
        let restored: Vec<Snapshot> = serde_json::from_str(&text).unwrap();
        let Snapshot::Device(device) = &restored[0] else {
            panic!()
        };
        assert!(device.config.borrow().is_none());
        assert!(device.link.starts_with("bydlo") && device.link.len() == 13);
    }

    #[test]
    fn start_reports_a_dns_manager_it_cannot_change() {
        use crate::dispatch::Connection;
        use bydlo_ipc::{PROTOCOL_VERSION, Request, Response};
        let original = ENVIRONMENT.with(Cell::get);
        for (dns, answer) in [
            (DnsMode::Resolved, Response::Done),
            (DnsMode::File, Response::Done),
            (DnsMode::Untouched, Response::DnsUnchanged),
        ] {
            ENVIRONMENT.with(|e| e.set(Environment { ipv6: true, dns }));
            let host = FakeHost::default();
            let dir = tempfile::tempdir().unwrap();
            let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
            let mut client = Connection::default();
            let mut ask = |request| client.handle(&policy(), &mut net, &request).0;
            ask(Request::Hello {
                protocol: PROTOCOL_VERSION,
            });
            let start = Request::StartTun {
                engine: TunEngine::SingBox,
                version: "test".into(),
                config: config(Engine::SingBox),
            };
            assert_eq!(ask(start), answer);
            assert_eq!(ask(Request::StopTun {}), Response::Done);
            assert!(clean(&host.0.borrow()));
        }
        ENVIRONMENT.with(|e| e.set(original));
    }

    #[test]
    fn xray_session_adds_addresses_and_stop_restores_everything() {
        let host = FakeHost::default();
        host.0.borrow_mut().net.links.insert("eth0".into());
        let dir = tempfile::tempdir().unwrap();
        let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
        net.start_tun(TunEngine::Xray, "test", &config(Engine::Xray))
            .unwrap();
        {
            let world = host.0.borrow();
            assert_eq!(world.net.addresses.len(), 2);
            assert_eq!(world.net.rules.len(), 4);
            assert_eq!(world.net.routes.len(), 2);
            assert_eq!(world.net.dns.len(), 1);
            assert!(world.spawned[0].contains("\"mark\":25209"));
        }
        assert!(Services::alive(&mut net));
        let journal = std::fs::read_to_string(dir.path().join("rollback.json")).unwrap();
        assert!(!journal.contains("fake-secret"));
        net.stop_tun().unwrap();
        assert!(clean(&host.0.borrow()));
        assert!(host.0.borrow().child.is_none());
    }

    #[test]
    fn partial_start_rolls_back_every_applied_change() {
        for failing_write in 1..=6 {
            let host = FakeHost::default();
            host.0.borrow_mut().net.fail_after = Some(failing_write);
            let dir = tempfile::tempdir().unwrap();
            let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
            assert_eq!(
                net.start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox)),
                Err(Refusal::Failed),
                "write {failing_write}"
            );
            assert_eq!(net.activity(), Activity::Idle);
            let world = host.0.borrow();
            assert!(clean(&world), "write {failing_write}: {:?}", world.net);
            assert!(world.child.is_none());
        }
    }

    #[test]
    fn engine_without_link_fails_the_start_and_is_stopped() {
        let host = FakeHost::default();
        host.0.borrow_mut().silent = true;
        let dir = tempfile::tempdir().unwrap();
        let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
        assert_eq!(
            net.start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox)),
            Err(Refusal::Failed)
        );
        assert!(host.0.borrow().child.is_none());
        assert_eq!(net.activity(), Activity::Idle);
    }

    #[test]
    fn routes_wait_until_sing_box_brings_its_link_up() {
        let host = FakeHost::default();
        host.0.borrow().down_checks.set(1);
        let dir = tempfile::tempdir().unwrap();
        let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
        net.start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox))
            .unwrap();
        assert!(!host.0.borrow().net.routes.is_empty());
        net.stop_tun().unwrap();
        assert!(clean(&host.0.borrow()));

        // A link that stays down fails the start and leaves nothing behind.
        host.0.borrow().down_checks.set(usize::MAX);
        assert_eq!(
            net.start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox)),
            Err(Refusal::Failed)
        );
        let world = host.0.borrow();
        assert!(world.child.is_none() && clean(&world));
    }

    /// #938: the kernel refuses an IPv6 address, and sing-box would not start.
    #[test]
    fn a_system_without_ipv6_gets_no_ipv6_settings() {
        let original = ENVIRONMENT.with(Cell::get);
        let mut steps = Vec::new();
        for ipv6 in [true, false] {
            ENVIRONMENT.with(|e| e.set(Environment { ipv6, ..original }));
            for (engine, kind) in [
                (TunEngine::SingBox, Engine::SingBox),
                (TunEngine::Xray, Engine::Xray),
            ] {
                let host = FakeHost::default();
                let plan = backend(&host).plan(engine, "test", &config(kind)).unwrap();
                steps.push(plan.len());
                let Snapshot::Device(device) = &plan[0] else {
                    panic!("the engine comes first");
                };
                let config = device.config.take().unwrap();
                let address = config.expose().contains("fdfe:dcba:9876::1");
                assert_eq!(address, ipv6 && engine == TunEngine::SingBox);
            }
        }
        // Routes, rules and the address of Xray.
        assert!(steps[0] > steps[2] && steps[1] > steps[3], "{steps:?}");
        ENVIRONMENT.with(|e| e.set(original));
    }

    #[test]
    fn recovery_after_a_crash_is_idempotent_and_keeps_foreign_dns() {
        ENVIRONMENT.with(|e| {
            e.set(Environment {
                ipv6: false,
                dns: DnsMode::File,
            })
        });
        let host = FakeHost::default();
        host.0.borrow_mut().net.resolv_conf = "nameserver 192.168.1.1\n".into();
        let dir = tempfile::tempdir().unwrap();
        {
            let plan = backend(&host)
                .plan(TunEngine::SingBox, "test", &config(Engine::SingBox))
                .unwrap();
            let mut lease = Lease::open(dir.path(), backend(&host)).unwrap();
            lease.apply(plan).unwrap();
            // The helper dies without rollback; systemd ends the engine with its cgroup.
        }
        {
            let mut world = host.0.borrow_mut();
            assert!(world.net.resolv_conf.contains("nameserver 1.1.1.1"));
            let link = world.child.take().unwrap();
            world.net.remove_link(&link);
        }
        let restarted = FakeHost(Rc::clone(&host.0));
        let mut net = Network::open(dir.path(), backend(&restarted), policy()).unwrap();
        assert_eq!(net.activity(), Activity::Idle);
        assert!(clean(&host.0.borrow()));
        assert_eq!(host.0.borrow().net.resolv_conf, "nameserver 192.168.1.1\n");
        let writes = host.0.borrow().net.writes;
        net.restore_network().unwrap();
        net.restore_network().unwrap();
        assert_eq!(host.0.borrow().net.writes, writes);
        ENVIRONMENT.with(|e| {
            e.set(Environment {
                ipv6: true,
                dns: DnsMode::Resolved,
            })
        });
    }

    #[test]
    fn surviving_link_keeps_the_journal_until_it_is_gone() {
        let host = FakeHost::default();
        let dir = tempfile::tempdir().unwrap();
        let link;
        {
            let plan = backend(&host)
                .plan(TunEngine::SingBox, "test", &config(Engine::SingBox))
                .unwrap();
            let mut lease = Lease::open(dir.path(), backend(&host)).unwrap();
            lease.apply(plan).unwrap();
            link = host.0.borrow_mut().child.take().unwrap();
        }
        // The link outlived the helper: a foreign process may hold it. Do not delete it.
        let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
        assert_eq!(net.activity(), Activity::Recovering);
        assert!(host.0.borrow().net.links.contains(&link));
        assert!(host.0.borrow().net.rules.is_empty());
        assert_eq!(
            net.start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox)),
            Err(Refusal::Busy)
        );
        host.0.borrow_mut().net.remove_link(&link);
        net.restore_network().unwrap();
        assert_eq!(net.activity(), Activity::Idle);
        assert!(clean(&host.0.borrow()));
    }

    #[test]
    fn foreign_policy_state_is_refused_and_left_alone() {
        let host = FakeHost::default();
        let foreign = linux_net::Route {
            table: POLICY.table,
            destination: Cidr {
                addr: IpAddr::from([10, 0, 0, 0]),
                prefix: 8,
            },
            link: "eth0".into(),
            present: true,
        };
        {
            let mut world = host.0.borrow_mut();
            world.net.links.insert("eth0".into());
            world.net.routes.push(foreign.clone());
        }
        let dir = tempfile::tempdir().unwrap();
        let mut net = Network::open(dir.path(), backend(&host), policy()).unwrap();
        assert_eq!(
            net.start_tun(TunEngine::SingBox, "test", &config(Engine::SingBox)),
            Err(Refusal::Failed)
        );
        let world = host.0.borrow();
        assert_eq!(world.net.routes, [foreign]);
        assert_eq!(world.net.links.len(), 1);
        assert!(world.child.is_none());
    }
}
