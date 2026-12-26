//! A utun and its interface routes live exactly as long as the engine fd.
//! DNS lives on a temporary SystemConfiguration session. Journal their common
//! owner before spawn. Never delete routes by destination or signal a saved PID.
use bydlo_core::profile::Secret;
use bydlo_helper::network::Platform;
use bydlo_ipc::{Config, Refusal, TunEngine};
use bydlo_runtime::recovery::{
    Backend, Resource,
    mac_proxy::{Snapshot, Store},
};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, io, num::NonZeroU16, time::Duration};

pub(super) trait Driver {
    fn prepare(&self, engine: TunEngine, version: &str, config: &Config)
    -> Result<Device, Refusal>;
    fn start(&mut self, device: &Device, config: Secret<String>) -> io::Result<()>;
    fn stop(&mut self, id: u64) -> io::Result<()>;
    fn healthy(&self) -> bool;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Device {
    id: u64,
    engine: TunEngine,
    link: String,
    uplink: String,
    up: bool,
    #[serde(skip)]
    input: RefCell<Option<Secret<String>>>,
}
impl Device {
    fn down(&self) -> Self {
        Self {
            id: self.id,
            engine: self.engine,
            link: self.link.clone(),
            uplink: self.uplink.clone(),
            up: false,
            input: RefCell::default(),
        }
    }
}
impl PartialEq for Device {
    fn eq(&self, b: &Self) -> bool {
        (self.id, self.engine, &self.link, &self.uplink, self.up)
            == (b.id, b.engine, &b.link, &b.uplink, b.up)
    }
}
impl Eq for Device {}

// Preserve the untagged proxy snapshots written by older helpers.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub(super) enum Change {
    Device(Device),
    Proxy(Snapshot),
}
pub(super) struct Mac<S, D>(pub(super) S, pub(super) D);
impl<S: Store, D: Driver> Platform for Mac<S, D> {
    fn alive(&self) -> bool {
        self.1.healthy()
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Change>, Refusal> {
        Ok(vec![Change::Device(
            self.1.prepare(engine, version, config)?,
        )])
    }
    fn proxy(&self, port: NonZeroU16) -> Result<Vec<Change>, Refusal> {
        Snapshot::targets(&self.0, port)
            .map(|v| v.into_iter().map(Change::Proxy).collect())
            .map_err(|e| {
                if e.kind() == io::ErrorKind::Unsupported {
                    Refusal::Unsupported
                } else {
                    Refusal::Failed
                }
            })
    }
}
impl<S: Store, D: Driver> Backend for Mac<S, D> {
    type Snapshot = Change;
    fn resource(c: &Change) -> Resource {
        match c {
            Change::Proxy(_) => Resource::Proxy,
            Change::Device(_) => Resource::Tun,
        }
    }
    fn capture(&self, c: &Change) -> io::Result<Change> {
        match c {
            Change::Proxy(p) => p.capture(&self.0).map(Change::Proxy),
            Change::Device(d) => Ok(Change::Device(d.down())),
        }
    }
    fn replace(&mut self, a: &Change, b: &Change) -> io::Result<bool> {
        match (a, b) {
            (Change::Proxy(x), Change::Proxy(y)) => x.replace(&mut self.0, y),
            (Change::Device(x), Change::Device(y)) if x.up != y.up && x.down() == y.down() => {
                if y.up {
                    self.1
                        .start(y, y.input.take().ok_or(io::ErrorKind::InvalidInput)?)?;
                } else {
                    self.1.stop(y.id)?;
                }
                Ok(true)
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// One health check. The app asks every two seconds, so only `intact` may start programs.
trait Probe {
    fn running(&mut self) -> bool;
    /// The primary network service is still the one of the start.
    fn same_service(&self) -> bool;
    /// The kernel reported a changed route, address or interface since the last call.
    fn disturbed(&self) -> bool;
    /// The full check of the default route and the tunnel interface.
    fn intact(&self) -> bool;
}
/// `gap` is the time since the last check. A long one means that the computer slept.
fn healthy(gap: Option<Duration>, probe: &mut impl Probe) -> bool {
    gap.is_some_and(|gap| gap < Duration::from_secs(15))
        && probe.running()
        && probe.same_service()
        && (!probe.disturbed() || probe.intact())
}

/// A message of the routing socket that can concern the session. Host routes come and go with
/// each neighbour in the local network.
fn changes_network(message: &[u8]) -> bool {
    const HOST: u32 = 0x4;
    // struct rt_msghdr: u16 length, u8 version, u8 type, u16 interface, padding, i32 flags.
    let Some((&kind, flags)) = message.get(3).zip(message.get(8..12)) else {
        return true;
    };
    match kind {
        // RTM_ADD, RTM_DELETE and RTM_CHANGE.
        1..=3 => flags
            .try_into()
            .is_ok_and(|flags| u32::from_ne_bytes(flags) & HOST == 0),
        // RTM_NEWADDR, RTM_DELADDR and RTM_IFINFO.
        0xc..=0xe => true,
        // Also the answers to the full check itself (RTM_GET).
        _ => false,
    }
}

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "macos")]
pub(super) use darwin::Darwin;

use std::net::IpAddr;
#[derive(Debug)]
struct Net {
    routes: Vec<(IpAddr, u8)>,
    dns: Vec<IpAddr>,
    exclude: Vec<IpAddr>,
}

fn openvpn_net(plan: &bydlo_helper::openvpn::Plan, link: &str) -> io::Result<Net> {
    let bad = io::ErrorKind::InvalidData;
    let valid = |ip: IpAddr| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback();
    let peer = plan.peer.filter(|ip| valid(*ip)).ok_or(bad)?;
    if plan.device.as_deref() != Some(link)
        || plan.addresses.is_empty()
        || plan.addresses.iter().any(|a| !valid(a.ip))
        || plan.dns.iter().any(|ip| !valid(*ip))
        || !matches!(plan.mtu, Some(576..=65535))
    {
        return Err(bad.into());
    }
    Ok(Net {
        routes: plan.routes.iter().map(|p| (p.ip, p.bits)).collect(),
        dns: plan.dns.clone(),
        exclude: vec![peer],
    })
}

// Never replace an existing default. Split prefixes around pinned peer addresses,
// so a peer stays reachable through the original gateway without host routes.
impl Net {
    fn prefixes(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        let mut pending = self.routes.clone();
        let mut result = Vec::new();
        while let Some((addr, n)) = pending.pop() {
            let width = if addr.is_ipv4() { 32 } else { 128 };
            if n > width || pending.len() + result.len() > 1024 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let bits = |ip| match ip {
                IpAddr::V4(v) => u128::from(u32::from(v)),
                IpAddr::V6(v) => u128::from(v),
            };
            let mask = u128::MAX.checked_shl(u32::from(width - n)).unwrap_or(0);
            let base = bits(addr) & mask;
            let ip = |v: u128| {
                if width == 32 {
                    IpAddr::V4((v as u32).into())
                } else {
                    IpAddr::V6(v.into())
                }
            };
            if n == 0
                || self
                    .exclude
                    .iter()
                    .any(|a| a.is_ipv4() == addr.is_ipv4() && bits(*a) & mask == base)
            {
                if n < width {
                    pending.push((ip(base), n + 1));
                    pending.push((ip(base | (1u128 << (width - n - 1))), n + 1));
                }
            } else {
                result.push((ip(base), n));
            }
        }
        result.sort_unstable();
        result.dedup();
        Ok(result)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use bydlo_helper::{dispatch::Services, network::Network};
    use bydlo_runtime::{
        recovery::{
            Lease,
            mac_proxy::{Protocol, Settings},
        },
        safety::SafetyPolicy,
    };
    use std::{cell::Cell, rc::Rc};
    #[derive(Default, Clone)]
    pub(crate) struct FakeDriver {
        stage: Rc<Cell<usize>>,
        fail: usize,
        dead: Rc<Cell<bool>>,
    }
    const PROFILE: &str = "client\ndev tun\nremote vpn.example.org 1194\n\
        <ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n\
        <cert>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</cert>\n\
        <key>\n-----BEGIN PRIVATE KEY-----\nZmFrZS1wcml2YXRlLWtleQ==\n-----END PRIVATE KEY-----\n</key>\n\
        <auth-user-pass>\nalice\ntest-private\n</auth-user-pass>\n";
    const UP: &str = ">UPDOWN:UP\n>UPDOWN:ENV,dev=utun7\n>UPDOWN:ENV,tun_mtu=1400\n\
        >UPDOWN:ENV,ifconfig_local=10.8.0.2\n>UPDOWN:ENV,ifconfig_ipv6_local=fd00::2\n\
        >UPDOWN:ENV,route_network_1=10.42.0.0\n>UPDOWN:ENV,route_netmask_1=255.255.0.0\n\
        >UPDOWN:ENV,foreign_option_1=dhcp-option DNS 10.8.0.1\n>UPDOWN:ENV,END\n\
        >STATE:1,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194\n";

    fn transcript(text: &str, full: bool) -> io::Result<Net> {
        let kind = bydlo_helper::openvpn::Kind {
            full,
            several: false,
        };
        let plan = bydlo_helper::openvpn::management(&mut text.as_bytes(), kind)?;
        openvpn_net(&plan, "utun7")
    }

    #[test]
    fn openvpn_requires_owned_link_and_peer_and_respects_split_routes() {
        let ipv4 = UP.replace(">UPDOWN:ENV,ifconfig_ipv6_local=fd00::2\n", "");
        let v4_only = transcript(&ipv4, true).unwrap();
        let routes = v4_only.prefixes().unwrap();
        assert!(routes.contains(&(IpAddr::from([0u16; 8]), 1)));
        assert!(routes.contains(&(IpAddr::from([0x8000u16, 0, 0, 0, 0, 0, 0, 0]), 1)));
        let net = transcript(UP, true).unwrap();
        assert_eq!(net.dns, [IpAddr::from([10, 8, 0, 1])]);
        assert_eq!(net.exclude, [IpAddr::from([192, 0, 2, 1])]);
        assert!(net.routes.contains(&(IpAddr::from([0u16; 8]), 0)));
        assert_eq!(
            transcript(UP, false).unwrap().prefixes().unwrap(),
            [(IpAddr::from([10, 42, 0, 0]), 16)]
        );
        for bad in [
            UP.replace("utun7", "en0"),
            UP.replace("192.0.2.1", ""),
            UP.replace("1400", "0"),
            UP.replace("ENV,END", "ENV,other=x"),
            format!(">PASSWORD:test-private\n{UP}"),
        ] {
            let err = transcript(&bad, true).unwrap_err();
            assert!(!err.to_string().contains("test-private"));
        }
        assert!(bydlo_helper::openvpn::validate(&format!("{PROFILE}up /tmp/script\n")).is_err());
    }

    impl Driver for FakeDriver {
        fn prepare(&self, engine: TunEngine, _: &str, c: &Config) -> Result<Device, Refusal> {
            Ok(Device {
                id: 12,
                engine,
                link: "utun7".into(),
                uplink: "en0".into(),
                up: true,
                input: RefCell::new(Some(if engine == TunEngine::OpenVpn {
                    bydlo_helper::openvpn::validate(&c.0)?
                } else {
                    Secret::new(c.0.clone())
                })),
            })
        }
        fn start(&mut self, device: &Device, input: Secret<String>) -> io::Result<()> {
            assert!(input.expose().contains("test-private"));
            // Spawn, configure the interface, install routes, publish DNS.
            for i in 1..=4 {
                if device.engine == TunEngine::OpenVpn && i == 2 {
                    transcript(UP, true)?.prefixes()?;
                }
                self.stage.set(i);
                if self.fail == i {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
            Ok(())
        }
        fn stop(&mut self, id: u64) -> io::Result<()> {
            assert_eq!(id, 12);
            self.stage.set(0);
            Ok(())
        }
        fn healthy(&self) -> bool {
            self.stage.get() == 4 && !self.dead.get()
        }
    }
    struct NoProxy;
    impl Store for NoProxy {
        fn primary(&self) -> io::Result<String> {
            panic!()
        }
        fn read(&self, _: &str, _: Protocol) -> io::Result<Settings> {
            panic!()
        }
        fn replace(
            &mut self,
            _: &str,
            _: Protocol,
            _: &Settings,
            _: &Settings,
        ) -> io::Result<bool> {
            panic!()
        }
    }
    #[derive(Default)]
    struct FakeProbe {
        dead: bool,
        moved: bool,
        disturbed: Cell<bool>,
        broken: bool,
        programs: Cell<u32>,
    }
    impl Probe for FakeProbe {
        fn running(&mut self) -> bool {
            !self.dead
        }
        fn same_service(&self) -> bool {
            !self.moved
        }
        fn disturbed(&self) -> bool {
            self.disturbed.take()
        }
        fn intact(&self) -> bool {
            self.programs.set(self.programs.get() + 1);
            !self.broken
        }
    }

    #[test]
    fn an_unchanged_network_is_checked_without_programs() {
        let soon = Some(Duration::from_secs(2));
        let mut probe = FakeProbe::default();
        for _ in 0..100 {
            assert!(healthy(soon, &mut probe));
        }
        assert_eq!(probe.programs.get(), 0);
        // A change that does not concern the session costs one full check.
        probe.disturbed.set(true);
        assert!(healthy(soon, &mut probe) && healthy(soon, &mut probe));
        assert_eq!(probe.programs.get(), 1);
        // Another default route or no tunnel interface.
        probe.disturbed.set(true);
        probe.broken = true;
        assert!(!healthy(soon, &mut probe));
        // Another network service, sleep, a changed clock and a dead engine.
        let moved = &mut FakeProbe {
            moved: true,
            ..FakeProbe::default()
        };
        assert!(!healthy(soon, moved));
        let mut calm = FakeProbe::default();
        assert!(!healthy(Some(Duration::from_secs(15)), &mut calm));
        assert!(!healthy(None, &mut calm));
        calm.dead = true;
        assert!(!healthy(soon, &mut calm));
    }

    #[test]
    fn only_network_changes_ask_for_a_full_check() {
        let message = |kind: u8, flags: u32| {
            let mut bytes = vec![0; 92];
            bytes[3] = kind;
            bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
            bytes
        };
        // RTF_UP | RTF_GATEWAY, then a neighbour (RTF_UP | RTF_HOST).
        for kind in 1..=3 {
            assert!(changes_network(&message(kind, 0x3)));
            assert!(!changes_network(&message(kind, 0x5)));
        }
        for kind in [0xc, 0xd, 0xe] {
            assert!(changes_network(&message(kind, 0x5)));
        }
        // RTM_GET and RTM_MISS.
        assert!(!changes_network(&message(4, 0x3)));
        assert!(!changes_network(&message(7, 0x3)));
        assert!(changes_network(&[]));
    }

    fn policy() -> SafetyPolicy {
        SafetyPolicy::from_sources(|_| None, std::iter::empty::<std::ffi::OsString>())
    }
    #[test]
    fn rollback_including_partial_start_and_dead_child() {
        for engine in [
            TunEngine::SingBox,
            TunEngine::Xray,
            TunEngine::AmneziaWg,
            TunEngine::OpenVpn,
        ] {
            for fail in 0..=4 {
                let dir = tempfile::tempdir().unwrap();
                let driver = FakeDriver {
                    fail,
                    ..Default::default()
                };
                let mut n =
                    Network::open(dir.path(), Mac(NoProxy, driver.clone()), policy()).unwrap();
                let text = if engine == TunEngine::OpenVpn {
                    PROFILE
                } else {
                    "test-private"
                };
                let result = n.start_tun(engine, "test", &Config(text.into()));
                if fail == 0 {
                    result.unwrap();
                    assert!(n.alive());
                    assert_eq!(n.start_proxy(NonZeroU16::MIN), Err(Refusal::Busy));
                    driver.dead.set(true);
                    assert!(!n.alive());
                    n.stop_tun().unwrap();
                } else {
                    assert!(result.is_err());
                }
                assert_eq!(driver.stage.get(), 0);
                n.restore_network().unwrap();
                assert_eq!(driver.stage.get(), 0);
            }
        }
    }
    #[test]
    fn the_next_start_removes_files_of_an_interrupted_session() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Network::open(dir.path(), Mac(NoProxy, FakeDriver::default()), policy());
        let running = open().unwrap();
        let files = bydlo_helper::files::session_dir(dir.path()).unwrap().keep();
        // A second service gets no lease and touches nothing.
        assert_eq!(open().err(), Some(Refusal::Busy));
        assert!(files.exists());
        drop(running);
        open().unwrap();
        assert!(!files.exists());
    }
    #[test]
    fn restart_replays_only_resource_identity() {
        let dir = tempfile::tempdir().unwrap();
        let d = FakeDriver::default();
        let host = Mac(NoProxy, d.clone());
        let plan = host
            .plan(TunEngine::OpenVpn, "test", &Config(PROFILE.into()))
            .unwrap();
        let mut lease = Lease::open(dir.path(), host).unwrap();
        lease.apply(plan).unwrap();
        drop(lease);
        let journal = std::fs::read_to_string(dir.path().join("rollback.json")).unwrap();
        for secret in [
            "test-private",
            "alice",
            "ZmFrZS1wcml2YXRlLWtleQ==",
            "vpn.example.org",
        ] {
            assert!(!journal.contains(secret));
        }
        let _network = Network::open(dir.path(), Mac(NoProxy, d.clone()), policy()).unwrap();
        assert_eq!(d.stage.get(), 0);
    }
    #[test]
    fn no_replacement_of_default_or_route_to_peer() {
        let mut net = Net {
            dns: vec![],
            routes: vec![(IpAddr::from([0; 4]), 0), (IpAddr::from([0u16; 8]), 0)],
            exclude: vec![],
        };
        assert!(net.dns.is_empty());
        assert_eq!(net.prefixes().unwrap().len(), 4);
        net.exclude.push(IpAddr::from([192, 0, 2, 1]));
        let p = net.prefixes().unwrap();
        assert_eq!(p.len(), 34);
        assert!(p.contains(&(IpAddr::from([192, 0, 2, 0]), 32)));
        assert!(!p.contains(&(net.exclude[0], 32)));
    }
}
