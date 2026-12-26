//! Windows operating system access for AmneziaWG sessions (ADR-0011).
//!
//! The daemon is the verified upstream `amneziawg-go` from the protected installation tree.
//! It creates a Wintun adapter with the session name and a UAPI pipe that only Administrators
//! and SYSTEM can create. Addresses, routes and DNS go only to that adapter. The only change
//! outside it is a bypass host route that the journal records first (see `awg`).
#![allow(unsafe_code)]
use crate::windows_dns::{self, Protection};
use bydlo_core::{
    generate::{AmneziaWg, Prefix},
    profile::Secret,
};
use bydlo_helper::{
    awg::{Bypass, Os, families, read_set_reply, routed, set_request},
    cancel, failure,
};
use bydlo_ipc::limits;
use bydlo_runtime::{
    components::{Id, Package},
    safety::{GuardedAction, ensure_process_allows},
};
use process_wrap::std::{ChildWrapper, CommandWrap};
use std::{
    cell::Cell,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    process::Stdio,
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR},
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IpDadStatePreferred,
        MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    },
};

const PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\AmneziaWG\";
/// Low interface metric so the tunnel's DNS servers are preferred while it is up.
const METRIC: u32 = 5;
/// Windows attaches IPv4 and IPv6 to a new adapter shortly after creating it.
const FAMILY_WAIT: Duration = Duration::from_secs(1);

/// Any public addresses, only looked up in the routing table.
const PUBLIC_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PUBLIC_IPV6: Ipv6Addr = Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 1);

/// How long the original network may be away, for example after sleep.
const UPLINK_WAIT: Duration = Duration::from_secs(10);

/// The way out of the system before the tunnel. AmneziaWG and Xray stay bound to it, so a
/// session cannot follow the user to another network.
pub(super) struct Uplink {
    route: Bypass,
    /// Whether the session depends on the gateway and not only on the interface.
    gateway: bool,
    lost: Cell<Option<Instant>>,
}
impl Uplink {
    /// Read only. Call before the tunnel gets its routes. `None` without a default route:
    /// a server in the local network needs none.
    pub(super) fn current(ipv4: bool, gateway: bool) -> Option<Self> {
        let probe = if ipv4 {
            PUBLIC_IPV4.into()
        } else {
            PUBLIC_IPV6.into()
        };
        Some(Self {
            route: system_route(probe).ok()??,
            gateway,
            lost: Cell::new(None),
        })
    }
    /// The network is another one for longer than a short interruption.
    pub(super) fn changed(&self) -> bool {
        let route = route_on(Some(self.route.interface), self.route.destination);
        let same = matches!(route, Ok(Some(r)) if !self.gateway || r.gateway == self.route.gateway);
        self.expired(same, Instant::now())
    }
    fn expired(&self, same: bool, now: Instant) -> bool {
        if same {
            self.lost.set(None);
            return false;
        }
        let since = self.lost.get().unwrap_or(now);
        self.lost.set(Some(since));
        now.duration_since(since) >= UPLINK_WAIT
    }
}

#[test]
fn only_a_lasting_change_of_the_network_ends_a_session() {
    let uplink = Uplink {
        route: Bypass {
            destination: PUBLIC_IPV4.into(),
            gateway: [192, 0, 2, 254].into(),
            interface: 7,
        },
        gateway: true,
        lost: Cell::new(None),
    };
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    assert!(!uplink.expired(true, at(0)));
    assert!(!uplink.expired(false, at(1)));
    assert!(!uplink.expired(false, at(10)));
    // The same network is back, so the next interruption is counted anew.
    assert!(!uplink.expired(true, at(11)));
    assert!(!uplink.expired(false, at(12)));
    assert!(uplink.expired(false, at(22)));
}

/// Reads the route table only.
#[test]
fn the_current_network_is_not_a_changed_one() {
    for gateway in [true, false] {
        if let Some(uplink) = Uplink::current(true, gateway) {
            assert!(!uplink.changed());
            assert!(uplink.lost.get().is_none());
        }
    }
    // No interface has this number.
    assert!(!matches!(
        route_on(Some(u64::MAX), PUBLIC_IPV4.into()),
        Ok(Some(_))
    ));
}

struct Running {
    name: String,
    /// Ways to the peers that the tunnel must not carry itself.
    uplinks: Vec<Uplink>,
    child: Box<dyn ChildWrapper>,
    engine: PathBuf,
    dns: Protection,
    _files: tempfile::TempDir,
}
pub(super) struct WindowsAwg {
    dir: PathBuf,
    running: Option<Running>,
}
impl WindowsAwg {
    pub(super) fn new(dir: PathBuf) -> Self {
        Self { dir, running: None }
    }
}

pub(super) fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            out.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                ..Default::default()
            }
        }
        IpAddr::V6(v6) => {
            out.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                ..Default::default()
            }
        }
    }
    out
}
fn ip_of(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: si_family is shared by every union member and selects the valid one.
    unsafe {
        match addr.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}
fn unspecified(ip: IpAddr) -> IpAddr {
    if ip.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    }
}
fn route_row(destination: Prefix, gateway: IpAddr, luid: u64) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: row is a valid, writable MIB_IPFORWARD_ROW2.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr(destination.ip),
        PrefixLength: destination.bits,
    };
    row.NextHop = sockaddr(gateway);
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}
fn bypass_row(route: &Bypass) -> MIB_IPFORWARD_ROW2 {
    route_row(
        Prefix::host(route.destination),
        route.gateway,
        route.interface,
    )
}
/// Read only: the route Windows uses for `destination` right now.
pub(super) fn system_route(destination: IpAddr) -> io::Result<Option<Bypass>> {
    route_on(None, destination)
}
/// The same, optionally as if only this interface existed.
fn route_on(interface: Option<u64>, destination: IpAddr) -> io::Result<Option<Bypass>> {
    let interface = interface.map(|value| NET_LUID_LH { Value: value });
    let target = sockaddr(destination);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: read only; every pointer is valid for the call or null where optional.
    let code = unsafe {
        GetBestRoute2(
            interface
                .as_ref()
                .map_or(std::ptr::null(), std::ptr::from_ref),
            0,
            std::ptr::null(),
            &target,
            0,
            &mut row,
            &mut source,
        )
    };
    if code == ERROR_NOT_FOUND {
        return Ok(None);
    }
    check(code)?;
    let gateway = ip_of(&row.NextHop).unwrap_or_else(|| unspecified(destination));
    Ok(Some(Bypass {
        destination,
        gateway,
        // SAFETY: Value is the plain 64-bit view of the LUID union.
        interface: unsafe { row.InterfaceLuid.Value },
    }))
}
pub(super) fn luid(name: &str) -> io::Result<Option<u64>> {
    let alias: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: alias is NUL terminated, luid is a valid out parameter. No mutation.
    match unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } {
        NO_ERROR => Ok(Some(unsafe { luid.Value })),
        87 | ERROR_NOT_FOUND => Ok(None), // ERROR_INVALID_PARAMETER: unknown alias
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
/// Whether a new adapter can get an IPv6 address. Without IPv6 in Windows only the loopback
/// interface has it. After an error IPv6 counts as available: a failed start is better than
/// traffic past the VPN.
pub(super) fn ipv6_available() -> bool {
    let mut table = std::ptr::null_mut();
    // SAFETY: table is a valid out parameter. No mutation.
    if unsafe { GetIpInterfaceTable(AF_INET6, &mut table) } != NO_ERROR || table.is_null() {
        return true;
    }
    // SAFETY: Windows returned a table with NumEntries rows; it is freed after the last use.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
            count,
        );
        let found = rows.iter().any(|row| !loopback(row.InterfaceLuid.Value));
        FreeMibTable(table.cast_const().cast());
        found
    }
}

/// The upper 16 bits of a LUID are the interface type, 24 is the software loopback.
fn loopback(luid: u64) -> bool {
    luid >> 48 == 24
}

#[test]
fn the_loopback_interface_is_recognized() {
    assert!(loopback(24 << 48));
    assert!(loopback((24 << 48) | (1 << 24)));
    assert!(!loopback((6 << 48) | (24 << 24)));
    // Reads the interface table only.
    let _ = ipv6_available();
}

/// Query the route table only. A CONNECTED event alone does not prove that
/// OpenVPN installed redirect routes on the dedicated DCO adapter.
pub(super) fn check_openvpn_routes(adapter: &str) -> io::Result<()> {
    let interface = luid(adapter)?.ok_or(io::ErrorKind::NotFound)?;
    check_defaults(interface, |ip| {
        Ok(system_route(ip)?.map(|route| route.interface))
    })
}

fn check_defaults(
    interface: u64,
    lookup: impl Fn(IpAddr) -> io::Result<Option<u64>>,
) -> io::Result<()> {
    // One destination per IPv4 /1 and a global unicast IPv6 destination.
    for ip in [
        IpAddr::from([64, 0, 0, 1]),
        IpAddr::from([192, 0, 2, 1]),
        PUBLIC_IPV6.into(),
    ] {
        match lookup(ip)? {
            Some(id) if id == interface => (),
            None if ip.is_ipv6() => (), // No IPv6 connectivity to leak.
            _ => return Err(io::Error::other("OpenVPN redirect routes missing")),
        }
    }
    Ok(())
}

#[test]
fn openvpn_rejects_an_isp_default_for_either_family() {
    assert!(check_defaults(7, |_| Ok(Some(7))).is_ok());
    assert!(check_defaults(7, |ip| Ok(ip.is_ipv4().then_some(7))).is_ok());
    for v4 in [true, false] {
        assert!(check_defaults(7, |ip| Ok(Some(if ip.is_ipv4() == v4 { 9 } else { 7 }))).is_err());
    }
}

fn pipe_server_pid(pipe: &std::fs::File) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0;
    // SAFETY: the open pipe outlives the call and pid is a valid out parameter.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

impl WindowsAwg {
    /// The peers are no longer reachable the way the bypass routes say.
    pub(super) fn network_changed(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|job| job.uplinks.iter().any(Uplink::changed))
    }
    /// DNS queries may leave past the tunnel.
    pub(super) fn dns_unprotected(&self) -> bool {
        self.running.as_ref().is_some_and(|job| job.dns.missing)
    }
    /// Open the UAPI pipe of the daemon this helper started, never a squatter's.
    fn pipe(&self, name: &str) -> io::Result<std::fs::File> {
        let job = self
            .running
            .as_ref()
            .filter(|job| job.name == name)
            .ok_or(io::ErrorKind::NotFound)?;
        let pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("{PIPE}{name}"))?;
        if pipe_server_pid(&pipe)? != job.child.id() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(pipe)
    }
    fn exited(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject,
        };
        let Some(child) = self
            .running
            .as_ref()
            .and_then(|job| job.child.try_inner_child())
        else {
            return true;
        };
        // SAFETY: the live child owns this handle, and a zero timeout never blocks.
        unsafe { WaitForSingleObject(child.as_raw_handle(), 0) != WAIT_TIMEOUT }
    }
    /// Address, route and DNS state lives only as long as the owned Wintun adapter.
    pub(super) fn configure_adapter(
        name: &str,
        addresses: &[Prefix],
        routes: &[Prefix],
        dns: &[IpAddr],
        mtu: Option<u16>,
    ) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let luid = luid(name)?.ok_or(io::ErrorKind::NotFound)?;
        let (ipv4, mut ipv6) = families(addresses, routes);
        // IPv6 may be turned off in Windows. Then nothing can leave through it, but an
        // adapter without IPv6 on a system that has it would leak.
        if ipv6 && !Self::attached(luid, AF_INET6)? {
            if matches!(system_route(PUBLIC_IPV6.into()), Ok(Some(_))) {
                return Err(io::ErrorKind::NotFound.into());
            }
            ipv6 = false;
        }
        if ipv4 && !addresses.iter().any(|a| a.ip.is_ipv4()) {
            // IPv4 cannot be turned off: a missing interface fails below.
            Self::attached(luid, AF_INET)?;
        }
        for address in addresses
            .iter()
            .filter(|a| if a.ip.is_ipv4() { ipv4 } else { ipv6 })
        {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            // SAFETY: row is a valid, writable MIB_UNICASTIPADDRESS_ROW.
            unsafe { InitializeUnicastIpAddressEntry(&mut row) };
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            row.Address = sockaddr(address.ip);
            row.OnLinkPrefixLength = address.bits;
            row.DadState = IpDadStatePreferred;
            match unsafe { CreateUnicastIpAddressEntry(&row) } {
                NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => (),
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        for (family, used) in [(AF_INET, ipv4), (AF_INET6, ipv6)] {
            if used {
                Self::interface(luid, family, mtu)?;
            }
        }
        // As in WireGuard for Windows, a route needs no address of its family on the adapter.
        for route in routes
            .iter()
            .filter(|r| if r.ip.is_ipv4() { ipv4 } else { ipv6 })
        {
            let row = route_row(*route, unspecified(route.ip), luid);
            match unsafe { CreateIpForwardEntry2(&row) } {
                NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => (),
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        Self::dns(luid, dns, false)?;
        Self::dns(luid, dns, true)
    }

    /// Read the original egress before the session installs any routes.
    pub(super) fn uplink(&self, destination: IpAddr) -> io::Result<String> {
        let route = self
            .best_route(destination)?
            .ok_or(io::ErrorKind::NotFound)?;
        let id = NET_LUID_LH {
            Value: route.interface,
        };
        let mut alias = [0u16; 257];
        // SAFETY: the LUID and the IF_MAX_STRING_SIZE + 1 buffer live through the call.
        check(unsafe { ConvertInterfaceLuidToAlias(&id, alias.as_mut_ptr(), alias.len()) })?;
        let end = alias
            .iter()
            .position(|c| *c == 0)
            .ok_or(io::ErrorKind::InvalidData)?;
        String::from_utf16(&alias[..end]).map_err(|_| io::ErrorKind::InvalidData.into())
    }
    /// Wait briefly until the adapter has an interface of this family.
    fn attached(luid: u64, family: u16) -> io::Result<bool> {
        let deadline = Instant::now() + FAMILY_WAIT;
        loop {
            cancel::check()?;
            let mut row = MIB_IPINTERFACE_ROW::default();
            // SAFETY: row is a valid, writable MIB_IPINTERFACE_ROW for each call. No mutation.
            unsafe { InitializeIpInterfaceEntry(&mut row) };
            row.Family = family;
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            match unsafe { GetIpInterfaceEntry(&mut row) } {
                NO_ERROR => return Ok(true),
                ERROR_NOT_FOUND if Instant::now() >= deadline => return Ok(false),
                ERROR_NOT_FOUND => std::thread::sleep(Duration::from_millis(40)),
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
    }
    fn interface(luid: u64, family: u16, mtu: Option<u16>) -> io::Result<()> {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: row is a valid, writable MIB_IPINTERFACE_ROW for each call.
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        check(unsafe { GetIpInterfaceEntry(&mut row) })?;
        row.UseAutomaticMetric = 0;
        row.Metric = METRIC;
        if let Some(mtu) = mtu {
            row.NlMtu = mtu.into();
        }
        row.SitePrefixLength = 0;
        check(unsafe { SetIpInterfaceEntry(&mut row) })
    }
    fn dns(luid: u64, servers: &[IpAddr], ipv6: bool) -> io::Result<()> {
        let list: Vec<String> = servers
            .iter()
            .filter(|ip| ip.is_ipv6() == ipv6)
            .map(ToString::to_string)
            .collect();
        if list.is_empty() {
            return Ok(());
        }
        let mut wide: Vec<u16> = list.join(",").encode_utf16().chain([0]).collect();
        let mut guid = windows_sys::core::GUID::default();
        let luid = NET_LUID_LH { Value: luid };
        // SAFETY: luid and guid are valid for the call.
        check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 }),
            NameServer: wide.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: settings and the NUL terminated server list outlive the call.
        check(unsafe { SetInterfaceDnsSettings(guid, &settings) })
    }
}

impl Os for WindowsAwg {
    fn best_route(&self, destination: IpAddr) -> io::Result<Option<Bypass>> {
        system_route(destination)
    }
    fn route_present(&self, route: &Bypass) -> io::Result<bool> {
        let mut row = bypass_row(route);
        // SAFETY: row holds the lookup keys and is writable. No mutation.
        match unsafe { GetIpForwardEntry2(&mut row) } {
            NO_ERROR => Ok(true),
            ERROR_NOT_FOUND => Ok(false),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    fn add_route(&mut self, route: &Bypass) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        // SAFETY: row is fully initialized.
        check(unsafe { CreateIpForwardEntry2(&bypass_row(route)) })
    }
    fn delete_route(&mut self, route: &Bypass) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        // SAFETY: row is fully initialized and names exactly the journaled route.
        check(unsafe { DeleteIpForwardEntry2(&bypass_row(route)) })
    }
    fn adapter_present(&self, name: &str) -> io::Result<bool> {
        Ok(luid(name)?.is_some())
    }
    fn start(&mut self, name: &str) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        ensure_process_allows(GuardedAction::StartEngine)?;
        if self.running.is_some() || luid(name)?.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let package = Package::current(Id::AmneziaWg).map_err(io::Error::other)?;
        // A fresh directory prevents reuse of an unverified extracted binary.
        let files = bydlo_helper::files::session_dir(&self.dir.join("helper-state"))?;
        let binary = package
            .install_offline(files.path(), &self.dir)
            .map_err(io::Error::other)?;
        // Wintun is loaded from the daemon's own directory.
        let cwd = binary.path().parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut cmd = CommandWrap::with_new(binary.path(), |c| {
            c.arg(name)
                .current_dir(cwd)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        });
        crate::windows_process::hide(&mut cmd);
        let mut child = cmd.spawn()?;
        let output = (child.stdout().take(), child.stderr().take());
        self.running = Some(Running {
            name: name.to_owned(),
            uplinks: Vec::new(),
            child,
            engine: binary.path().to_owned(),
            dns: Protection::default(),
            _files: files,
        });
        failure::watch(output.0, output.1)?;
        let deadline = Instant::now() + limits::LINK_UP;
        loop {
            cancel::check()?;
            if self.exited() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if luid(name)?.is_some() && self.pipe(name).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    fn set(&mut self, name: &str, uapi: &Secret<String>) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let mut pipe = self.pipe(name)?;
        let request = set_request(uapi);
        let (done, result) = mpsc::channel();
        // Bound the exchange even if the daemon never answers; rollback then stops it.
        std::thread::Builder::new().spawn(move || {
            let exchange = pipe
                .write_all(request.expose().as_bytes())
                .and_then(|()| read_set_reply(pipe));
            let _ = done.send(exchange);
        })?;
        cancel::receive(&result, Duration::from_secs(3))?
    }
    fn configure(&mut self, name: &str, device: &AmneziaWg) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let job = self
            .running
            .as_mut()
            .filter(|job| job.name == name)
            .ok_or(io::ErrorKind::NotFound)?;
        for ipv4 in [true, false] {
            let bound = |ip: IpAddr| ip.is_ipv4() == ipv4 && routed(&device.routes, ip);
            if device.endpoints.iter().any(|peer| bound(peer.ip())) {
                job.uplinks.extend(Uplink::current(ipv4, true));
            }
        }
        Self::configure_adapter(
            name,
            &device.addresses,
            &device.routes,
            &device.dns,
            device.mtu,
        )?;
        job.dns = windows_dns::protect(name, &job.engine, &device.routes, &device.dns);
        Ok(())
    }
    fn stop(&mut self, name: &str) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        // Only a live handle proves ownership. After a service crash the kernel closes the
        // job and Wintun removes the adapter; wait for that, never kill a stored PID.
        if let Some(job) = self.running.as_mut() {
            if job.name != name {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if job.child.try_wait()?.is_none() {
                job.child.start_kill()?;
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
        let deadline = Instant::now() + limits::LINK_DOWN;
        while luid(name)?.is_some() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }
    fn running(&self) -> bool {
        !self.exited()
            && self
                .running
                .as_ref()
                .is_some_and(|job| matches!(luid(&job.name), Ok(Some(_))))
    }
    fn version(&self) -> Option<String> {
        Package::current(Id::AmneziaWg)
            .ok()
            .map(|p| p.version().to_owned())
    }
    fn session(&self) -> io::Result<u64> {
        getrandom::u64().map_err(io::Error::other)
    }
}
