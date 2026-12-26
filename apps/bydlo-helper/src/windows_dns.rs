//! Keep DNS queries inside the tunnel (#1010).
//!
//! Windows may send one query to the servers of every adapter, and the route to a router in the
//! local network is more exact than the routes of the tunnel. While a session with the whole
//! traffic is active, port 53 is closed outside its adapter.
//!
//! The rules belong to a dynamic session of the Windows Filtering Platform: Windows removes them
//! together with this process, also after a crash, so the journal has nothing to restore.
#![allow(unsafe_code)]
use crate::windows_awg::{check, luid, system_route};
use bydlo_core::generate::Prefix;
use bydlo_helper::awg::routed;
use bydlo_runtime::safety::{GuardedAction, ensure_process_allows};
use std::{
    io,
    net::IpAddr,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_DEFAULT,
    },
    core::GUID,
};

const DNS_PORT: u16 = 53;
/// How long to wait for another program that is changing the filters.
const WAIT_MS: u32 = 2000;

/// The state of one session. The rules end with it.
#[derive(Default)]
pub(super) struct Protection {
    _guard: Option<Guard>,
    /// The rules are needed, but Windows did not accept them.
    pub(super) missing: bool,
}

/// Call after the adapter got its routes. Without the filter the connection still works, so a
/// failure is only reported.
pub(super) fn protect(
    adapter: &str,
    engine: &Path,
    routes: &[Prefix],
    dns: &[IpAddr],
) -> Protection {
    if dns.is_empty() || !whole(routes) {
        return Protection::default();
    }
    let guard = luid(adapter)
        .and_then(|tunnel| tunnel.ok_or(io::ErrorKind::NotFound.into()))
        .and_then(|tunnel| Guard::new(tunnel, engine, &outside(tunnel, dns)));
    match guard {
        Ok(guard) => Protection {
            _guard: Some(guard),
            missing: false,
        },
        Err(error) => {
            eprintln!("bydlo-helper: cannot close DNS outside the tunnel: {error}");
            Protection {
                _guard: None,
                missing: true,
            }
        }
    }
}

/// A partial tunnel leaves the DNS of the system alone. One address per IPv4 half.
fn whole(routes: &[Prefix]) -> bool {
    [IpAddr::from([64, 0, 0, 1]), IpAddr::from([192, 0, 2, 1])]
        .into_iter()
        .all(|ip| routed(routes, ip))
}

/// Servers of the session that Windows reaches past the tunnel, such as a router that the user
/// chose. Closing them would leave the session without DNS.
fn outside(tunnel: u64, dns: &[IpAddr]) -> Vec<IpAddr> {
    dns.iter()
        .copied()
        .filter(|ip| matches!(system_route(*ip), Ok(Some(route)) if route.interface != tunnel))
        .collect()
}

/// What may still use port 53.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Allowed {
    /// A resolver on this computer.
    Loopback,
    Interface(u64),
    /// The engine looks up its server itself, and a WireGuard server may use this port.
    Engine,
    Server(IpAddr),
}

fn allowed(tunnel: u64, servers: &[IpAddr], ipv4: bool) -> Vec<Allowed> {
    [
        Allowed::Loopback,
        Allowed::Interface(tunnel),
        Allowed::Engine,
    ]
    .into_iter()
    .chain(
        servers
            .iter()
            .filter(|ip| ip.is_ipv4() == ipv4)
            .map(|ip| Allowed::Server(*ip)),
    )
    .collect()
}

/// The name of a program as the filter knows it.
struct Application(*mut FWP_BYTE_BLOB);
impl Application {
    fn of(path: &Path) -> io::Result<Self> {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut blob = null_mut();
        // SAFETY: a NUL-terminated path and a valid out pointer. The result is freed once.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) })?;
        Ok(Self(blob))
    }
}
impl Drop for Application {
    fn drop(&mut self) {
        // SAFETY: allocated by FwpmGetAppIdFromFileName0 and not used afterwards.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

struct Guard(HANDLE);
// SAFETY: the handle names an RPC session of this process and is not bound to a thread.
unsafe impl Send for Guard {}
impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: opened by `Guard::new` and closed once. It also drops an open transaction.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Guard {
    fn new(tunnel: u64, engine: &Path, servers: &[IpAddr]) -> io::Result<Self> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let mut name: Vec<u16> = "BYDLO: DNS only through the VPN"
            .encode_utf16()
            .chain([0])
            .collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        };
        let session = FWPM_SESSION0 {
            displayData: display,
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: WAIT_MS,
            ..Default::default()
        };
        let mut handle = null_mut();
        // SAFETY: optional pointers are null; `session`, `name` and `handle` outlive the call.
        check(unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &session,
                &mut handle,
            )
        })?;
        let guard = Self(handle);
        let application = Application::of(engine)?;
        let random = || getrandom::u64().map(u128::from).map_err(io::Error::other);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128((random()? << 64) | random()?),
            displayData: display,
            weight: u16::MAX,
            ..Default::default()
        };
        // All rules appear together. An early return closes the session and drops them.
        // SAFETY: an open session.
        check(unsafe { FwpmTransactionBegin0(guard.0, 0) })?;
        // SAFETY: an open session and a sublayer whose name outlives the call.
        check(unsafe { FwpmSubLayerAdd0(guard.0, &sublayer, null_mut()) })?;
        for (layer, ipv4) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, true),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false),
        ] {
            let rules = allowed(tunnel, servers, ipv4);
            for rule in rules.into_iter().map(Some).chain([None]) {
                guard.add(layer, sublayer.subLayerKey, display, rule, &application)?;
            }
        }
        // SAFETY: an open session with a transaction.
        check(unsafe { FwpmTransactionCommit0(guard.0) })?;
        Ok(guard)
    }

    /// One exception for port 53, or without `rule` the block below all exceptions.
    fn add(
        &self,
        layer: GUID,
        sublayer: GUID,
        display: FWPM_DISPLAY_DATA0,
        rule: Option<Allowed>,
        application: &Application,
    ) -> io::Result<()> {
        // The conditions point to these values until the call returns.
        let mut interface = 0u64;
        let mut address = FWP_BYTE_ARRAY16 {
            byteArray16: [0; 16],
        };
        let mut conditions = vec![condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: DNS_PORT },
        )];
        conditions.extend(rule.map(|rule| match rule {
            Allowed::Loopback => FWPM_FILTER_CONDITION0 {
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                ..condition(
                    FWPM_CONDITION_FLAGS,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                )
            },
            Allowed::Interface(luid) => {
                interface = luid;
                condition(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 {
                        uint64: &raw mut interface,
                    },
                )
            }
            Allowed::Engine => condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteBlob: application.0,
                },
            ),
            // The filter takes IPv4 in host byte order.
            Allowed::Server(IpAddr::V4(ip)) => condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: ip.into() },
            ),
            Allowed::Server(IpAddr::V6(ip)) => {
                address.byteArray16 = ip.octets();
                condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_BYTE_ARRAY16_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteArray16: &raw mut address,
                    },
                )
            }
        }));
        let (action, weight) = match rule {
            Some(_) => (FWP_ACTION_PERMIT, 15),
            None => (FWP_ACTION_BLOCK, 0),
        };
        let filter = FWPM_FILTER0 {
            displayData: display,
            layerKey: layer,
            subLayerKey: sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: an open session. The filter, its name, the conditions and the values they
        // point to outlive the call, which copies them.
        check(unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()) })
    }
}

fn condition(
    field: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bydlo_runtime::safety::SafetyPolicy;
    use std::{
        net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
        path::PathBuf,
        time::Duration,
    };

    fn prefix(ip: [u8; 4], bits: u8) -> Prefix {
        Prefix {
            ip: ip.into(),
            bits,
        }
    }

    #[test]
    fn only_a_tunnel_for_the_whole_traffic_closes_dns() {
        let halves = [prefix([0; 4], 1), prefix([128, 0, 0, 0], 1)];
        assert!(whole(&[prefix([0; 4], 0)]) && whole(&halves));
        assert!(!whole(&halves[..1]) && !whole(&halves[1..]));
        assert!(!whole(&[prefix([10, 0, 0, 0], 8)]) && !whole(&[]));
        // Nothing to protect: no system call is made.
        let engine = Path::new("engine.exe");
        let dns = [IpAddr::from([10, 8, 0, 1])];
        assert!(!protect("none", engine, &halves, &[]).missing);
        assert!(!protect("none", engine, &halves[..1], &dns).missing);
    }

    #[test]
    fn exceptions_follow_the_address_family() {
        let servers = [IpAddr::from([192, 168, 1, 1]), IpAddr::from([0xfd00; 8])];
        for (ipv4, server) in [(true, servers[0]), (false, servers[1])] {
            assert_eq!(
                allowed(7, &servers, ipv4),
                [
                    Allowed::Loopback,
                    Allowed::Interface(7),
                    Allowed::Engine,
                    Allowed::Server(server)
                ]
            );
        }
        assert_eq!(allowed(7, &[], true).len(), 3);
    }

    fn tcp(address: SocketAddr) -> io::Result<()> {
        TcpStream::connect_timeout(&address, Duration::from_secs(10)).map(drop)
    }
    /// A real query: Windows drops a blocked datagram and may still report it as sent.
    fn udp(address: SocketAddr) -> io::Result<()> {
        // Id 7, recursion desired, one question: example.org, type A, class IN.
        const QUERY: &[u8] = b"\0\x07\x01\0\0\x01\0\0\0\0\0\0\x07example\x03org\0\0\x01\0\x01";
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut answer = [0; 512];
        let mut result = Err(io::ErrorKind::TimedOut.into());
        // One lost datagram is not a block.
        for _ in 0..2 {
            result = socket
                .send_to(QUERY, address)
                .and_then(|_| socket.recv_from(&mut answer))
                .map(drop);
            if result.is_ok() {
                break;
            }
        }
        result
    }

    /// The real filter. Only `e2e.yml` runs it, on a disposable runner: other programs of the
    /// computer have no DNS for a moment.
    #[test]
    #[ignore = "changes the packet filter, only for e2e.yml"]
    fn windows_closes_port_53_except_for_the_session() {
        SafetyPolicy::ci_e2e(|name| std::env::var_os(name)).expect("only in the e2e workflow");
        let server = IpAddr::from([1, 1, 1, 1]);
        let dns = SocketAddr::new(server, DNS_PORT);
        // Another address than 127.0.0.1, where a resolver of the runner may listen.
        let resolver = TcpListener::bind(("127.0.0.53", DNS_PORT)).unwrap();
        let local = resolver.local_addr().unwrap();
        let uplink = system_route(server).unwrap().unwrap().interface;
        let own = std::env::current_exe().unwrap();
        let other = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        // No interface has this number.
        let absent = u64::MAX;
        let open = || tcp(dns).and_then(|()| udp(dns));
        open().expect("the runner reaches a public DNS server");
        {
            let _guard = Guard::new(absent, &other, &[IpAddr::from([0xfd00; 8])]).unwrap();
            assert!(tcp(dns).is_err(), "TCP is open");
            assert!(udp(dns).is_err(), "UDP is open");
            tcp(local).expect("a local resolver");
            tcp(SocketAddr::new(server, 443)).expect("other ports");
        }
        open().expect("the rules end with the session");
        for (tunnel, engine, servers) in [
            (uplink, &other, &[][..]),
            (absent, &own, &[][..]),
            (absent, &other, &[server][..]),
        ] {
            let _guard = Guard::new(tunnel, engine, servers).unwrap();
            open().expect("an exception");
        }
        open().expect("the rules end with the session");
    }
}
