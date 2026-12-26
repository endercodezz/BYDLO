//! AmneziaWG device sessions on top of the upstream `amneziawg-go` daemon (ADR-0011).
//!
//! Platform independent: the journal steps and their ordering live here, the operating system
//! work lives behind [`Os`]. Every mutation names either the session's own adapter or a bypass
//! route that the journal recorded as absent before BYDLO added it. Existing adapters, routes
//! and DNS settings of other interfaces are never changed.
use crate::network::Platform;
use bydlo_core::{
    generate::{self, AmneziaWg, Prefix},
    profile::Secret,
    tunnel_import,
};
use bydlo_ipc::{Config, Refusal, TunEngine};
use bydlo_runtime::recovery::{Backend, Resource};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, io, net::IpAddr};

/// Frame the generated body for one UAPI transaction. The body already ends in LF.
pub fn set_request(body: &Secret<String>) -> Secret<String> {
    Secret::new(format!("set=1\n{}\n", body.expose()))
}

/// Only one fixed-size response means success. Never include daemon output in errors.
pub fn read_set_reply(mut reader: impl io::Read) -> io::Result<()> {
    const SUCCESS: &[u8] = b"errno=0\n\n";
    let mut reply = [0; SUCCESS.len()];
    reader.read_exact(&mut reply)?;
    if reply != SUCCESS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// Name of the adapter a session creates. Shared with the sing-box Windows sessions.
pub fn adapter(session: u64) -> String {
    format!("BYDLO-{session:016x}")
}

/// A host route to one peer endpoint through the path the system used before the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bypass {
    pub destination: IpAddr,
    /// Next hop. Unspecified for an on-link destination.
    pub gateway: IpAddr,
    /// Platform interface identifier (LUID on Windows, ifindex on Linux).
    pub interface: u64,
}

/// Operating system access for one helper. Implementations check the safety policy
/// before every mutation and before starting the daemon.
pub trait Os {
    /// Read only: the route the system uses for `destination` right now.
    fn best_route(&self, destination: IpAddr) -> io::Result<Option<Bypass>>;
    fn route_present(&self, route: &Bypass) -> io::Result<bool>;
    fn add_route(&mut self, route: &Bypass) -> io::Result<()>;
    fn delete_route(&mut self, route: &Bypass) -> io::Result<()>;
    fn adapter_present(&self, name: &str) -> io::Result<bool>;
    /// Start the verified daemon for `name` and return once its adapter and UAPI exist.
    fn start(&mut self, name: &str) -> io::Result<()>;
    /// Send one UAPI `set` transaction to the daemon this helper started.
    fn set(&mut self, name: &str, uapi: &Secret<String>) -> io::Result<()>;
    /// Addresses, routes and DNS on the session's own adapter only.
    fn configure(&mut self, name: &str, device: &AmneziaWg) -> io::Result<()>;
    /// Stop the daemon this helper started, if any, and wait until the adapter is gone.
    fn stop(&mut self, name: &str) -> io::Result<()>;
    /// A daemon started by this helper is still running.
    fn running(&self) -> bool;
    /// Verified component version this helper would start.
    fn version(&self) -> Option<String>;
    fn session(&self) -> io::Result<u64>;
}

/// One journal entry. Keys never reach the journal: the device plan is not serialized.
#[allow(missing_debug_implementations)] // holds the key until applied (ADR-0005)
#[derive(Serialize, Deserialize)]
#[serde(tag = "awg", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Step {
    Bypass {
        session: u64,
        route: Bypass,
        present: bool,
    },
    Device {
        session: u64,
        up: bool,
        #[serde(skip)]
        plan: RefCell<Option<AmneziaWg>>,
    },
}
impl PartialEq for Step {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Bypass {
                    session: a,
                    route: r,
                    present: p,
                },
                Self::Bypass {
                    session: b,
                    route: s,
                    present: q,
                },
            ) => a == b && r == s && p == q,
            (
                Self::Device {
                    session: a, up: u, ..
                },
                Self::Device {
                    session: b, up: v, ..
                },
            ) => a == b && u == v,
            _ => false,
        }
    }
}
impl Eq for Step {}

/// Whether a session uses IPv4 and IPv6. A routed family counts even without an address:
/// its traffic must stay inside the tunnel instead of leaving through the normal network.
pub fn families(addresses: &[Prefix], routes: &[Prefix]) -> (bool, bool) {
    let used = |ipv4| {
        addresses
            .iter()
            .chain(routes)
            .any(|p| p.ip.is_ipv4() == ipv4)
    };
    (used(true), used(false))
}

/// Whether the tunnel would take traffic to `ip`.
pub fn routed(routes: &[Prefix], ip: IpAddr) -> bool {
    routes
        .iter()
        .any(|r| r.ip.is_ipv4() == ip.is_ipv4() && Prefix { ip, bits: r.bits }.network() == *r)
}

/// Read only. Parse the canonical `.conf` again: the client never supplies UAPI lines.
pub fn steps(os: &impl Os, config: &Config, session: u64) -> Result<Vec<Step>, Refusal> {
    let wg = tunnel_import::wireguard(&config.0).map_err(|_| Refusal::InvalidConfig)?;
    let device = generate::amneziawg(&wg).map_err(|_| Refusal::InvalidConfig)?;
    if device.endpoints.is_empty() || device.addresses.is_empty() {
        return Err(Refusal::InvalidConfig);
    }
    if os.running() {
        return Err(Refusal::Busy);
    }
    let mut steps: Vec<Step> = Vec::new();
    for endpoint in &device.endpoints {
        let ip = endpoint.ip();
        if !routed(&device.routes, ip)
            || steps
                .iter()
                .any(|s| matches!(s, Step::Bypass { route, .. } if route.destination == ip))
        {
            continue;
        }
        let route = os
            .best_route(ip)
            .map_err(|_| Refusal::Failed)?
            .ok_or(Refusal::Failed)?;
        if route.destination != ip {
            return Err(Refusal::Failed);
        }
        steps.push(Step::Bypass {
            session,
            route,
            present: true,
        });
    }
    // The bypass routes exist before the tunnel claims the endpoint and outlive it on rollback.
    steps.push(Step::Device {
        session,
        up: true,
        plan: RefCell::new(Some(device)),
    });
    Ok(steps)
}

/// The journaled backend for one helper.
#[allow(missing_debug_implementations)]
pub struct Awg<O: Os> {
    pub os: O,
}
impl<O: Os> Backend for Awg<O> {
    type Snapshot = Step;
    fn resource(step: &Step) -> Resource {
        match step {
            Step::Bypass { .. } => Resource::Route,
            Step::Device { .. } => Resource::Tun,
        }
    }
    fn capture(&self, target: &Step) -> io::Result<Step> {
        Ok(match target {
            Step::Bypass { session, route, .. } => Step::Bypass {
                session: *session,
                route: route.clone(),
                present: self.os.route_present(route)?,
            },
            Step::Device { session, .. } => {
                if self.os.running() || self.os.adapter_present(&adapter(*session))? {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                Step::Device {
                    session: *session,
                    up: false,
                    plan: RefCell::default(),
                }
            }
        })
    }
    fn replace(&mut self, expected: &Step, desired: &Step) -> io::Result<bool> {
        match (expected, desired) {
            (
                Step::Bypass {
                    session: a,
                    route,
                    present: before,
                },
                Step::Bypass {
                    session: b,
                    route: same,
                    present: after,
                },
            ) if a == b && route == same && before != after => {
                // Only a route still in the recorded state is ours to change.
                if self.os.route_present(route)? != *before {
                    return Ok(false);
                }
                if *after {
                    self.os.add_route(route)?;
                } else {
                    self.os.delete_route(route)?;
                }
                Ok(true)
            }
            (
                Step::Device {
                    session: a,
                    up: before,
                    ..
                },
                Step::Device {
                    session: b,
                    up: after,
                    plan,
                },
            ) if a == b && before != after => {
                let name = adapter(*a);
                if !*after {
                    self.os.stop(&name)?;
                    return Ok(true);
                }
                if self.os.running() || self.os.adapter_present(&name)? {
                    return Ok(false);
                }
                let device = plan.take().ok_or(io::ErrorKind::InvalidData)?;
                // A failure below leaves this change journaled, so rollback stops the daemon.
                self.os.start(&name)?;
                self.os.set(&name, &device.uapi)?;
                self.os.configure(&name, &device)?;
                Ok(true)
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
impl<O: Os> Platform for Awg<O> {
    fn alive(&self) -> bool {
        self.os.running()
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Step>, Refusal> {
        if engine != TunEngine::AmneziaWg {
            return Err(Refusal::Unsupported);
        }
        if self.os.version().as_deref() != Some(version) {
            return Err(Refusal::VersionMismatch);
        }
        let session = self.os.session().map_err(|_| Refusal::Failed)?;
        steps(&self.os, config, session)
    }
}

#[cfg(test)]
mod tests;
