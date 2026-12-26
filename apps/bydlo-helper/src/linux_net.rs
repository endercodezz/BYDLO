//! Typed Linux network state the helper may change: addresses on its own links, policy
//! rules, routes in its own table and DNS. Shared by every Linux helper session (including
//! AmneziaWG and OpenVPN), so nothing here knows about an engine.
//!
//! Every value is the state of one object. `capture` reads it, `replace` changes it only
//! when the system still matches the expected value (compare-and-swap), so a rollback never
//! touches a route, rule or DNS setting someone else changed or created in the meantime.
//! The helper never adopts an object it did not create: when a planned rule, route or
//! address already exists, capture refuses instead of reusing it.
//!
//! The module is pure logic over the [`System`] trait; the real netlink / D-Bus
//! implementation lives in the binary. It is compiled on every helper platform so its
//! fake-backed tests run on all CI hosts.
use bydlo_runtime::recovery::Resource;
use serde::{Deserialize, Serialize};
use std::{io, net::IpAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}
impl Cidr {
    pub fn family(&self) -> Family {
        match self.addr {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
    pub fn valid(&self) -> bool {
        self.prefix
            <= match self.addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            }
    }
}

/// An address on a link the session created. `present` also means the link is up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub link: String,
    pub cidr: Cidr,
    /// Set on the link before the address. The link and its MTU vanish together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    pub present: bool,
}

/// A unicast route in a helper-owned table through a helper-owned link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub table: u32,
    pub destination: Cidr,
    pub link: String,
    pub present: bool,
}

/// A policy rule: `[not fwmark M] lookup T [suppress_prefixlength N]` at `priority`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub family: Family,
    pub priority: u32,
    pub table: u32,
    pub not_fwmark: Option<u32>,
    pub suppress_prefixlength: Option<u8>,
    pub present: bool,
}

/// Per-link systemd-resolved settings. Both empty means the link is reverted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkDns {
    pub servers: Vec<IpAddr>,
    /// `(domain, routing_only)`; `(".", true)` is the `~.` default route.
    pub domains: Vec<(String, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Dns {
    /// systemd-resolved settings of one helper-owned link.
    Resolved { link: String, settings: LinkDns },
    /// The whole `/etc/resolv.conf`, only when it is a regular file and resolved is absent.
    File { contents: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Net {
    Address(Address),
    Route(Route),
    Rule(Rule),
    Dns(Dns),
}

/// Largest resolv.conf the helper journals and restores.
pub const MAX_RESOLV_CONF: usize = 64 * 1024;

/// Read and write access to one network namespace. Implementations must not interpret
/// `present` on the inputs of read methods: they report what exists.
pub trait System {
    fn link_exists(&self, link: &str) -> io::Result<bool>;
    /// Whether the link is administratively up. False when it does not exist.
    fn link_up(&self, link: &str) -> io::Result<bool>;
    /// False when the link does not exist.
    fn address(&self, link: &str, cidr: &Cidr) -> io::Result<bool>;
    fn set_address(&mut self, link: &str, cidr: &Cidr, present: bool) -> io::Result<()>;
    fn set_mtu(&mut self, link: &str, mtu: u16) -> io::Result<()>;
    fn route(&self, route: &Route) -> io::Result<bool>;
    /// Whether the table has routes outside the session link.
    fn foreign_routes(&self, family: Family, table: u32, link: &str) -> io::Result<bool>;
    fn set_route(&mut self, route: &Route) -> io::Result<()>;
    fn rule(&self, rule: &Rule) -> io::Result<bool>;
    fn set_rule(&mut self, rule: &Rule) -> io::Result<()>;
    /// Empty settings when the link does not exist.
    fn link_dns(&self, link: &str) -> io::Result<LinkDns>;
    /// Empty settings revert the link.
    fn set_link_dns(&mut self, link: &str, settings: &LinkDns) -> io::Result<()>;
    /// Unsupported when another resolver has replaced the regular file, for
    /// example with a symlink, or its size exceeds our snapshot limit.
    fn resolv_conf(&self) -> io::Result<String>;
    fn set_resolv_conf(&mut self, contents: &str) -> io::Result<()>;
}

pub fn resource(value: &Net) -> Resource {
    match value {
        Net::Address(_) => Resource::Tun,
        Net::Route(_) | Net::Rule(_) => Resource::Route,
        Net::Dns(_) => Resource::Dns,
    }
}

/// Current state of the object `target` names.
pub fn observe(sys: &impl System, target: &Net) -> io::Result<Net> {
    Ok(match target {
        Net::Address(a) => Net::Address(Address {
            present: sys.address(&a.link, &a.cidr)?,
            ..a.clone()
        }),
        Net::Route(r) => Net::Route(Route {
            present: sys.route(r)?,
            ..r.clone()
        }),
        Net::Rule(r) => Net::Rule(Rule {
            present: sys.rule(r)?,
            ..r.clone()
        }),
        Net::Dns(Dns::Resolved { link, .. }) => Net::Dns(Dns::Resolved {
            link: link.clone(),
            settings: sys.link_dns(link)?,
        }),
        Net::Dns(Dns::File { .. }) => Net::Dns(Dns::File {
            contents: sys.resolv_conf()?,
        }),
    })
}

/// Same object, possibly a different state.
fn same_object(a: &Net, b: &Net) -> bool {
    match (a, b) {
        (Net::Address(x), Net::Address(y)) => x.link == y.link && x.cidr == y.cidr,
        (Net::Route(x), Net::Route(y)) => {
            Route {
                present: true,
                ..x.clone()
            } == Route {
                present: true,
                ..y.clone()
            }
        }
        (Net::Rule(x), Net::Rule(y)) => {
            Rule {
                present: true,
                ..x.clone()
            } == Rule {
                present: true,
                ..y.clone()
            }
        }
        (Net::Dns(Dns::Resolved { link: x, .. }), Net::Dns(Dns::Resolved { link: y, .. })) => {
            x == y
        }
        (Net::Dns(Dns::File { .. }), Net::Dns(Dns::File { .. })) => true,
        _ => false,
    }
}

fn valid(value: &Net) -> bool {
    match value {
        Net::Address(a) => a.cidr.valid(),
        // Never the main, default or local table.
        Net::Route(r) => r.destination.valid() && !matches!(r.table, 0 | 253..=255),
        Net::Rule(r) => {
            r.suppress_prefixlength.is_some() == (r.table == 254)
                && r.not_fwmark.is_none_or(|m| m != 0)
                && !matches!(r.table, 0 | 253 | 255)
                && r.priority != 0
        }
        Net::Dns(Dns::File { contents }) => contents.len() <= MAX_RESOLV_CONF,
        Net::Dns(Dns::Resolved { .. }) => true,
    }
}

/// Before-image of a planned change. Refuses to adopt objects that already exist.
pub fn capture(sys: &impl System, target: &Net) -> io::Result<Net> {
    if !valid(target) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let current = observe(sys, target)?;
    let exists = match &current {
        Net::Address(a) => a.present,
        Net::Rule(r) => r.present,
        // A foreign route in the table would be used by our rule. Refuse the table.
        Net::Route(r) => {
            r.present || sys.foreign_routes(r.destination.family(), r.table, &r.link)?
        }
        Net::Dns(_) => false,
    };
    let wanted = match target {
        Net::Address(a) => a.present,
        Net::Route(r) => r.present,
        Net::Rule(r) => r.present,
        Net::Dns(_) => false,
    };
    if exists && wanted {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    // Link-bound changes need the session link; they never create one.
    let link = match target {
        Net::Address(a) => Some(&a.link),
        Net::Route(r) => Some(&r.link),
        Net::Dns(Dns::Resolved { link, .. }) => Some(link),
        Net::Rule(_) | Net::Dns(Dns::File { .. }) => None,
    };
    if let Some(link) = link
        && !sys.link_exists(link)?
    {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(current)
}

/// Compare-and-swap. Ok(false) when the object no longer matches `expected`, which
/// includes a link that disappeared together with everything on it.
pub fn replace(sys: &mut impl System, expected: &Net, desired: &Net) -> io::Result<bool> {
    if !same_object(expected, desired) || !valid(desired) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    match observe(sys, expected) {
        Ok(current) if current == *expected => {}
        Ok(_) => return Ok(false),
        // A vanished or replaced file cannot match our recorded regular file.
        // Never recreate it or follow a new resolver's symlink during recovery.
        Err(e)
            if matches!(expected, Net::Dns(Dns::File { .. }))
                && matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::Unsupported
                ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    match desired {
        Net::Address(a) => {
            if let Some(mtu) = a.mtu.filter(|_| a.present) {
                sys.set_mtu(&a.link, mtu)?;
            }
            sys.set_address(&a.link, &a.cidr, a.present)?
        }
        Net::Route(r) => sys.set_route(r)?,
        Net::Rule(r) => sys.set_rule(r)?,
        Net::Dns(Dns::Resolved { link, settings }) => sys.set_link_dns(link, settings)?,
        Net::Dns(Dns::File { contents }) => sys.set_resolv_conf(contents)?,
    }
    Ok(true)
}

/// Helper-owned routing table, socket mark and rule priorities. Lower priority numbers
/// win; these sit after the rules of mesh VPNs (for example 5210–5270) and before `main`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub table: u32,
    pub mark: u32,
    pub priority: u32,
}

/// Default routes through `link` in the policy table, then the rules that use it, in the
/// order they must be applied. Rollback runs in reverse: rules go first.
///
/// The `main` table keeps every route except its default route (`suppress_prefixlength 0`),
/// so local networks and other VPNs stay reachable; sockets carrying the policy mark (the
/// engine's own) bypass the tunnel.
pub fn full_tunnel(link: &str, policy: Policy, families: &[Family]) -> Vec<Net> {
    let mut routes = Vec::new();
    let mut rules = Vec::new();
    for &family in families {
        let any = match family {
            Family::V4 => IpAddr::from([0, 0, 0, 0]),
            Family::V6 => IpAddr::from([0u16; 8]),
        };
        routes.push(Net::Route(Route {
            table: policy.table,
            destination: Cidr {
                addr: any,
                prefix: 0,
            },
            link: link.to_owned(),
            present: true,
        }));
        rules.push(Net::Rule(Rule {
            family,
            priority: policy.priority,
            table: 254,
            not_fwmark: None,
            suppress_prefixlength: Some(0),
            present: true,
        }));
        rules.push(Net::Rule(Rule {
            family,
            priority: policy.priority + 1,
            table: policy.table,
            not_fwmark: Some(policy.mark),
            suppress_prefixlength: None,
            present: true,
        }));
    }
    routes.extend(rules);
    routes
}

/// How the system resolver can be pointed at the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsMode {
    /// systemd-resolved manages DNS: set per-link servers and `~.` on our link.
    Resolved,
    /// A plain `/etc/resolv.conf` file: replace it, restore the exact bytes on rollback.
    File,
    /// Something else owns DNS (a symlink to another manager): leave it alone.
    Untouched,
}

/// The DNS change for a session link, if the system allows one.
pub fn dns(mode: DnsMode, link: &str, servers: &[IpAddr]) -> Option<Net> {
    match mode {
        DnsMode::Resolved => Some(Net::Dns(Dns::Resolved {
            link: link.to_owned(),
            settings: LinkDns {
                servers: servers.to_vec(),
                domains: vec![(".".to_owned(), true)],
            },
        })),
        DnsMode::File => {
            let mut contents = String::from(
                "# Generated by the BYDLO helper for device mode.\n\
                 # The previous file is restored when the session ends.\n",
            );
            for server in servers {
                contents.push_str(&format!("nameserver {server}\n"));
            }
            Some(Net::Dns(Dns::File { contents }))
        }
        DnsMode::Untouched => None,
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::BTreeSet;

    /// In-memory namespace. Links vanish with their addresses, routes and DNS.
    #[derive(Default, Debug, Clone)]
    pub(crate) struct Fake {
        pub(crate) links: BTreeSet<String>,
        pub(crate) addresses: Vec<(String, Cidr)>,
        pub(crate) mtu: Vec<(String, u16)>,
        pub(crate) routes: Vec<Route>,
        pub(crate) rules: Vec<Rule>,
        pub(crate) dns: Vec<(String, LinkDns)>,
        pub(crate) resolv_conf: String,
        pub(crate) resolv_error: Option<io::ErrorKind>,
        pub(crate) writes: usize,
        /// Fail the n-th write (1-based) after applying it, like a lost acknowledgement.
        pub(crate) fail_after: Option<usize>,
        pub(crate) deny_writes: bool,
    }
    impl Fake {
        fn write(&mut self) -> io::Result<()> {
            if self.deny_writes {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.writes += 1;
            Ok(())
        }
        fn ack(&self) -> io::Result<()> {
            if self.fail_after == Some(self.writes) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        }
        pub(crate) fn remove_link(&mut self, link: &str) {
            self.links.remove(link);
            self.addresses.retain(|(l, _)| l != link);
            self.routes.retain(|r| r.link != link);
            self.dns.retain(|(l, _)| l != link);
        }
    }
    fn key<T: Clone>(value: &T, f: impl Fn(&mut T)) -> T {
        let mut v = value.clone();
        f(&mut v);
        v
    }
    impl System for Fake {
        fn link_exists(&self, link: &str) -> io::Result<bool> {
            Ok(self.links.contains(link))
        }
        fn link_up(&self, link: &str) -> io::Result<bool> {
            self.link_exists(link)
        }
        fn address(&self, link: &str, cidr: &Cidr) -> io::Result<bool> {
            Ok(self.addresses.contains(&(link.to_owned(), *cidr)))
        }
        fn set_address(&mut self, link: &str, cidr: &Cidr, present: bool) -> io::Result<()> {
            if !self.links.contains(link) {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.write()?;
            self.addresses.retain(|a| *a != (link.to_owned(), *cidr));
            if present {
                self.addresses.push((link.to_owned(), *cidr));
            }
            self.ack()
        }
        fn set_mtu(&mut self, link: &str, mtu: u16) -> io::Result<()> {
            if !self.links.contains(link) {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.mtu.push((link.to_owned(), mtu));
            Ok(())
        }
        fn route(&self, route: &Route) -> io::Result<bool> {
            let k = key(route, |r| r.present = true);
            Ok(self.routes.contains(&k))
        }
        fn foreign_routes(&self, family: Family, table: u32, link: &str) -> io::Result<bool> {
            Ok(self
                .routes
                .iter()
                .any(|r| r.table == table && r.destination.family() == family && r.link != link))
        }
        fn set_route(&mut self, route: &Route) -> io::Result<()> {
            if route.present && !self.links.contains(&route.link) {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.write()?;
            let k = key(route, |r| r.present = true);
            self.routes.retain(|r| *r != k);
            if route.present {
                self.routes.push(k);
            }
            self.ack()
        }
        fn rule(&self, rule: &Rule) -> io::Result<bool> {
            let k = key(rule, |r| r.present = true);
            Ok(self.rules.contains(&k))
        }
        fn set_rule(&mut self, rule: &Rule) -> io::Result<()> {
            self.write()?;
            let k = key(rule, |r| r.present = true);
            self.rules.retain(|r| *r != k);
            if rule.present {
                self.rules.push(k);
            }
            self.ack()
        }
        fn link_dns(&self, link: &str) -> io::Result<LinkDns> {
            Ok(self
                .dns
                .iter()
                .find(|(l, _)| l == link)
                .map(|(_, s)| s.clone())
                .unwrap_or_default())
        }
        fn set_link_dns(&mut self, link: &str, settings: &LinkDns) -> io::Result<()> {
            if !self.links.contains(link) {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.write()?;
            self.dns.retain(|(l, _)| l != link);
            if *settings != LinkDns::default() {
                self.dns.push((link.to_owned(), settings.clone()));
            }
            self.ack()
        }
        fn resolv_conf(&self) -> io::Result<String> {
            if let Some(kind) = self.resolv_error {
                return Err(kind.into());
            }
            Ok(self.resolv_conf.clone())
        }
        fn set_resolv_conf(&mut self, contents: &str) -> io::Result<()> {
            self.write()?;
            self.resolv_conf = contents.to_owned();
            self.ack()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{fake::Fake, *};

    const POLICY: Policy = Policy {
        table: 0x6279,
        mark: 0x6279,
        priority: 30990,
    };

    fn up(sys: &mut Fake, targets: &[Net]) -> Vec<(Net, Net)> {
        let mut journal = Vec::new();
        for target in targets {
            let before = capture(sys, target).unwrap();
            assert!(replace(sys, &before, target).unwrap());
            journal.push((before, target.clone()));
        }
        journal
    }

    #[test]
    fn full_tunnel_applies_and_rolls_back_without_touching_foreign_state() {
        let mut sys = Fake::default();
        sys.links.insert("bydlo1".into());
        sys.links.insert("tailscale0".into());
        let foreign_route = Route {
            table: 52,
            destination: Cidr {
                addr: [100, 64, 0, 0].into(),
                prefix: 10,
            },
            link: "tailscale0".into(),
            present: true,
        };
        let foreign_rule = Rule {
            family: Family::V4,
            priority: 5270,
            table: 52,
            not_fwmark: None,
            suppress_prefixlength: None,
            present: true,
        };
        sys.routes.push(foreign_route.clone());
        sys.rules.push(foreign_rule.clone());
        sys.resolv_conf = "nameserver 192.168.1.1\n".into();
        let mut targets = full_tunnel("bydlo1", POLICY, &[Family::V4, Family::V6]);
        targets.push(dns(DnsMode::Resolved, "bydlo1", &["1.1.1.1".parse().unwrap()]).unwrap());
        let journal = up(&mut sys, &targets);
        assert_eq!(sys.rules.len(), 5);
        assert_eq!(sys.routes.len(), 3);
        assert_eq!(sys.dns.len(), 1);
        for (before, applied) in journal.iter().rev() {
            assert!(replace(&mut sys, applied, before).unwrap());
            // A second pass is a no-op: nothing matches `applied` any more.
            assert!(!replace(&mut sys, applied, before).unwrap());
        }
        assert_eq!(sys.routes, [foreign_route]);
        assert_eq!(sys.rules, [foreign_rule]);
        assert!(sys.dns.is_empty());
        assert_eq!(sys.resolv_conf, "nameserver 192.168.1.1\n");
    }

    #[test]
    fn existing_objects_and_used_tables_are_never_adopted() {
        let mut sys = Fake::default();
        sys.links.insert("bydlo1".into());
        let targets = full_tunnel("bydlo1", POLICY, &[Family::V4]);
        let Net::Rule(rule) = &targets[2] else {
            panic!()
        };
        sys.rules.push(rule.clone());
        assert_eq!(
            capture(&sys, &targets[2]).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        sys.rules.clear();
        sys.routes.push(Route {
            table: POLICY.table,
            destination: Cidr {
                addr: [10, 0, 0, 0].into(),
                prefix: 8,
            },
            link: "eth0".into(),
            present: true,
        });
        assert_eq!(
            capture(&sys, &targets[0]).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let address = Net::Address(Address {
            link: "missing".into(),
            cidr: Cidr {
                addr: [172, 19, 0, 1].into(),
                prefix: 30,
            },
            mtu: None,
            present: true,
        });
        assert_eq!(
            capture(&sys, &address).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn rollback_skips_dns_changed_by_someone_else_and_vanished_links() {
        let mut sys = Fake::default();
        sys.links.insert("bydlo1".into());
        sys.resolv_conf = "nameserver 192.168.1.1\n".into();
        let file = dns(DnsMode::File, "bydlo1", &["1.1.1.1".parse().unwrap()]).unwrap();
        let resolved = dns(DnsMode::Resolved, "bydlo1", &["1.1.1.1".parse().unwrap()]).unwrap();
        let journal = up(&mut sys, &[file.clone(), resolved]);
        // NetworkManager rewrote the file, and the engine took its link with it.
        sys.resolv_conf = "nameserver 10.0.0.1\n".into();
        sys.remove_link("bydlo1");
        for (before, applied) in journal.iter().rev() {
            assert!(!replace(&mut sys, applied, before).unwrap());
        }
        assert_eq!(sys.resolv_conf, "nameserver 10.0.0.1\n");
    }

    #[test]
    fn resolver_takeover_is_skipped_but_temporary_read_errors_need_retry() {
        let mut sys = Fake::default();
        let file = dns(DnsMode::File, "bydlo1", &["1.1.1.1".parse().unwrap()]).unwrap();
        let journal = up(&mut sys, &[file]);
        let (before, applied) = &journal[0];
        sys.resolv_error = Some(io::ErrorKind::PermissionDenied);
        assert!(replace(&mut sys, applied, before).is_err());
        for kind in [io::ErrorKind::Unsupported, io::ErrorKind::NotFound] {
            sys.resolv_error = Some(kind);
            assert!(!replace(&mut sys, applied, before).unwrap());
            assert!(capture(&sys, applied).is_err());
        }
        assert_eq!(sys.writes, 1);
    }

    #[test]
    fn invalid_or_mismatched_changes_are_refused() {
        let mut sys = Fake::default();
        let rules = full_tunnel("bydlo1", POLICY, &[Family::V4]);
        assert_eq!(
            replace(&mut sys, &rules[1], &rules[2]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let main = Net::Route(Route {
            table: 254,
            destination: Cidr {
                addr: [0, 0, 0, 0].into(),
                prefix: 0,
            },
            link: "bydlo1".into(),
            present: true,
        });
        assert!(capture(&sys, &main).is_err());
        let huge = Net::Dns(Dns::File {
            contents: "#".repeat(MAX_RESOLV_CONF + 1),
        });
        assert!(capture(&sys, &huge).is_err());
    }
}
