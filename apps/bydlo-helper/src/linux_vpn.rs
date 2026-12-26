//! Network plans for the two native VPN engines. Neither engine installs routes.
//! The policy mark on transport sockets keeps peer traffic on the original path,
//! including after roaming, without editing a single route in the main table.
use super::{Environment, POLICY};
use crate::{
    awg,
    linux_net::{self, Address, Cidr, Net, Route},
};
use bydlo_core::{
    generate::{self, Prefix},
    profile::Secret,
    tunnel_import,
};
use bydlo_ipc::Refusal;
use std::{
    io::{self, BufRead},
    net::IpAddr,
};

fn cidr(p: Prefix) -> Cidr {
    Cidr {
        addr: p.ip,
        prefix: p.bits,
    }
}

fn settings(
    link: &str,
    env: Environment,
    addresses: Vec<Prefix>,
    routes: Vec<Prefix>,
    dns: Vec<IpAddr>,
    mtu: Option<u16>,
) -> io::Result<Vec<Net>> {
    let enabled = |ip: IpAddr| ip.is_ipv4() || env.ipv6;
    let mut nets = Vec::new();
    for p in addresses.into_iter().filter(|p| enabled(p.ip)) {
        if p.ip.is_unspecified() || p.ip.is_multicast() || p.ip.is_loopback() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        nets.push(Net::Address(Address {
            link: link.into(),
            cidr: cidr(p),
            mtu,
            present: true,
        }));
    }
    if nets.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut families = Vec::new();
    for p in routes.into_iter().filter(|p| enabled(p.ip)) {
        let destination = cidr(p.network());
        if !families.contains(&destination.family()) {
            families.push(destination.family());
        }
        let route = Net::Route(Route {
            table: POLICY.table,
            destination,
            link: link.into(),
            present: true,
        });
        if !nets.contains(&route) {
            nets.push(route);
        }
    }
    // Only the rules: the route set above follows AllowedIPs or OpenVPN's plan.
    nets.extend(
        linux_net::full_tunnel(link, POLICY, &families)
            .into_iter()
            .filter(|n| matches!(n, Net::Rule(_))),
    );
    let servers: Vec<_> = dns.into_iter().filter(|ip| enabled(*ip)).collect();
    if !servers.is_empty() {
        nets.extend(linux_net::dns(env.dns, link, &servers));
    }
    Ok(nets)
}

pub(super) fn amnezia(
    text: &str,
    link: &str,
    env: Environment,
) -> Result<(Secret<String>, Vec<Net>), Refusal> {
    let wg = tunnel_import::wireguard(text).map_err(|_| Refusal::InvalidConfig)?;
    let device = generate::amneziawg(&wg).map_err(|_| Refusal::InvalidConfig)?;
    if device.endpoints.is_empty() || device.routes.is_empty() {
        return Err(Refusal::InvalidConfig);
    }
    let body = Secret::new(format!("fwmark={}\n{}", POLICY.mark, device.uapi.expose()));
    let nets = settings(
        link,
        env,
        device.addresses,
        device.routes,
        device.dns,
        device.mtu,
    )
    .map_err(|_| Refusal::InvalidConfig)?;
    if !nets.iter().any(|n| matches!(n, Net::Route(_))) {
        return Err(Refusal::InvalidConfig);
    }
    Ok((awg::set_request(&body), nets))
}

pub(super) use crate::openvpn::validate as openvpn;

pub fn management(
    input: &mut impl BufRead,
    link: &str,
    env: Environment,
    kind: crate::openvpn::Kind,
) -> io::Result<Vec<Net>> {
    let plan = crate::openvpn::management(input, kind)?;
    let ipv6 = env.ipv6
        && plan
            .addresses
            .iter()
            .chain(&plan.routes)
            .any(|p| p.ip.is_ipv6());
    // Linux turns IPv6 off on an interface below 1280, and the default IPv6 route could not
    // be set. OpenVPN itself reads packets of up to 1500 bytes whatever `tun-mtu` says.
    let lowest = if ipv6 { 1280 } else { 576 };
    let mtu = plan.mtu.map(|mtu| mtu.max(lowest));
    settings(link, env, plan.addresses, plan.routes, plan.dns, mtu)
}
