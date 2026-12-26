//! Reconstruct the privileged engine document from a closed subset of our generator.
//! Never forward the caller's JSON text (including duplicate fields) to the child.
use super::*;
use std::net::Ipv4Addr;

/// Default resolver for device mode. The system resolver points at it through the
/// tunnel; the engine itself reaches it directly with marked sockets to look up the
/// proxy server name, so name resolution never loops back into the tunnel.
pub const DEVICE_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

fn fields(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
}
fn text(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
}
fn valid_tls(t: &Value) -> bool {
    fields(t, &["enabled", "server_name", "alpn", "reality", "utls"])
        && t["enabled"] == true
        && t.get("server_name").is_none_or(text)
        && t.get("alpn")
            .is_none_or(|a| a.as_array().is_some_and(|values| values.iter().all(text)))
        && t.get("reality").is_none_or(|r| {
            fields(r, &["enabled", "public_key", "short_id"])
                && r["enabled"] == true
                && text(&r["public_key"])
                && text(&r["short_id"])
        })
        && t.get("utls").is_none_or(|u| {
            fields(u, &["enabled", "fingerprint"])
                && u["enabled"] == true
                && text(&u["fingerprint"])
        })
}
fn host(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 253
            && s.chars().all(|c| c.is_alphanumeric() || ".:-_".contains(c))
    })
}
fn port(v: &Value) -> bool {
    v.as_u64().is_some_and(|p| (1..=65535).contains(&p))
}
fn texts(v: &Value) -> bool {
    v.as_object().is_some_and(|o| o.values().all(text))
}
fn valid_outbound(o: &Value) -> bool {
    let Some(kind) = o["type"].as_str() else {
        return false;
    };
    let auth: &[&str] = match kind {
        "http" | "socks" => &["username", "password"],
        "vless" => &["uuid", "flow"],
        "vmess" => &["uuid", "alter_id", "security"],
        "trojan" | "hysteria2" => &["password"],
        "shadowsocks" => &["method", "password"],
        "tuic" => &["uuid", "password"],
        _ => return false,
    };
    o["tag"] == "proxy"
        && host(&o["server"])
        && port(&o["server_port"])
        && o.as_object().is_some_and(|obj| {
            obj.iter().all(|(key, value)| match key.as_str() {
                "type" | "tag" | "server" | "server_port" => true,
                "tls" => valid_tls(value),
                "transport" => {
                    fields(value, &["type", "path", "headers"])
                        && value["type"] == "ws"
                        && value.get("path").is_none_or(text)
                        && value
                            .get("headers")
                            .is_none_or(|h| fields(h, &["Host"]) && text(&h["Host"]))
                }
                "alter_id" if kind == "vmess" => value.is_u64(),
                "obfs" if kind == "hysteria2" => {
                    fields(value, &["type", "password"])
                        && value["type"] == super::SALAMANDER
                        && text(&value["password"])
                }
                "congestion_control" | "udp_relay_mode" if kind == "tuic" => {
                    value.as_str().is_some_and(|v| super::valid_tuic(key, v))
                }
                key => auth.contains(&key) && text(value),
            })
        })
}

/// Read back the user's choices. Unknown fields are not an error here: the document is
/// compared as a whole with the one generated from the result.
fn supplied_rules(engine: Engine, doc: &Value) -> Result<Rules> {
    fn list(value: &Value, prefix: &str) -> Result<std::collections::BTreeSet<String>> {
        value
            .as_array()
            .ok_or(Error::Rules)?
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.strip_prefix(prefix))
                    .map(str::to_owned)
                    .ok_or(Error::Rules)
            })
            .collect()
    }
    let mut rules = Rules::default();
    let (section, domains, prefix) = match engine {
        Engine::SingBox => ("route", "domain_suffix", ""),
        Engine::Xray => ("routing", "domain", "domain:"),
    };
    for rule in doc[section]["rules"].as_array().ok_or(Error::Option)? {
        if let Some(value) = rule.get(domains) {
            rules.domains = list(value, prefix)?;
        }
        if let Some(value) = rule.get("process_name") {
            rules.apps = list(value, "")?;
        }
    }
    let server = &doc["dns"]["servers"][0];
    let server = match engine {
        Engine::SingBox => server.get("server"),
        Engine::Xray => Some(server).filter(|v| !v.is_null()),
    };
    if let Some(server) = server {
        let ip = server.as_str().and_then(|s| s.parse().ok());
        rules.dns = Some(ip.ok_or(Error::Option)?);
    }
    Ok(rules)
}

/// Rebuild the generated device document around a validated proxy outbound and the
/// validated choices of the user. Returns the chosen DNS server too.
fn rebuild(engine: Engine, input: &str) -> Result<(Value, Option<Ipv4Addr>)> {
    let supplied: Value = serde_json::from_str(input).map_err(|_| Error::Option)?;
    let proxy = &supplied["outbounds"][0];
    let valid = match engine {
        Engine::SingBox => valid_outbound(proxy),
        Engine::Xray => valid_xray_outbound(proxy),
    };
    if !valid {
        return Err(Error::Option);
    }
    let rules = supplied_rules(engine, &supplied)?;
    let mut doc = base(engine, Mode::Tun, Routing::Custom(&rules))?;
    doc["outbounds"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .insert(0, proxy.clone());
    if supplied != doc {
        return Err(Error::Option);
    }
    Ok((doc, rules.dns))
}

/// The DNS server for the system resolver, read from a document that this module checked
/// for Linux, macOS or Xray on Windows. Those always name one.
pub fn device_dns(checked: &Secret<String>) -> Result<Ipv4Addr> {
    let doc: Value = serde_json::from_str(checked.expose()).map_err(|_| Error::Schema)?;
    let server = &doc["dns"]["servers"][0];
    server
        .as_str()
        .or_else(|| server["server"].as_str())
        .and_then(|s| s.parse().ok())
        .filter(|ip| super::rules::valid_dns(*ip))
        .ok_or(Error::Schema)
}

/// IPv6 is turned off in this system, so the engine could not set an IPv6 address on its TUN
/// and would not start. Takes a document that this module checked.
pub fn without_ipv6(checked: &Secret<String>) -> Result<Secret<String>> {
    let mut doc: Value = serde_json::from_str(checked.expose()).map_err(|_| Error::Schema)?;
    // The TUN of Xray has no addresses: the helper sets them.
    if let Some(addresses) = doc["inbounds"][0]
        .get_mut("address")
        .and_then(Value::as_array_mut)
    {
        addresses.retain(|a| a.as_str().is_some_and(|a| !a.contains(':')));
    }
    Ok(Secret::new(doc.to_string()))
}

/// A random session id, never a caller-selected interface or route.
pub fn windows_tun(input: &str, session: u64) -> Result<Secret<String>> {
    let (mut doc, dns) = rebuild(Engine::SingBox, input)?;
    let tun = &mut doc["inbounds"][0];
    tun["interface_name"] = json!(format!("BYDLO-{session:016x}"));
    tun["auto_route"] = json!(true);
    tun["dns_mode"] = json!("native");
    doc["route"]["auto_detect_interface"] = json!(true);
    // sing-box answers the system resolver itself here. The server name of the proxy is looked
    // up directly, everything else through the VPN, as with the routes of the other platforms.
    remote_dns(&mut doc, dns.unwrap_or(DEVICE_DNS))?;
    Ok(Secret::new(doc.to_string()))
}

/// sing-box asks a public server over TCP through the VPN. A private server stays direct.
fn remote_dns(doc: &mut Value, dns: Ipv4Addr) -> Result<bool> {
    if dns.is_private() || shared(dns) {
        return Ok(false);
    }
    let servers = doc["dns"]["servers"].as_array_mut().ok_or(Error::Schema)?;
    servers.push(json!({"type":"tcp","tag":"remote","server":dns,"detour":"proxy"}));
    doc["dns"]["final"] = json!("remote");
    Ok(true)
}

/// An HTTP proxy carries only TCP and a SOCKS server may refuse UDP. The DNS queries of the
/// device go through such a proxy over TCP, never past it.
fn tcp_dns(doc: &mut Value, engine: Engine, dns: Ipv4Addr) -> Result<()> {
    let (kind, section, local) = match engine {
        Engine::SingBox => ("type", "route", "ip_cidr"),
        Engine::Xray => ("protocol", "routing", "ip"),
    };
    let proxy = doc["outbounds"][0][kind].as_str();
    if !matches!(proxy, Some("http" | "socks")) {
        return Ok(());
    }
    let rule = match engine {
        Engine::SingBox => {
            if !remote_dns(doc, dns)? {
                return Ok(());
            }
            json!({"port":53,"action":"hijack-dns"})
        }
        Engine::Xray => {
            // Repeats every query over TCP to the server it was sent to.
            doc["outbounds"].as_array_mut().ok_or(Error::Schema)?.push(
                json!({"protocol":"dns","tag":"dns",
                    "settings":{"rewriteNetwork":"tcp","rules":[{"action":"direct"}]},
                    "streamSettings":{"sockopt":{"dialerProxy":"proxy"}}}),
            );
            json!({"type":"field","port":53,"outboundTag":"dns"})
        }
    };
    // Servers in local networks are still asked directly.
    let rules = doc[section]["rules"].as_array_mut().ok_or(Error::Schema)?;
    let after = rules.iter().position(|r| r.get(local).is_some());
    rules.insert(after.ok_or(Error::Schema)? + 1, rule);
    Ok(())
}

/// 100.64.0.0/10 is in the list of local networks that go directly.
fn shared(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && b & 0xc0 == 64
}

/// Interface settings for `VpnService.Builder`, one `key value` line each. They match the
/// document of [`android_tun`]. All traffic goes to the engine, which sends local networks and
/// excluded domains directly.
pub fn android_vpn(dns: Option<Ipv4Addr>) -> String {
    let dns = dns.unwrap_or(DEVICE_DNS);
    format!(
        "mtu 1500\naddress 172.19.0.1 30\naddress fdfe:dcba:9876::1 126\ndns {dns}\n\
         route 0.0.0.0 0\nroute :: 0\n"
    )
}

/// Android device document for sing-box. `VpnService` owns the interface, routes and DNS and
/// keeps the app itself outside the VPN, so the engine looks up the proxy server directly.
pub fn android_tun(input: &str) -> Result<Secret<String>> {
    let (mut doc, dns) = rebuild(Engine::SingBox, input)?;
    let dns = dns.unwrap_or(DEVICE_DNS);
    bind_android(&mut doc, dns);
    tcp_dns(&mut doc, Engine::SingBox, dns)?;
    Ok(Secret::new(doc.to_string()))
}

/// The same for Xray, which needs no settings of the interface.
pub fn android_xray(input: &str) -> Result<Secret<String>> {
    let (mut doc, dns) = rebuild(Engine::Xray, input)?;
    tcp_dns(&mut doc, Engine::Xray, dns.unwrap_or(DEVICE_DNS))?;
    Ok(Secret::new(doc.to_string()))
}

/// The document of the local proxy on Android. sing-box reads the system DNS servers from
/// `/etc/resolv.conf`, which Android does not have, so it gets a server by address (#994).
/// Xray asks the system itself.
pub fn android_proxy(
    engine: Engine,
    config: Secret<String>,
    dns: Option<Ipv4Addr>,
) -> Result<Secret<String>> {
    if engine == Engine::Xray {
        return Ok(config);
    }
    let address = dns.unwrap_or(DEVICE_DNS);
    let mut doc: Value = serde_json::from_str(config.expose()).map_err(|_| Error::Schema)?;
    let dns = doc
        .as_object_mut()
        .ok_or(Error::Schema)?
        .entry("dns")
        .or_insert(Value::Null);
    if dns.is_null() {
        *dns = json!({});
    }
    let servers = dns
        .as_object_mut()
        .ok_or(Error::Schema)?
        .entry("servers")
        .or_insert(Value::Null);
    if servers.is_null() {
        *servers = json!([]);
    }
    let servers = servers.as_array_mut().ok_or(Error::Schema)?;
    if servers.is_empty() {
        // The engine would add the system servers itself.
        servers.push(json!({"type":"local"}));
    }
    for server in servers.iter_mut().filter(|s| s["type"] == "local") {
        let mut direct = json!({"type":"udp","server":address});
        // Rules refer to the server by its tag.
        if let Some(tag) = server.get("tag") {
            direct["tag"] = tag.clone();
        }
        *server = direct;
    }
    Ok(Secret::new(doc.to_string()))
}

pub(crate) fn bind_android(doc: &mut Value, dns: Ipv4Addr) {
    let tun = &mut doc["inbounds"][0];
    tun["mtu"] = json!(1500);
    tun["dns_mode"] = json!("disabled");
    // Same tag, so `default_domain_resolver` keeps pointing at it.
    doc["dns"]["servers"] = json!([{"type":"udp","tag":"local","server":dns}]);
}

/// Android device document with the OpenVPN client of sing-box (ADR-0015). All traffic goes
/// to the tunnel, as with every other profile. Private networks stay direct unless the server
/// or the file routes them.
pub fn android_openvpn(input: &ImportedProfile, routing: Routing<'_>) -> Result<Secret<String>> {
    let Credentials::OpenVpn(text) = &input.credentials else {
        return Err(Error::Credentials);
    };
    let config = crate::openvpn::parse(text.expose()).map_err(|_| Error::Credentials)?;
    let endpoint = config
        .sing_box_endpoint("proxy")
        .map_err(|_| Error::Option)?;
    let mut doc = base(Engine::SingBox, Mode::Tun, routing)?;
    // The DNS server of the profile is kept, so the user's choice does not apply here.
    bind_android(&mut doc, DEVICE_DNS);
    doc["endpoints"] = json!([endpoint]);
    // Names inside the VPN use the resolvers that the server sends for its own domains. Other
    // names go through the tunnel too, so they do not depend on what the server sends.
    let resolver = config.dns().unwrap_or(DEVICE_DNS.into()).to_string();
    let servers = doc["dns"]["servers"].as_array_mut().ok_or(Error::Schema)?;
    servers.push(json!({"type":"udp","tag":"remote","server":resolver,"detour":"proxy"}));
    servers.push(json!({"type":"openvpn","tag":"vpn","endpoint":"proxy"}));
    doc["dns"]["rules"] = json!([{"preferred_by":["vpn"],"action":"route","server":"vpn"}]);
    doc["dns"]["final"] = json!("remote");
    let rules = doc["route"]["rules"].as_array_mut().ok_or(Error::Schema)?;
    rules.insert(0, json!({"port":53,"action":"hijack-dns"}));
    rules.insert(
        1,
        json!({"ip_cidr":LOCAL,"preferred_by":["proxy"],"action":"route","outbound":"proxy"}),
    );
    Ok(Secret::new(doc.to_string()))
}

fn valid_xray_outbound(o: &Value) -> bool {
    let Some(kind) = o["protocol"].as_str() else {
        return false;
    };
    let (list, server, user): (&str, &[&str], &[&str]) = match kind {
        "socks" | "http" => ("servers", &["address", "port", "users"], &["user", "pass"]),
        "trojan" => ("servers", &["address", "port", "password"], &[]),
        "shadowsocks" => ("servers", &["address", "port", "method", "password"], &[]),
        "vless" => (
            "vnext",
            &["address", "port", "users"],
            &["id", "encryption", "flow"],
        ),
        "vmess" => (
            "vnext",
            &["address", "port", "users"],
            &["id", "alterId", "security"],
        ),
        _ => return false,
    };
    let valid_user = |u: &Value| {
        fields(u, user)
            && u.as_object().is_some_and(|m| {
                m.iter()
                    .all(|(k, v)| if k == "alterId" { v.is_u64() } else { text(v) })
            })
    };
    let valid_server = |s: &Value| {
        fields(s, server)
            && host(&s["address"])
            && port(&s["port"])
            && s.as_object().is_some_and(|m| {
                m.iter().all(|(k, v)| match k.as_str() {
                    "address" | "port" => true,
                    "users" => v
                        .as_array()
                        .is_some_and(|u| u.len() == 1 && valid_user(&u[0])),
                    _ => text(v),
                })
            })
    };
    let stream = &o["streamSettings"];
    let tls = |t: &Value, keys: &[&str]| {
        fields(t, keys)
            && t.as_object().is_some_and(|m| {
                m.iter().all(|(k, v)| match k.as_str() {
                    "useSystemCA" => v == true,
                    "alpn" => v.as_array().is_some_and(|a| a.iter().all(text)),
                    _ => text(v),
                })
            })
    };
    fields(o, &["protocol", "tag", "settings", "streamSettings"])
        && o["tag"] == "proxy"
        && fields(&o["settings"], &[list])
        && o["settings"][list]
            .as_array()
            .is_some_and(|a| a.len() == 1 && valid_server(&a[0]))
        && fields(
            stream,
            &[
                "network",
                "security",
                "wsSettings",
                "tlsSettings",
                "realitySettings",
            ],
        )
        && matches!(stream["network"].as_str(), Some("ws" | "raw"))
        && matches!(
            stream["security"].as_str(),
            Some("none" | "tls" | "reality")
        )
        && stream
            .get("wsSettings")
            .is_none_or(|w| fields(w, &["path", "host"]) && texts(w))
        && stream
            .get("tlsSettings")
            .is_none_or(|t| tls(t, &["serverName", "alpn", "fingerprint", "useSystemCA"]))
        && stream.get("realitySettings").is_none_or(|t| {
            tls(
                t,
                &["serverName", "alpn", "password", "shortId", "fingerprint"],
            )
        })
}

/// Linux interface names chosen by the helper: lowercase ASCII, at most 15 bytes.
fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Linux device document for an interface and socket mark chosen by the helper.
/// The engine never routes; the helper owns routes, rules and DNS. Engine sockets
/// carry `mark` so the helper's policy rule sends them past the tunnel.
pub fn linux_tun(
    engine: Engine,
    input: &str,
    interface: &str,
    mark: u32,
) -> Result<Secret<String>> {
    if !valid_interface(interface) || mark == 0 {
        return Err(Error::Option);
    }
    let (mut doc, dns) = rebuild(engine, input)?;
    let dns = dns.unwrap_or(DEVICE_DNS);
    match engine {
        Engine::SingBox => {
            let tun = &mut doc["inbounds"][0];
            tun["interface_name"] = json!(interface);
            tun["auto_route"] = json!(false);
            doc["route"]["default_mark"] = json!(mark);
            // Same tag, so `default_domain_resolver` keeps pointing at it.
            doc["dns"]["servers"] = json!([{"type":"udp","tag":"local","server":dns}]);
        }
        Engine::Xray => {
            doc["inbounds"][0]["settings"]["name"] = json!(interface);
            doc["dns"] = json!({"servers":[dns],"tag":"bootstrap"});
            doc["routing"]["rules"]
                .as_array_mut()
                .ok_or(Error::Schema)?
                .insert(
                    0,
                    json!({"type":"field","inboundTag":["bootstrap"],"outboundTag":"direct"}),
                );
            for outbound in doc["outbounds"]
                .as_array_mut()
                .ok_or(Error::Schema)?
                .iter_mut()
            {
                let proxy = outbound["tag"] == "proxy";
                let sockopt = &mut outbound["streamSettings"]["sockopt"];
                sockopt["mark"] = json!(mark);
                if proxy {
                    // Resolve the server name with the internal, marked resolver.
                    sockopt["domainStrategy"] = json!("UseIP");
                }
            }
        }
    }
    tcp_dns(&mut doc, engine, dns)?;
    Ok(Secret::new(doc.to_string()))
}

/// Windows aliases come from IP Helper, never from the IPC request.
pub fn windows_xray(input: &str, session: u64, uplink: &str) -> Result<Secret<String>> {
    if uplink.is_empty()
        || uplink.chars().any(char::is_control)
        || uplink.to_ascii_uppercase().starts_with("BYDLO-")
    {
        return Err(Error::Option);
    }
    let (mut doc, dns) = rebuild(Engine::Xray, input)?;
    let link = format!("BYDLO-{session:016x}");
    bind_xray(&mut doc, &link, uplink, dns.unwrap_or(DEVICE_DNS))?;
    Ok(Secret::new(doc.to_string()))
}

fn bind_xray(doc: &mut Value, link: &str, uplink: &str, dns: Ipv4Addr) -> Result<()> {
    doc["inbounds"][0]["settings"]["name"] = json!(link);
    doc["dns"] = json!({"servers":[dns],"tag":"bootstrap"});
    doc["routing"]["rules"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .insert(
            0,
            json!({"type":"field","inboundTag":["bootstrap"],"outboundTag":"direct"}),
        );
    for outbound in doc["outbounds"].as_array_mut().ok_or(Error::Schema)? {
        let proxy = outbound["tag"] == "proxy";
        let opts = &mut outbound["streamSettings"]["sockopt"];
        opts["interface"] = json!(uplink);
        if proxy {
            opts["domainStrategy"] = json!("ForceIP");
        }
    }
    tcp_dns(doc, Engine::Xray, dns)
}

/// Darwin engines allocate the requested utun unit and configure its addresses.
/// Bind outbound sockets to the original interface before installing split defaults. It may be
/// the utun of another VPN that carries the default route, but never our own `link`.
pub fn mac_tun(engine: Engine, input: &str, link: &str, uplink: &str) -> Result<Secret<String>> {
    if !link
        .strip_prefix("utun")
        .is_some_and(|s| s.parse::<u16>().is_ok())
        || !valid_interface(uplink)
        || uplink == link
    {
        return Err(Error::Option);
    }
    let (mut doc, dns) = rebuild(engine, input)?;
    let dns = dns.unwrap_or(DEVICE_DNS);
    match engine {
        Engine::SingBox => {
            let tun = &mut doc["inbounds"][0];
            tun["interface_name"] = json!(link);
            tun["mtu"] = json!(1500);
            tun["dns_mode"] = json!("disabled");
            doc["route"]["default_interface"] = json!(uplink);
            doc["dns"]["servers"] =
                json!([{"type":"udp","tag":"local","server":dns,"bind_interface":uplink}]);
            tcp_dns(&mut doc, engine, dns)?;
        }
        Engine::Xray => {
            bind_xray(&mut doc, link, uplink, dns)?;
        }
    }
    Ok(Secret::new(doc.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_generated_device_settings_can_cross_the_service_boundary() {
        let p = crate::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
            let original = generate(Engine::SingBox, &p, Mode::Tun, routing).unwrap();
            let checked = windows_tun(original.expose(), 42).unwrap();
            let doc: Value = serde_json::from_str(checked.expose()).unwrap();
            assert_eq!(
                doc["inbounds"][0]["interface_name"],
                "BYDLO-000000000000002a"
            );
            assert_eq!(doc["inbounds"][0]["auto_route"], true);
            assert!(windows_tun(checked.expose(), 1).is_err());
            for pointer in [
                "/log",
                "/outbounds/0/tls",
                "/outbounds/0/server",
                "/route",
                "/inbounds/0",
            ] {
                let mut bad: Value = serde_json::from_str(original.expose()).unwrap();
                *bad.pointer_mut(pointer).unwrap() = json!({"file":"untrusted"});
                assert!(windows_tun(&bad.to_string(), 1).is_err());
            }
        }
    }

    #[test]
    fn ipv6_can_be_left_out_of_the_tun() {
        let link = "https://user:fake-secret@example.org:443";
        let sing = sample(Engine::SingBox, link, Routing::EXCEPT_RUSSIAN);
        for checked in [
            linux_tun(Engine::SingBox, sing.expose(), "bydlo1", 1).unwrap(),
            windows_tun(sing.expose(), 1).unwrap(),
        ] {
            let mut full: Value = serde_json::from_str(checked.expose()).unwrap();
            assert_eq!(
                full["inbounds"][0]["address"],
                json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            );
            full["inbounds"][0]["address"] = json!(["172.19.0.1/30"]);
            let ipv4 = without_ipv6(&checked).unwrap();
            let ipv4: Value = serde_json::from_str(ipv4.expose()).unwrap();
            assert_eq!(ipv4, full);
        }
        let xray = sample(Engine::Xray, link, Routing::All);
        let checked = linux_tun(Engine::Xray, xray.expose(), "bydlo1", 1).unwrap();
        let ipv4 = without_ipv6(&checked).unwrap();
        let [a, b]: [Value; 2] =
            [&checked, &ipv4].map(|c| serde_json::from_str(c.expose()).unwrap());
        assert_eq!(a, b);
    }

    fn sample(engine: Engine, link: &str, routing: Routing<'_>) -> Secret<String> {
        let p = crate::import::parse_link(link).unwrap();
        generate(engine, &p, Mode::Tun, routing).unwrap()
    }

    #[test]
    fn android_document_matches_the_vpn_interface() {
        for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
            let input = sample(Engine::SingBox, "https://u:p@example.org:443", routing);
            let checked = android_tun(input.expose()).unwrap();
            let doc: Value = serde_json::from_str(checked.expose()).unwrap();
            let tun = &doc["inbounds"][0];
            assert_eq!(tun["auto_route"], false);
            assert!(tun.get("interface_name").is_none());
            let mut expected = format!("mtu {}\n", tun["mtu"]);
            for address in tun["address"].as_array().unwrap() {
                let address = address.as_str().unwrap().replace('/', " ");
                expected += &format!("address {address}\n");
            }
            let dns = doc["dns"]["servers"][0]["server"].as_str().unwrap();
            expected += &format!("dns {dns}\nroute 0.0.0.0 0\nroute :: 0\n");
            assert_eq!(android_vpn(None), expected);
            // A checked document is not a generated one and cannot be replayed.
            assert!(android_tun(checked.expose()).is_err());
        }
        let xray = sample(Engine::Xray, "https://u:p@example.org:443", Routing::All);
        assert!(android_tun(xray.expose()).is_err());
    }

    fn custom(engine: Engine) -> Rules {
        Rules {
            domains: parse_domains("example.net, bank.example").unwrap(),
            apps: match engine {
                Engine::SingBox => parse_apps("firefox.exe").unwrap(),
                Engine::Xray => Default::default(),
            },
            dns: Some([9, 9, 9, 9].into()),
        }
        .except_russian()
    }

    #[test]
    fn user_choices_reach_every_platform_document() {
        const LINK: &str = "https://u:p@example.org:443";
        for engine in [Engine::SingBox, Engine::Xray] {
            let rules = custom(engine);
            let input = sample(engine, LINK, Routing::Custom(&rules));
            let linux = linux_tun(engine, input.expose(), "bydlo1", 1).unwrap();
            let mac = mac_tun(engine, input.expose(), "utun12", "en0").unwrap();
            let windows = match engine {
                Engine::SingBox => windows_tun(input.expose(), 1).unwrap(),
                Engine::Xray => windows_xray(input.expose(), 1, "Ethernet").unwrap(),
            };
            for doc in [&linux, &mac] {
                assert_eq!(device_dns(doc).unwrap(), Ipv4Addr::new(9, 9, 9, 9));
            }
            for doc in [&linux, &mac, &windows] {
                let text = doc.expose();
                assert!(text.contains("9.9.9.9") && !text.contains("1.1.1.1"));
                assert!(text.contains("example.net") && text.contains("xn--p1ai"));
                assert_eq!(text.contains("firefox.exe"), engine == Engine::SingBox);
            }
        }
        let default = sample(Engine::SingBox, LINK, Routing::All);
        let default = linux_tun(Engine::SingBox, default.expose(), "bydlo1", 1).unwrap();
        assert_eq!(device_dns(&default).unwrap(), DEVICE_DNS);
    }

    /// The documents of all platforms for one profile.
    fn documents(engine: Engine, link: &str, routing: Routing<'_>) -> [Value; 4] {
        let input = sample(engine, link, routing);
        let input = input.expose();
        let (windows, android) = match engine {
            Engine::SingBox => (windows_tun(input, 1), android_tun(input)),
            Engine::Xray => (windows_xray(input, 1, "Ethernet"), android_xray(input)),
        };
        [
            linux_tun(engine, input, "bydlo1", 1),
            mac_tun(engine, input, "utun12", "en0"),
            android,
            windows,
        ]
        .map(|doc| serde_json::from_str(doc.unwrap().expose()).unwrap())
    }

    #[test]
    fn a_proxy_without_udp_gets_dns_over_tcp_on_every_platform() {
        for link in ["https://u:p@example.org:443", "socks://example.org:1080"] {
            for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
                for (at, doc) in documents(Engine::SingBox, link, routing).iter().enumerate() {
                    let server =
                        json!({"type":"tcp","tag":"remote","server":DEVICE_DNS,"detour":"proxy"});
                    assert_eq!(doc["dns"]["servers"][1], server);
                    assert_eq!(doc["dns"]["final"], "remote");
                    // The name of the proxy server is still looked up directly.
                    assert_eq!(doc["route"]["default_domain_resolver"], "local");
                    // sing-box takes the queries itself on Windows.
                    if at < 3 {
                        let rule = json!({"port":53,"action":"hijack-dns"});
                        assert_eq!(doc["route"]["rules"][1], rule);
                    }
                }
                for doc in documents(Engine::Xray, link, routing) {
                    let dns = &doc["outbounds"][2];
                    assert_eq!(dns["settings"]["rewriteNetwork"], "tcp");
                    assert_eq!(dns["streamSettings"]["sockopt"]["dialerProxy"], "proxy");
                    let rules = doc["routing"]["rules"].as_array().unwrap();
                    let at = rules.iter().position(|r| r["port"] == 53).unwrap();
                    assert_eq!(rules[at]["outboundTag"], "dns");
                    assert_eq!(rules[at - 1]["ip"], json!(LOCAL));
                    // Only the lookup of the proxy server and local networks come first.
                    assert!(rules[..at].iter().all(|r| r["outboundTag"] == "direct"));
                    assert!(at <= 2);
                }
            }
        }
    }

    #[test]
    fn other_profiles_and_a_private_dns_server_keep_their_dns() {
        let trojan = "trojan://fake-secret@example.org:443";
        for doc in documents(Engine::Xray, trojan, Routing::All) {
            assert_eq!(doc["outbounds"].as_array().unwrap().len(), 2);
        }
        let private = Rules {
            dns: Some([192, 168, 1, 1].into()),
            ..Rules::default()
        };
        let http = "https://u:p@example.org:443";
        for (link, routing) in [(trojan, Routing::All), (http, Routing::Custom(&private))] {
            for doc in &documents(Engine::SingBox, link, routing)[..3] {
                assert_eq!(doc["dns"]["servers"].as_array().unwrap().len(), 1);
                assert_eq!(doc["route"]["rules"].as_array().unwrap().len(), 1);
            }
        }
    }

    #[test]
    fn windows_default_dns_is_tunnelled_but_bootstrap_is_direct() {
        let input = sample(Engine::SingBox, "https://u:p@example.org:443", Routing::All);
        let doc = windows_tun(input.expose(), 1).unwrap();
        let doc: Value = serde_json::from_str(doc.expose()).unwrap();
        assert_eq!(doc["dns"]["final"], "remote");
        assert_eq!(
            doc["dns"]["servers"][1],
            json!({
                "type":"tcp","tag":"remote","server":DEVICE_DNS,"detour":"proxy"
            })
        );
        assert_eq!(doc["route"]["default_domain_resolver"], "local");
        assert_eq!(
            doc["dns"]["servers"][0],
            json!({"type":"local","tag":"local"})
        );
    }

    #[test]
    fn windows_sends_a_public_dns_server_through_the_vpn() {
        for (dns, tunnelled) in [
            ([9, 9, 9, 9], true),
            ([192, 168, 1, 1], false),
            ([100, 64, 0, 1], false),
        ] {
            let rules = Rules {
                dns: Some(dns.into()),
                ..Rules::default()
            };
            let input = sample(
                Engine::SingBox,
                "https://u:p@example.org:443",
                Routing::Custom(&rules),
            );
            let doc = windows_tun(input.expose(), 1).unwrap();
            let doc: Value = serde_json::from_str(doc.expose()).unwrap();
            assert_eq!(doc["dns"]["final"] == "remote", tunnelled);
            assert_eq!(doc["route"]["default_domain_resolver"], "local");
        }
    }

    #[test]
    fn helper_refuses_rules_that_the_application_cannot_create() {
        for engine in [Engine::SingBox, Engine::Xray] {
            let rules = custom(engine);
            let input = sample(
                engine,
                "https://u:p@example.org:443",
                Routing::Custom(&rules),
            );
            let good: Value = serde_json::from_str(input.expose()).unwrap();
            let edits: &[(&str, Value)] = match engine {
                Engine::SingBox => &[
                    ("/dns/servers/0/server", json!("127.0.0.1")),
                    ("/dns/servers/0/server", json!("dns.example.org")),
                    ("/dns/servers/0/type", json!("dhcp")),
                    ("/route/rules/1/process_name", json!(["/usr/bin/curl"])),
                    ("/route/rules/1/process_name", json!([])),
                    ("/route/rules/1/outbound", json!("proxy")),
                    ("/route/rules/3/domain_suffix", json!(["*"])),
                    ("/route/rules/3/domain_suffix", json!([1])),
                    ("/route/rules/3/domain_suffix", json!(["B.org", "a.org"])),
                    ("/route/rules/3/action", json!("reject")),
                ],
                Engine::Xray => &[
                    ("/dns/servers/0", json!("127.0.0.1")),
                    ("/dns/servers/0", json!({"address":"9.9.9.9"})),
                    ("/routing/rules/1/domain", json!(["regexp:.*"])),
                    ("/routing/rules/1/domain", json!(["domain:a b"])),
                    ("/routing/rules/1/outboundTag", json!("proxy")),
                ],
            };
            for (pointer, value) in edits {
                let mut bad = good.clone();
                *bad.pointer_mut(pointer).unwrap() = value.clone();
                assert!(
                    rebuild(engine, &bad.to_string()).is_err(),
                    "{pointer} {value}"
                );
            }
            // One more rule, even a harmless one, is not ours.
            let section = if engine == Engine::Xray {
                "routing"
            } else {
                "route"
            };
            let mut bad = good.clone();
            let rules = bad[section]["rules"].as_array_mut().unwrap();
            rules.push(rules[0].clone());
            assert!(rebuild(engine, &bad.to_string()).is_err());
        }
    }

    #[test]
    fn android_proxy_never_depends_on_resolv_conf() {
        let run = |engine, text: &str, dns| {
            let doc = android_proxy(engine, Secret::new(text.into()), dns);
            doc.map(|doc| serde_json::from_str::<Value>(doc.expose()).unwrap())
        };
        let udp = json!([{"type":"udp","server":"1.1.1.1"}]);
        for text in ["{}", r#"{"dns":null}"#, r#"{"dns":{"servers":[]}}"#] {
            assert_eq!(
                run(Engine::SingBox, text, None).unwrap()["dns"]["servers"],
                udp
            );
        }
        let text = r#"{"dns":{"servers":[{"type":"local","tag":"a","prefer_go":true},
            {"type":"tls","tag":"b","server":"9.9.9.9"}],"final":"b"}}"#;
        let doc = run(Engine::SingBox, text, Some([8, 8, 4, 4].into())).unwrap();
        assert_eq!(
            doc["dns"],
            json!({"servers":[{"type":"udp","tag":"a","server":"8.8.4.4"},
                {"type":"tls","tag":"b","server":"9.9.9.9"}],"final":"b"})
        );
        for text in ["[]", r#"{"dns":1}"#, r#"{"dns":{"servers":{}}}"#] {
            assert!(run(Engine::SingBox, text, None).is_err());
        }
        assert_eq!(run(Engine::Xray, "{}", None).unwrap(), json!({}));
    }

    #[test]
    fn android_openvpn_routes_the_device_and_keeps_private_networks_of_the_server() {
        let text = "client\ndev tun\nremote vpn.example.org 1194\ndhcp-option DNS 10.8.0.1\n\
                    <ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n\
                    <auth-user-pass>\nuser\nfake-secret\n</auth-user-pass>\n";
        let import = |text: &str| {
            let config = crate::openvpn::parse(text).unwrap();
            config.into_profile(None).unwrap()
        };
        let profile = import(text);
        for (routing, rules) in [(Routing::All, 3), (Routing::EXCEPT_RUSSIAN, 5)] {
            let doc = android_openvpn(&profile, routing).unwrap();
            let doc: Value = serde_json::from_str(doc.expose()).unwrap();
            assert_eq!(doc["endpoints"][0]["tag"], "proxy");
            assert_eq!(doc["endpoints"][0]["password"], "fake-secret");
            assert_eq!(doc["outbounds"].as_array().unwrap().len(), 1);
            assert_eq!(doc["route"]["final"], "proxy");
            let found = doc["route"]["rules"].as_array().unwrap();
            assert_eq!(found.len(), rules);
            assert_eq!(found[0]["action"], "hijack-dns");
            assert_eq!(found[1]["outbound"], "proxy");
            assert_eq!(found[2]["outbound"], "direct");
            assert_eq!(doc["inbounds"][0]["mtu"], 1500);
            let dns = &doc["dns"];
            assert_eq!(dns["servers"][0]["server"], "1.1.1.1");
            assert!(dns["servers"][0].get("detour").is_none());
            assert_eq!(dns["servers"][1]["server"], "10.8.0.1");
            assert_eq!(dns["servers"][1]["detour"], "proxy");
            assert_eq!(dns["final"], "remote");
        }
        let unsupported = import(&format!("route-nopull\n{text}"));
        assert_eq!(
            android_openvpn(&unsupported, Routing::All).err(),
            Some(Error::Option)
        );
        let other = crate::import::parse_link("https://u:p@example.org:443").unwrap();
        assert_eq!(
            android_openvpn(&other, Routing::All).err(),
            Some(Error::Credentials)
        );
    }

    #[test]
    fn windows_xray_binds_bootstrap_and_proxy_to_the_original_interface() {
        for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
            let input = sample(Engine::Xray, "https://u:p@example.org:443", routing);
            let checked = windows_xray(input.expose(), 42, "Ethernet 2").unwrap();
            let doc: Value = serde_json::from_str(checked.expose()).unwrap();
            assert_eq!(
                doc["inbounds"][0]["settings"]["name"],
                "BYDLO-000000000000002a"
            );
            assert_eq!(doc["routing"]["rules"][0]["outboundTag"], "direct");
            for o in &doc["outbounds"].as_array().unwrap()[..2] {
                assert_eq!(o["streamSettings"]["sockopt"]["interface"], "Ethernet 2");
            }
            assert_eq!(
                doc["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
                "ForceIP"
            );
            assert!(windows_xray(checked.expose(), 1, "Ethernet").is_err());
            assert!(windows_xray(input.expose(), 1, "bydlo-42").is_err());
            let mut bad: Value = serde_json::from_str(input.expose()).unwrap();
            bad["inbounds"][0]["settings"]["autoSystemRoutingTable"] = json!(["0.0.0.0/0"]);
            assert!(windows_xray(&bad.to_string(), 1, "Ethernet").is_err());
        }
    }

    #[test]
    fn linux_device_documents_mark_engine_sockets_and_never_route() {
        let links = [
            "https://user:fake-secret@example.org:443",
            "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=reality&pbk=fake-key&sid=ab&type=tcp&flow=xtls-rprx-vision",
            "trojan://fake-secret@example.org:443?type=ws&path=%2Fws&host=cdn.example.org",
        ];
        for engine in [Engine::SingBox, Engine::Xray] {
            for link in links {
                for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
                    let original = sample(engine, link, routing);
                    let mac = mac_tun(engine, original.expose(), "utun12", "en0").unwrap();
                    assert!(mac.expose().contains("utun12") && mac.expose().contains("en0"));
                    assert!(mac_tun(engine, original.expose(), "en1", "en0").is_err());
                    // Another VPN owns the default route. The own interface is never the uplink.
                    let nested = mac_tun(engine, original.expose(), "utun12", "utun4").unwrap();
                    assert!(nested.expose().contains("utun4"));
                    assert!(mac_tun(engine, original.expose(), "utun12", "utun12").is_err());
                    let checked = linux_tun(engine, original.expose(), "bydlo0000002a", 0x6279)
                        .unwrap_or_else(|e| panic!("{engine:?} {link}: {e}"));
                    let doc: Value = serde_json::from_str(checked.expose()).unwrap();
                    match engine {
                        Engine::SingBox => {
                            assert_eq!(doc["inbounds"][0]["interface_name"], "bydlo0000002a");
                            assert_eq!(doc["inbounds"][0]["auto_route"], false);
                            assert_eq!(doc["route"]["default_mark"], 0x6279);
                            assert!(doc["route"].get("auto_detect_interface").is_none());
                            assert_eq!(doc["dns"]["servers"][0]["server"], "1.1.1.1");
                        }
                        Engine::Xray => {
                            assert_eq!(doc["inbounds"][0]["settings"]["name"], "bydlo0000002a");
                            for o in &doc["outbounds"].as_array().unwrap()[..2] {
                                assert_eq!(o["streamSettings"]["sockopt"]["mark"], 0x6279);
                            }
                            assert_eq!(doc["routing"]["rules"][0]["outboundTag"], "direct");
                            assert_eq!(doc["dns"]["tag"], "bootstrap");
                        }
                    }
                    // A checked document is not a generated one and cannot be replayed.
                    assert!(linux_tun(engine, checked.expose(), "bydlo1", 1).is_err());
                }
            }
        }
    }

    #[test]
    fn linux_device_refuses_foreign_fields_names_and_engines() {
        let sing = sample(Engine::SingBox, "https://u:p@example.org:443", Routing::All);
        let xray = sample(Engine::Xray, "https://u:p@example.org:443", Routing::All);
        for name in ["", "eth0 ", "BYDLO", "bydlo0123456789ab", "../x"] {
            assert!(
                linux_tun(Engine::SingBox, sing.expose(), name, 1).is_err(),
                "{name:?}"
            );
        }
        assert!(linux_tun(Engine::SingBox, sing.expose(), "bydlo1", 0).is_err());
        assert!(linux_tun(Engine::Xray, sing.expose(), "bydlo1", 1).is_err());
        assert!(linux_tun(Engine::SingBox, xray.expose(), "bydlo1", 1).is_err());
        for pointer in [
            "/log",
            "/routing",
            "/inbounds/0",
            "/outbounds/0/settings",
            "/outbounds/0/streamSettings",
            "/outbounds/0/settings/servers/0/users/0",
            "/outbounds/1",
        ] {
            let mut bad: Value = serde_json::from_str(xray.expose()).unwrap();
            *bad.pointer_mut(pointer).unwrap() = json!({"file":"untrusted"});
            assert!(
                linux_tun(Engine::Xray, &bad.to_string(), "bydlo1", 1).is_err(),
                "{pointer}"
            );
        }
        let mut extra: Value = serde_json::from_str(xray.expose()).unwrap();
        extra["outbounds"][0]["streamSettings"]["sockopt"] = json!({"interface":"eth0"});
        assert!(linux_tun(Engine::Xray, &extra.to_string(), "bydlo1", 1).is_err());
    }
}
