//! DPI bypass on Android (ADR-0020): ByeDPI is a SOCKS server that changes the first packets of
//! a connection, and sing-box passes the traffic of the VPN interface to it. Nothing leaves the
//! device through a server.
use crate::{
    engine::Engine,
    generate::{self, DEVICE_DNS, Error, Mode, Routing},
    profile::Secret,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{net::Ipv4Addr, sync::LazyLock};

/// The e2e test of the library reads the same file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Presets {
    /// Options of every strategy: no name lookups and no UDP, sing-box does both.
    args: Vec<String>,
    strategies: Vec<Preset>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Preset {
    id: String,
    args: Vec<String>,
}

static PRESETS: LazyLock<Presets> =
    LazyLock::new(|| serde_json::from_str(include_str!("byedpi.json")).unwrap_or_default());

/// One of the embedded presets. A saved name never selects options from outside the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strategy(&'static str);

impl Strategy {
    pub const AUTO: Self = Self("auto");

    pub fn all() -> impl Iterator<Item = Self> {
        PRESETS.strategies.iter().map(|preset| Self(&preset.id))
    }
    pub fn named(id: &str) -> Option<Self> {
        Self::all().find(|strategy| strategy.0 == id)
    }
    pub fn id(self) -> &'static str {
        self.0
    }
}

impl Serialize for Strategy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}
impl<'de> Deserialize<'de> for Strategy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = String::deserialize(deserializer)?;
        Self::named(&id).ok_or_else(|| serde::de::Error::custom("unknown ByeDPI strategy"))
    }
}

/// The document of sing-box. The library writes the port of ByeDPI into the first outbound.
/// ByeDPI works only with TCP: browsers fall back to it when QUIC is refused, and other UDP
/// traffic, including DNS, goes directly.
fn sing_box(routing: Routing<'_>) -> Result<serde_json::Value, Error> {
    let mut doc = generate::base(Engine::SingBox, Mode::Tun, routing)?;
    let dns = match routing {
        Routing::Custom(rules) => rules.dns,
        _ => None,
    };
    generate::bind_android(&mut doc, dns.unwrap_or(DEVICE_DNS));
    doc["inbounds"][0]["address"] = json!(["172.19.0.1/30"]);
    doc["outbounds"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .insert(
            0,
            json!({"type":"socks","tag":"proxy","server":"127.0.0.1"}),
        );
    doc["route"]["rules"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .extend([
            json!({"network":"udp","port":443,"action":"reject","no_drop":true}),
            json!({"network":"udp","action":"route","outbound":"direct"}),
        ]);
    Ok(doc)
}

/// The configuration for `components/android-engines/byedpi.go`.
pub fn config(strategy: Strategy, routing: Routing<'_>) -> Result<Secret<String>, Error> {
    let preset = PRESETS
        .strategies
        .iter()
        .find(|preset| preset.id == strategy.0)
        .ok_or(Error::Schema)?;
    let args: Vec<_> = PRESETS.args.iter().chain(&preset.args).collect();
    let config = json!({"args":args,"box":sing_box(routing)?});
    Ok(Secret::new(config.to_string()))
}

/// Interface settings, see [`generate::android_vpn`]. Without an IPv6 address Android refuses
/// IPv6 inside the VPN, so apps use IPv4. ByeDPI would accept an IPv6 connection even on a
/// network without IPv6, and the app would never try the other address.
pub fn interface(dns: Option<Ipv4Addr>) -> String {
    let dns = dns.unwrap_or(DEVICE_DNS);
    format!("mtu 1500\naddress 172.19.0.1 30\ndns {dns}\nroute 0.0.0.0 0\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate::Rules;
    use serde_json::Value;

    fn parsed(strategy: Strategy, routing: Routing<'_>) -> Value {
        serde_json::from_str(config(strategy, routing).unwrap().expose()).unwrap()
    }

    #[test]
    fn presets_are_complete_and_only_embedded_names_are_accepted() {
        let ids: Vec<_> = Strategy::all().map(Strategy::id).collect();
        assert_eq!(ids, ["auto", "split", "disorder", "tlsrec", "oob"]);
        assert_eq!(Strategy::named("auto"), Some(Strategy::AUTO));
        assert_eq!(Strategy::named("-w/data"), None);
        assert!(serde_json::from_str::<Strategy>("\"general\"").is_err());
        assert_eq!(serde_json::to_string(&Strategy::AUTO).unwrap(), "\"auto\"");
        for strategy in Strategy::all() {
            let config = parsed(strategy, Routing::All);
            let args = config["args"].as_array().unwrap();
            assert_eq!(args[..2], ["-N", "-U"]);
            assert!(args.len() > PRESETS.args.len());
            // No files, no other listening address, no background process.
            for forbidden in ["-w", "-y", "-l", "-H", "-j", "-P", "-i", "-p", "-D", "-E"] {
                assert!(!args.iter().any(|arg| arg == forbidden), "{forbidden}");
            }
        }
    }

    #[test]
    fn tcp_goes_through_byedpi_and_quic_is_refused() {
        let doc = &parsed(Strategy::AUTO, Routing::All)["box"];
        assert_eq!(doc["outbounds"][0]["type"], "socks");
        assert_eq!(doc["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(doc["route"]["final"], "proxy");
        assert_eq!(doc["inbounds"][0]["address"], json!(["172.19.0.1/30"]));
        let rules = doc["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["outbound"], "direct");
        assert_eq!(rules[1]["action"], "reject");
        assert_eq!(rules[2]["network"], "udp");
    }

    #[test]
    fn exclusions_and_dns_of_the_user_apply() {
        let rules = Rules {
            domains: [String::from("example.org")].into(),
            dns: Some(Ipv4Addr::new(9, 9, 9, 9)),
            ..Rules::default()
        };
        let doc = &parsed(Strategy::AUTO, Routing::Custom(&rules))["box"];
        assert_eq!(doc["dns"]["servers"][0]["server"], "9.9.9.9");
        let list = doc["route"]["rules"].as_array().unwrap();
        let place = |key: &str| {
            list.iter()
                .position(|rule| rule.get(key).is_some())
                .unwrap()
        };
        // QUIC of an excluded site stays untouched.
        assert!(place("domain_suffix") < place("port"));
        assert!(interface(rules.dns).contains("dns 9.9.9.9\n"));
    }

    #[test]
    fn interface_has_no_ipv6() {
        let text = interface(None);
        assert!(text.contains("dns 1.1.1.1\n") && text.contains("route 0.0.0.0 0\n"));
        assert!(!text.contains("::"));
    }
}
