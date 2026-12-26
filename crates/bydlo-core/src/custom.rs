//! The user's own sing-box or Xray JSON (#783). The limits are described in ADR-0017.
//!
//! Such a document can name files, open ports and create network interfaces, so everything
//! that is not known to be harmless is refused. The listener is always ours. The document runs
//! without administrator rights as a local proxy, and the helper never accepts it.
use crate::{
    engine::Engine,
    limits::CONFIG_BYTES,
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret},
};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, num::NonZeroU16};
use thiserror::Error;

/// Never contains text from the document.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Refused {
    #[error("not a sing-box or Xray document with outbounds")]
    Format,
    #[error("a section that BYDLO does not allow")]
    Section,
    #[error("an inbound other than a proxy on a loopback address")]
    Inbound,
    #[error("an outbound or DNS server type that BYDLO does not allow")]
    Kind,
    #[error("a reference to a file, a remote list or an environment variable")]
    File,
}
type Result<T> = std::result::Result<T, Refused>;

const SING_BOX: &[&str] = &["$schema", "log", "dns", "inbounds", "outbounds", "route"];
const XRAY: &[&str] = &[
    "remarks",
    "version",
    "log",
    "dns",
    "inbounds",
    "outbounds",
    "routing",
    "policy",
    "observatory",
    "burstObservatory",
];
const SING_BOX_OUTBOUNDS: &[&str] = &[
    "direct",
    "block",
    "selector",
    "urltest",
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "anytls",
    "shadowtls",
    "hysteria",
    "hysteria2",
    "tuic",
    "ssh",
];
const XRAY_OUTBOUNDS: &[&str] = &[
    "freedom",
    "blackhole",
    "dns",
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
];
const SING_BOX_DNS: &[&str] = &[
    "local", "hosts", "tcp", "udp", "tls", "quic", "https", "h3", "fakeip",
];
/// Keys that the checks below look up by their exact name.
const WATCHED: &[&str] = &[
    "type",
    "protocol",
    "listen",
    "tag",
    "servers",
    "rule_set",
    "inbounds",
    "outbounds",
    "dns",
    "route",
    "routing",
    "log",
];

/// Which engine the text is written for, if it is such a document at all.
pub fn detect(text: &str) -> Option<Engine> {
    if !text.trim_start().starts_with('{') || text.len() > CONFIG_BYTES {
        return None;
    }
    let doc: Value = serde_json::from_str(text).ok()?;
    let first = doc.get("outbounds")?.as_array()?.first()?;
    if first.get("type").is_some_and(Value::is_string) {
        Some(Engine::SingBox)
    } else if first.get("protocol").is_some_and(Value::is_string) {
        Some(Engine::Xray)
    } else {
        None
    }
}

/// A profile that keeps the whole text as one secret. Without a file name the profile is
/// named after the `remarks` of the document.
pub fn profile(engine: Engine, text: &str, name: Option<String>) -> Result<ImportedProfile> {
    let doc = check(engine, text)?;
    let remarks = doc.get("remarks").and_then(Value::as_str);
    let name = name
        .or_else(|| remarks.map(str::to_owned))
        .map(|name| name.chars().filter(|c| !c.is_control()).take(80).collect())
        .filter(|name: &String| !name.trim().is_empty())
        .unwrap_or_else(|| "JSON".into());
    Ok(ImportedProfile {
        profile: Profile {
            name: Some(name),
            // The servers are part of the secret. Nothing connects to this placeholder.
            host: "localhost".into(),
            port: NonZeroU16::MIN,
            protocol: Protocol::Custom { engine },
            transport: None,
            security: None,
            server_name: None,
        },
        credentials: Credentials::Custom(Secret::new(text.to_owned())),
        options: Secret::new(Vec::new()),
    })
}

/// The document for the engine: checked again, with our listener and without its log.
pub(crate) fn config(engine: Engine, text: &str, port: NonZeroU16) -> Result<Secret<String>> {
    let mut doc = check(engine, text)?;
    // Rules may refer to the listener by its tag.
    let tag = doc["inbounds"][0]["tag"].as_str().map(str::to_owned);
    let (mut inbound, log) = match engine {
        Engine::SingBox => (
            json!({"type":"mixed","listen":"127.0.0.1","listen_port":port}),
            json!({"disabled":true}),
        ),
        Engine::Xray => (
            json!({"protocol":"mixed","listen":"127.0.0.1","port":port,"settings":{"udp":true}}),
            json!({"loglevel":"none"}),
        ),
    };
    if let Some(tag) = tag {
        inbound["tag"] = json!(tag);
    }
    doc["inbounds"] = json!([inbound]);
    doc["log"] = log;
    Ok(Secret::new(doc.to_string()))
}

pub(crate) fn check(engine: Engine, text: &str) -> Result<Value> {
    if text.len() > CONFIG_BYTES {
        return Err(Refused::Format);
    }
    let doc: Value = serde_json::from_str(text).map_err(|_| Refused::Format)?;
    names(&doc)?;
    let fields = doc.as_object().ok_or(Refused::Format)?;
    let (sections, kind, outbounds) = match engine {
        Engine::SingBox => (SING_BOX, "type", SING_BOX_OUTBOUNDS),
        Engine::Xray => (XRAY, "protocol", XRAY_OUTBOUNDS),
    };
    if fields.keys().any(|key| !sections.contains(&key.as_str())) {
        return Err(Refused::Section);
    }
    let list = |key: &str| match fields.get(key) {
        None | Some(Value::Null) => Ok(&[][..]),
        Some(Value::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(Refused::Format),
    };
    for item in list("inbounds")? {
        let known = matches!(item[kind].as_str(), Some("mixed" | "socks" | "http"));
        // Without an address both engines listen on every interface.
        let local = matches!(item["listen"].as_str(), Some("127.0.0.1" | "::1"));
        if !known || !local {
            return Err(Refused::Inbound);
        }
    }
    let items = list("outbounds")?;
    if items.is_empty() {
        return Err(Refused::Format);
    }
    for item in items {
        let name = item[kind].as_str().ok_or(Refused::Format)?;
        if !outbounds.contains(&name) {
            return Err(Refused::Kind);
        }
    }
    match engine {
        Engine::SingBox => {
            if let Some(dns) = fields.get("dns").filter(|dns| !dns.is_null()) {
                let servers: &[Value] = match &dns["servers"] {
                    Value::Null => &[],
                    Value::Array(servers) => servers,
                    _ => return Err(Refused::Format),
                };
                if !servers.iter().all(|server| {
                    server["type"]
                        .as_str()
                        .is_some_and(|name| SING_BOX_DNS.contains(&name))
                }) {
                    return Err(Refused::Kind);
                }
            }
            sing_box_files(&doc, "")?;
        }
        Engine::Xray => xray_files(&doc)?,
    }
    Ok(doc)
}

/// Go matches field names without case, and the last of two equal names wins. Refuse
/// everything that the engine could read differently from the checks here.
fn names(value: &Value) -> Result<()> {
    match value {
        Value::Object(fields) => {
            let mut seen = HashSet::new();
            for (key, value) in fields {
                let lower = key.to_lowercase();
                // Both letters fold to ASCII in Go: U+017F to "s" and U+212A to "k".
                if key.contains(['\u{17f}', '\u{212a}'])
                    || (lower != *key && WATCHED.contains(&lower.as_str()))
                    || !seen.insert(lower)
                {
                    return Err(Refused::Format);
                }
                names(value)?;
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(names),
        _ => Ok(()),
    }
}

/// `parent` is the lower-case name of the field that holds `value`.
fn sing_box_files(value: &Value, parent: &str) -> Result<()> {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                let key = key.to_lowercase();
                let file = match key.as_str() {
                    // A rule condition, not a file to open.
                    "process_path" => false,
                    "path" => !url_path(fields, parent),
                    "netns" => true,
                    // A name of a list in a rule, or the list itself.
                    "rule_set" => remote_list(value),
                    "plugin_opts" => plugin_file(value),
                    _ => ["_path", "_directory", "_file", "_files"]
                        .iter()
                        .any(|suffix| key.ends_with(suffix)),
                };
                if file {
                    return Err(Refused::File);
                }
                sing_box_files(value, &key)?;
            }
            Ok(())
        }
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| sing_box_files(item, parent)),
        _ => Ok(()),
    }
}

/// `path` is part of a URL in transports and in DNS over HTTPS.
fn url_path(fields: &Map<String, Value>, parent: &str) -> bool {
    parent == "transport"
        || (parent == "servers"
            && matches!(
                fields.get("type").and_then(Value::as_str),
                Some("https" | "h3")
            ))
}

/// The engine would download a remote list by itself, past the request journal.
fn remote_list(value: &Value) -> bool {
    let external = |item: &Value| {
        item.as_object().is_some_and(|fields| {
            fields
                .get("type")
                .is_some_and(|kind| kind.as_str() != Some("inline"))
        })
    };
    external(value)
        || value
            .as_array()
            .is_some_and(|items| items.iter().any(external))
}

/// `v2ray-plugin` takes options like `tls;cert=/path`, with `\` before special characters.
fn plugin_file(value: &Value) -> bool {
    value.as_str().is_some_and(|options| {
        options.replace('\\', "").split(';').any(|option| {
            let name = option.split('=').next().unwrap_or_default();
            name.trim().eq_ignore_ascii_case("cert")
        })
    })
}

fn xray_files(value: &Value) -> Result<()> {
    match value {
        Value::Object(fields) => fields.iter().try_for_each(|(key, value)| {
            let key = key.to_lowercase();
            // A VLESS outbound with `reverse` lets the server open connections from here.
            if key == "reverse" {
                return Err(Refused::Section);
            }
            // `webhook` in a routing rule reports connections to any address, `script` is a
            // Lua file, and the xdrive transport can keep its data in a local folder.
            // `bbrProfile` is a name, not a file.
            if (key.ends_with("file") && !key.ends_with("profile"))
                || ["masterkeylog", "webhook", "script", "xdrivesettings"].contains(&key.as_str())
            {
                return Err(Refused::File);
            }
            xray_files(value)
        }),
        Value::Array(items) => items.iter().try_for_each(xray_files),
        // Lists may be written as one string separated by commas.
        Value::String(text) => {
            let external = text.split(',').any(|part| {
                let part = part.trim().trim_start_matches('!').to_ascii_lowercase();
                ["ext:", "ext-domain:", "ext-ip:", "env:"]
                    .iter()
                    .any(|prefix| part.starts_with(prefix))
            });
            if external { Err(Refused::File) } else { Ok(()) }
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate::{Mode, Routing, generate};

    const SING: &str = r#"{
      "log": {"level": "trace", "output": "box.log"},
      "dns": {"servers": [{"type": "https", "tag": "d", "server": "1.1.1.1", "path": "/dns-query"}]},
      "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 9}],
      "outbounds": [
        {"type": "vless", "tag": "a", "server": "example.org", "server_port": 443,
         "uuid": "fake-secret", "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "h"}}},
        {"type": "urltest", "tag": "best", "outbounds": ["a"]}],
      "route": {"final": "best", "rule_set": [{"type": "inline", "tag": "l", "rules": []}],
        "rules": [{"inbound": "in", "rule_set": "l", "process_path": ["/bin/x"], "outbound": "a"}]}
    }"#;
    const XRAY_DOC: &str = r#"{
      "remarks": "Office",
      "inbounds": [{"protocol": "http", "tag": "in", "listen": "::1", "port": 9}],
      "outbounds": [{"protocol": "vless", "settings": {"vnext": []},
        "streamSettings": {"wsSettings": {"path": "/ws"}}}],
      "routing": {"rules": [{"domain": ["geosite:cn"], "ip": "geoip:private", "outboundTag": "x"}]}
    }"#;

    fn edited(text: &str, pointer: &str, key: &str, value: Value) -> String {
        let mut doc: Value = serde_json::from_str(text).unwrap();
        doc.pointer_mut(pointer).unwrap()[key] = value;
        doc.to_string()
    }

    #[test]
    fn the_listener_is_always_ours() {
        let port = NonZeroU16::new(2080).unwrap();
        for (engine, text, kind) in [
            (Engine::SingBox, SING, "mixed"),
            (Engine::Xray, XRAY_DOC, "mixed"),
        ] {
            assert_eq!(detect(text), Some(engine));
            let input = profile(engine, text, None).unwrap();
            let doc = generate(engine, &input, Mode::Proxy(port), Routing::All).unwrap();
            let doc: Value = serde_json::from_str(doc.expose()).unwrap();
            let inbounds = doc["inbounds"].as_array().unwrap();
            assert_eq!(inbounds.len(), 1);
            assert_eq!(inbounds[0]["listen"], "127.0.0.1");
            assert_eq!(inbounds[0]["tag"], "in");
            let (name, number) = match engine {
                Engine::SingBox => ("type", "listen_port"),
                Engine::Xray => ("protocol", "port"),
            };
            assert_eq!(inbounds[0][name], kind);
            assert_eq!(inbounds[0][number], 2080);
            // The log never reaches a file or our output.
            assert!(!doc["log"].to_string().contains("box.log"));
            // Never in device mode and never in the other engine.
            assert!(generate(engine, &input, Mode::Tun, Routing::All).is_err());
            let other = if engine == Engine::Xray {
                Engine::SingBox
            } else {
                Engine::Xray
            };
            assert!(generate(other, &input, Mode::Proxy(port), Routing::All).is_err());
        }
        // A document without a listener gets one.
        let bare = r#"{"outbounds":[{"type":"direct"}]}"#;
        let doc = config(Engine::SingBox, bare, port).unwrap();
        assert!(doc.expose().contains("\"listen\":\"127.0.0.1\""));
    }

    #[test]
    fn the_text_is_a_secret_and_the_name_is_public() {
        let input = profile(Engine::Xray, XRAY_DOC, None).unwrap();
        assert_eq!(input.profile.name.as_deref(), Some("Office"));
        assert!(!format!("{:?}", input.profile).contains("vnext"));
        let named = profile(Engine::SingBox, SING, Some("file".into())).unwrap();
        assert_eq!(named.profile.name.as_deref(), Some("file"));
        let Credentials::Custom(text) = &named.credentials else {
            panic!("a secret document")
        };
        assert_eq!(text.expose(), SING);
        assert!(crate::share::link(&named).is_none());
    }

    #[test]
    fn dangerous_sing_box_fields_are_refused() {
        let inbound = |extra: Value| {
            let mut item = json!({"type":"mixed","listen":"127.0.0.1","listen_port":9});
            for (key, value) in extra.as_object().unwrap() {
                item[key] = value.clone();
            }
            json!([item])
        };
        for (pointer, key, value, reason) in [
            (
                "",
                "experimental",
                json!({"clash_api":{}}),
                Refused::Section,
            ),
            ("", "Experimental", json!({}), Refused::Section),
            ("", "services", json!([]), Refused::Section),
            ("", "endpoints", json!([]), Refused::Section),
            ("", "ntp", json!({"enabled":true}), Refused::Section),
            ("", "certificate", json!({}), Refused::Section),
            (
                "",
                "inbounds",
                inbound(json!({"listen":"0.0.0.0"})),
                Refused::Inbound,
            ),
            (
                "",
                "inbounds",
                inbound(json!({"listen":"::"})),
                Refused::Inbound,
            ),
            (
                "",
                "inbounds",
                inbound(json!({"listen":null})),
                Refused::Inbound,
            ),
            (
                "",
                "inbounds",
                inbound(json!({"type":"tun"})),
                Refused::Inbound,
            ),
            (
                "",
                "inbounds",
                inbound(json!({"type":"vless"})),
                Refused::Inbound,
            ),
            ("/outbounds/0", "type", json!("tor"), Refused::Kind),
            ("/outbounds/0", "type", json!("wireguard"), Refused::Kind),
            ("/dns/servers/0", "type", json!("dhcp"), Refused::Kind),
            ("/dns/servers/0", "type", json!("hosts"), Refused::File),
            (
                "/outbounds/0",
                "tls",
                json!({"certificate_path":"/etc/x"}),
                Refused::File,
            ),
            (
                "/outbounds/0",
                "tls",
                json!({"ech":{"Config_Path":"x"}}),
                Refused::File,
            ),
            (
                "/outbounds/0",
                "private_key_path",
                json!("id_rsa"),
                Refused::File,
            ),
            (
                "/outbounds/0",
                "netns",
                json!("/run/netns/a"),
                Refused::File,
            ),
            ("/outbounds/0", "path", json!("/etc/x"), Refused::File),
            (
                "/outbounds/0",
                "plugin_opts",
                json!("tls;c\\ert=/etc/x"),
                Refused::File,
            ),
            (
                "/route",
                "dhcp_lease_files",
                json!(["/etc/x"]),
                Refused::File,
            ),
            (
                "/route",
                "rule_set",
                json!([{"type":"local","path":"x"}]),
                Refused::File,
            ),
            (
                "/route",
                "rule_set",
                json!([{"type":"remote","url":"https://x"}]),
                Refused::File,
            ),
            // Names that Go would read as another field.
            ("/outbounds/0", "Type", json!("tor"), Refused::Format),
            ("/route", "Rule_Set", json!([]), Refused::Format),
            ("/route", "rule_\u{17f}et", json!([]), Refused::Format),
        ] {
            let text = edited(SING, pointer, key, value);
            assert_eq!(
                check(Engine::SingBox, &text),
                Err(reason),
                "{pointer} {key}"
            );
        }
    }

    #[test]
    fn dangerous_xray_fields_are_refused() {
        for (pointer, key, value, reason) in [
            ("", "api", json!({}), Refused::Section),
            ("", "stats", json!({}), Refused::Section),
            ("", "metrics", json!({}), Refused::Section),
            ("", "reverse", json!({}), Refused::Section),
            ("", "Api", json!({}), Refused::Section),
            ("/inbounds/0", "listen", json!("0.0.0.0"), Refused::Inbound),
            (
                "/inbounds/0",
                "listen",
                json!("/run/x.sock"),
                Refused::Inbound,
            ),
            (
                "/inbounds/0",
                "protocol",
                json!("dokodemo-door"),
                Refused::Inbound,
            ),
            ("/inbounds/0", "protocol", json!("tun"), Refused::Inbound),
            (
                "/outbounds/0",
                "protocol",
                json!("wireguard"),
                Refused::Kind,
            ),
            (
                "/outbounds/0/streamSettings",
                "tlsSettings",
                json!({"certificates":[{"certificateFile":"x"}]}),
                Refused::File,
            ),
            (
                "/outbounds/0/streamSettings",
                "tlsSettings",
                json!({"masterKeyLog":"x"}),
                Refused::File,
            ),
            (
                "/routing/rules/0",
                "ip",
                json!("geoip:cn, ext:list.dat:cn"),
                Refused::File,
            ),
            (
                "/routing/rules/0",
                "domain",
                json!(["EXT:list.dat:cn"]),
                Refused::File,
            ),
            (
                "/routing/rules/0",
                "webhook",
                json!({"url":"https://x"}),
                Refused::File,
            ),
            (
                "/outbounds/0/settings",
                "reverse",
                json!({"tag":"in"}),
                Refused::Section,
            ),
            ("/routing", "script", json!("route.lua"), Refused::File),
            ("", "dns", json!({"Script":"dns.lua"}), Refused::File),
            (
                "/outbounds/0/streamSettings",
                "finalmask",
                json!({"udp":[{"type":"noise","settings":{"script":"x.lua"}}]}),
                Refused::File,
            ),
            (
                "/outbounds/0/streamSettings",
                "xdriveSettings",
                json!({"service":"local","remoteFolder":"/tmp/x"}),
                Refused::File,
            ),
            (
                "/outbounds/0/settings",
                "address",
                json!("env:HOME"),
                Refused::File,
            ),
        ] {
            let text = edited(XRAY_DOC, pointer, key, value);
            assert_eq!(check(Engine::Xray, &text), Err(reason), "{pointer} {key}");
        }
    }

    #[test]
    fn similar_harmless_fields_are_allowed() {
        let stream = "/outbounds/0/streamSettings";
        let quic = json!({"quicParams":{"bbrProfile":"standard"}});
        check(Engine::Xray, &edited(XRAY_DOC, stream, "finalmask", quic)).unwrap();
        let options = json!("tls;host=cert.example;certRaw=AA");
        check(
            Engine::SingBox,
            &edited(SING, "/outbounds/0", "plugin_opts", options),
        )
        .unwrap();
    }

    #[test]
    fn other_text_is_not_a_document() {
        for text in [
            "",
            "null",
            "{}",
            "not json",
            r#"{"outbounds":[]}"#,
            r#"{"outbounds":[{}]}"#,
            r#"{"proxies":[{"type":"ss"}]}"#,
        ] {
            assert_eq!(detect(text), None, "{text}");
            for engine in Engine::ALL {
                assert!(check(engine, text).is_err());
            }
        }
    }
}
