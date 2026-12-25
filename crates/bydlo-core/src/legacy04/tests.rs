use super::*;
use crate::profile::{Credentials, Protocol};

const ID: &str = "11111111-2222-3333-4444-555555555555";
const SECRET_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn document(profiles: &str) -> Document {
    parse_document(
        format!(r#"{{"Version":1,"Profiles":[{profiles}],"Subscriptions":[{{}}],"Chains":[]}}"#)
            .as_bytes(),
    )
    .unwrap()
}

fn profile(protocol: &str, options: &str) -> LegacyProfile {
    let json = format!(
        r#"{{"Id":"{SECRET_ID}","Name":"Узел 1","Protocol":"{protocol}","Host":"example.org","Port":443,"Options":{{{options}}},"AddedAt":"2026-01-01T00:00:00+00:00","IsFavorite":true}}"#
    );
    document(&json).profiles.remove(0)
}

fn secrets(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn document_counts_what_0_9_does_not_store() {
    let doc = document(r#"{"Id":"not-a-guid","Protocol":"Vless"}"#);
    assert_eq!(doc.profiles.len(), 0);
    assert_eq!(doc.damaged_profiles, 1);
    assert_eq!(doc.subscriptions, 1);
    assert_eq!(
        parse_document(br#"{"Version":2,"Profiles":[]}"#).unwrap_err(),
        DocumentError::NewerVersion
    );
    assert_eq!(parse_document(b"{").unwrap_err(), DocumentError::Damaged);
    assert!(parse_document(b"\xEF\xBB\xBF{\"Profiles\":[]}").is_ok());
}

#[test]
fn vless_reality_keeps_every_option() {
    let p = profile(
        "Vless",
        r#""security":"reality","sni":"cdn.example","pbk":"KEY","sid":"ab","fp":"chrome","flow":"xtls-rprx-vision","type":"tcp""#,
    );
    let imported = p.convert(&secrets(&[("uuid", ID)])).unwrap();
    assert_eq!(imported.profile.protocol, Protocol::Vless);
    assert_eq!(imported.profile.name.as_deref(), Some("Узел 1"));
    assert_eq!(imported.profile.host, "example.org");
    assert_eq!(imported.profile.port.get(), 443);
    assert_eq!(imported.profile.security.as_deref(), Some("reality"));
    assert_eq!(imported.profile.server_name.as_deref(), Some("cdn.example"));
    assert_eq!(imported.profile.transport.as_deref(), Some("tcp"));
    let options = imported.options.expose();
    for key in ["pbk", "sid", "fp", "flow"] {
        assert!(options.iter().any(|(k, _)| k == key), "{key}");
    }
    assert!(matches!(imported.credentials, Credentials::Uuid(_)));
}

#[test]
fn vmess_maps_to_the_v2rayn_json_link() {
    let p = profile(
        "Vmess",
        r#""method":"auto","type":"ws","path":"/ray","host":"cdn.example","security":"tls","headerType":"none""#,
    );
    let imported = p.convert(&secrets(&[("uuid", ID)])).unwrap();
    assert_eq!(
        imported.profile.protocol,
        Protocol::Vmess {
            alter_id: 0,
            cipher: Some("auto".into())
        }
    );
    assert_eq!(imported.profile.transport.as_deref(), Some("ws"));
    assert_eq!(imported.profile.security.as_deref(), Some("tls"));
    assert!(
        imported
            .options
            .expose()
            .contains(&("path".into(), "/ray".into()))
    );
}

#[test]
fn password_protocols_and_special_characters_survive() {
    let password = "p@ss:w/rd#?&%";
    for protocol in ["Trojan", "Hysteria2"] {
        let imported = profile(protocol, r#""sni":"example.org""#)
            .convert(&secrets(&[("password", password)]))
            .unwrap();
        match imported.credentials {
            Credentials::Password(value) => assert_eq!(value.expose(), password),
            _ => panic!("{protocol}"),
        }
    }
    let imported = profile("Shadowsocks", r#""method":"chacha20-ietf-poly1305""#)
        .convert(&secrets(&[("password", password)]))
        .unwrap();
    assert_eq!(
        imported.profile.protocol,
        Protocol::Shadowsocks {
            method: "chacha20-ietf-poly1305".into()
        }
    );
    let imported = profile("Tuic", r#""alpn":"h3""#)
        .convert(&secrets(&[("uuid", ID), ("password", password)]))
        .unwrap();
    assert!(matches!(imported.credentials, Credentials::Tuic { .. }));
}

#[test]
fn options_no_engine_can_run_are_reported() {
    let obfs = profile("Hysteria2", r#""obfs":"unknown""#)
        .convert(&secrets(&[("password", "x"), ("obfs-password", "hidden")]));
    assert_eq!(obfs.err(), Some(SkipReason::Options));
    let tuic = profile("Tuic", r#""congestion_control":"unknown""#)
        .convert(&secrets(&[("uuid", ID), ("password", "x")]));
    assert_eq!(tuic.err(), Some(SkipReason::Options));
}

#[test]
fn hysteria2_obfuscation_and_tuic_congestion_control_are_kept() {
    let obfs = profile("Hysteria2", r#""obfs":"salamander""#)
        .convert(&secrets(&[("password", "x"), ("obfs-password", "hidden")]))
        .unwrap();
    assert!(
        obfs.options
            .expose()
            .contains(&("obfs-password".into(), "hidden".into()))
    );
    let tuic = profile("Tuic", r#""congestion_control":"bbr""#)
        .convert(&secrets(&[("uuid", ID), ("password", "x")]))
        .unwrap();
    assert_eq!(
        tuic.options.expose(),
        &[("congestion_control".into(), "bbr".into())]
    );
}

#[test]
fn socks_and_http_logins() {
    let imported = profile("Socks5", r#""username":"user""#)
        .convert(&secrets(&[("password", "pw")]))
        .unwrap();
    assert_eq!(imported.profile.protocol, Protocol::Socks);
    assert!(matches!(imported.credentials, Credentials::Login { .. }));
    let imported = profile("Http", r#""security":"tls""#)
        .convert(&BTreeMap::new())
        .unwrap();
    assert_eq!(imported.profile.protocol, Protocol::Http);
    assert_eq!(imported.profile.security.as_deref(), Some("tls"));
    assert_eq!(
        profile("Socks5", r#""username":"user""#)
            .convert(&BTreeMap::new())
            .err(),
        Some(SkipReason::Secrets)
    );
}

#[test]
fn unsupported_and_incomplete_profiles_are_reported() {
    for protocol in [
        "WireGuard",
        "AmneziaWG",
        "OpenVpn",
        "Naive",
        "SingBoxConfig",
    ] {
        assert_eq!(
            profile(protocol, "").convert(&BTreeMap::new()).err(),
            Some(SkipReason::Protocol(protocol.into()))
        );
    }
    assert_eq!(
        profile("Vless", "").convert(&BTreeMap::new()).err(),
        Some(SkipReason::Secrets)
    );
    assert_eq!(
        profile("Vless", r#""type":"xhttp""#)
            .convert(&secrets(&[("uuid", ID), ("xhttp-headers", "{}")]))
            .err(),
        Some(SkipReason::XhttpHeaders)
    );
    assert_eq!(
        profile("Vless", "")
            .convert(&secrets(&[("uuid", "not-a-uuid")]))
            .err(),
        Some(SkipReason::Invalid)
    );
}

#[test]
fn ipv6_hosts_are_bracketed() {
    let json =
        format!(r#"{{"Id":"{SECRET_ID}","Protocol":"Trojan","Host":"2001:db8::1","Port":8443}}"#);
    let p = document(&json).profiles.remove(0);
    let imported = p.convert(&secrets(&[("password", "x")])).unwrap();
    assert_eq!(imported.profile.port.get(), 8443);
    assert!(imported.profile.host.contains("2001:db8::1"));
}

#[test]
fn only_known_languages_carry_over() {
    assert_eq!(language(br#"{"Language":"ru"}"#).as_deref(), Some("ru"));
    assert_eq!(language(br#"{"Language":"auto"}"#), None);
    assert_eq!(language(b"broken"), None);
}
