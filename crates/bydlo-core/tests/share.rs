use bydlo_core::{
    config_import::clash,
    import::{parse_link, parse_qr_image, parse_subscription},
    profile::{Credentials, ImportedProfile, Profile, Protocol, Secret},
    share::{link, qr},
};
use proptest::prelude::*;

const ID: &str = "12345678-1234-4123-8123-123456789abc";

fn sorted(input: &ImportedProfile) -> Vec<(String, String)> {
    let mut options = input.options.expose().clone();
    options.sort();
    options
}

fn assert_round_trip(input: &ImportedProfile) {
    let Some(text) = link(input) else {
        panic!("no link")
    };
    let Ok(parsed) = parse_link(text.expose()) else {
        panic!("the link does not parse")
    };
    assert!(parsed.profile == input.profile);
    assert!(parsed.credentials == input.credentials);
    assert!(sorted(&parsed) == sorted(input));
}

#[test]
fn every_link_scheme_survives_a_round_trip() {
    let links = [
        format!(
            "vless://{ID}@example.com:443?security=reality&type=tcp&pbk=key&sid=ab&fp=chrome#Hello%20%F0%9F%87%AB%F0%9F%87%AE"
        ),
        format!(
            "vless://{ID}@[2001:db8::1]:8443?security=tls&type=ws&path=%2Fa%3Fb%3D1%26c&host=cdn.example"
        ),
        "trojan://p%40s%3As%23%2F@example.com:443?sni=example.net&alpn=h2%2Chttp%2F1.1".to_owned(),
        "ss://YWVzLTI1Ni1nY206cDpzcw@example.com:8388#ss".to_owned(),
        "ss://2022-blake3-aes-256-gcm:a%2Bb%2Fc%3D%3D@example.com:8388".to_owned(),
        "hysteria2://pass@example.com:443?alpn=h3".to_owned(),
        format!("tuic://{ID}:p%3Ass@example.com:443?congestion_control=bbr"),
        "socks://example.com:1080#%20".to_owned(),
        "socks://user:p%3Aw@example.com:1080".to_owned(),
        "http://user:pw@example.com:8080".to_owned(),
        "https://user:pw@example.com:8443?sni=front.example".to_owned(),
    ];
    for text in links {
        assert_round_trip(&parse_link(&text).unwrap());
    }
}

#[test]
fn clash_profiles_get_a_link_too() {
    let list = clash(&format!(
        "proxies:\n  - {{type: vmess, name: A, server: a.example, port: 443, uuid: {ID}, alterId: 2, cipher: auto, tls: true, network: ws, ws-opts: {{path: /ws, headers: {{Host: cdn.example}}}}}}\n  - {{type: ss, name: B, server: b.example, port: 8388, cipher: aes-128-gcm, password: fake}}\n"
    ))
    .unwrap();
    assert_eq!(list.profiles.len(), 2);
    for profile in &list.profiles {
        assert_round_trip(profile);
    }
}

#[test]
fn device_only_profiles_have_no_link() {
    for (protocol, credentials) in [
        (
            Protocol::AmneziaWg,
            Credentials::AmneziaWg(Secret::new("x".into())),
        ),
        (
            Protocol::OpenVpn,
            Credentials::OpenVpn(Secret::new("x".into())),
        ),
    ] {
        let mut input = parse_link("socks://example.com:1080").unwrap();
        input.profile.protocol = protocol;
        input.credentials = credentials;
        assert!(link(&input).is_none());
    }
}

#[test]
fn a_profile_that_a_link_cannot_express_is_refused_instead_of_changed() {
    let mut input = parse_link("trojan://fake@example.com:443").unwrap();
    input.options = Secret::new(vec![("a".into(), "1".into()), ("a".into(), "2".into())]);
    assert!(link(&input).is_none());
    input.options = Secret::new(vec![("sni".into(), "other.example".into())]);
    assert!(link(&input).is_none());
}

#[test]
fn qr_code_is_read_back_by_the_importer() {
    let input = parse_link("trojan://fake@example.com:443?sni=example.net#Home").unwrap();
    let text = link(&input).unwrap();
    let code = qr(&text).unwrap();
    const SCALE: usize = 4;
    const QUIET: usize = 4;
    let side = (code.width + 2 * QUIET) * SCALE;
    let image = image::GrayImage::from_fn(side as u32, side as u32, |x, y| {
        let module = |v: u32| (v as usize / SCALE).checked_sub(QUIET);
        let dark = match (module(x), module(y)) {
            (Some(x), Some(y)) if x < code.width && y < code.width => {
                code.dark.expose()[y * code.width + x]
            }
            _ => false,
        };
        image::Luma([if dark { 0 } else { 255 }])
    });
    let mut png = std::io::Cursor::new(Vec::new());
    image.write_to(&mut png, image::ImageFormat::Png).unwrap();
    let read = parse_qr_image(png.get_ref()).unwrap();
    assert!(read.profiles[0] == input);
    assert!(qr(&Secret::new("a".repeat(3000))).is_none());
}

fn text() -> impl Strategy<Value = String> {
    // Printable, including reserved URL characters and non-ASCII letters.
    "[ -~а-яё€🇫🇮]{1,24}"
}

proptest! {
    #[test]
    fn stored_profile_equals_the_imported_link(
        kind in 0usize..8,
        name in proptest::option::of(text()),
        secret in text(),
        user in text(),
        value in text(),
        port in 1u16..,
        ipv6 in any::<bool>(),
        extras in any::<[bool; 4]>(),
    ) {
        let [transport, security, sni, option] = extras;
        let id = || Secret::new(ID.parse().unwrap());
        let password = || Secret::new(secret.clone());
        let (protocol, credentials) = match kind {
            0 => (Protocol::Vless, Credentials::Uuid(id())),
            1 => (Protocol::Vmess { alter_id: port.into(), cipher: None }, Credentials::Uuid(id())),
            2 => (Protocol::Trojan, Credentials::Password(password())),
            3 => (Protocol::Shadowsocks { method: "aes-128-gcm".into() }, Credentials::Password(password())),
            4 => (Protocol::Shadowsocks { method: "2022-blake3-aes-128-gcm".into() }, Credentials::Password(password())),
            5 => (Protocol::Hysteria2, Credentials::Password(password())),
            6 => (Protocol::Tuic, Credentials::Tuic { uuid: id(), password: password() }),
            _ => (Protocol::Http, Credentials::Login { username: Secret::new(user), password: password() }),
        };
        let input = ImportedProfile {
            profile: Profile {
                name,
                host: if ipv6 { "2001:db8::1" } else { "example.com" }.into(),
                port: port.try_into().unwrap(),
                protocol,
                transport: transport.then(|| "ws".into()),
                security: security.then(|| "tls".into()),
                server_name: sni.then(|| value.clone()),
            },
            credentials,
            options: Secret::new(if option { vec![("path".into(), value)] } else { vec![] }),
        };
        assert_round_trip(&input);
        // The same link inside a subscription is not split or joined.
        let text = link(&input).unwrap();
        prop_assert!(!text.expose().contains(['\n', '\r', ' ']));
        let _ = parse_subscription(text.expose());
    }
}
