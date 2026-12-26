use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bydlo_core::{
    engine::Engine as Core,
    generate::{Mode, Routing, generate},
    import::{ImportError as E, parse_link, parse_subscription},
    profile::{Credentials, Protocol},
};
use proptest::prelude::*;

const ID: &str = "12345678-1234-4123-8123-123456789abc";

fn examples(port: u16) -> Vec<String> {
    let vmess = serde_json::json!({"add":"example.com","port":port.to_string(),"id":ID,"net":"ws","tls":"tls","aid":0});
    vec![
        format!(
            "vless://{ID}@example.com:{port}?security=reality&type=tcp&pbk=fake-key#Hello%20world"
        ),
        format!("vmess://{}", STANDARD.encode(vmess.to_string())),
        format!("trojan://p%40ss@example.com:{port}?sni=example.net"),
        format!(
            "ss://{}@example.com:{port}",
            URL_SAFE_NO_PAD.encode("aes-256-gcm:p:ss")
        ),
        format!("hysteria2://pass@example.com:{port}?alpn=h3"),
        format!("hy2://pass@example.com:{port}"),
        format!("tuic://{ID}:p%3Ass@example.com:{port}"),
    ]
}

#[test]
fn profiles_and_credentials() -> Result<(), E> {
    let result = parse_subscription(&examples(443).join("\r\n"))?;
    assert!(result.skipped.is_empty());
    let parsed = result.profiles;
    let snapshot = parsed
        .iter()
        .map(|p| format!("{:?}", p.profile))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        snapshot,
        include_str!("profiles.snap").trim().replace("\r\n", "\n")
    );
    for p in &parsed[..2] {
        let Credentials::Uuid(id) = &p.credentials else {
            panic!()
        };
        assert_eq!(id.expose().to_string(), ID);
    }
    assert_eq!(parsed[0].options.expose()[0].1, "fake-key");
    for (p, expected) in parsed[2..6].iter().zip(["p@ss", "p:ss", "pass", "pass"]) {
        let Credentials::Password(pw) = &p.credentials else {
            panic!()
        };
        assert_eq!(pw.expose(), expected);
    }
    let Credentials::Tuic { uuid, password } = &parsed[6].credentials else {
        panic!()
    };
    assert_eq!(uuid.expose().to_string(), ID);
    assert_eq!(password.expose(), "p:ss");
    Ok(())
}

#[test]
fn unsupported_options_are_reported_without_disclosing_the_input() {
    let bad = "hysteria2://pass@example.com:443?obfs-password=fake-key";
    let mixed = format!("{bad}\n\nsocks://example.org:1080");
    for input in [mixed.clone(), STANDARD.encode(&mixed)] {
        let result = parse_subscription(&input).unwrap();
        assert_eq!(result.profiles.len(), 1);
        assert_eq!(result.skipped[0].number, 1);
        assert_eq!(result.skipped[0].error, E::UnsupportedOptions);
        assert!(!format!("{:?}", result.skipped).contains("fake-key"));
    }
}

#[test]
fn comments_are_not_entries() -> Result<(), E> {
    let head = "#profile-title: Fake\n; note\n// support: https://example.org/help\n";
    let list = "# servers\nsocks://example.org:1080\nbroken";
    for body in [
        format!("{head}{list}"),
        format!("{head}{}", STANDARD.encode(list)),
        STANDARD.encode(format!("{head}{list}")),
    ] {
        let result = parse_subscription(&body)?;
        assert_eq!(result.profiles.len(), 1);
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].error, E::Link);
    }
    assert!(matches!(parse_subscription(head), Err(E::Empty)));
    // Wrapped base64 may start a line with slashes.
    assert!(matches!(parse_subscription("//\n8="), Err(E::Encoding)));
    Ok(())
}

#[test]
fn shadowsocks_variants() -> Result<(), E> {
    let legacy = STANDARD.encode("aes-128-gcm:a@b@example.net:1234");
    for input in [
        format!("ss://{legacy}#test"),
        "ss://aes-128-gcm:a%40b@example.net:1234/?plugin=test".to_owned(),
    ] {
        let p = parse_link(&input)?;
        assert_eq!(p.profile.host, "example.net");
        let Credentials::Password(pw) = p.credentials else {
            panic!()
        };
        assert_eq!(pw.expose(), "a@b");
    }
    Ok(())
}

#[test]
fn invalid_inputs() {
    assert!(matches!(parse_subscription(" \n"), Err(E::Empty)));
    assert!(matches!(parse_subscription(""), Err(E::Empty)));
    assert!(matches!(
        parse_link("other://example.net"),
        Err(E::UnknownScheme)
    ));
    assert!(matches!(parse_subscription("!bad!"), Err(E::Base64)));
    assert!(matches!(parse_link("vmess://!"), Err(E::Base64)));
    assert!(matches!(parse_link("vmess://e30="), Err(E::Endpoint)));
    for bad in [
        "",
        "vless://wrong@example.com:443",
        "ss://bad!@example.net:1",
        "trojan://@example.com:1",
        "tuic://wrong:pw@example.net:1",
        "hy2://bad%2@example.net:1",
        "trojan://pw@example.net:0",
        "hy2://pw@example.net:65536",
        "hy2://pw@:1",
        "vmess://eA==",
        "trojan://pw@example.net",
    ] {
        assert!(parse_link(bad).is_err());
    }
    assert!(matches!(
        parse_subscription(&STANDARD.encode(" \r\n")),
        Err(E::Empty)
    ));
    let Err(error) = parse_subscription("\n\nvless://fake-secret@example.net:80\nvmess://!") else {
        panic!()
    };
    assert!(matches!(&error, E::Line { number: 3, source } if **source == E::Credentials));
    assert!(!format!("{error} {error:?}").contains("fake-secret"));
}

#[test]
fn utf8_bom_preserves_first_profile_and_line_numbers() -> Result<(), E> {
    assert!(matches!(parse_subscription("\u{feff}"), Err(E::Empty)));
    assert!(matches!(
        parse_subscription(&STANDARD.encode("\u{feff}\r\n")),
        Err(E::Empty)
    ));
    let link = "\u{feff}hy2://ok@example.net:443#A\u{feff}B";
    assert_eq!(
        parse_link(link)?.profile.name.as_deref(),
        Some("A\u{feff}B")
    );
    let plain = format!("{link}\r\n\r\nbroken\r\ntrojan://ok@example.com:80");
    for body in [
        plain.clone(),
        STANDARD.encode(&plain),
        format!("\u{feff}{}", STANDARD.encode(&plain)),
    ] {
        let result = parse_subscription(&body)?;
        assert_eq!(result.profiles.len(), 2);
        assert_eq!(result.profiles[0].profile.port.get(), 443);
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].number, 3);
    }
    Ok(())
}

#[test]
fn mixed_subscription_keeps_valid_links_and_reports_decoded_positions() -> Result<(), E> {
    let plain = "hy2://ok@example.net:443\r\nwireguard://fake-secret@example.net:1\r\n\r\nvmess://eA==\r\nbroken\r\ntrojan://ok@example.com:80";
    for body in [plain.to_owned(), STANDARD.encode(plain)] {
        let result = parse_subscription(&body)?;
        let ports: Vec<_> = result
            .profiles
            .iter()
            .map(|p| p.profile.port.get())
            .collect();
        assert_eq!(ports, [443, 80]);
        assert!(!format!("{:?}", result.skipped).contains("fake-secret"));
        let errors: Vec<_> = result
            .skipped
            .into_iter()
            .map(|s| (s.number, s.error))
            .collect();
        assert_eq!(errors, [(2, E::UnknownScheme), (4, E::Json), (5, E::Link)]);
    }
    Ok(())
}

#[test]
fn repeated_vmess_keys_are_refused_in_any_order_and_type() -> Result<(), E> {
    let fields = [
        ("id", format!("\"{ID}\"")),
        ("add", "\"fake-secret.example\"".into()),
        ("port", "443".into()),
        ("tls", "\"tls\"".into()),
    ];
    let link = |extra: &str, last: bool| {
        let body = fields
            .clone()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .join(",");
        let body = match (extra, last) {
            ("", _) => body,
            (_, true) => format!("{body},{extra}"),
            (_, false) => format!("{extra},{body}"),
        };
        format!("vmess://{}", STANDARD.encode(format!("{{{body}}}")))
    };
    let profile = parse_link(&link("", true))?.profile;
    assert_eq!(profile.security.as_deref(), Some("tls"));
    for key in ["id", "add", "port", "tls", "\\u0074ls"] {
        for value in ["\"\"", "\"tls\"", "443", "null", "{}"] {
            for last in [false, true] {
                let bad = link(&format!("\"{key}\":{value}"), last);
                assert!(matches!(parse_link(&bad), Err(E::Json)), "{key} {value}");
                let body = format!("hy2://ok@example.net:443\n{bad}\nhy2://ok@example.net:444");
                let result = parse_subscription(&body)?;
                assert_eq!(result.profiles.len(), 2);
                assert_eq!(result.skipped.len(), 1);
                assert_eq!(result.skipped[0].number, 2);
                let shown = format!("{} {:?}", result.skipped[0].error, result.skipped);
                assert!(!shown.contains("fake-secret") && !shown.contains(ID));
                assert!(!shown.contains(&bad["vmess://".len()..]));
            }
        }
    }
    // An unknown key is still accepted once and refused twice.
    assert!(parse_link(&link("\"x\":1", true)).is_ok());
    assert!(parse_link(&link("\"x\":1,\"x\":1", true)).is_err());
    Ok(())
}

#[test]
fn unsupported_subscription_reports_first_nonblank_line() {
    let body = "\nwireguard://example.com\nother://example.net";
    for result in [
        parse_subscription(body),
        parse_subscription(&STANDARD.encode(body)),
    ] {
        assert!(
            matches!(result, Err(E::Line { number: 2, source }) if *source == E::UnknownScheme)
        );
    }
}

proptest! {
    #[test]
    fn subscription_round_trip(port in 1u16..=65535, index in 0usize..7) {
        let links=examples(port);
        let link=&links[index];
        let Ok(p)=parse_link(link) else{return Err(TestCaseError::fail("link rejected"))};
        prop_assert_eq!(p.profile.port.get(),port);
        prop_assert!(matches!((&p.profile.protocol,index),
            (Protocol::Vless,0)|(Protocol::Vmess{..},1)|(Protocol::Trojan,2)|(Protocol::Shadowsocks{..},3)|(Protocol::Hysteria2,4|5)|(Protocol::Tuic,6)), "wrong protocol");
        for body in [link.clone(),STANDARD.encode(link),URL_SAFE_NO_PAD.encode(link)]{
            let Ok(values)=parse_subscription(&body) else{return Err(TestCaseError::fail("body rejected"))};
            prop_assert!(values.skipped.is_empty());
            prop_assert_eq!(values.profiles.len(),1);
            prop_assert_eq!(&values.profiles[0].profile,&p.profile);
        }
    }

    #[test]
    fn skipped_positions_include_blank_lines(blanks in 0usize..32, port in 1u16..=65535) {
        let body = format!("{}wireguard://example.net\nhy2://ok@example.com:{port}\ninvalid", "\n".repeat(blanks));
        let Ok(result) = parse_subscription(&body) else { return Err(TestCaseError::fail("valid link lost")) };
        prop_assert_eq!(result.profiles.len(), 1);
        prop_assert_eq!(result.profiles[0].profile.port.get(), port);
        let numbers: Vec<_> = result.skipped.iter().map(|line| line.number).collect();
        prop_assert_eq!(numbers, [blanks + 1, blanks + 3]);
    }

    #[test]
    fn malformed_text_is_safe(text in ".{0,128}"){
        for prefix in ["vless","vmess","trojan","ss","hy2","hysteria2","tuic"]{
            let _=parse_link(&format!("{prefix}://{text}"));
        }
        let _=parse_subscription(&text);
    }
}

#[test]
fn wrapped_subscription_preserves_order() -> Result<(), E> {
    let body = examples(443).join("\r\n\r\n");
    let encoded = STANDARD.encode(&body);
    let wrapped = format!("{}\r\n{}", &encoded[..64], &encoded[64..]);
    let profiles = |text: &str| {
        parse_subscription(text).map(|items| {
            items
                .profiles
                .into_iter()
                .map(|p| p.profile)
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(profiles(&wrapped)?, profiles(&body)?);
    Ok(())
}

#[test]
fn vmess_options_of_a_wrong_type_are_refused_instead_of_lost() {
    let link = |fields: &str| {
        let json = format!(r#"{{"id":"{ID}","add":"example.org","port":443{fields}}}"#);
        format!("vmess://{}", STANDARD.encode(json))
    };
    for field in ["tls", "net", "scy", "sni"] {
        for value in ["true", "false", "1", "{}", "[]"] {
            let bad = link(&format!(r#","{field}":{value}"#));
            assert!(matches!(parse_link(&bad), Err(E::Json)), "{field}: {value}");
            // The neighbour in a subscription is still imported.
            let list = parse_subscription(&format!("{bad}\n{}", link(""))).unwrap();
            assert_eq!((list.profiles.len(), list.skipped.len()), (1, 1));
        }
    }
    for (fields, security) in [
        ("", None),
        (r#","tls":"""#, None),
        (r#","tls":null"#, None),
        (r#","tls":"tls""#, Some("tls")),
    ] {
        let profile = parse_link(&link(fields)).unwrap();
        assert_eq!(profile.profile.security.as_deref(), security);
        for engine in [Core::SingBox, Core::Xray] {
            let mode = Mode::Proxy(1080.try_into().unwrap());
            let config = generate(engine, &profile, mode, Routing::All).unwrap();
            let tls = ["\"tls\":{", "\"tlsSettings\":{"];
            let secured = tls.iter().any(|t| config.expose().contains(t));
            assert_eq!(secured, security.is_some());
        }
    }
}

#[test]
fn socks_and_hysteria_links_of_other_clients_are_accepted_and_shared() {
    let share = |link: &str| {
        let profile = parse_link(link).unwrap();
        let text = bydlo_core::share::link(&profile).unwrap();
        assert!(parse_link(text.expose()).unwrap() == profile, "{link}");
        text.expose().to_string()
    };
    let plain = "socks://user:p%40ss@example.org:1080";
    let login = STANDARD.encode("user:p@ss");
    for link in [
        plain.to_owned(),
        plain.replace("socks", "socks5"),
        plain.replace("socks", "SOCKS5"),
        format!("socks://{login}@example.org:1080"),
        format!("socks5://{}@example.org:1080", login.replace('=', "%3D")),
        format!(
            "socks://{}@example.org:1080",
            URL_SAFE_NO_PAD.encode("user:p@ss")
        ),
    ] {
        assert_eq!(share(&link), share(plain), "{link}");
    }
    assert!(parse_link("socks5://example.org:1080").is_ok());
    for scheme in ["hy2", "hysteria2"] {
        for tail in ["", "/", "?sni=example.net", "/?sni=example.net#Name"] {
            let profile = parse_link(&format!("{scheme}://fake@example.org{tail}")).unwrap();
            assert_eq!(profile.profile.port.get(), 443);
        }
    }
    share("hy2://fake@example.org");
    for bad in [
        // Not base64, base64 of a text without a colon, and a scheme that has no base64 form.
        "socks://us!er@example.org:1080".to_owned(),
        format!("socks://{}@example.org:1080", STANDARD.encode("user")),
        format!("http://{login}@example.org:8080"),
        "socks5://example.org".into(),
        "trojan://fake@example.org".into(),
        "hy2://fake@example.org:0".into(),
        "hy2://fake@example.org:443,5000-6000".into(),
        "hy2://fake@example.org:5000-6000".into(),
    ] {
        assert!(parse_link(&bad).is_err(), "{bad}");
    }
}

#[test]
fn a_name_never_refuses_a_link() -> Result<(), E> {
    let vmess = STANDARD.encode(format!(
        r#"{{"id":"{ID}","add":"example.org","port":443,"aid":""}}"#
    ));
    for body in [
        "trojan://pw@example.org:443".to_owned(),
        format!("vmess://{vmess}"),
    ] {
        for (raw, name) in [
            ("50% off", "50% off"),
            ("100%25%20free%", "100% free%"),
            ("%zz%41", "%zzA"),
            ("%ff", "%ff"),
            ("a%0Ab%00", "ab"),
        ] {
            let profile = parse_link(&format!("{body}#{raw}"))?.profile;
            assert_eq!(profile.name.as_deref(), Some(name));
        }
    }
    // Everything that describes the connection stays strict.
    for bad in [
        "trojan://p%w@example.org:443",
        "trojan://pw@example.org:443?sni=%ff",
    ] {
        assert!(matches!(parse_link(bad), Err(E::Encoding)), "{bad}");
    }
    Ok(())
}
