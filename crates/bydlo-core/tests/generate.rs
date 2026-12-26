use base64::{Engine as _, engine::general_purpose::STANDARD};
use bydlo_core::{
    custom,
    engine::Engine,
    generate::{Error, Mode, Routing, generate, windows_tun},
    import::{parse_link, parse_qr_image},
    tunnel_import,
};
use proptest::prelude::*;

#[test]
fn configurations() {
    let id = "12345678-1234-4123-8123-123456789abc";
    let vm = STANDARD.encode(format!(
        r#"{{"id":"{id}","add":"example.org","port":443,"net":"ws","path":"/path","tls":"tls"}}"#
    ));
    let proxy = Mode::Proxy(1080.try_into().unwrap());
    let mut snapshot = Vec::new();
    for link in [
        format!(
            "vless://{id}@example.org:443?security=reality&pbk=sample&sid=abcd&sni=example.net"
        ),
        format!("vmess://{vm}"),
        "trojan://fake@example.org:443".into(),
        "ss://aes-256-gcm:fake@example.org:443".into(),
        "socks://example.org:1080".into(),
        "https://user:fake@example.org:443".into(),
        "http://example.org:8080".into(),
        "hy2://fake@example.org:443".into(),
        format!("tuic://{id}:fake@example.org:443"),
    ] {
        let input = parse_link(&link).unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            let result = generate(engine, &input, proxy, Routing::All);
            if matches!(engine, Engine::Xray)
                && (link.starts_with("hy2:") || link.starts_with("tuic:"))
            {
                assert!(matches!(result, Err(Error::Protocol)));
                continue;
            }
            let output = result.unwrap();
            // Our own proxy documents stay inside the limits of ADR-0017.
            assert_eq!(custom::detect(output.expose()), Some(engine));
            custom::profile(engine, output.expose(), None).unwrap();
            assert_eq!(
                output.expose(),
                generate(engine, &input, proxy, Routing::All)
                    .unwrap()
                    .expose()
            );
            snapshot.push(output.expose().clone());
            if link.starts_with("trojan:") {
                snapshot.push(
                    generate(engine, &input, Mode::Tun, Routing::EXCEPT_RUSSIAN)
                        .unwrap()
                        .expose()
                        .clone(),
                );
                assert!(matches!(
                    generate(engine, &input, proxy, Routing::ExceptRussian(&[])),
                    Err(Error::Rules)
                ));
            }
        }
    }
    assert_eq!(
        snapshot.join("\n"),
        include_str!("configs.snap")
            .lines()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn quic_options_reach_sing_box_and_other_values_are_refused() {
    let id = "12345678-1234-4123-8123-123456789abc";
    let hy2 = "hy2://fake@example.org:443?";
    let tuic = format!("tuic://{id}:fake@example.org:443?");
    let outbound = |link: String| {
        let config = generate(
            Engine::SingBox,
            &parse_link(&link).unwrap(),
            Mode::Tun,
            Routing::All,
        )?;
        let doc: serde_json::Value = serde_json::from_str(config.expose()).unwrap();
        Ok::<_, Error>((doc["outbounds"][0].clone(), config))
    };
    let (doc, config) = outbound(format!("{hy2}obfs=salamander&obfs-password=hidden")).unwrap();
    assert_eq!(
        doc["obfs"],
        serde_json::json!({"type":"salamander","password":"hidden"})
    );
    // The helper accepts exactly these fields.
    windows_tun(config.expose(), 1).unwrap();
    for bad in ["\"unknown\"", "7"] {
        let changed = config.expose().replace("\"salamander\"", bad);
        assert!(windows_tun(&changed, 1).is_err());
    }
    let (doc, config) =
        outbound(format!("{tuic}congestion_control=bbr&udp_relay_mode=quic")).unwrap();
    assert_eq!(doc["congestion_control"], "bbr");
    assert_eq!(doc["udp_relay_mode"], "quic");
    windows_tun(config.expose(), 1).unwrap();
    assert!(windows_tun(&config.expose().replace("\"bbr\"", "\"unknown\""), 1).is_err());
    let (doc, _) = outbound(format!("{hy2}obfs=&obfs-password=")).unwrap();
    assert!(doc.get("obfs").is_none());
    for bad in [
        format!("{hy2}obfs=salamander"),
        format!("{hy2}obfs-password=hidden"),
        format!("{hy2}obfs=unknown&obfs-password=hidden"),
        format!("{hy2}congestion_control=bbr"),
        format!("{tuic}congestion_control=unknown"),
        format!("{tuic}udp_relay_mode="),
    ] {
        assert!(matches!(outbound(bad), Err(Error::Option)));
    }
}

#[test]
fn qr_image() {
    let qr = qrcode::QrCode::new("trojan://fake@example.org:443").unwrap();
    let size = (qr.width() + 8) * 6;
    let img = image::GrayImage::from_fn(size as u32, size as u32, |x, y| {
        let (x, y) = (x as usize / 6, y as usize / 6);
        let inside = 4..qr.width() + 4;
        image::Luma([
            if inside.contains(&x)
                && inside.contains(&y)
                && qr[(x - 4, y - 4)] == qrcode::Color::Dark
            {
                0
            } else {
                255
            },
        ])
    });
    for fmt in [image::ImageFormat::Png, image::ImageFormat::Jpeg] {
        let mut bytes = std::io::Cursor::new(Vec::new());
        img.write_to(&mut bytes, fmt).unwrap();
        let sub = parse_qr_image(bytes.get_ref()).unwrap();
        assert_eq!(sub.profiles[0].profile.host, "example.org");
    }
    assert!(parse_qr_image(b"fake").is_err());
}
proptest! {
    #[test]
    fn escaped_password_round_trip(password in "[a-zA-Z0-9]{1,60}") {
        let input = parse_link(&format!("trojan://{password}%22%5C@example.org:443")).unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            let secret = generate(engine, &input, Mode::Tun, Routing::All).unwrap();
            let doc: serde_json::Value = serde_json::from_str(secret.expose()).unwrap();
            let out = &doc["outbounds"][0];
            let actual = match engine {
                Engine::SingBox => &out["password"],
                Engine::Xray => &out["settings"]["servers"][0]["password"],
            };
            prop_assert_eq!(actual.as_str().unwrap(), format!("{password}\"\\"));
        }
    }
}

#[test]
fn empty_websocket_host_and_path_are_omitted() {
    let id = "12345678-1234-4123-8123-123456789abc";
    let vmess = |extra: &str| {
        let data = STANDARD.encode(format!(
            r#"{{"id":"{id}","add":"example.org","port":443,"net":"ws","tls":"tls"{extra}}}"#
        ));
        format!("vmess://{data}")
    };
    let mut links = vec![(vmess(""), vmess(r#","host":"","path":"""#))];
    for auth in [format!("vless://{id}"), "trojan://sample".into()] {
        let base = format!("{auth}@example.org:443?type=ws&security=tls");
        links.push((base.clone(), format!("{base}&host=&path=")));
    }
    for (base, explicit) in links {
        for engine in [Engine::SingBox, Engine::Xray] {
            let config = |url: &str| {
                generate(engine, &parse_link(url).unwrap(), Mode::Tun, Routing::All).unwrap()
            };
            assert!(config(&base).expose() == config(&explicit).expose());
        }
    }
}

#[test]
fn a_websocket_name_missing_from_the_link_comes_from_the_other_one() {
    let id = "12345678-1234-4123-8123-123456789abc";
    // (options, name for TLS, `Host` header)
    let cases = [
        (
            "&host=cdn.example.org",
            Some("cdn.example.org"),
            Some("cdn.example.org"),
        ),
        (
            "&host=cdn.example.org:8443",
            Some("cdn.example.org"),
            Some("cdn.example.org:8443"),
        ),
        (
            "&sni=cdn.example.org",
            Some("cdn.example.org"),
            Some("cdn.example.org"),
        ),
        (
            "&sni=a.example.org&host=b.example.org",
            Some("a.example.org"),
            Some("b.example.org"),
        ),
        ("&host=192.0.2.2", None, Some("192.0.2.2")),
        ("", None, None),
    ];
    let names = |url: &str, engine| {
        let config = generate(engine, &parse_link(url).unwrap(), Mode::Tun, Routing::All).unwrap();
        let doc: serde_json::Value = serde_json::from_str(config.expose()).unwrap();
        let out = &doc["outbounds"][0];
        let (name, host) = match engine {
            Engine::SingBox => (
                &out["tls"]["server_name"],
                &out["transport"]["headers"]["Host"],
            ),
            Engine::Xray => {
                let stream = &out["streamSettings"];
                (
                    &stream["tlsSettings"]["serverName"],
                    &stream["wsSettings"]["host"],
                )
            }
        };
        let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
        (text(name), text(host))
    };
    for engine in [Engine::SingBox, Engine::Xray] {
        for auth in [format!("vless://{id}"), "trojan://sample".into()] {
            for (options, name, host) in cases {
                let url = format!("{auth}@192.0.2.1:443?type=ws&security=tls{options}");
                let expected = (name.map(str::to_owned), host.map(str::to_owned));
                assert_eq!(names(&url, engine), expected, "{options}");
            }
        }
        // Without TLS there is nothing to name.
        let plain = format!("vless://{id}@192.168.0.1:80?type=ws&security=none&host=a.example.org");
        assert_eq!(names(&plain, engine), (None, Some("a.example.org".into())));
    }
}

#[test]
fn explicit_link_defaults_match_omitted_options() {
    let prefix = "vless://12345678-1234-4123-8123-123456789abc@example.org:443?type=tcp&";
    for (security, option) in [
        ("security=reality&pbk=sample", "spx=%2F"),
        ("security=reality&pbk=sample", "spx=%2Fabcdefghijklmno"),
        ("security=tls", "headerType=&host=&path="),
        ("security=tls", "headerType=none"),
        ("security=tls", "allowInsecure=0"),
        ("security=tls", "insecure=0"),
        ("security=tls", "pbk=&fp=&alpn=&path="),
    ] {
        let base = parse_link(&format!("{prefix}{security}")).unwrap();
        let explicit = parse_link(&format!("{prefix}{security}&{option}")).unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            let expected = generate(engine, &base, Mode::Tun, Routing::All).unwrap();
            let actual = generate(engine, &explicit, Mode::Tun, Routing::All).unwrap();
            assert!(actual.expose() == expected.expose(), "{option}");
        }
    }
    for header in ["", "none", "http"] {
        let ws = prefix.replace("type=tcp", "type=ws");
        let base = parse_link(&format!("{ws}security=tls&path=%2Fa")).unwrap();
        let link = parse_link(&format!(
            "{ws}security=tls&path=%2Fa&host=&headerType={header}"
        ))
        .unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            let actual = generate(engine, &link, Mode::Tun, Routing::All);
            if header == "http" {
                assert!(matches!(actual, Err(Error::Option)));
            } else {
                let expected = generate(engine, &base, Mode::Tun, Routing::All).unwrap();
                assert!(actual.unwrap().expose() == expected.expose());
            }
        }
    }
    for option in [
        "host=example.org",
        "allowInsecure=1",
        "insecure=1",
        "headerType=http",
        "unknown=",
        "spx=%2F",
        "path=%2Fa",
    ] {
        let input = parse_link(&format!("{prefix}security=tls&{option}")).unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            assert!(matches!(
                generate(engine, &input, Mode::Tun, Routing::All),
                Err(Error::Option)
            ));
        }
    }
}

#[test]
fn no_silent_downgrade_or_disclosure() {
    assert!(parse_link("https://example.org:443?security=none").is_err());
    let input =
        parse_link("https://user:fake-secret@example.org:443?unsupported=private-option").unwrap();
    assert!(!format!("{:?}", input.profile).contains("fake-secret"));
    for engine in [Engine::SingBox, Engine::Xray] {
        assert!(matches!(
            generate(engine, &input, Mode::Tun, Routing::All),
            Err(Error::Option)
        ));
    }
}

#[test]
fn wg_uri() {
    let key = STANDARD.encode([1; 32]);
    let link = format!("wireguard://{key}@example.org:51820?address=10.0.0.2%2F32&publickey={key}");
    let wg = tunnel_import::wireguard_link(&link).unwrap();
    assert_eq!(wg.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"]);
    assert!(tunnel_import::wireguard_link(&(link + "&dns=8.8.8.8%0AOther=x")).is_err());
}

#[test]
fn clash_websocket_matches_share_link_without_exposing_options() {
    let list = bydlo_core::config_import::clash(
        r#"
proxies:
  - type: trojan
    server: edge.example.org
    port: 443
    password: sample
    network: ws
    ws-opts:
      path: /private-path?token=sample
      headers: {Host: private.example.org}
"#,
    )
    .unwrap();
    assert!(list.warnings.is_empty());
    let imported = &list.profiles[0];
    let public = serde_json::to_string(&imported.profile).unwrap();
    for secret in ["private-path", "private.example.org", "sample"] {
        assert!(!public.contains(secret));
        assert!(!format!("{:?}", imported.profile).contains(secret));
    }
    let link = parse_link("trojan://sample@edge.example.org:443?type=ws&path=%2Fprivate-path%3Ftoken%3Dsample&host=private.example.org").unwrap();
    for engine in [Engine::SingBox, Engine::Xray] {
        let config = generate(engine, imported, Mode::Tun, Routing::All).unwrap();
        assert_eq!(
            config.expose(),
            generate(engine, &link, Mode::Tun, Routing::All)
                .unwrap()
                .expose()
        );
        let doc: serde_json::Value = serde_json::from_str(config.expose()).unwrap();
        let out = &doc["outbounds"][0];
        let ws = match engine {
            Engine::SingBox => {
                let ws = &out["transport"];
                assert_eq!(ws["headers"]["Host"], "private.example.org");
                ws
            }
            Engine::Xray => {
                let ws = &out["streamSettings"]["wsSettings"];
                assert_eq!(ws["host"], "private.example.org");
                assert!(ws.get("headers").is_none());
                ws
            }
        };
        assert_eq!(ws["path"], "/private-path?token=sample");
    }
}

#[test]
fn routing_presets_across_modes_and_engines() {
    let input = parse_link("trojan://sample@example.org:443").unwrap();
    for mode in [Mode::Tun, Mode::Proxy(1080.try_into().unwrap())] {
        for engine in [Engine::SingBox, Engine::Xray] {
            let render = |routing| generate(engine, &input, mode, routing).unwrap();
            let all = render(Routing::All);
            assert!(!all.expose().contains("sniff"));
            let preset = render(Routing::EXCEPT_RUSSIAN);
            assert_eq!(
                preset.expose(),
                render(Routing::ExceptRussian(&["SU", "ru", "xn--p1ai", "ru"])).expose()
            );
            let doc: serde_json::Value = serde_json::from_str(preset.expose()).unwrap();
            let tun = matches!(mode, Mode::Tun);
            match engine {
                Engine::SingBox => {
                    let route = &doc["route"];
                    assert_eq!(route["final"], "proxy");
                    let rules = route["rules"].as_array().unwrap();
                    assert_eq!(rules[0]["outbound"], "direct");
                    assert_eq!(rules[1]["action"] == "sniff", tun);
                    assert_eq!(
                        rules.last().unwrap()["domain_suffix"],
                        serde_json::json!(["ru", "su", "xn--p1ai"])
                    );
                }
                Engine::Xray => {
                    assert_eq!(doc["outbounds"][0]["tag"], "proxy");
                    assert_eq!(doc["inbounds"][0]["sniffing"]["routeOnly"] == true, tun);
                    assert_eq!(
                        doc["routing"]["rules"][1]["domain"],
                        serde_json::json!(["domain:ru", "domain:su", "domain:xn--p1ai"])
                    );
                }
            }
        }
    }
}

#[test]
fn malformed_rules_and_ambiguous_links_are_rejected() {
    let input = parse_link("trojan://sample@example.org:443").unwrap();
    for bad in [
        "-a.ru",
        "a-.ru",
        "a..ru",
        "*.ru",
        "127.0.0.1",
        &"x".repeat(64),
        &"abc.".repeat(64),
    ] {
        assert!(matches!(
            generate(
                Engine::Xray,
                &input,
                Mode::Tun,
                Routing::ExceptRussian(&["ru", bad])
            ),
            Err(Error::Rules)
        ));
    }
    for query in [
        "security=tls&security=none",
        "type=ws&%74ype=tcp",
        "host=a&host=b",
    ] {
        assert!(parse_link(&format!("trojan://sample@example.org:443?{query}")).is_err());
    }
}

/// Xray refuses plain VLESS to public servers (#709); sing-box accepts the same profile.
#[test]
fn xray_plain_vless_only_to_private_hosts() {
    use bydlo_core::generate::xray_requires_security;
    let id = "12345678-1234-4123-8123-123456789abc";
    let proxy = Mode::Proxy(1080.try_into().unwrap());
    for host in [
        "127.0.0.1",
        "10.1.2.3",
        "172.31.0.1",
        "192.168.1.1",
        "169.254.0.1",
        "[::1]",
        "[fd00::1]",
        "[fe80::1]",
        "[::ffff:192.168.0.1]",
        "localhost",
        "router",
        "nas.lan",
        "Box.Home.Arpa.",
        "srv.internal",
        "a.test",
    ] {
        assert!(!xray_requires_security(host), "{host} is private");
        let input = parse_link(&format!("vless://{id}@{host}:80?security=none")).unwrap();
        generate(Engine::Xray, &input, proxy, Routing::All).unwrap();
    }
    for host in [
        "198.51.100.1",
        "8.8.8.8",
        "100.64.0.1",
        "[2001:db8::1]",
        "[::ffff:8.8.8.8]",
        "example.org",
        "vpn.example.com",
        "lan.example.org",
        "1host",
        "host-",
    ] {
        assert!(xray_requires_security(host), "{host} is public");
        let input = parse_link(&format!("vless://{id}@{host}:80?security=none")).unwrap();
        assert!(matches!(
            generate(Engine::Xray, &input, proxy, Routing::All),
            Err(Error::PlainVless)
        ));
        generate(Engine::SingBox, &input, proxy, Routing::All).unwrap();
        // TLS and REALITY are always accepted.
        let tls = parse_link(&format!("vless://{id}@{host}:443?security=tls")).unwrap();
        generate(Engine::Xray, &tls, proxy, Routing::All).unwrap();
    }
}

#[test]
fn own_exclusions_go_directly_in_both_engines() {
    use bydlo_core::generate::{Rules, parse_apps, parse_domains};
    let input = parse_link("trojan://sample@example.org:443").unwrap();
    let mut rules = Rules {
        domains: parse_domains("bank.example").unwrap(),
        ..Rules::default()
    };
    for mode in [Mode::Tun, Mode::Proxy(1080.try_into().unwrap())] {
        for (engine, field, outbound, name) in [
            (Engine::SingBox, "domain_suffix", "outbound", "bank.example"),
            (Engine::Xray, "domain", "outboundTag", "domain:bank.example"),
        ] {
            let doc = generate(engine, &input, mode, Routing::Custom(&rules)).unwrap();
            let doc: serde_json::Value = serde_json::from_str(doc.expose()).unwrap();
            let section = if engine == Engine::Xray {
                "routing"
            } else {
                "route"
            };
            let last = doc[section]["rules"].as_array().unwrap().last().unwrap();
            assert_eq!(last[field], serde_json::json!([name]));
            assert_eq!(last[outbound], "direct");
            // Everything else still leaves through the first outbound.
            assert_eq!(doc["outbounds"][0]["tag"], "proxy");
        }
    }
    // Programs are known only to sing-box in device mode.
    rules.apps = parse_apps("firefox.exe").unwrap();
    let proxy = Mode::Proxy(1080.try_into().unwrap());
    let render = |engine, mode| generate(engine, &input, mode, Routing::Custom(&rules));
    assert!(render(Engine::SingBox, Mode::Tun).is_ok());
    assert_eq!(render(Engine::SingBox, proxy).err(), Some(Error::Option));
    assert_eq!(render(Engine::Xray, Mode::Tun).err(), Some(Error::Option));
}

#[test]
fn websocket_ignores_the_alpn_list() {
    let id = "12345678-1234-4123-8123-123456789abc";
    for auth in [format!("vless://{id}"), "trojan://sample".into()] {
        for engine in [Engine::SingBox, Engine::Xray] {
            let config = |query: &str| {
                let link = format!("{auth}@example.org:443?security=tls{query}");
                generate(engine, &parse_link(&link).unwrap(), Mode::Tun, Routing::All).unwrap()
            };
            let plain = config("&type=ws");
            for alpn in ["h2%2Chttp%2F1.1", "h2", "http%2F1.1"] {
                let ws = config(&format!("&type=ws&alpn={alpn}"));
                assert!(ws.expose() == plain.expose(), "{alpn}");
            }
            // Other transports still offer what the link says.
            let tcp = config("&type=tcp&alpn=h2%2Chttp%2F1.1");
            let doc: serde_json::Value = serde_json::from_str(tcp.expose()).unwrap();
            let out = &doc["outbounds"][0];
            let tls = match engine {
                Engine::SingBox => &out["tls"],
                Engine::Xray => &out["streamSettings"]["tlsSettings"],
            };
            assert_eq!(tls["alpn"], serde_json::json!(["h2", "http/1.1"]));
        }
    }
}

#[test]
fn vision_reaches_each_engine_under_a_name_it_knows() {
    let prefix = "vless://12345678-1234-4123-8123-123456789abc@example.org:443?security=tls";
    let flow = |engine, value: &str| {
        let input = parse_link(&format!("{prefix}&flow={value}")).unwrap();
        let config = generate(engine, &input, Mode::Tun, Routing::All)?;
        let doc: serde_json::Value = serde_json::from_str(config.expose()).unwrap();
        let out = &doc["outbounds"][0];
        let user = match engine {
            Engine::SingBox => out,
            Engine::Xray => &out["settings"]["vnext"][0]["users"][0],
        };
        Ok::<_, Error>(user.get("flow").cloned())
    };
    let vision = "xtls-rprx-vision";
    let udp443 = "xtls-rprx-vision-udp443";
    for (engine, value, expected) in [
        (Engine::SingBox, vision, vision),
        (Engine::SingBox, udp443, vision),
        (Engine::Xray, vision, vision),
        (Engine::Xray, udp443, udp443),
    ] {
        assert_eq!(flow(engine, value), Ok(Some(expected.into())));
    }
    for engine in [Engine::SingBox, Engine::Xray] {
        assert_eq!(flow(engine, ""), Ok(None));
        for old in ["xtls-rprx-direct", "xtls-rprx-origin", "Vision"] {
            assert_eq!(flow(engine, old), Err(Error::Option));
        }
    }
}

#[test]
fn options_that_say_nothing_are_ignored() {
    let id = "12345678-1234-4123-8123-123456789abc";
    let vless = format!("vless://{id}@example.org:443?");
    let tuic = format!("tuic://{id}:sample@example.org:443?");
    let trojan = "trojan://sample@example.org:443?".to_owned();
    let hy2 = "hy2://sample@example.org:443?".to_owned();
    let config =
        |engine, link: &str| generate(engine, &parse_link(link).unwrap(), Mode::Tun, Routing::All);
    for (base, same) in [
        (
            format!("{vless}security=tls"),
            "type=&sid=&spx=&flow=&encryption=&serviceName=&mode=&host=&headerType=",
        ),
        (format!("{vless}security=tls"), "allowInsecure=false&sni="),
        (
            format!("{vless}security=reality&pbk=sample"),
            "sid=&spx=&flow=&alpn=",
        ),
        (format!("{trojan}type=ws"), "security=&headerType=none"),
        (trojan, "insecure=&host=&flow="),
        (tuic, "allow_insecure=0&disable_sni=false&alpn="),
        (hy2, "insecure=0&sni=&alpn="),
    ] {
        let explicit = format!("{base}&{same}");
        let expected = config(Engine::SingBox, &base).unwrap();
        let actual = config(Engine::SingBox, &explicit).unwrap();
        assert!(actual.expose() == expected.expose(), "{same}");
    }
    for bad in [
        "allowInsecure=true",
        "allow_insecure=1",
        "disable_sni=1",
        "sid=ab",
        "mode=gun",
    ] {
        let link = format!("{vless}security=tls&{bad}");
        assert!(matches!(config(Engine::SingBox, &link), Err(Error::Option)));
    }
    // An empty value never turns off the TLS of an `https` proxy.
    let https = parse_link("https://example.org:443?security=").unwrap();
    assert_eq!(https.profile.security.as_deref(), Some("tls"));
}
