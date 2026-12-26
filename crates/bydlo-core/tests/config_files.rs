use bydlo_core::{
    config_import::{Warning, clash},
    profile::Credentials,
    tunnel_import::wireguard,
};

#[test]
fn mixed_mihomo_list() {
    let result=clash(r#"
mixed-port: 7890
proxies:
  - {name: "Frankfurt", type: ss, server: edge.example.org, port: 8388, cipher: aes-256-gcm, password: sample, udp: true, unknown: true}
  - type: vless
    server: edge.example.net
    port: 443
    uuid: 12345678-1234-4123-8123-123456789abc
    tls: true
    servername: www.example.net
  - {type: unknown, password: hidden}
"#).unwrap();
    assert_eq!(result.profiles.len(), 2);
    assert!(
        matches!(&result.profiles[0].credentials,Credentials::Password(s) if s.expose()=="sample")
    );
    assert_eq!(result.profiles[1].profile.security.as_deref(), Some("tls"));
    assert_eq!(
        result.warnings,
        [
            Warning::ExtraSections,
            Warning::Options(1),
            Warning::Skipped(3)
        ]
    );
    assert!(clash("proxies: [{type: ss, password: hidden}]").is_err());
}
#[test]
fn malformed_optional_fields_warn_without_dropping_clash_profiles() {
    let result = clash(
        r#"
proxies:
  - {type: trojan, server: a.example.org, port: 443, password: sample, network: []}
  - {type: trojan, server: b.example.org, port: 443, password: sample, servername: " ", sni: edge.example.org}
  - {type: trojan, server: c.example.org, port: 443, password: sample, sni: false, name: []}
  - {type: trojan, server: d.example.org, port: 443, password: sample, network: tcp}
"#,
    )
    .unwrap();
    assert_eq!(result.profiles.len(), 4);
    assert_eq!(
        result.warnings,
        [
            Warning::Options(1),
            Warning::Options(2),
            Warning::Options(3)
        ]
    );
    assert_eq!(
        result.profiles[1].profile.server_name.as_deref(),
        Some("edge.example.org")
    );
    assert_eq!(result.profiles[3].profile.transport.as_deref(), Some("tcp"));
}

#[test]
fn parses_wg_and_awg() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let base =
        format!("[Interface]\nPrivateKey = {key}\nAddress=10.0.0.2/32,fd00::1/128\nDNS=1.1.1.1\n");
    let peer = format!(
        "[Peer]\nPublicKey={key}\nPresharedKey={key}\nAllowedIPs=0.0.0.0/0, ::/0\nEndpoint=[2001:db8::1]:51820\nPersistentKeepalive=25\n"
    );
    let config = wireguard(&format!("{base}{peer}{peer}")).unwrap();
    assert_eq!(config.peers.len(), 2);
    assert_eq!(config.peers[0].endpoint.1.get(), 51820);
    let extra = "Jc=4\nJmin=10\nJmax=40\nS1=24\nS2=33\nH1=12\nH2=13\nH3=14\nH4=4294967295\n";
    let config = wireguard(&format!("{base}{extra}{peer}")).unwrap();
    assert_eq!(config.awg["H4"], u32::MAX.to_string());
    let extra = "MTU = 1380\nS3=8\nS4=16\nH1=100 - 200\nH2=7-7\nI1 = <b 0x0aFF><r 16> <rc 8><rd 4><t>\nI2 =\n";
    let config = wireguard(&format!("{base}{extra}{peer}")).unwrap();
    assert_eq!(config.mtu, Some(1380));
    assert_eq!(config.awg["S4"], "16");
    assert_eq!((&*config.awg["H1"], &*config.awg["H2"]), ("100-200", "7-7"));
    assert_eq!(config.awg["I1"], "<b 0x0aFF><r 16><rc 8><rd 4><t>");
    assert!(!config.awg.contains_key("I2"));
    for bad in [
        "PostUp=x",
        "PrivateKey=x",
        "Jc=-1",
        "Jmin=20\nJmax=10",
        "S3=65536",
        "H1=2-1",
        "H1=1-",
        "H1=1-4294967296",
        "I1=text",
        "I1=<b 0x0>",
        "I1=<b 0xzz>",
        "I1=<r>",
        "I1=<r 5000>",
        "I1=<c>",
        "I1=<t 1>",
        "I1=<t",
        "I1=<t>text",
        "I6=<t>",
        "S1=",
        "MTU=",
        "MTU=big",
        "MTU=9001",
        // The addresses above include IPv6.
        "MTU=1279",
    ] {
        assert!(wireguard(&format!("{base}{bad}\n{peer}")).is_err());
    }
    assert!(wireguard(&format!("{base}{peer}").replace("/32", "/33")).is_err());
}
#[test]
fn clash_websocket_reports_unknown_options_and_skips_malformed_headers() {
    let list = clash(r#"
proxies:
  - {type: trojan, server: a.example.org, port: 443, password: sample, network: ws, ws-opts: {headers: {host: x.example.org, Cookie: private}, unknown: true}}
  - {type: trojan, server: b.example.org, port: 443, password: sample, network: ws, ws-opts: {headers: {Host: a, host: b}}}
  - {type: trojan, server: c.example.org, port: 443, password: sample, network: ws, ws-opts: {path: 42}}
  - {type: trojan, server: d.example.org, port: 443, password: sample, network: ws, ws-opts: {headers: {Host: "x\r\nOther: private"}}}
"#).unwrap();
    assert_eq!(list.profiles.len(), 1);
    assert_eq!(
        list.profiles[0].options.expose(),
        &[("host".into(), "x.example.org".into())]
    );
    assert_eq!(
        list.warnings,
        [
            Warning::Options(1),
            Warning::Skipped(2),
            Warning::Skipped(3),
            Warning::Skipped(4)
        ]
    );
    assert!(!format!("{:?}", list.warnings).contains("private"));
}

#[test]
fn clash_skips_transports_rejected_by_both_generators() {
    let list = clash(r#"
proxies:
  - {type: vless, server: a.example.org, port: 443, uuid: 12345678-1234-4123-8123-123456789abc, network: grpc}
  - {type: ss, server: b.example.org, port: 443, cipher: aes-256-gcm, password: sample, tls: true}
  - {type: trojan, server: c.example.org, port: 443, password: sample, network: tcp}
"#).unwrap();
    assert_eq!(list.profiles.len(), 1);
    assert_eq!(list.profiles[0].profile.host, "c.example.org");
    assert_eq!(list.warnings, [Warning::Skipped(1), Warning::Skipped(2)]);
}

#[test]
fn clash_reality_is_kept_or_skipped_but_never_saved_as_plain_tls() {
    let entry = |rest: &str| {
        format!(
            "  - {{type: vless, server: a.example.org, port: 443, uuid: 12345678-1234-4123-8123-123456789abc, udp: true, {rest}}}\n"
        )
    };
    let good = [
        "tls: true, flow: xtls-rprx-vision, client-fingerprint: firefox, reality-opts: {public-key: key, short-id: 0a1b}",
        "tls: true, reality-opts: {public-key: key, short-id: 12345678}",
        "tls: true, reality-opts: {public-key: key, short-id: 0012}",
        "tls: true, reality-opts: {public-key: key, short-id: 12e4}",
        "tls: true, reality-opts: {public-key: key, unknown: true}",
    ];
    let bad = [
        "tls: true, reality-opts: {short-id: ab}",
        "tls: true, reality-opts: [key]",
        "tls: true, reality-opts: {public-key: key, short-id: 123}",
        "tls: true, reality-opts: {public-key: key, short-id: zz}",
        "reality-opts: {public-key: key}",
    ];
    let text: String = good.iter().chain(&bad).map(|rest| entry(rest)).collect();
    let trojan = "  - {type: trojan, server: b.example.org, port: 443, password: sample, reality-opts: {public-key: key}}\n";
    let list = clash(&format!("proxies:\n{text}{trojan}")).unwrap();
    assert_eq!(list.profiles.len(), good.len());
    for profile in &list.profiles {
        assert_eq!(profile.profile.security.as_deref(), Some("reality"));
    }
    let options = |i: usize| list.profiles[i].options.expose().clone();
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(
        options(0),
        [
            pair("flow", "xtls-rprx-vision"),
            pair("fp", "firefox"),
            pair("pbk", "key"),
            pair("sid", "0a1b")
        ]
    );
    for (i, id) in ["12345678", "0012", "12e4"].into_iter().enumerate() {
        assert_eq!(options(i + 1), [pair("pbk", "key"), pair("sid", id)]);
    }
    let mut warnings = vec![Warning::Options(5)];
    warnings.extend((6..=11).map(Warning::Skipped));
    assert_eq!(list.warnings, warnings);
}

#[test]
fn clash_quic_options_match_the_links() {
    let list = clash(
        r#"
proxies:
  - {type: hysteria2, server: a.example.org, port: 443, password: sample, obfs: salamander, obfs-password: hidden, alpn: [h3], skip-cert-verify: false}
  - {type: tuic, server: b.example.org, port: 443, uuid: 12345678-1234-4123-8123-123456789abc, password: sample, congestion-controller: bbr, udp-relay-mode: quic}
  - {type: hysteria2, server: c.example.org, port: 443, password: sample, obfs: unknown, obfs-password: hidden}
  - {type: hysteria2, server: d.example.org, port: 443, password: sample, obfs: salamander}
"#,
    )
    .unwrap();
    assert_eq!(list.profiles.len(), 2);
    assert_eq!(list.warnings, [Warning::Skipped(3), Warning::Skipped(4)]);
    let link = |text| bydlo_core::import::parse_link(text).unwrap();
    for (profile, text) in list.profiles.iter().zip([
        "hy2://sample@a.example.org:443?obfs=salamander&obfs-password=hidden&alpn=h3",
        "tuic://12345678-1234-4123-8123-123456789abc:sample@b.example.org:443?congestion_control=bbr&udp_relay_mode=quic",
    ]) {
        assert!(profile.options == link(text).options);
    }
}

#[test]
fn a_small_mtu_needs_an_ipv4_only_tunnel() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let parse = |mtu: u16, allowed: &str| {
        wireguard(&format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.0.0.2/32\nMTU={mtu}\n[Peer]\nPublicKey={key}\nAllowedIPs={allowed}\nEndpoint=192.0.2.1:51820\n"
        ))
        .map(|wg| wg.mtu)
    };
    assert_eq!(parse(576, "0.0.0.0/0"), Ok(Some(576)));
    assert!(parse(575, "0.0.0.0/0").is_err());
    assert!(parse(1279, "0.0.0.0/0,::/0").is_err());
    assert_eq!(parse(1280, "0.0.0.0/0,::/0"), Ok(Some(1280)));
}

#[test]
fn clash_numbers_in_text_fields_keep_their_spelling() {
    let long = "123456789012345678901234567890123456789012345678";
    let spellings = [
        "12345678", "0123", "0899", "0x1F", "+5", "-5", "1_000", "1.50", "1e5", "12e456", long,
    ];
    let mut text = String::from("proxies:\n");
    for password in spellings {
        text.push_str(&format!(
            "  - {{type: trojan, name: 7, server: a.example.org, port: \"443\", password: {password}}}\n"
        ));
    }
    let list = clash(&text).unwrap();
    assert_eq!(list.warnings, []);
    assert_eq!(list.profiles.len(), spellings.len());
    for (profile, expected) in list.profiles.iter().zip(spellings) {
        assert!(
            matches!(&profile.credentials, Credentials::Password(s) if s.expose() == expected),
            "{expected}"
        );
        assert_eq!(profile.profile.port.get(), 443);
        assert_eq!(profile.profile.name.as_deref(), Some("7"));
    }

    // The shared fields of an anchor are read the same way.
    let list = clash(
        "base: &base {type: trojan, port: 443, password: 007}\nproxies:\n  - {<<: *base, server: a.example.org}\n",
    )
    .unwrap();
    assert!(
        matches!(&list.profiles[0].credentials, Credentials::Password(s) if s.expose() == "007")
    );
}

#[test]
fn clash_ports_are_whole_numbers_in_range() {
    let entry = |port: &str| {
        format!("  - {{type: trojan, server: a.example.org, port: {port}, password: sample}}\n")
    };
    let bad = [
        "0",
        "65536",
        "\"65536\"",
        "-1",
        "443.0",
        "4e2",
        "0443",
        "0x1BB",
        "\"\"",
        "\" 443\"",
        "\"+443\"",
        "true",
        "[443]",
    ];
    let good = ["1", "65535", "\"1\"", "'65535'"];
    let text: String = good.iter().chain(&bad).map(|port| entry(port)).collect();
    let list = clash(&format!("proxies:\n{text}")).unwrap();
    let ports: Vec<_> = list.profiles.iter().map(|p| p.profile.port.get()).collect();
    assert_eq!(ports, [1, 65535, 1, 65535]);
    let skipped: Vec<_> = (5..5 + bad.len()).map(Warning::Skipped).collect();
    assert_eq!(list.warnings, skipped);
}

#[test]
fn clash_shadowsocks_with_a_plugin_is_skipped() {
    let entry = |rest: &str| {
        format!(
            "  - {{type: ss, server: a.example.org, port: 8388, cipher: aes-256-gcm, password: sample{rest}}}\n"
        )
    };
    let text: String = [
        ", plugin: obfs, plugin-opts: {mode: tls, host: private.example}",
        ", plugin: 5",
        ", plugin: [obfs]",
        ", plugin: true",
        "",
        ", plugin: \"\"",
        ", plugin: null, plugin-opts: {mode: tls}",
        ", plugin-opts: {mode: tls}",
    ]
    .map(entry)
    .concat();
    let list = clash(&format!("proxies:\n{text}")).unwrap();
    assert_eq!(list.profiles.len(), 4);
    let mut warnings: Vec<_> = (1..=4).map(Warning::Skipped).collect();
    warnings.push(Warning::Options(8));
    assert_eq!(list.warnings, warnings);
}

#[test]
fn repeated_wireguard_lists_are_joined_and_other_repeats_refused() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let parse = |interface: &str, peer: &str| {
        wireguard(&format!(
            "[Interface]\nPrivateKey={key}\n{interface}\n[Peer]\nPublicKey={key}\nEndpoint=192.0.2.1:51820\n{peer}\n"
        ))
    };
    let lists = |wg: bydlo_core::tunnel_import::WireGuard| {
        (wg.addresses, wg.dns, wg.peers[0].allowed_ips.clone())
    };
    let one = parse(
        "Address=10.0.0.2/32,fd00::2/128\nDNS=1.1.1.1,2606:4700::1111",
        "AllowedIPs=0.0.0.0/0,::/0",
    );
    let two = parse(
        "Address=10.0.0.2/32\nDNS=1.1.1.1\nAddress=fd00::2/128\nDNS=2606:4700::1111",
        "AllowedIPs=0.0.0.0/0\nAllowedIPs=::/0",
    );
    assert_eq!(lists(one.unwrap()), lists(two.unwrap()));

    let (interface, peer) = ("Address=10.0.0.2/32", "AllowedIPs=0.0.0.0/0");
    assert!(parse(interface, peer).is_ok());
    for bad in [
        "MTU=1400\nMTU=1400",
        "Jc=4\nJc=4",
        "Address=",
        "Address=x",
        "DNS=1.1.1.1\nDNS=1.1.1",
    ] {
        assert!(
            parse(&format!("{interface}\n{bad}"), peer).is_err(),
            "{bad}"
        );
    }
    let secret = format!("PrivateKey={key}");
    assert!(parse(&format!("{interface}\n{secret}"), peer).is_err());
    for bad in [
        "Endpoint=192.0.2.1:51820",
        "PersistentKeepalive=5\nPersistentKeepalive=5",
    ] {
        assert!(
            parse(interface, &format!("{peer}\n{bad}")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn wireguard_links_take_an_mtu_and_an_empty_reserved() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D";
    let mtu = |rest: &str| {
        let link = format!(
            "wireguard://{key}@192.0.2.1:51820?publickey={key}&address=10.0.0.2%2F32{rest}"
        );
        bydlo_core::tunnel_import::wireguard_link(&link).map(|wg| wg.mtu)
    };
    assert_eq!(mtu("#name"), Ok(None));
    assert_eq!(mtu("&reserved=0%2C0%2C0&mtu=1280#name"), Ok(Some(1280)));
    for ignored in ["&reserved=", "&reserved=0", "&reserved=0,0,0"] {
        assert_eq!(mtu(ignored), Ok(None));
    }
    // Without `allowedips` the tunnel carries IPv6.
    for bad in [
        "&mtu=1279",
        "&mtu=9001",
        "&mtu=",
        "&mtu=x",
        "&mtu=1400&mtu=1400",
        "&reserved=1,2,3",
        "&reserved=AAAA",
        "&unknown=1",
    ] {
        assert!(mtu(bad).is_err(), "{bad}");
    }
}

#[test]
fn wireguard_files_are_read_as_wg_reads_them() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let parse = |interface: &str, peer: &str| {
        wireguard(&format!(
            "[interface]\nprivatekey={key}\n{interface}\n[PEER]\nPUBLICKEY={key}\nendpoint=192.0.2.1:51820\n{peer}\n"
        ))
    };
    let wg = parse(
        "address = 10.8.0.2, fd00::2\ndns=1.1.1.1\nmtu=1380\njc=4\ni1=",
        "allowedips=192.0.2.9,0.0.0.0/0\npersistentkeepalive = Off",
    )
    .unwrap();
    assert_eq!(wg.addresses, ["10.8.0.2/32", "fd00::2/128"]);
    assert_eq!(wg.peers[0].allowed_ips, ["192.0.2.9/32", "0.0.0.0/0"]);
    assert_eq!((wg.mtu, wg.peers[0].keepalive), (Some(1380), None));
    assert_eq!(wg.awg.len(), 1);
    assert_eq!(wg.awg["Jc"], "4");

    let (interface, peer) = ("Address=10.8.0.2", "AllowedIPs=0.0.0.0/0");
    assert!(parse(interface, peer).is_ok());
    // What `wg-quick save` adds, and a search domain.
    let saved = "listenport=51820\nFwMark=0xca6c\nSaveConfig=true\nDNS=1.1.1.1, corp.example.org";
    let wg = parse(&format!("{interface}\n{saved}"), peer).unwrap();
    assert_eq!(wg.dns, ["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]);
    assert!(wg.awg.is_empty());
    for bad in [
        "Address=10.8.0.2/",
        "Address=10.8.0",
        "Address=example.org",
        "MTU=1400\nmtu=1400",
        "Jc=4\njc=4",
        "postup=x",
        "Table=off",
        "DNS=1.1.1.1,",
        "DNS=a b",
        "DNS=10.8.0",
        "ListenPort=1\nListenPort=2",
        "[interface]",
    ] {
        assert!(
            parse(&format!("{interface}\n{bad}"), peer).is_err(),
            "{bad}"
        );
    }
    let twice = format!("{peer}\nPersistentKeepalive=off\npersistentkeepalive=off");
    assert!(parse(interface, &twice).is_err());
}
