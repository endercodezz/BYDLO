use super::*;
use proptest::prelude::*;

const CA: &str =
    "<ca>\n-----BEGIN CERTIFICATE-----\nTUlJQ2Zha2VjYQ==\n-----END CERTIFICATE-----\n</ca>\n";
const CERT: &str = "<cert>\nCertificate:\n    Data: text dump is dropped\n-----BEGIN CERTIFICATE-----\nTUlJQ2Zha2VjZXJ0\n-----END CERTIFICATE-----\n</cert>\n";
const KEY: &str = "<key>\n-----BEGIN PRIVATE KEY-----\nZmFrZS1wcml2YXRlLWtleQ==\n-----END PRIVATE KEY-----\n</key>\n";
const TLS_CRYPT: &str = "<tls-crypt>\n#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n0123456789abcdeffedcba9876543210\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n";

fn base() -> String {
    format!(
        "# provider export\nclient\ndev tun\nproto udp\nremote vpn.example.org 1194\nremote 192.0.2.10 443 tcp ; fallback\n\
         nobind\npersist-key\npersist-tun\nremote-cert-tls server\ncipher AES-256-GCM\nauth SHA256\nverb 4\n\
         {CA}{CERT}{KEY}{TLS_CRYPT}"
    )
}

#[test]
fn canonical_output_matches_snapshot_and_parses_again() {
    let config = parse(&base()).unwrap();
    let text = config.render();
    assert_eq!(
        text.expose(),
        &include_str!("openvpn.snap").replace("\r\n", "\n")
    );
    let again = parse(text.expose()).unwrap();
    assert_eq!(again.render().expose(), text.expose());
    let summary = config.summary();
    assert_eq!(summary.remotes.len(), 2);
    assert_eq!(summary.remotes[1].proto, Some(Proto::Tcp));
    assert!(summary.client_certificate && !summary.login);
}

#[test]
fn script_hooks_plugins_and_control_interfaces_are_forbidden() {
    for line in [
        "script-security 2",
        "up /tmp/x.sh",
        "down x",
        "route-up x",
        "route-pre-down x",
        "ipchange x",
        "tls-verify x",
        "auth-user-pass-verify x via-env",
        "client-connect x",
        "learn-address x",
        "plugin openvpn-plugin-auth-pam.so login",
        "management 127.0.0.1 7505",
        "management-hold",
        "management-query-passwords",
        "config other.ovpn",
        "cd /etc/openvpn",
        "daemon",
        "chroot /",
        "user nobody",
        "setenv FORWARD_COMPATIBLE 1 up",
        "setenv FORWARD_COMPATIBLE x",
        "setenv CLIENT_CERT x",
        "setenv CLIENT_CERT 0 up",
        "setenv PATH /tmp",
        "setenv opt",
        "setenv opt up x",
        "setenv opt plugin x",
        "setenv opt script-security 2",
        "setenv opt setenv opt up x",
        "setenv opt setenv PATH /tmp",
        "setenv-safe NAME value",
        "log /var/log/x",
        "writepid /run/x",
        "dev-node MyTap",
        "windows-driver wintun",
    ] {
        assert!(
            matches!(
                parse(&format!("{}{line}\n", base())),
                Err(Error::Forbidden(_))
            ),
            "{line}"
        );
    }
}

#[test]
fn file_references_are_refused_and_inline_material_is_required() {
    for line in [
        "ca ca.crt",
        "cert client.crt",
        "key client.key",
        "tls-auth ta.key 1",
        "tls-crypt tc.key",
        "tls-crypt-v2 c.key",
        "pkcs12 c.p12",
        "auth-user-pass creds.txt",
        "askpass pass.txt",
        "crl-verify crl.pem",
        "setenv opt ca ca.crt",
        "secret static.key",
        "dh dh.pem",
    ] {
        assert!(
            matches!(
                parse(&format!("{}{line}\n", base())),
                Err(Error::ExternalFile(_))
            ),
            "{line}"
        );
    }
    let without_ca = base().replace(CA, "");
    assert_eq!(parse(&without_ca).err(), Some(Error::Missing("<ca>")));
    let without_key = base().replace(KEY, "");
    assert!(matches!(parse(&without_key), Err(Error::Conflict(_))));
    let no_auth = base().replace(KEY, "").replace(CERT, "");
    assert!(matches!(parse(&no_auth), Err(Error::Missing(_))));
    let both = format!(
        "{}<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\nab\n-----END OpenVPN Static key V1-----\n</tls-auth>\n",
        base()
    );
    assert!(matches!(parse(&both), Err(Error::Conflict(_))));
}

#[test]
fn malformed_or_smuggled_blocks_are_refused() {
    let cases = [
        // Directive hidden inside key material.
        base().replace("ZmFrZS1wcml2YXRlLWtleQ==", "up /bin/sh"),
        // Unterminated block.
        format!(
            "{}<ca>\n-----BEGIN CERTIFICATE-----\nYQ==\n",
            base().replace(CA, "")
        ),
        // Wrong PEM label for the block.
        base().replace("BEGIN PRIVATE KEY", "BEGIN CERTIFICATE"),
        // Encrypted private key needs a passphrase file.
        base().replace(
            "ZmFrZS1wcml2YXRlLWtleQ==",
            "Proc-Type: 4,ENCRYPTED\nZmFrZQ==",
        ),
        // Unknown block.
        format!("{}<connection>\nremote x 1\n</connection>\n", base()),
        // Duplicate block.
        format!("{}{CA}", base()),
        // Text on the tag line.
        base().replace("<ca>\n", "<ca> plugin x\n"),
        // Nested tags.
        base().replace("TUlJQ2Zha2VjYQ==", "</cert>"),
    ];
    for case in cases {
        assert!(parse(&case).is_err(), "{case}");
    }
}

#[test]
fn quoting_controls_and_unknown_directives_are_refused() {
    for line in [
        "verify-x509-name \"CN=server\" name",
        "remote 'vpn.example.org' 1194",
        "remote vpn.example.org 1194 udp extra",
        "remote vpn.example.org 0",
        "remote bad/host 1194",
        "dev tap",
        "proto icmp",
        "cipher BF-CBC",
        "auth MD5",
        "route 10.0.0.0 255.0.0.0 $(id)",
        "dhcp-option DNS not-an-ip",
        "redirect-gateway def1 unknown",
        "http-proxy proxy.example.org 8080",
        "pull-filter ignore route",
        "--up x",
        "ifconfig 10.0.0.1 10.0.0.2",
        "verb 3\u{0}",
        "remote vpn.example.org 1194\rup x",
        "remote вход.example 1194",
        "remote вход.example 1194 # comment",
        "nobind# Сервер",
        "nobind\u{a0}# Сервер",
        "# comment\u{0}",
        "ignore-unknown-option",
        "tun-mtu-extra x",
        "fast-io up",
        "register-dns up",
        "route-method",
        "route-method up",
        "setenv opt --up x",
        "setenv opt <ca>",
        "setenv opt unknown",
    ] {
        assert!(parse(&format!("{}{line}\n", base())).is_err(), "{line:?}");
    }
    assert!(matches!(
        parse(&base().replace("dev tun\n", "")),
        Err(Error::Missing("dev tun"))
    ));
    assert!(matches!(
        parse(&base().replace("client\n", "")),
        Err(Error::Missing("client"))
    ));
    assert!(parse(&"x".repeat(MAX_INPUT + 1)).is_err());
}

#[test]
fn default_port_and_proto_apply_to_bare_remotes() {
    let text = base()
        .replace(
            "remote vpn.example.org 1194\n",
            "port 1300\nremote vpn.example.org\n",
        )
        .replace("proto udp\n", "proto tcp-client\n");
    let config = parse(&text).unwrap();
    let summary = config.summary();
    assert_eq!(summary.remotes[0].port.get(), 1300);
    assert_eq!(summary.proto, Proto::Tcp);
    assert!(
        config
            .render()
            .expose()
            .contains("remote vpn.example.org 1300\n")
    );
}

#[test]
fn logins_live_only_in_the_secret_and_never_in_errors_or_summary() {
    let text = base().replace(KEY, "").replace(CERT, "") + "auth-user-pass\n";
    let mut config = parse(&text).unwrap();
    assert!(config.needs_credentials());
    assert!(config.render_windows("BYDLO-OpenVPN").is_err());
    assert!(config.set_credentials("alice", " padded").is_err());
    assert!(
        config
            .set_credentials("alice", "</auth-user-pass>")
            .is_err()
    );
    config.set_credentials("alice", "private-password").unwrap();
    let rendered = config.render();
    assert!(
        rendered
            .expose()
            .contains("<auth-user-pass>\nalice\nprivate-password\n</auth-user-pass>\n")
    );
    assert!(!rendered.expose().contains("\nauth-user-pass\n"));
    let again = parse(rendered.expose()).unwrap();
    assert!(!again.needs_credentials());
    assert!(!format!("{:?}", again.summary()).contains("alice"));
    let bad = rendered
        .expose()
        .replace("private-password", "private-password\nthird");
    let error = parse(&bad).err().unwrap().to_string();
    assert!(!error.contains("private") && !error.contains("alice"));
}

#[test]
fn windows_requests_both_defaults_unless_route_nopull() {
    for extra in [
        "",
        "redirect-gateway def1\n",
        "redirect-gateway ipv6 !ipv4\n",
    ] {
        let config = parse(&format!("{}{extra}", base())).unwrap();
        let text = config.render_windows("BYDLO-OpenVPN").unwrap();
        let lines: Vec<_> = text.expose().lines().collect();
        assert!(lines.contains(&"redirect-gateway def1 ipv6"));
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("redirect-")).count(),
            1
        );
        assert!(lines.iter().any(|l| l.starts_with("ifconfig-ipv6 ")));
    }
    let split = parse(&format!(
        "{}route-nopull\nroute 10.0.0.0 255.0.0.0\n",
        base()
    ))
    .unwrap();
    assert!(split.split_routes());
    let text = split.render_windows("BYDLO-OpenVPN").unwrap();
    assert!(text.expose().contains("route 10.0.0.0 255.0.0.0"));
    assert!(!text.expose().contains("redirect-gateway"));
    assert!(!text.expose().contains("ifconfig-ipv6"));
}

#[test]
fn windows_configuration_adds_fixed_settings_only_for_valid_adapters() {
    let config = parse(&base()).unwrap();
    let text = config.render_windows("BYDLO-OpenVPN").unwrap();
    let tail = text.expose().rsplit("</tls-crypt>\n").next().unwrap();
    assert_eq!(
        tail,
        "windows-driver ovpn-dco\ndev-node BYDLO-OpenVPN\nscript-security 1\nverb 3\nauth-retry none\nconnect-timeout 5\n"
    );
    for adapter in ["", "a b", "x\nup y", &"a".repeat(65)] {
        assert!(config.render_windows(adapter).is_err());
    }
    // The helper never accepts its own additions back as input.
    assert!(parse(text.expose()).is_err());
}

#[test]
fn only_a_profile_with_several_servers_limits_the_wait_for_each() {
    let several = parse(&format!("{}connect-timeout 120\n", base())).unwrap();
    let text = several.render_unix();
    let last = text
        .expose()
        .lines()
        .rfind(|line| line.starts_with("connect-timeout"));
    assert_eq!(last, Some("connect-timeout 5"));
    // The saved profile keeps the value of its author.
    assert!(!several.render().expose().contains("connect-timeout 5"));

    let one = parse(&base().replace("remote 192.0.2.10 443 tcp ; fallback\n", "")).unwrap();
    assert_eq!(one.render_unix().expose(), one.render().expose());
    let windows = one.render_windows("BYDLO-OpenVPN").unwrap();
    assert!(!windows.expose().contains("connect-timeout"));
}

proptest! {
    #[test]
    fn parser_never_panics(input in ".{0,512}") {
        let _ = parse(&input);
    }

    #[test]
    fn appended_lines_never_widen_the_rendered_config(line in "[ -~]{0,80}") {
        if let Ok(config) = parse(&format!("{}{line}\n", base())) {
            let text = config.render();
            let again = parse(text.expose()).unwrap();
            let rendered = again.render();
            prop_assert_eq!(rendered.expose(), text.expose());
            for word in FORBIDDEN {
                let found = text.expose().lines().any(|l| l.split_ascii_whitespace().next() == Some(*word));
                prop_assert!(!found);
            }
        }
    }
}

#[test]
fn sing_box_endpoint_follows_the_directives_and_refuses_the_rest() {
    let config = parse(&format!(
        "{}keepalive 10 60\nreneg-sec 0\nverify-x509-name server name\nmssfix 1400 mtu\n\
         route 10.1.0.0 255.255.0.0\nroute-ipv6 fd00::/8\ncomp-lzo\nkey-direction 1\n",
        base()
    ))
    .unwrap();
    let out = config.sing_box_endpoint("proxy").unwrap();
    assert_eq!(out["servers"][0]["network"], "udp");
    assert_eq!(out["servers"][1]["network"], "tcp");
    assert_eq!(out["servers"][1]["server_port"], 443);
    assert_eq!(
        (&out["ping_interval"], &out["ping_restart"]),
        (&"10s".into(), &"60s".into())
    );
    assert_eq!(out["renegotiate_disabled"], true);
    assert_eq!(
        (&out["mss_fix"], &out["mss_fix_mode"]),
        (&1400.into(), &"mtu".into())
    );
    assert_eq!(
        out["routes"],
        serde_json::json!(["10.1.0.0/16", "fd00::/8"])
    );
    assert_eq!(out["data_ciphers_fallback"], "AES-256-GCM");
    assert_eq!(out["allow_compression"], "asym");
    let tls = &out["tls"];
    assert_eq!(tls["remote_certificate_tls"], "server");
    assert_eq!(
        (&tls["server_name"], &tls["server_name_type"]),
        (&"server".into(), &"name".into())
    );
    assert_eq!(tls["control_wrap"]["type"], "tls_crypt");
    assert!(tls["control_wrap"].get("direction").is_none());
    assert!(tls["client_key"].as_str().unwrap().contains("PRIVATE KEY"));

    for line in [
        "route-nopull",
        "redirect-gateway def1 block-local",
        "route 10.0.0.0 255.0.0.0 net_gateway",
        "route 10.0.0.0 255.0.255.0",
        "tls-ciphersuites TLS_AES_256_GCM_SHA384",
    ] {
        let config = parse(&format!("{}{line}\n", base())).unwrap();
        assert!(config.sing_box_endpoint("proxy").is_err(), "{line}");
    }
    let login = parse(&format!(
        "client\ndev tun\nremote a.example 1\nauth-user-pass\n{CA}"
    ))
    .unwrap();
    assert!(login.sing_box_endpoint("proxy").is_err());
    let plain = parse(&format!(
        "client\ndev tun\nremote a.example 1\n{CA}{CERT}{KEY}"
    ))
    .unwrap();
    let out = plain.sing_box_endpoint("proxy").unwrap();
    assert_eq!(out["tls"]["remote_certificate_tls"], "none");
    assert!(out["tls"].get("control_wrap").is_none());
}

#[test]
fn files_of_popular_installers_are_accepted() {
    // The directives that Nyr/openvpn-install and angristan/openvpn-install write.
    let nyr = format!(
        "client\ndev tun\nproto udp\nremote 192.0.2.10 1194\nresolv-retry infinite\nnobind\npersist-key\n\
         persist-tun\nremote-cert-tls server\nauth SHA512\nignore-unknown-option block-outside-dns\n\
         block-outside-dns\nverb 3\n{CA}{CERT}{KEY}{TLS_CRYPT}"
    );
    let angristan = format!(
        "client\nproto udp\nexplicit-exit-notify\nremote 192.0.2.10 1194\ndev tun\nresolv-retry infinite\n\
         nobind\npersist-key\npersist-tun\nremote-cert-tls server\n\
         verify-x509-name server_0a1b2c3d4e5f6071 name\nauth SHA256\nauth-nocache\ncipher AES-128-GCM\n\
         tls-client\ntls-version-min 1.2\ntls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256\n\
         ignore-unknown-option block-outside-dns\nsetenv opt block-outside-dns # Prevent DNS leak\nverb 3\n\
         {CA}{CERT}{KEY}{TLS_CRYPT}"
    );
    for text in [nyr, angristan] {
        let config = parse(&text).unwrap();
        let out = config.render();
        assert!(out.expose().contains("\nblock-outside-dns\n"));
        assert!(!out.expose().contains("ignore-unknown-option"));
        assert!(!out.expose().contains("setenv"));
        assert!(config.sing_box_endpoint("proxy").is_ok());
        assert_eq!(parse(out.expose()).unwrap().render().expose(), out.expose());
    }
}

#[test]
fn service_lines_and_comments_change_nothing() {
    let plain = parse(&base()).unwrap().render();
    for line in [
        "# Сервер",
        "\t; Сервер # ещё",
        "verb 3 # Сервер",
        "verb 3 ;Сервер",
        "setenv FORWARD_COMPATIBLE 1",
        "setenv CLIENT_CERT 0",
        "fast-io",
        "register-dns",
        "route-method exe",
        "tun-ipv6",
        "ping-timer-rem",
        "tun-mtu-extra 32",
        "setenv opt verb 3",
        "setenv opt remote-random # Сервер",
    ] {
        let config = parse(&format!("{}{line}\n", base())).unwrap();
        let random = config.remote_random;
        assert_eq!(random, line.contains("remote-random"));
        let out = config.render().expose().replace("remote-random\n", "");
        assert_eq!(&out, plain.expose(), "{line}");
    }
}
