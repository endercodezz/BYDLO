use super::*;

fn settings(strategy: Strategy) -> Settings {
    Settings {
        strategy,
        game_filter: GameFilter::Tcp,
        include: "Example.org.\r\nexample.org # duplicate\n".into(),
        exclude: "private.example".into(),
    }
}

#[test]
fn every_flowseal_preset_passes_validation() {
    let all = Platform::Windows.strategies();
    assert_eq!(all.len(), 24);
    assert_eq!(all[0], Strategy::GENERAL);
    for strategy in all {
        for game in [GameFilter::Off, GameFilter::All] {
            let mut s = settings(strategy);
            s.game_filter = game;
            let plan = s.plan(Platform::Windows).unwrap();
            assert_eq!(plan.executable(), "winws2.exe");
            assert!(plan.firewall.is_none());
            assert!(plan.args[0].starts_with("--wf-tcp-out=80,443,"));
            assert!(
                plan.args.iter().all(|a| !a.contains('%')),
                "{}",
                strategy.id()
            );
            let ports = if game == GameFilter::All {
                "1024-65535"
            } else {
                "12"
            };
            assert!(plan.args[0].ends_with(ports));
            for lib in ["blobs.lua", "zapret-lib.lua", "zapret-antidpi.lua"] {
                assert!(plan.args.contains(&format!(r"--lua-init=@lua\{lib}")));
            }
            for (file, _) in plan.lists() {
                assert!(plan.args.iter().any(|a| a.ends_with(file)));
            }
            let resources = plan.resources();
            assert!(resources.contains(r"bin\quic_initial_www_google_com.bin"));
            assert!(resources.contains(r"lists\list-general.txt"));
            assert!(resources.contains(r"lua\zapret-lib.lua"));
            assert!(!resources.iter().any(|f| f.ends_with("-user.txt")));
            assert!(matches!(s.plan(Platform::Linux), Err(Error::Platform)));
        }
    }
}

#[test]
fn validation_refuses_anything_outside_reviewed_presets() {
    for bad in [
        "--debug=@log.txt",
        "--lua-init=@C:\\evil.lua",
        r"--lua-init=@lua\..\evil.lua",
        r"--lua-init=@lua\unknown.lua",
        "--lua-init=os.execute('calc')",
        "--lua-desync=luaexec:code=os.exit()",
        r"--hostlist=C:\hosts.txt",
        r"--hostlist=lists\sub\x.txt",
        "--hostlist-auto=lists\\auto.txt",
        r"--blob=x:@bin\file.bin",
        "--name=a&calc",
        "--wf-raw=@filter.txt",
        "positional",
    ] {
        assert_eq!(check(Platform::Windows, bad), Err(Error::Template), "{bad}");
    }
    assert_eq!(
        check(Platform::Linux, r"--lua-init=@lua\zapret-lib.lua"),
        Err(Error::Template)
    );
    assert_eq!(check(Platform::Windows, "--blob=zero4:0x00000000"), Ok(()));
    assert_eq!(check(Platform::Windows, "--name=Domain Quic"), Ok(()));
}

#[test]
fn strategy_ids_round_trip_and_reject_unknown_names() {
    for strategy in Platform::Windows
        .strategies()
        .into_iter()
        .chain(Platform::Linux.strategies())
        .chain(Platform::MacOs.strategies())
    {
        let json = serde_json::to_string(&strategy).unwrap();
        assert_eq!(serde_json::from_str::<Strategy>(&json).unwrap(), strategy);
        assert!(!strategy.label().is_empty());
    }
    assert_eq!(
        Strategy::named("fake-tls-auto-alt2").unwrap().label(),
        "FAKE TLS AUTO ALT2"
    );
    for bad in ["\"general-alt\"", "\"../general\"", "\"\""] {
        assert!(serde_json::from_str::<Strategy>(bad).is_err());
    }
}

#[test]
fn linux_rules_and_profiles_agree() {
    for strategy in Platform::Linux.strategies() {
        for (game, tcp, udp) in [
            (GameFilter::Off, "80,443", "443"),
            (GameFilter::Tcp, "80,443,1024-65535", "443"),
            (GameFilter::Udp, "80,443", "443,1024-65535"),
            (GameFilter::All, "80,443,1024-65535", "443,1024-65535"),
        ] {
            let mut s = settings(strategy);
            s.game_filter = game;
            assert!(matches!(s.plan(Platform::Windows), Err(Error::Platform)));
            let plan = s.plan(Platform::Linux).unwrap();
            assert_eq!(plan.executable(), "nfqws2");
            let nft = plan.firewall.as_ref().unwrap();
            assert!(nft.create.starts_with("create table inet bydlo_zapret\n"));
            assert!(nft.create.contains("meta mark & 0x40000000 != 0 return"));
            assert!(nft.create.contains("tcp dport 80 queue num 21770 bypass\n"));
            assert_eq!(nft.create.matches(" queue num ").count(), 3);
            assert_eq!(nft.remove, NFT_REMOVE);
            assert!(NFT_REMOVE.contains(&format!("delete table inet {TABLE}\n")));
            assert_eq!(&plan.args[..2], ["--qnum=21770", "--fwmark=0x40000000"]);
            let profiles: Vec<_> = plan.args.split(|a| a == "--new").collect();
            assert_eq!(profiles.len(), 2);
            for (p, proto, ports) in [(profiles[0], "tcp", tcp), (profiles[1], "udp", udp)] {
                assert!(p.contains(&format!("--filter-{proto}={ports}")));
                // Only HTTP requests are changed after the start of a connection (#915).
                let limited = ports.trim_start_matches("80,");
                assert!(nft.create.contains(&format!(
                    "{proto} dport {{ {limited} }} ct original packets 1-20 queue num 21770 bypass\n"
                )));
                for (file, _) in plan.lists() {
                    assert!(p.iter().any(|a| a.ends_with(file)));
                }
            }
            let split = if strategy == Strategy::NATIVE_SPLIT {
                "--lua-desync=multisplit:pos=1,midsld"
            } else {
                "--lua-desync=multidisorder:pos=1,midsld"
            };
            assert!(profiles[0].contains(&split.into()));
            assert!(profiles[1].contains(&"--filter-l7=quic".into()));
            assert_eq!(
                plan.resources(),
                ["lua/zapret-antidpi.lua", "lua/zapret-lib.lua"]
                    .map(String::from)
                    .into()
            );
        }
    }
    assert!(
        domains(include_str!("default-hosts.txt"))
            .unwrap()
            .contains("youtube.com\n")
    );
}

#[test]
fn macos_rules_and_arguments_agree() {
    for strategy in Platform::MacOs.strategies() {
        let mut s = settings(strategy);
        // tpws cannot change UDP and does not proxy the ports of games.
        for game in [GameFilter::Tcp, GameFilter::Udp, GameFilter::All] {
            s.game_filter = game;
            assert_eq!(s.plan(Platform::MacOs).unwrap_err(), Error::Platform);
        }
        s.game_filter = GameFilter::Off;
        assert_eq!(s.plan(Platform::Linux).unwrap_err(), Error::Platform);
        let plan = s.plan(Platform::MacOs).unwrap();
        assert_eq!(plan.executable(), "tpws");
        assert!(plan.resources().is_empty());
        for (file, _) in plan.lists() {
            assert!(plan.args.iter().any(|a| a.ends_with(file)));
        }
        let has = |arg: &str| plan.args.iter().any(|a| a == arg);
        assert!(has("--user=root") && has("--port=988") && has("--split-pos=1,midsld"));
        assert_eq!(has("--disorder"), strategy == Strategy::TPWS_DISORDER);
        assert_eq!(has("--tlsrec=midsld"), strategy == Strategy::TPWS_TLSREC);

        let rules = plan.firewall.unwrap();
        assert!(rules.remove.is_empty());
        let lines: Vec<_> = rules.create.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].starts_with("table <bydlo_direct> const {"));
        for line in &lines[1..3] {
            assert!(line.starts_with("rdr pass on lo0 inet") && line.ends_with(" port 988"));
        }
        for line in &lines[3..] {
            // The connections of tpws itself belong to root and must not return to it.
            assert!(
                line.starts_with("pass out route-to (lo0 ") && line.ends_with("user { >root }")
            );
        }
        for line in &lines[1..] {
            assert!(line.contains(" to !<bydlo_direct> port { 80, 443 }"));
        }
    }
    for bad in [
        "--socks",
        "--debug=@log.txt",
        "--daemon",
        "--uid=0",
        "--qnum=1",
    ] {
        assert_eq!(check(Platform::MacOs, bad), Err(Error::Template));
    }
    assert_eq!(check(Platform::Linux, "--user=root"), Err(Error::Template));
}

#[test]
fn lists_are_data_only() {
    let mut s = settings(Strategy::GENERAL);
    let p = s.plan(Platform::Windows).unwrap();
    assert_eq!(p.lists().next().unwrap().1, "example.org\n");
    assert_eq!(p.lists().nth(1).unwrap().1, "private.example\n");
    assert!(!format!("{s:?}{p:?}").contains("private.example"));
    for bad in [
        "127.0.0.1",
        "--debug=1",
        "../foo.txt",
        "*.test",
        "x..com",
        "a-.com",
        "a.b\0",
        "example.org & calc",
        "https://example.org",
    ] {
        s.include = format!("# comment\n{bad}");
        assert_eq!(s.plan(Platform::Windows).unwrap_err(), Error::Domain(2));
    }
    s.exclude = "a".repeat(256 * 1024 + 1);
    s.include.clear();
    assert_eq!(s.plan(Platform::Windows).unwrap_err(), Error::Size);
    assert!(serde_json::from_str::<Settings>(r#"{"strategy":"general","game_filter":"off","include":"","exclude":"","args":["--debug"]}"#).is_err());
}
