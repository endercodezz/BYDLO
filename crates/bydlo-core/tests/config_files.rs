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
  - {name: "Frankfurt", type: ss, server: edge.example.org, port: 8388, cipher: aes-256-gcm, password: sample, udp: true}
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
  - {type: trojan, server: a.example.org, port: 443, password: sample, network: 42}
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
    assert_eq!(config.awg["H4"], u32::MAX);
    for bad in ["PostUp=x", "PrivateKey=x", "Jc=-1", "Jmin=20\nJmax=10"] {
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
