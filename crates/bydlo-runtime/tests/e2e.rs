//! Connection e2e checks (ADR-0008, #581). Level 1: BYDLO's own client config in Proxy mode
//! reaches a pinned upstream server on 127.0.0.1, which forwards to an echo target.
//!
//! Level 2 (`BYDLO_E2E_LEVEL=2`, Linux only): the same client in device mode through the
//! helper inside a network namespace. The workflow builds the namespaces; this binary only
//! connects, and with `--device-target` runs the server and echo in the target namespace.
//!
//! Real engines start only when `SafetyPolicy::ci_e2e` allows it: on a GitHub Actions runner
//! inside the e2e workflow. Everywhere else this binary starts nothing; it only checks that
//! every case produces a valid BYDLO configuration.
//!
//! The binary has its own `main` (`harness = false`) because the engine supervisor
//! re-executes the current executable as the proxy guardian.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bydlo_core::{
    engine::Engine as Kind,
    generate::{self, Mode, Routing},
    import::parse_link,
};
use bydlo_runtime::{
    components::Package,
    engines::{self, Connection, Engine as _},
    safety::SafetyPolicy,
};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const UUID: &str = "6f1b3a52-1c7e-4e0b-9d2a-0f9b7e3c5a11";
const PASSWORD: &str = "e2e-password-not-a-secret";
const SERVER_NAME: &str = "e2e.test";
const PAYLOAD: &[u8] = b"bydlo e2e payload";
const WS_PATH: &str = "/e2e";
/// Fixed X25519 pair for the REALITY case only (base64url, bytes 1..=32). Test material,
/// never used outside this loopback check.
const REALITY_PRIVATE: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
const REALITY_PUBLIC: &str = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw";
const REALITY_SHORT_ID: &str = "0123456789abcdef";

/// Level 2 addresses (documentation ranges, outside BYDLO's direct-route list). The
/// workflow creates the same topology: client 198.51.100.2 <-> server 198.51.100.1,
/// echo target 203.0.113.10 behind the server.
const DEVICE_CLIENT: &str = "198.51.100.2";
const DEVICE_SERVER: &str = "198.51.100.1";
const DEVICE_TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const DEVICE_SERVER_PORT: u16 = 8443;
const DEVICE_ECHO_PORT: u16 = 7007;
/// The HTTP proxy of Level 2 carries no UDP. The DNS server of the target speaks only TCP.
const HTTP_PORT: u16 = 8444;
const DNS_PORT: u16 = 53;
/// The workflow starts this server and writes its certificate.
const OPENVPN_PORT: u16 = 1194;
const OPENVPN_USER: &str = "e2e";
/// Nothing listens here.
const SILENT_PORT: u16 = 1195;

struct Case {
    name: &'static str,
    client: Kind,
    tls: bool,
    /// sing-box server inbound without listen fields.
    inbound: Value,
    link: fn(u16) -> String,
    /// REALITY needs a real TLS 1.3 server to borrow the handshake from; the test server
    /// gets a second, plain TLS inbound for that.
    handshake: bool,
}

fn ws() -> Value {
    json!({"type":"ws","path":WS_PATH})
}

fn reality_server() -> Value {
    json!({
        "enabled": true,
        "server_name": SERVER_NAME,
        "reality": {
            "enabled": true,
            "handshake": {"server": "127.0.0.1", "server_port": 0},
            "private_key": REALITY_PRIVATE,
            "short_id": [REALITY_SHORT_ID],
        },
    })
}

fn tls_server(alpn: Option<&str>) -> Value {
    let mut tls = json!({
        "enabled": true,
        "server_name": SERVER_NAME,
        "certificate_path": std::env::var("BYDLO_E2E_CERT").unwrap_or_default(),
        "key_path": std::env::var("BYDLO_E2E_KEY").unwrap_or_default(),
    });
    if let Some(alpn) = alpn {
        tls["alpn"] = json!([alpn]);
    }
    tls
}

fn vmess_link(port: u16) -> String {
    let json = json!({"v":"2","ps":"e2e","add":"127.0.0.1","port":port,"id":UUID,"aid":0,"net":"tcp","scy":"auto"});
    format!("vmess://{}", STANDARD.encode(json.to_string()))
}

fn vmess_ws_link(port: u16) -> String {
    let json = json!({"v":"2","ps":"e2e","add":"127.0.0.1","port":port,"id":UUID,"aid":0,"net":"ws","path":WS_PATH,"scy":"auto"});
    format!("vmess://{}", STANDARD.encode(json.to_string()))
}

fn reality_link(port: u16) -> String {
    format!(
        "vless://{UUID}@127.0.0.1:{port}?type=tcp&security=reality&sni={SERVER_NAME}\
         &pbk={REALITY_PUBLIC}&sid={REALITY_SHORT_ID}&fp=chrome#e2e"
    )
}

fn ss_link(port: u16) -> String {
    format!(
        "ss://{}@127.0.0.1:{port}#e2e",
        STANDARD.encode(format!("aes-256-gcm:{PASSWORD}"))
    )
}

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for client in [Kind::SingBox, Kind::Xray] {
        cases.push(Case {
            name: "vless",
            client,
            tls: false,
            inbound: json!({"type":"vless","users":[{"uuid":UUID}]}),
            link: |p| format!("vless://{UUID}@127.0.0.1:{p}?type=tcp&security=none#e2e"),
            handshake: false,
        });
        cases.push(Case {
            name: "vmess",
            client,
            tls: false,
            inbound: json!({"type":"vmess","users":[{"uuid":UUID,"alterId":0}]}),
            link: vmess_link,
            handshake: false,
        });
        cases.push(Case {
            name: "shadowsocks",
            client,
            tls: false,
            inbound: json!({"type":"shadowsocks","method":"aes-256-gcm","password":PASSWORD}),
            link: ss_link,
            handshake: false,
        });
        cases.push(Case {
            name: "trojan",
            client,
            tls: true,
            inbound: json!({"type":"trojan","users":[{"password":PASSWORD}],"tls":tls_server(None)}),
            link: |p| format!("trojan://{PASSWORD}@127.0.0.1:{p}?security=tls&sni={SERVER_NAME}#e2e"),
            handshake: false,
        });
        cases.push(Case {
            name: "vless-tls",
            client,
            tls: true,
            inbound: json!({"type":"vless","users":[{"uuid":UUID}],"tls":tls_server(None)}),
            link: |p| {
                format!("vless://{UUID}@127.0.0.1:{p}?type=tcp&security=tls&sni={SERVER_NAME}#e2e")
            },
            handshake: false,
        });
        cases.push(Case {
            name: "vless-ws",
            client,
            tls: false,
            inbound: json!({"type":"vless","users":[{"uuid":UUID}],"transport":ws()}),
            link: |p| format!("vless://{UUID}@127.0.0.1:{p}?type=ws&path=%2Fe2e&security=none#e2e"),
            handshake: false,
        });
        cases.push(Case {
            name: "vmess-ws",
            client,
            tls: false,
            inbound: json!({"type":"vmess","users":[{"uuid":UUID,"alterId":0}],"transport":ws()}),
            link: vmess_ws_link,
            handshake: false,
        });
        cases.push(Case {
            name: "trojan-ws",
            client,
            tls: true,
            inbound: json!({"type":"trojan","users":[{"password":PASSWORD}],"tls":tls_server(None),"transport":ws()}),
            link: |p| {
                format!("trojan://{PASSWORD}@127.0.0.1:{p}?type=ws&path=%2Fe2e&security=tls&sni={SERVER_NAME}#e2e")
            },
            handshake: false,
        });
        cases.push(Case {
            name: "vless-reality",
            client,
            // The borrowed handshake comes from the test certificate; the client checks the
            // REALITY key, not the certificate chain.
            tls: true,
            inbound: json!({"type":"vless","users":[{"uuid":UUID}],"tls":reality_server()}),
            link: reality_link,
            handshake: true,
        });
    }
    cases.push(Case {
        name: "hysteria2",
        client: Kind::SingBox,
        tls: true,
        inbound: json!({"type":"hysteria2","users":[{"password":PASSWORD}],"tls":tls_server(Some("h3"))}),
        link: |p| format!("hysteria2://{PASSWORD}@127.0.0.1:{p}?sni={SERVER_NAME}#e2e"),
        handshake: false,
    });
    cases.push(Case {
        name: "tuic",
        client: Kind::SingBox,
        tls: true,
        inbound: json!({"type":"tuic","users":[{"uuid":UUID,"password":PASSWORD}],"congestion_control":"bbr","tls":tls_server(Some("h3"))}),
        link: |p| {
            format!(
                "tuic://{UUID}:{PASSWORD}@127.0.0.1:{p}?sni={SERVER_NAME}&alpn=h3#e2e"
            )
        },
        handshake: false,
    });
    cases
}

fn engine_name(kind: Kind) -> &'static str {
    match kind {
        Kind::SingBox => "sing-box",
        Kind::Xray => "xray",
    }
}

fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port())
}

fn server_port_for(protocol: &str) -> std::io::Result<u16> {
    if !matches!(protocol, "shadowsocks" | "hysteria2" | "tuic") {
        return free_port();
    }
    if protocol != "shadowsocks" {
        return Ok(std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port());
    }
    // Shadowsocks needs one port for TCP and UDP. Windows reserves different blocks of ports
    // for each and hands out neighbours, so many tries in a row can land in one block. Let
    // each protocol choose in turn.
    let mut attempt = 0;
    loop {
        let port = if attempt % 2 == 0 {
            free_port()?
        } else {
            server_port_for("tuic")?
        };
        let addr = (Ipv4Addr::LOCALHOST, port);
        let both = std::net::TcpListener::bind(addr)
            .and_then(|tcp| std::net::UdpSocket::bind(addr).map(|udp| (tcp, udp)));
        match both {
            Ok(_) => return Ok(port),
            Err(err) if attempt == 255 => return Err(err),
            Err(_) => attempt += 1,
        }
    }
}

/// Offline check of every case: the link imports and BYDLO generates a config.
fn generate_all() -> Result<(), String> {
    for case in cases() {
        let link = (case.link)(443);
        let profile = parse_link(&link).map_err(|e| format!("{}: import: {e}", case.name))?;
        let port = NonZeroU16::new(1080).ok_or("port")?;
        generate::generate(case.client, &profile, Mode::Proxy(port), Routing::All).map_err(
            |e| {
                format!(
                    "{} ({}): generate: {e}",
                    case.name,
                    engine_name(case.client)
                )
            },
        )?;
    }
    let profile = parse_link(&device_link()).map_err(|e| format!("device: import: {e}"))?;
    for client in [Kind::SingBox, Kind::Xray] {
        generate::generate(client, &profile, Mode::Tun, Routing::All)
            .map_err(|e| format!("device ({}): generate: {e}", engine_name(client)))?;
    }
    Ok(())
}

/// Shadowsocks: Xray refuses VLESS without TLS to a public address, and the documentation
/// ranges of Level 2 count as public.
fn device_link() -> String {
    format!(
        "ss://{}@{DEVICE_SERVER}:{DEVICE_SERVER_PORT}#e2e",
        STANDARD.encode(format!("aes-256-gcm:{PASSWORD}"))
    )
}

fn device_server() -> Case {
    Case {
        name: "shadowsocks",
        client: Kind::SingBox,
        tls: false,
        inbound: json!({"type":"shadowsocks","method":"aes-256-gcm","password":PASSWORD}),
        link: |_| device_link(),
        handshake: false,
    }
}

/// The echo target of Level 2 answers with the address it sees the caller from: the
/// client's own address on the direct path, the server side through the tunnel.
async fn peer_echo() -> std::io::Result<()> {
    let listener = TcpListener::bind((DEVICE_TARGET, DEVICE_ECHO_PORT)).await?;
    loop {
        let (mut stream, peer) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = stream.write_all(peer.ip().to_string().as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

fn http_link() -> String {
    format!("http://e2e:{PASSWORD}@{DEVICE_SERVER}:{HTTP_PORT}#e2e")
}

fn http_server() -> Case {
    Case {
        name: "http",
        client: Kind::SingBox,
        tls: false,
        inbound: json!({"type":"http","users":[{"username":"e2e","password":PASSWORD}]}),
        link: |_| http_link(),
        handshake: false,
    }
}

/// Answers every query with one A record: the address it sees the caller from.
async fn tcp_dns() -> std::io::Result<()> {
    let listener = TcpListener::bind((DEVICE_TARGET, DNS_PORT)).await?;
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let std::net::IpAddr::V4(peer) = peer.ip() else {
            continue;
        };
        tokio::spawn(async move {
            while let Ok(len) = stream.read_u16().await {
                let mut query = vec![0; len.into()];
                if stream.read_exact(&mut query).await.is_err() || query.len() < 17 {
                    return;
                }
                // The question ends with a zero label, the type and the class.
                let Some(name) = query[12..].iter().position(|b| *b == 0) else {
                    return;
                };
                let mut answer = query[..2].to_vec();
                answer.extend([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                answer.extend(query[12..].iter().take(name + 5));
                answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                answer.extend(peer.octets());
                let mut message = (answer.len() as u16).to_be_bytes().to_vec();
                message.extend(answer);
                if stream.write_all(&message).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// The usual UDP query of a program to the DNS server of the target.
async fn dns_seen_as(attempt: u8) -> Result<Ipv4Addr, String> {
    let exchange = async {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        socket.connect((DEVICE_TARGET, DNS_PORT)).await?;
        let mut query = vec![0x62, attempt, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(b"\x04name\x03e2e\x04test\0\0\x01\0\x01");
        socket.send(&query).await?;
        let mut answer = vec![0; 512];
        let len = socket.recv(&mut answer).await?;
        answer.truncate(len);
        std::io::Result::Ok(answer)
    };
    let answer = timeout(Duration::from_secs(2), exchange)
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    // Type A, class IN, any TTL, four bytes of the address.
    answer
        .windows(14)
        .find(|w| w[..4] == [0, 1, 0, 1] && w[8..10] == [0, 4])
        .map(|w| Ipv4Addr::new(w[10], w[11], w[12], w[13]))
        .ok_or_else(|| format!("no address in {answer:?}"))
}

/// #900: names resolve through a proxy that carries only TCP, and not past it.
async fn proxy_dns_case(policy: SafetyPolicy, data: &Path, client: Kind) -> Result<(), String> {
    let profile = parse_link(&http_link()).map_err(|e| e.to_string())?;
    let rules = generate::Rules {
        dns: Some(DEVICE_TARGET),
        ..Default::default()
    };
    let mut engine = engines::session(policy);
    engine
        .start(&Connection {
            data,
            profile: &profile,
            mode: Mode::Tun,
            routing: Routing::Custom(&rules),
            selection: Some(client),
            own: engines::Own::default(),
        })
        .await
        .map_err(|e| format!("client start: {e}"))?;
    let mut seen = Err("no attempt".to_string());
    for attempt in 0..15 {
        seen = dns_seen_as(attempt).await;
        if seen.is_ok() {
            break;
        }
        sleep(Duration::from_millis(300)).await;
    }
    engine.stop().await.map_err(|e| format!("stop: {e}"))?;
    match seen.map_err(|e| format!("DNS: {e}"))? {
        ip if ip.to_string() == DEVICE_CLIENT => Err("the query bypassed the tunnel".into()),
        _ => Ok(()),
    }
}

async fn seen_as() -> Result<String, String> {
    let exchange = async {
        let mut s = TcpStream::connect((DEVICE_TARGET, DEVICE_ECHO_PORT))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let mut seen = String::new();
        s.read_to_string(&mut seen)
            .await
            .map_err(|e| e.to_string())?;
        Ok(seen)
    };
    timeout(Duration::from_secs(5), exchange)
        .await
        .map_err(|_| "timeout".to_string())?
}

/// `--device-target`: the sing-box server and the echo target in the target namespace.
async fn run_target() -> Result<(), String> {
    let data = bydlo_platform::data_directory().ok_or("BYDLO_DATA_DIR")?;
    let inputs = PathBuf::from(std::env::var_os("BYDLO_E2E_INPUTS").ok_or("BYDLO_E2E_INPUTS")?);
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let singbox = install(&data, &inputs, Kind::SingBox)?;
    let _server = start_server(
        &singbox,
        &data,
        &device_server(),
        "0.0.0.0",
        DEVICE_SERVER_PORT,
    )?;
    let _http = start_server(&singbox, &data, &http_server(), "0.0.0.0", HTTP_PORT)?;
    println!("target: servers, DNS and echo ready");
    tokio::try_join!(peer_echo(), tcp_dns())
        .map(|_| ())
        .map_err(|e| format!("echo or DNS: {e}"))
}

fn openvpn_profile(
    ca: &str,
    ports: &[u16],
    password: &str,
) -> Result<bydlo_core::profile::ImportedProfile, String> {
    let remotes: String = ports
        .iter()
        .map(|port| format!("remote {DEVICE_SERVER} {port}\n"))
        .collect();
    let text = format!(
        "client\ndev tun\nproto udp\n{remotes}nobind\n\
         remote-cert-tls server\n<ca>\n{}\n</ca>\n\
         <auth-user-pass>\n{OPENVPN_USER}\n{password}\n</auth-user-pass>\n",
        ca.trim()
    );
    bydlo_core::openvpn::parse(&text)
        .and_then(|config| config.into_profile(Some("e2e".into())))
        .map_err(|e| format!("OpenVPN profile: {e}"))
}

/// OpenVPN through the helper, and the reasons of its failures (#909).
async fn openvpn_cases(policy: SafetyPolicy, data: &Path, ca: &Path) -> Result<(), String> {
    let ca = std::fs::read_to_string(ca).map_err(|e| format!("OpenVPN CA: {e}"))?;
    let profile = openvpn_profile(&ca, &[OPENVPN_PORT], PASSWORD)?;
    device_case(policy, data, &profile, None).await?;
    println!("ok    OpenVPN device mode");
    let profile = openvpn_profile(&ca, &[SILENT_PORT, OPENVPN_PORT], PASSWORD)?;
    device_case(policy, data, &profile, None)
        .await
        .map_err(|e| format!("second server: {e}"))?;
    println!("ok    OpenVPN second server after a silent one");
    for (port, password, expected) in [
        (OPENVPN_PORT, "wrong", engines::Error::Authentication),
        (SILENT_PORT, PASSWORD, engines::Error::Unreachable),
    ] {
        let profile = openvpn_profile(&ca, &[port], password)?;
        let mut engine = engines::session(policy);
        let started = engine
            .start(&Connection {
                data,
                profile: &profile,
                mode: Mode::Tun,
                routing: Routing::All,
                selection: None,
                own: engines::Own::default(),
            })
            .await;
        if started != Err(expected) {
            let _ = engine.stop().await;
            return Err(format!("expected {expected:?}, got {started:?}"));
        }
        println!("ok    OpenVPN failure: {expected}");
    }
    Ok(())
}

async fn device_case(
    policy: SafetyPolicy,
    data: &Path,
    profile: &bydlo_core::profile::ImportedProfile,
    client: Option<Kind>,
) -> Result<(), String> {
    let mut engine = engines::session(policy);
    let started = engine
        .start(&Connection {
            data,
            profile,
            mode: Mode::Tun,
            routing: Routing::All,
            selection: client,
            own: engines::Own::default(),
        })
        .await;
    if std::env::var_os("BYDLO_E2E_STRICT").is_some() {
        return match started {
            Err(engines::Error::StrictReversePath) => Ok(()),
            other => Err(format!("expected strict rp_filter refusal, got {other:?}")),
        };
    }
    started.map_err(|e| format!("client start: {e}"))?;
    let mut seen = Err("no attempt".to_string());
    for _ in 0..30 {
        seen = seen_as().await;
        if seen.as_deref().is_ok_and(|ip| ip != DEVICE_CLIENT) {
            break;
        }
        sleep(Duration::from_millis(300)).await;
    }
    // The workflow now breaks the settings of the session, and removes the file when the
    // helper has put them back (#939).
    if let Some(signal) = std::env::var_os("BYDLO_E2E_INTERFERE") {
        std::fs::write(&signal, "").map_err(|e| format!("signal: {e}"))?;
        for _ in 0..150 {
            if !Path::new(&signal).exists() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        if Path::new(&signal).exists() {
            let _ = engine.stop().await;
            return Err("the settings were not put back".into());
        }
        seen = seen_as().await;
    }
    let stopped = engine.stop().await;
    sleep(Duration::from_millis(500)).await;
    let after = seen_as().await;
    let seen = seen.map_err(|e| format!("through the tunnel: {e}"))?;
    if seen == DEVICE_CLIENT {
        return Err("the request bypassed the tunnel".into());
    }
    stopped.map_err(|e| format!("stop: {e}"))?;
    match after {
        Ok(ip) if ip == DEVICE_CLIENT => Ok(()),
        other => Err(format!("direct path after disconnect: {other:?}")),
    }
}

/// Diagnostics for a failed Xray device-mode start: let Xray check the exact config the
/// helper would give it and print its answer.
fn xray_tun_check(xray: &Path, dir: &Path, profile: &bydlo_core::profile::ImportedProfile) {
    let config = generate::generate(Kind::Xray, profile, Mode::Tun, Routing::All)
        .and_then(|c| generate::linux_tun(Kind::Xray, c.expose(), "bydlo00000000", 0x6279));
    let config = match config {
        Ok(config) => config,
        Err(error) => return println!("xray tun check: generate: {error}"),
    };
    let path = dir.join("xray-tun.json");
    if std::fs::write(&path, config.expose()).is_err() {
        return;
    }
    match Command::new(xray)
        .args([
            OsString::from("run"),
            "-test".into(),
            "-c".into(),
            path.into(),
        ])
        .output()
    {
        Ok(out) => println!(
            "xray tun check:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(error) => println!("xray tun check: {error}"),
    }
}

/// Level 2 client, run by the workflow inside the client namespace next to the helper.
async fn run_device(policy: SafetyPolicy) -> Result<(), String> {
    let data = bydlo_platform::data_directory().ok_or("BYDLO_DATA_DIR")?;
    let inputs = PathBuf::from(std::env::var_os("BYDLO_E2E_INPUTS").ok_or("BYDLO_E2E_INPUTS")?);
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    install(&data, &inputs, Kind::SingBox)?;
    let xray = install(&data, &inputs, Kind::Xray)?;
    // The target namespace starts in parallel; the direct path proves the topology.
    let mut direct = Err("no attempt".to_string());
    for _ in 0..100 {
        direct = seen_as().await;
        if direct.is_ok() {
            break;
        }
        sleep(Duration::from_millis(300)).await;
    }
    match direct {
        Ok(ip) if ip == DEVICE_CLIENT => println!("ok    direct path"),
        other => return Err(format!("direct path before connect: {other:?}")),
    }
    let profile = parse_link(&device_link()).map_err(|e| e.to_string())?;
    let mut failed = 0;
    let interfere = std::env::var_os("BYDLO_E2E_INTERFERE").is_some();
    let clients: &[Kind] = if interfere {
        &[Kind::SingBox]
    } else {
        &[Kind::SingBox, Kind::Xray]
    };
    for &client in clients {
        let label = format!("shadowsocks device mode via {}", engine_name(client));
        match device_case(policy, &data, &profile, Some(client)).await {
            Ok(()) => println!("ok    {label}"),
            Err(error) => {
                failed += 1;
                println!("FAIL  {label}: {error}");
                if client == Kind::Xray {
                    xray_tun_check(&xray, &data, &profile);
                }
            }
        }
    }
    if std::env::var_os("BYDLO_E2E_STRICT").is_none() && !interfere {
        for &client in clients {
            let label = format!("DNS through an HTTP proxy via {}", engine_name(client));
            match proxy_dns_case(policy, &data, client).await {
                Ok(()) => println!("ok    {label}"),
                Err(error) => {
                    failed += 1;
                    println!("FAIL  {label}: {error}");
                }
            }
        }
        let ca = std::env::var_os("BYDLO_E2E_OPENVPN_CA").ok_or("BYDLO_E2E_OPENVPN_CA")?;
        if let Err(error) = openvpn_cases(policy, &data, Path::new(&ca)).await {
            failed += 1;
            println!("FAIL  OpenVPN: {error}");
        }
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} case(s) failed"))
    }
}

/// Echo every connection on 127.0.0.1 and, when free, ::1 with the same port.
async fn echo_target() -> std::io::Result<u16> {
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = v4.local_addr()?.port();
    let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await.ok();
    for listener in std::iter::once(v4).chain(v6) {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0; 256];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
    }
    Ok(port)
}

/// SOCKS5 CONNECT to `localhost:target` through the client's local proxy. The name is
/// resolved by the server, so BYDLO's direct route for local IPs is not taken.
async fn through_proxy(proxy: u16, target: u16) -> Result<(), String> {
    let exchange = async {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
            .await
            .map_err(|e| format!("proxy connect: {e}"))?;
        let io = |e: std::io::Error| e.to_string();
        s.write_all(&[5, 1, 0]).await.map_err(io)?;
        let mut hello = [0; 2];
        s.read_exact(&mut hello).await.map_err(io)?;
        if hello != [5, 0] {
            return Err(format!("socks hello {hello:?}"));
        }
        let host = b"localhost";
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend_from_slice(host);
        request.extend_from_slice(&target.to_be_bytes());
        s.write_all(&request).await.map_err(io)?;
        let mut head = [0; 4];
        s.read_exact(&mut head).await.map_err(io)?;
        if head[1] != 0 {
            return Err(format!("socks reply {}", head[1]));
        }
        let skip = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0; 1];
                s.read_exact(&mut len).await.map_err(io)?;
                usize::from(len[0])
            }
            other => return Err(format!("socks address type {other}")),
        };
        let mut rest = vec![0; skip + 2];
        s.read_exact(&mut rest).await.map_err(io)?;
        s.write_all(PAYLOAD).await.map_err(io)?;
        let mut back = vec![0; PAYLOAD.len()];
        s.read_exact(&mut back).await.map_err(io)?;
        if back != PAYLOAD {
            return Err("echo mismatch".into());
        }
        Ok(())
    };
    timeout(Duration::from_secs(15), exchange)
        .await
        .map_err(|_| "timeout".to_string())?
}

/// HTTP CONNECT through the same port: the system proxy speaks HTTP, not SOCKS.
async fn through_http_proxy(proxy: u16, target: u16) -> Result<(), String> {
    let exchange = async {
        let io = |e: std::io::Error| e.to_string();
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
            .await
            .map_err(io)?;
        let host = format!("localhost:{target}");
        let request = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        s.write_all(request.as_bytes()).await.map_err(io)?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 4096 {
                return Err("http reply is too long".into());
            }
            head.push(s.read_u8().await.map_err(io)?);
        }
        let head = String::from_utf8_lossy(&head);
        if head.split(' ').nth(1) != Some("200") {
            return Err(format!("http reply {:?}", head.lines().next()));
        }
        s.write_all(PAYLOAD).await.map_err(io)?;
        let mut back = vec![0; PAYLOAD.len()];
        s.read_exact(&mut back).await.map_err(io)?;
        if back != PAYLOAD {
            return Err("http echo mismatch".into());
        }
        Ok(())
    };
    timeout(Duration::from_secs(15), exchange)
        .await
        .map_err(|_| "http timeout".to_string())?
}

/// The test server. Its log goes to a file: readiness probes and the control request
/// make it log aborted connections, which is only noise unless the case fails.
struct Server {
    child: Child,
    log: PathBuf,
}
impl Server {
    fn print_log(&self) {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        println!("server log:\n{log}");
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_server(
    singbox: &Path,
    dir: &Path,
    case: &Case,
    listen: &str,
    port: u16,
) -> Result<Server, String> {
    let mut inbound = case.inbound.clone();
    inbound["listen"] = json!(listen);
    inbound["listen_port"] = json!(port);
    let mut inbounds = vec![];
    if case.handshake {
        let handshake = free_port().map_err(|e| e.to_string())?;
        inbound["tls"]["reality"]["handshake"]["server_port"] = json!(handshake);
        inbounds.push(json!({"type":"http","listen":"127.0.0.1","listen_port":handshake,"tls":tls_server(None)}));
    }
    inbounds.insert(0, inbound);
    let config = json!({
        "log": {"level": "warn"},
        "inbounds": inbounds,
        "outbounds": [{"type": "direct"}],
    });
    let path = dir.join(format!("server-{port}.json"));
    std::fs::write(&path, config.to_string()).map_err(|e| e.to_string())?;
    let log = dir.join(format!("server-{port}.log"));
    let file = std::fs::File::create(&log).map_err(|e| e.to_string())?;
    let stderr = file.try_clone().map_err(|e| e.to_string())?;
    let child = Command::new(singbox)
        .args([OsString::from("run"), OsString::from("-c"), path.into()])
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(stderr)
        .spawn()
        .map_err(|e| format!("server spawn: {e}"))?;
    Ok(Server { child, log })
}

async fn wait_listening(port: u16, udp: bool) {
    if udp {
        sleep(Duration::from_secs(2)).await;
        return;
    }
    for _ in 0..50 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn run_case(
    policy: SafetyPolicy,
    data: &Path,
    (singbox, xray): (&Path, &Path),
    case: &Case,
    target: u16,
) -> Result<(), String> {
    let server_port = server_port_for(case.name).map_err(|e| e.to_string())?;
    let server = start_server(singbox, data, case, "127.0.0.1", server_port)?;
    wait_listening(server_port, matches!(case.name, "hysteria2" | "tuic")).await;

    let profile = parse_link(&(case.link)(server_port)).map_err(|e| e.to_string())?;
    let proxy = free_port().map_err(|e| e.to_string())?;
    let mut engine = engines::session(policy);
    engine
        .start(&Connection {
            data,
            profile: &profile,
            mode: Mode::Proxy(NonZeroU16::new(proxy).ok_or("port")?),
            routing: Routing::All,
            selection: Some(case.client),
            own: engines::Own::default(),
        })
        .await
        .map_err(|e| format!("client start: {e}"))?;

    let mut result = through_proxy(proxy, target).await;
    if result.is_ok() {
        result = through_http_proxy(proxy, target).await;
    }
    if result.is_err() {
        server.print_log();
        if case.tls && matches!(case.client, Kind::Xray) {
            xray_debug(xray, data, &profile, target).await;
        }
    }
    // Control: without the server the same request must fail, so success above
    // really went through the tunnel.
    drop(server);
    sleep(Duration::from_millis(500)).await;
    let control = through_proxy(proxy, target).await;
    let _ = engine.stop().await;
    result?;
    match control {
        Ok(()) => Err("request succeeded without the server".into()),
        Err(_) => Ok(()),
    }
}

/// Diagnostics for a failed Xray case: run the same client config with debug
/// logging and print what Xray says about the failed request.
async fn xray_debug(
    xray: &Path,
    dir: &Path,
    profile: &bydlo_core::profile::ImportedProfile,
    target: u16,
) {
    let Ok(port) = free_port() else { return };
    let Some(port) = NonZeroU16::new(port) else {
        return;
    };
    let config = match generate::generate(Kind::Xray, profile, Mode::Proxy(port), Routing::All) {
        Ok(config) => config,
        Err(error) => return println!("xray debug: generate: {error}"),
    };
    let Ok(mut doc) = serde_json::from_str::<Value>(config.expose()) else {
        return;
    };
    doc["log"] = json!({"loglevel": "debug"});
    let path = dir.join("xray-debug.json");
    if std::fs::write(&path, doc.to_string()).is_err() {
        return;
    }
    let child = Command::new(xray)
        .args([OsString::from("run"), OsString::from("-c"), path.into()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else { return };
    sleep(Duration::from_secs(1)).await;
    let result = through_proxy(port.get(), target).await;
    let _ = child.kill();
    match child.wait_with_output() {
        Ok(out) => println!(
            "xray debug ({result:?}):\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(error) => println!("xray debug: {error}"),
    }
}

fn install(data: &Path, inputs: &Path, kind: Kind) -> Result<PathBuf, String> {
    let component = Package::current(kind.into()).map_err(|e| e.to_string())?;
    component
        .install_file(data, &inputs.join(component.filename()))
        .map(|binary| binary.path().to_owned())
        .map_err(|e| format!("install {}: {e}", engine_name(kind)))
}

/// sing-box parses the Android documents for OpenVPN (#729) and ByeDPI (#978). Nothing
/// connects: `check` only reads the configuration, and the pinned desktop build has the same
/// OpenVPN client.
fn check_android(singbox: &Path, dir: &Path) -> Result<(), String> {
    let pem = std::env::var_os("BYDLO_E2E_CERT").ok_or("BYDLO_E2E_CERT")?;
    let pem = std::fs::read_to_string(pem).map_err(|e| e.to_string())?;
    let key = "0123456789abcdef0123456789abcdef\n".repeat(16);
    let text = format!(
        "client\ndev tun\nproto udp\nremote vpn.example.org 1194\nremote 192.0.2.10 443 tcp\n\
         remote-cert-tls server\nverify-x509-name server name\ncipher AES-256-GCM\nauth SHA256\n\
         keepalive 10 60\nreneg-sec 0\nmssfix 1400 mtu\ncomp-lzo\ntls-version-min 1.2\n\
         explicit-exit-notify\nkey-direction 1\nroute 10.1.0.0 255.255.0.0\n\
         <ca>\n{pem}</ca>\n\
         <tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n{key}\
         -----END OpenVPN Static key V1-----\n</tls-auth>\n\
         <auth-user-pass>\nuser\n{PASSWORD}\n</auth-user-pass>\n"
    );
    let profile = bydlo_core::openvpn::parse(&text)
        .and_then(|config| config.into_profile(None))
        .map_err(|e| e.to_string())?;
    let path = dir.join("android.json");
    let mut configs = Vec::new();
    for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
        configs.push(generate::android_openvpn(&profile, routing).map_err(|e| e.to_string())?);
        // The library fills in the port of ByeDPI.
        let bypass = bydlo_core::byedpi::config(bydlo_core::byedpi::Strategy::AUTO, routing)
            .map_err(|e| e.to_string())?;
        let mut bypass: serde_json::Value =
            serde_json::from_str(bypass.expose()).map_err(|e| e.to_string())?;
        bypass["box"]["outbounds"][0]["server_port"] = 1.into();
        configs.push(bydlo_core::profile::Secret::new(bypass["box"].to_string()));
    }
    for config in configs {
        std::fs::write(&path, config.expose()).map_err(|e| e.to_string())?;
        let out = Command::new(singbox)
            .args(["check".as_ref(), "-c".as_ref(), path.as_os_str()])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
    }
    Ok(())
}

async fn run(policy: SafetyPolicy) -> Result<(), String> {
    let data = bydlo_platform::data_directory().ok_or("BYDLO_DATA_DIR")?;
    let inputs = PathBuf::from(std::env::var_os("BYDLO_E2E_INPUTS").ok_or("BYDLO_E2E_INPUTS")?);
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let singbox = install(&data, &inputs, Kind::SingBox)?;
    let xray = install(&data, &inputs, Kind::Xray)?;
    let tls = std::env::var("BYDLO_E2E_TLS").is_ok_and(|v| v == "1");
    let target = echo_target().await.map_err(|e| e.to_string())?;
    let mut failed = 0;
    for case in cases() {
        let label = format!("{} via {}", case.name, engine_name(case.client));
        if case.tls && !tls {
            println!("skip  {label}: no trusted test certificate on this runner");
            continue;
        }
        match run_case(policy, &data, (&singbox, &xray), &case, target).await {
            Ok(()) => println!("ok    {label}"),
            Err(error) => {
                failed += 1;
                println!("FAIL  {label}: {error}");
            }
        }
    }
    if tls {
        match check_android(&singbox, &data) {
            Ok(()) => println!("ok    Android OpenVPN document"),
            Err(error) => {
                failed += 1;
                println!("FAIL  Android OpenVPN document: {error}");
            }
        }
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} case(s) failed"))
    }
}

/// Settings → BYDLO Helper service of an AppImage, through the real pkexec and systemd.
fn helper_setup(policy: SafetyPolicy, action: Option<std::ffi::OsString>) -> ExitCode {
    use bydlo_runtime::helper_setup;
    let result = match action.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("install") => helper_setup::install(policy),
        Some("remove") => helper_setup::remove(policy),
        _ => return ExitCode::FAILURE,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            println!("{error:?}");
            ExitCode::from(3)
        }
    }
}

/// `--zapret-rules`: prints the rules of every game filter for the syntax check of the workflow.
fn zapret_rules() -> ExitCode {
    use bydlo_runtime::zapret::{GameFilter, NFT_REMOVE, Platform, Settings};
    for game_filter in [
        GameFilter::Off,
        GameFilter::Tcp,
        GameFilter::Udp,
        GameFilter::All,
    ] {
        let Some(strategy) = Platform::Linux.strategies().into_iter().next() else {
            return ExitCode::FAILURE;
        };
        let settings = Settings {
            strategy,
            game_filter,
            include: String::new(),
            exclude: String::new(),
        };
        match settings.plan(Platform::Linux) {
            Ok(plan) if plan.firewall.is_some() => {
                let rules = plan.firewall.map(|nft| nft.create).unwrap_or_default();
                print!("{rules}{NFT_REMOVE}");
            }
            _ => return ExitCode::FAILURE,
        }
    }
    ExitCode::SUCCESS
}

/// `--tpws <strategy> <signal>`: a DPI bypass session of the installed helper (macOS). It lasts
/// until the workflow, which checks the connections, removes the signal file.
async fn run_tpws(strategy: Option<OsString>, signal: Option<OsString>) -> Result<(), String> {
    use bydlo_runtime::zapret::{GameFilter, Settings, Strategy, ZapretSession};
    let strategy = strategy
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(Strategy::named)
        .ok_or("unknown strategy")?;
    let signal = PathBuf::from(signal.ok_or("no signal file")?);
    let session = ZapretSession::start(Settings {
        strategy,
        game_filter: GameFilter::Off,
        include: String::new(),
        exclude: String::new(),
    })
    .await
    .map_err(|e| format!("start: {e}"))?;
    std::fs::write(&signal, "").map_err(|e| format!("signal: {e}"))?;
    for _ in 0..900 {
        if session.is_finished() {
            return Err("the session ended by itself".into());
        }
        if !signal.exists() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    session.stop().await.map_err(|e| format!("stop: {e}"))
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some("--proxy-guardian".as_ref()) {
        return engines::run_guardian(args.collect());
    }
    if first.as_deref() == Some("--zapret-rules".as_ref()) {
        return zapret_rules();
    }
    let target = first.as_deref() == Some("--device-target".as_ref());
    let setup = first.as_deref() == Some("--helper-setup".as_ref());
    let tpws = first.as_deref() == Some("--tpws".as_ref());
    if let Err(error) = generate_all() {
        eprintln!("e2e config check failed: {error}");
        return ExitCode::FAILURE;
    }
    let Some(policy) = SafetyPolicy::ci_e2e(|name| std::env::var_os(name)) else {
        println!(
            "e2e: configs ok; engines are not started outside the GitHub Actions e2e workflow"
        );
        return ExitCode::SUCCESS;
    };
    if setup {
        return helper_setup(policy, args.next());
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("e2e: {error}");
            return ExitCode::FAILURE;
        }
    };
    let device = std::env::var("BYDLO_E2E_LEVEL").is_ok_and(|v| v == "2");
    let result = if target {
        runtime.block_on(run_target())
    } else if tpws {
        runtime.block_on(run_tpws(args.next(), args.next()))
    } else if device {
        runtime.block_on(run_device(policy))
    } else {
        runtime.block_on(run(policy))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("e2e: {error}");
            ExitCode::FAILURE
        }
    }
}
