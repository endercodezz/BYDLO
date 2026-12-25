use bydlo_core::{
    generate::{Error, Prefix, amneziawg, amneziawg_conf},
    tunnel_import::wireguard,
};

// Fake keys: 32 bytes of 0x01, 0x02 and 0x03.
const PRIVATE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const PUBLIC: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const SHARED: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

fn source(endpoint: &str, allowed: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.8.0.2/32, fd00::2/128\nDNS = 1.1.1.1\n\
         Jc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\
         [Peer]\nPublicKey = {PUBLIC}\nPresharedKey = {SHARED}\nEndpoint = {endpoint}\n\
         AllowedIPs = {allowed}\nPersistentKeepalive = 25\n"
    )
}

#[test]
fn uapi_snapshot() {
    let wg = wireguard(&source("203.0.113.7:51820", "0.0.0.0/0, ::/0, 10.9.0.9/24")).unwrap();
    let device = amneziawg(&wg).unwrap();
    let ones = "01".repeat(32);
    let twos = "02".repeat(32);
    let threes = "03".repeat(32);
    assert_eq!(
        device.uapi.expose(),
        &format!(
            "private_key={ones}\nreplace_peers=true\nh1=1\nh2=2\nh3=3\nh4=4\njc=4\njmax=70\njmin=40\n\
             s1=0\ns2=0\npublic_key={twos}\npreshared_key={threes}\nendpoint=203.0.113.7:51820\n\
             persistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\n\
             allowed_ip=::/0\nallowed_ip=10.9.0.0/24\n"
        )
    );
    let text = |list: &[Prefix]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(text(&device.addresses), ["10.8.0.2/32", "fd00::2/128"]);
    // Default routes are split so the system default route is never replaced.
    assert_eq!(
        text(&device.routes),
        [
            "0.0.0.0/1",
            "10.9.0.0/24",
            "128.0.0.0/1",
            "::/1",
            "8000::/1"
        ]
    );
    assert_eq!(device.endpoints, ["203.0.113.7:51820".parse().unwrap()]);
    assert_eq!(device.dns, ["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]);
}

#[test]
fn version_2_parameters_reach_the_engine_and_the_canonical_file() {
    let extra = "MTU = 1380\nS3 = 8\nS4 = 16\nI1 = <b 0x0a> <r 16>\nI2 =\n[Peer]";
    let input = source("203.0.113.7:51820", "0.0.0.0/0")
        .replace("[Peer]", extra)
        .replace("H1 = 1", "H1 = 10-20");
    let wg = wireguard(&input).unwrap();
    let device = amneziawg(&wg).unwrap();
    let uapi = device.uapi.expose();
    for line in ["h1=10-20\n", "i1=<b 0x0a><r 16>\n", "s3=8\n", "s4=16\n"] {
        assert!(uapi.contains(line), "{line}");
    }
    assert!(!uapi.contains("i2") && !uapi.contains("mtu"));
    assert_eq!(device.mtu, Some(1380));
    let conf = amneziawg_conf(&wg);
    let again = wireguard(conf.expose()).unwrap();
    assert_eq!(amneziawg_conf(&again).expose(), conf.expose());
    assert_eq!(amneziawg(&again).unwrap().mtu, Some(1380));
}

#[test]
fn ipv6_endpoint_is_bracketed_and_names_are_refused() {
    let wg = wireguard(&source("[2001:db8::1]:443", "10.0.0.0/8")).unwrap();
    let device = amneziawg(&wg).unwrap();
    assert!(
        device
            .uapi
            .expose()
            .contains("endpoint=[2001:db8::1]:443\n")
    );
    assert!(
        amneziawg_conf(&wg)
            .expose()
            .contains("Endpoint=[2001:db8::1]:443\n")
    );
    // UAPI needs a literal address; resolving names is the app's job after a user action.
    let named = wireguard(&source("vpn.example.org:443", "10.0.0.0/8")).unwrap();
    assert!(matches!(amneziawg(&named), Err(Error::Option)));
}

#[test]
fn canonical_conf_round_trips_without_source_text() {
    let input = source("203.0.113.7:51820", "0.0.0.0/0") + "# comment that must not survive\n";
    let wg = wireguard(&input).unwrap();
    let conf = amneziawg_conf(&wg);
    assert!(!conf.expose().contains("comment"));
    let again = wireguard(conf.expose()).unwrap();
    assert_eq!(amneziawg_conf(&again).expose(), conf.expose());
    assert_eq!(
        amneziawg(&again).unwrap().uapi.expose(),
        amneziawg(&wg).unwrap().uapi.expose()
    );
}
