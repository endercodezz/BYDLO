use super::*;

#[test]
fn diagnostics_exclude_peer_content_and_retain_stage() -> Result<()> {
    use tokio_tungstenite::tungstenite::{Error as Ws, http::Response};
    let response = Response::builder()
        .status(403)
        .header("location", "https://example.net/fake-secret")
        .body(Some(b"fake-secret".to_vec()))
        .map_err(|_| Error::Config)?;
    let error = websocket_error("upgrade", Ws::Http(Box::new(response)));
    assert!(matches!(error, Error::HttpStatus(403)));
    assert!(!format!("{error} {error:?}").contains("fake-secret"));
    let error = websocket_error("receive", Ws::Io(std::io::Error::other("fake-secret")));
    assert!(error.to_string().contains("receive"));
    assert!(!format!("{error} {error:?}").contains("fake-secret"));
    let tls = rustls::Error::InvalidCertificate(rustls::CertificateError::Expired);
    let error = websocket_error("upgrade", Ws::Io(std::io::Error::other(tls)));
    assert!(matches!(error, Error::Certificate));
    Ok(())
}
use aes::cipher::{KeyIvInit, StreamCipher};
use tokio::io::duplex;
use tokio_tungstenite::tungstenite::protocol::Role;

// Independent OpenSSL AES-256-CTR vectors for the v1.12.0 client handshake.
// Synthetic bytes 1..=64, tag at 56, signed LE DC at 60 and a repeated test key.
const KEY: [u8; 16] = [0x42; 16];
const PADDED: [u8; 8] = [111, 53, 25, 65, 164, 76, 170, 211];
const INTERMEDIATE: [u8; 8] = [92, 6, 42, 114, 145, 179, 170, 211];
const SHORT: [u8; 8] = [93, 7, 43, 115, 75, 148, 170, 211];

fn header(tail: [u8; 8]) -> [u8; 64] {
    let mut init = std::array::from_fn(|n| n as u8 + 1);
    init[56..].copy_from_slice(&tail);
    init
}

#[test]
fn credentials_and_destinations() -> Result<()> {
    assert!(matches!(
        Session::accept(&header(PADDED), &[0; 16]),
        Err(Error::Handshake)
    ));
    let mut bad = header(PADDED);
    bad[60] ^= 0x80;
    assert!(matches!(Session::accept(&bad, &KEY), Err(Error::Handshake)));
    let media = Session::accept(&header(PADDED), &KEY)?;
    assert_eq!(media.dc, -2);
    assert_eq!(
        endpoints(&media).collect::<Vec<_>>(),
        ["kws2-1.web.telegram.org", "kws2.web.telegram.org"]
    );
    let regular = Session::accept(&header(INTERMEDIATE), &KEY)?;
    assert_eq!(regular.dc, 203);
    assert_eq!(
        endpoints(&regular).collect::<Vec<_>>(),
        ["kws2.web.telegram.org"]
    );
    Ok(())
}

#[tokio::test]
async fn intermediate_preserves_length_and_payload() -> Result<()> {
    let mut s = Session::accept(&header(INTERMEDIATE), &KEY)?;
    let mut bytes = &[145, 219, 0, 196, 242, 103, 213, 100][..];
    let mut packet = s
        .upload
        .packet(&mut bytes, s.abridged)
        .await?
        .ok_or(Error::Packet)?;
    let mut decode = relay_cipher(&s.init[8..56]);
    decode.apply_keystream(&mut [0; 64]);
    decode.apply_keystream(&mut packet);
    assert_eq!(packet, [4, 0, 0, 0, 9, 8, 7, 6]);
    Ok(())
}

#[test]
fn websocket_handshake_is_binary_and_contains_no_credentials() -> Result<()> {
    for path in ["/apiws_test", "/apiws"] {
        let req = request(&format!("wss://example.com{path}"))?;
        assert_eq!(req.uri().scheme_str(), Some("wss"));
        assert_eq!(req.uri().path(), path);
        assert!(req.uri().query().is_none());
        assert_eq!(req.headers()["Sec-WebSocket-Protocol"], "binary");
        assert!(!req.headers().contains_key("Authorization"));
    }
    Ok(())
}

#[tokio::test]
async fn rejects_large_length_before_allocating() -> Result<()> {
    let mut s = Session::accept(&header(INTERMEDIATE), &KEY)?;
    let mut bytes = &[149, 219, 128, 196][..];
    assert!(matches!(
        s.upload.packet(&mut bytes, false).await,
        Err(Error::Packet)
    ));
    Ok(())
}

type Aes = ctr::Ctr128BE<aes::Aes256>;
fn relay_cipher(material: &[u8]) -> Aes {
    Aes::new_from_slices(&material[..32], &material[32..])
        .unwrap_or_else(|_| panic!("invalid test key or IV length"))
}

#[tokio::test]
async fn abridged_short_extended_and_quick_ack() -> Result<()> {
    let mut s = Session::accept(&header(SHORT), &KEY)?;
    assert!(s.test && s.abridged && s.dc == 1);
    let mut bytes = &[20, 218, 2, 199, 255, 144, 211, 98, 101, 139, 172, 103, 4][..];
    let mut decode = relay_cipher(&s.init[8..56]);
    decode.apply_keystream(&mut [0; 64]);
    for expected in [&[129, 1, 2, 3, 4][..], &[255, 1, 0, 0, 5, 6, 7, 8]] {
        let mut packet = s
            .upload
            .packet(&mut bytes, s.abridged)
            .await?
            .ok_or(Error::Packet)?;
        decode.apply_keystream(&mut packet);
        assert_eq!(packet, expected);
    }
    assert!(bytes.is_empty());
    assert!(s.upload.packet(&mut bytes, true).await?.is_none());
    Ok(())
}

#[test]
fn policy_and_local_address_are_checked_without_binding() -> Result<()> {
    let policy = SafetyPolicy::from_sources(|_| None, std::iter::empty::<&str>());
    let locked = SafetyPolicy::from_sources(
        |key| (key == crate::safety::SAFE_DEV_VAR).then(|| "1".into()),
        std::iter::empty::<&str>(),
    );
    assert!(matches!(
        local_address(
            &locked,
            &Config {
                port: 0,
                ..Config::default()
            }
        ),
        Err(Error::Refused(_))
    ));
    assert!(matches!(
        local_address(
            &policy,
            &Config {
                port: 443,
                ..Config::default()
            }
        ),
        Err(Error::Port)
    ));
    assert_eq!(
        local_address(
            &policy,
            &Config {
                port: 0,
                ..Config::default()
            }
        )?,
        (Ipv4Addr::LOCALHOST, 0)
    );
    assert!(matches!(
        local_address(
            &SafetyPolicy::from_sources(|_| None, ["--mock"]),
            &Config {
                port: 5555,
                ..Config::default()
            }
        ),
        Err(Error::Refused(_))
    ));
    Ok(())
}

#[test]
fn link_uses_the_bound_port_and_padded_secret() {
    let link = telegram_link(&Config::default(), 41234, &[0x0b; 16]);
    assert!(
        link.expose()
            .starts_with("tg://proxy?server=127.0.0.1&port=41234&secret=dd")
    );
    assert!(link.expose().ends_with(&"0b".repeat(16)));
}

#[tokio::test]
async fn full_duplex_bridge_uses_only_in_memory_streams() -> Result<()> {
    let (mut app, proxy) = duplex(32);
    let (local, remote) = duplex(256);
    let mut ws = WebSocketStream::from_raw_socket(local, Role::Client, None).await;
    let mut peer = WebSocketStream::from_raw_socket(remote, Role::Server, None).await;
    let session = Session::accept(&header(PADDED), &KEY)?;
    ws.send(Message::binary(session.init.to_vec()))
        .await
        .map_err(|_| Error::Upstream)?;
    let stats = Stats::default();
    let exercise = async {
        let Some(Ok(Message::Binary(init))) = peer.next().await else {
            panic!("expected init")
        };
        assert_eq!(init.len(), 64);
        let mut input = relay_cipher(&init[8..56]);
        let mut output = relay_cipher(&init[8..56].iter().rev().copied().collect::<Vec<_>>());
        let mut decoded = init.to_vec();
        input.apply_keystream(&mut decoded);
        assert_eq!(&decoded[56..62], &[0xdd, 0xdd, 0xdd, 0xdd, 254, 255]);
        // Interrupt an incomplete client header with an upstream reply.
        app.write_all(&[145, 219]).await?;
        let mut reply = [1, 2, 3, 4];
        output.apply_keystream(&mut reply);
        peer.send(Message::binary(reply.to_vec()))
            .await
            .map_err(|_| Error::Upstream)?;
        let mut received = [0; 4];
        app.read_exact(&mut received).await?;
        assert_eq!(received, [191, 150, 123, 123]);
        app.write_all(&[
            0, 68, 250, 109, 209, 102, 97, 142, 170, 96, 9, 127, 220, 243,
        ])
        .await?;
        for expected in [[4, 0, 0, 128, 1, 2, 3, 4], [4, 0, 0, 0, 5, 6, 7, 8]] {
            let Some(Ok(Message::Binary(packet))) = peer.next().await else {
                panic!("missing packet")
            };
            let mut bytes = packet.to_vec();
            input.apply_keystream(&mut bytes);
            assert_eq!(bytes, expected);
        }
        peer.close(None).await.map_err(|_| Error::Upstream)?;
        // Keep the local end alive until the proxy observes the close.
        assert_eq!(app.read(&mut received).await?, 0);
        Ok::<(), Error>(())
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(bridge(proxy, ws, session, &stats), exercise)
    })
    .await
    .map_err(|_| Error::Timeout)??;
    Ok(())
}

#[test]
fn defaults_keep_remote_inputs_off_and_validate_private_listeners() {
    let mut cfg = Config::default();
    assert!(cfg.listen.is_loopback() && !cfg.refresh_domains && cfg.trusted_proxy.is_none());
    cfg.listen = Ipv4Addr::UNSPECIFIED;
    assert!(cfg.validate().is_err());
    cfg.listen = Ipv4Addr::new(192, 168, 1, 4);
    cfg.trusted_proxy = Some(Ipv4Addr::new(192, 168, 1, 5));
    assert!(cfg.validate().is_ok());
    assert!(config::check_peer(&cfg, Ipv4Addr::LOCALHOST).is_err());
    assert!(config::check_peer(&cfg, Ipv4Addr::new(192, 168, 1, 5)).is_ok());
    cfg.worker_domains.push("example.net/invalid".into());
    assert!(cfg.validate().is_err());
}

#[tokio::test]
async fn proxy_v1_is_bounded_and_preserves_the_client_message() -> Result<()> {
    let mut bytes = &b"PROXY TCP4 192.168.1.1 192.168.1.2 4444 1443\r\nhello"[..];
    config::proxy_header(&mut bytes).await?;
    assert_eq!(bytes, b"hello");
    for text in [
        "PROXY TCP4 bad bad 0 0\r\n",
        "PROXY UNKNOWN\n",
        "PROXY UNKNOWN",
    ] {
        assert!(config::proxy_header(&mut text.as_bytes()).await.is_err());
    }
    assert!(config::proxy_header(&mut &[b'x'; 109][..]).await.is_err());
    Ok(())
}

#[test]
fn imported_domains_are_normalized_and_require_quorum() -> Result<()> {
    let domains = config::parse_list(
        "# test\r\nExample.net\nexample.net\na.example.net\nexample.com\n127.0.0.1\nhttp://example.net\n",
    )?;
    assert_eq!(domains.len(), 3);
    assert_eq!(domains[0], "example.net");
    assert!(domains[2].ends_with(".co.uk"));
    assert!(config::parse_list("example.net\ninvalid\nexample.net").is_err());
    Ok(())
}

#[test]
fn fallback_plan_separates_media_workers_and_test_dcs() -> Result<()> {
    use routes::Route;
    let mut cfg = Config {
        cf_domains: vec!["example.com".into()],
        worker_domains: vec!["example.net".into()],
        ..Config::default()
    };
    let s = Session::accept(&header(PADDED), &KEY)?;
    let plan = routes::plan(&s, &cfg)?;
    assert!(
        matches!(plan.as_slice(),[Route::Web{cf:false,..},Route::Web{cf:false,..},Route::Web{path,..},Route::Http(_),Route::Web{cf:true,..},Route::Tcp(_)] if path.ends_with("&dc=2"))
    );
    cfg.force_test_dc = true;
    let plan = routes::plan(&s, &cfg)?;
    assert!(matches!(&plan[0],Route::Web{path,..} if path=="apiws_test"));
    assert!(!plan.iter().any(|r| matches!(r, Route::Http(_))));
    cfg.force_test_dc = false;
    cfg.plain_cf = true;
    cfg.tcp_fallback = false;
    assert!(
        routes::plan(&s, &cfg)?
            .iter()
            .all(|r| matches!(r,Route::Web{tls,cf,..} if tls!=cf))
    );
    Ok(())
}

#[test]
fn native_media_strips_padding_and_rebuilds_headers() -> Result<()> {
    let mut body = vec![0; 24];
    body[16] = 4;
    for (short, padded) in [(true, false), (false, false), (false, true)] {
        let frame = http2::frame(&body, short, padded)?;
        assert_eq!(http2::body(frame, if short { 1 } else { 4 }, padded)?, body);
    }
    assert_eq!(
        &http2::frame(&[1; 508], true, false)?[..4],
        &[127, 127, 0, 0]
    );
    assert!(http2::body(vec![0; 24], 4, true).is_err());
    assert!(http2::frame(&[0; 3], false, false).is_err());
    Ok(())
}

#[tokio::test]
async fn tcp_fallback_translates_both_streams_and_counts_bytes() -> Result<()> {
    let (mut app, client) = duplex(64);
    let (remote, mut peer) = duplex(64);
    let session = Session::accept(&header(PADDED), &KEY)?;
    let mut rx = relay_cipher(&session.init[8..56]);
    rx.apply_keystream(&mut [0; 64]);
    let mut tx = relay_cipher(
        &session.init[8..56]
            .iter()
            .rev()
            .copied()
            .collect::<Vec<_>>(),
    );
    let stats = Stats::default();
    let check = async {
        app.write_all(&[145, 219, 0, 68]).await?;
        let mut data = [0; 4];
        peer.read_exact(&mut data).await?;
        rx.apply_keystream(&mut data);
        assert_eq!(data, [4, 0, 0, 128]);
        data = [1, 2, 3, 4];
        tx.apply_keystream(&mut data);
        peer.write_all(&data).await?;
        app.read_exact(&mut data).await?;
        assert_eq!(data, [191, 150, 123, 123]);
        app.shutdown().await?;
        Ok::<_, Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(check, tcp_bridge(client, remote, session, &stats, 2))
    })
    .await
    .map_err(|_| Error::Timeout)??;
    assert_eq!(stats.bytes_up.load(Relaxed), 4);
    assert_eq!(stats.bytes_down.load(Relaxed), 4);
    Ok(())
}

#[tokio::test]
async fn ee_records_allow_ccs_and_simultaneous_replies() -> Result<()> {
    let (mut wire, stream) = duplex(128);
    let (pipe, mut app) = duplex(128);
    let check = async {
        wire.write_all(&[20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 2, 7, 8])
            .await?;
        let mut bytes = [0; 2];
        app.read_exact(&mut bytes).await?;
        assert_eq!(bytes, [7, 8]);
        app.write_all(&bytes).await?;
        let mut response = [0; 7];
        wire.read_exact(&mut response).await?;
        assert_eq!(response, [23, 3, 3, 0, 2, 7, 8]);
        Ok::<_, Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::select! {
            result = check => result,
            _ = records::pump(stream,pipe) => Err(Error::Socket),
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

#[tokio::test]
async fn ee_handshakes_reject_stale_repeated_or_modified_messages() -> Result<()> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut hello = [0; 76];
    hello[0] = 22;
    hello[5] = 1;
    hello[43] = 32;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&KEY).map_err(|_| Error::Handshake)?;
    mac.update(&hello);
    hello[11..43].copy_from_slice(&mac.finalize().into_bytes());
    for (dest, time) in hello[39..43].iter_mut().zip(1000u32.to_le_bytes()) {
        *dest ^= time
    }
    let replay = records::Replay::default();
    assert!(replay.verify(&mut hello.clone(), &KEY, 2000).await.is_err());
    assert!(
        replay
            .verify(&mut hello.clone(), &[0; 16], 1000)
            .await
            .is_err()
    );
    replay.verify(&mut hello.clone(), &KEY, 1000).await?;
    assert!(replay.verify(&mut hello, &KEY, 1000).await.is_err());
    Ok(())
}

/// Rewrites the unauthenticated timestamp bytes of an ee ClientHello sent at `from`.
fn retimed(hello: &[u8; 76], from: u32, to: u32) -> [u8; 76] {
    let mut copy = *hello;
    for (dest, delta) in copy[39..43].iter_mut().zip((from ^ to).to_le_bytes()) {
        *dest ^= delta
    }
    copy
}

#[tokio::test]
async fn ee_replays_with_rewritten_timestamps_are_rejected() -> Result<()> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut hello = [0; 76];
    hello[0] = 22;
    hello[5] = 1;
    hello[43] = 32;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&KEY).map_err(|_| Error::Handshake)?;
    mac.update(&hello);
    hello[11..43].copy_from_slice(&mac.finalize().into_bytes());
    for (dest, time) in hello[39..43].iter_mut().zip(1000u32.to_le_bytes()) {
        *dest ^= time
    }
    let replay = records::Replay::default();
    replay.verify(&mut hello.clone(), &KEY, 1000).await?;
    // The timestamp is not covered by the HMAC: a shifted copy still authenticates.
    assert!(
        replay
            .verify(&mut retimed(&hello, 1000, 1001), &KEY, 1000)
            .await
            .is_err()
    );
    // Once the original timestamp has left the window, a copy re-timed to now is
    // still remembered for the whole window counted from the first receipt.
    assert!(
        replay
            .verify(&mut retimed(&hello, 1000, 1240), &KEY, 1240)
            .await
            .is_err()
    );
    // A fresh handshake is still accepted after that.
    let mut other = retimed(&hello, 1000, 1240);
    other[60] ^= 1;
    other[11..43].fill(0);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&KEY).map_err(|_| Error::Handshake)?;
    mac.update(&other);
    other[11..43].copy_from_slice(&mac.finalize().into_bytes());
    for (dest, time) in other[39..43].iter_mut().zip(1240u32.to_le_bytes()) {
        *dest ^= time
    }
    replay.verify(&mut other, &KEY, 1240).await?;
    Ok(())
}

#[tokio::test]
async fn ee_server_response_authenticates_all_records() -> Result<()> {
    use hmac::{Hmac, KeyInit, Mac};
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut hello = [0; 80];
    hello[..11].copy_from_slice(&[22, 3, 1, 0, 75, 1, 0, 0, 71, 3, 3]);
    hello[43] = 32;
    hello[44..76].fill(33);
    hello[76..].copy_from_slice(&[0, 2, 19, 3]);
    let mut hash = Hmac::<sha2::Sha256>::new_from_slice(&KEY).map_err(|_| Error::Handshake)?;
    hash.update(&hello);
    hello[11..43].copy_from_slice(&hash.finalize().into_bytes());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Handshake)?
        .as_secs() as u32;
    for (dest, time) in hello[39..43].iter_mut().zip(now.to_le_bytes()) {
        *dest ^= time
    }
    let (mut client, mut server) = duplex(4096);
    client.write_all(&hello).await?;
    records::handshake(&mut server, &KEY, &records::Replay::default()).await?;
    drop(server);
    let mut response = Vec::new();
    client.read_to_end(&mut response).await?;
    assert_eq!(&response[44..76], &hello[44..76]);
    assert_eq!(&response[76..78], &[19, 3]);
    let mut signature = [0; 32];
    signature.copy_from_slice(&response[11..43]);
    response[11..43].fill(0);
    let mut hash = Hmac::<sha2::Sha256>::new_from_slice(&KEY).map_err(|_| Error::Handshake)?;
    hash.update(&hello[11..43]);
    hash.update(&response);
    assert!(hash.verify_slice(&signature).is_ok());
    let mut cursor = 0;
    for kind in [22, 20, 23] {
        assert_eq!(response[cursor], kind);
        cursor += 5 + usize::from(u16::from_be_bytes([
            response[cursor + 3],
            response[cursor + 4],
        ]));
    }
    assert_eq!(response.len(), cursor);
    Ok(())
}

#[test]
fn ee_link_contains_private_interface_and_domain() {
    let cfg = Config {
        listen: Ipv4Addr::new(192, 168, 1, 20),
        fake_tls_domain: Some("example.net".into()),
        ..Config::default()
    };
    let link = telegram_link(&cfg, 1443, &KEY);
    assert!(
        link.expose()
            .starts_with("tg://proxy?server=192.168.1.20&port=1443&secret=ee")
    );
    assert!(link.expose().ends_with("6578616d706c652e6e6574"));
}

#[tokio::test]
async fn domain_refresh_goes_through_the_network_journal() -> Result<()> {
    use crate::network::{Client, Purpose, RequestError, Transport};
    use std::sync::Mutex;
    struct Fake(Vec<u8>);
    impl Transport for Fake {
        fn get(
            &mut self,
            url: &url::Url,
            limit: usize,
        ) -> std::result::Result<Vec<u8>, RequestError> {
            assert_eq!(url.as_str(), DOMAINS_URL);
            assert_eq!(limit, 64 * 1024);
            Ok(self.0.clone())
        }
    }
    let list = b"one.example.net\ntwo.example.net\nthree.example.net\n".to_vec();
    let client = Arc::new(Mutex::new(Client::new(Fake(list))));
    let names = config::refresh(domain_source(client.clone())).await?;
    assert_eq!(names.len(), 3);
    let purposes: Vec<_> = (client.lock().map_err(|_| Error::Domains)?.journal())
        .iter()
        .map(|r| r.purpose)
        .collect();
    assert_eq!(purposes, [Purpose::ProxyDomains]);

    let oversized = Arc::new(Mutex::new(Client::new(Fake(vec![b'a'; 64 * 1024 + 1]))));
    assert!(matches!(
        config::refresh(domain_source(oversized)).await,
        Err(Error::Domains)
    ));
    Ok(())
}

#[test]
fn a_failed_domain_list_is_retried_soon_and_then_less_often() {
    let mut retry = DOMAINS_RETRY;
    let mut minutes = |loaded| domains_pause(loaded, &mut retry).as_secs() / 60;
    assert_eq!(
        [(); 8].map(|()| minutes(false)),
        [1, 2, 4, 8, 16, 32, 60, 60]
    );
    assert_eq!(minutes(true), 60);
    assert_eq!(minutes(false), 1);
}
