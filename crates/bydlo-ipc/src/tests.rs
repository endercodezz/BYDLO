use super::*;
use bydlo_core::zapret::{GameFilter, Strategy};

fn read_frame<T: DeserializeOwned>(input: &mut impl io::Read) -> Result<T, FrameError> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let mut body = vec![0; body_len(header)?];
    input.read_exact(&mut body)?;
    decode(&body)
}

fn round_trip(request: &Request) -> Request {
    let frame = encode(request).unwrap();
    read_frame(&mut frame.as_slice()).unwrap()
}

#[test]
fn every_request_round_trips() {
    let requests = [
        Request::Hello {
            protocol: PROTOCOL_VERSION,
        },
        Request::Status {},
        Request::StartTun {
            engine: TunEngine::SingBox,
            version: "1.12.0".into(),
            config: Config("{}".into()),
        },
        Request::StopTun {},
        Request::StartProxy {
            port: std::num::NonZeroU16::new(2080).unwrap(),
        },
        Request::StopProxy {},
        Request::InstallDriver {
            engine: TunEngine::OpenVpn,
        },
        Request::StartZapret {
            settings: ZapretSettings {
                strategy: Strategy::GENERAL,
                game_filter: GameFilter::Off,
                include: "example.org\n".into(),
                exclude: String::new(),
            },
        },
        Request::StopZapret {},
        Request::RestoreNetwork {},
        Request::ArchiveJournal {},
    ];
    for request in &requests {
        let back = round_trip(request);
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::to_value(&back).unwrap()
        );
    }
}

#[test]
fn unknown_operations_and_fields_are_rejected() {
    for body in [
        r#"{"op":"run-command","command":"sh"}"#,
        r#"{"op":"stop-tun","path":"/bin/sh"}"#,
        r#"{"op":"install-driver","engine":"openvpn","inf":"C:\\x.inf"}"#,
        r#"{"op":"install-driver"}"#,
        r#"{"op":"start-tun","engine":"custom","version":"1","config":"{}"}"#,
        r#"{"op":"start-tun","engine":"xray","version":"1","config":"{}","args":["-x"]}"#,
        r#"{"op":"start-proxy","port":0}"#,
        r#"{"op":"start-proxy","port":2080,"host":"example.org"}"#,
        "not json",
    ] {
        assert!(matches!(
            decode::<Request>(body.as_bytes()),
            Err(FrameError::Malformed)
        ));
    }
}

#[test]
fn oversized_frames_are_refused_before_reading_the_body() {
    let header = u32::try_from(MAX_FRAME + 1).unwrap().to_le_bytes();
    assert!(matches!(body_len(header), Err(FrameError::TooLarge)));
    let mut input = header.to_vec();
    input.extend_from_slice(b"{}");
    assert!(matches!(
        read_frame::<Request>(&mut input.as_slice()),
        Err(FrameError::TooLarge)
    ));
    let huge = Request::StartTun {
        engine: TunEngine::Xray,
        version: String::new(),
        config: Config("x".repeat(MAX_FRAME)),
    };
    assert!(matches!(encode(&huge), Err(FrameError::TooLarge)));
}

#[test]
fn debug_output_never_shows_configs_or_lists() {
    let request = Request::StartTun {
        engine: TunEngine::SingBox,
        version: "1".into(),
        config: Config("secret-password".into()),
    };
    assert!(!format!("{request:?}").contains("secret-password"));
    let request = Request::StartZapret {
        settings: ZapretSettings {
            strategy: Strategy::GENERAL,
            game_filter: GameFilter::Off,
            include: "private.example".into(),
            exclude: String::new(),
        },
    };
    assert!(!format!("{request:?}").contains("private.example"));
}

#[test]
fn responses_round_trip() {
    for response in [
        Response::Hello {
            protocol: PROTOCOL_VERSION,
            version: "0.9.0".into(),
        },
        Response::Status {
            activity: Activity::Zapret,
        },
        Response::Done,
        Response::DnsUnchanged,
        Response::Refused {
            reason: Refusal::Unauthorized,
        },
    ] {
        let frame = encode(&response).unwrap();
        assert_eq!(
            read_frame::<Response>(&mut frame.as_slice()).unwrap(),
            response
        );
    }
}

#[test]
fn helper_endpoints_are_stable() {
    // Installed helpers and apps of the same release must agree on these names.
    assert_eq!(WINDOWS_SERVICE, "BYDLOHelper");
    assert_eq!(WINDOWS_PIPE, r"\\.\pipe\bydlo-helper");
    assert!(UNIX_SOCKET.ends_with("/bydlo-helper.sock"));
}
