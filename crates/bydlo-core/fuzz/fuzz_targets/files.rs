#![no_main]
use bydlo_core::{
    config_import::clash,
    custom,
    generate::{Mode, Routing, generate},
    import::parse_qr_image,
    tunnel_import::wireguard_link,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_qr_image(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = wireguard_link(text);
        let _ = clash(text);
        // Whatever passes the check gets our listener and still passes.
        if let Some(engine) = custom::detect(text)
            && let Ok(profile) = custom::profile(engine, text, None)
        {
            let mode = Mode::Proxy(std::num::NonZeroU16::MIN);
            let Ok(doc) = generate(engine, &profile, mode, Routing::All) else {
                panic!("an accepted document must run");
            };
            assert!(doc.expose().contains("\"listen\":\"127.0.0.1\""));
            assert!(custom::profile(engine, doc.expose(), None).is_ok());
        }
    }
});
