#![no_main]
use bydlo_core::{
    config_import::{clash, custom_json},
    engine::Engine,
    import::parse_qr_image,
    tunnel_import::wireguard_link,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_qr_image(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = wireguard_link(text);
        let _ = clash(text);
        for engine in [Engine::SingBox, Engine::Xray] {
            if let Ok(doc) = custom_json(engine, text) {
                assert!(doc.expose() == text);
            }
        }
    }
});
