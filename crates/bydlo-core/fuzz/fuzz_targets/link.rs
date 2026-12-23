#![no_main]
use bydlo_core::{
    config_import::custom_json,
    engine::Engine,
    generate::{Mode, Routing, generate},
    import::parse_link,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let Ok(profile) = parse_link(text) else {
        return;
    };
    for engine in [Engine::SingBox, Engine::Xray] {
        if let Ok(doc) = generate(engine, &profile, Mode::Tun, Routing::EXCEPT_RUSSIAN)
            && doc.expose().len() <= 4 * 1024 * 1024
        {
            assert!(custom_json(engine, doc.expose()).is_ok());
        }
    }
});
