#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(config) = bydlo_core::openvpn::parse(text) {
        // Canonical output must parse again and stay stable.
        let text = config.render();
        let again = bydlo_core::openvpn::parse(text.expose()).map(|c| c.render());
        assert!(again.is_ok_and(|a| a.expose() == text.expose()));
    }
});
