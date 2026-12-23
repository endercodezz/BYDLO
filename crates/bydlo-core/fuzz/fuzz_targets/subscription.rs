#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(result) = bydlo_core::import::parse_subscription(text) {
        assert!(!result.profiles.is_empty());
        let mut previous = 0;
        for line in result.skipped {
            assert!(line.number > previous);
            previous = line.number;
        }
    }
});
