#![no_main]
//! Baseline YAML is operator input that may be corrupt (DESIGN §20, L8).
use libfuzzer_sys::fuzz_target;
use oxmoat_core::baseline::Baseline;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(baseline) = Baseline::from_yaml_str(text) {
            let _ = baseline.to_yaml_string();
        }
    }
});
