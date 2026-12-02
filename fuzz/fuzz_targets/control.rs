#![no_main]
//! Control-socket requests are untrusted input (root-only socket, but still).
use libfuzzer_sys::fuzz_target;
use oxmoat_core::control::parse_request;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_request(text);
    }
});
