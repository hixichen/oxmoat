#![no_main]
//! The health/metrics request head is untrusted input.
use libfuzzer_sys::fuzz_target;
use oxmoat_core::http::{parse_request_head, Route};

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = parse_request_head(data) {
        let _ = Route::parse(&request.path);
    }
});
