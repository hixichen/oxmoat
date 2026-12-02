#![no_main]
//! Ring-buffer records are kernel-produced but must still be decoded safely.
use libfuzzer_sys::fuzz_target;
use oxmoat_core::decode::decode;

fuzz_target!(|data: &[u8]| {
    if let Ok(decoded) = decode(data) {
        let _ = decoded.header().kind;
        let _ = decoded.kind();
    }
});
