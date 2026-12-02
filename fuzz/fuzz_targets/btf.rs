#![no_main]
//! Kernel BTF blobs (and `--btf` files) are parsed at startup.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = oxmoat_core::btf::resolve(data);
});
