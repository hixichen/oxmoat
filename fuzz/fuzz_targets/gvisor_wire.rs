#![no_main]
//! gVisor remote-sink datagrams come from an untrusted sandbox (gVisor tells
//! monitors to assume the Sentry may be compromised): header, protobuf and the
//! event mapper must never panic.
use libfuzzer_sys::fuzz_target;
use oxmoat_core::gvisor::{point, wire};
use oxmoat_core::syscalls::Arch;

fuzz_target!(|data: &[u8]| {
    let _ = wire::decode_handshake(data);
    if let Ok((header, decoded)) = wire::decode_datagram(data) {
        let _ = wire::message_type_name(header.message_type);
        if let Some(mapped) = point::map(decoded, Arch::Aarch64) {
            let _ = mapped.into_event("fuzz-host", Some("/usr/bin/cat"));
        }
    }
});
