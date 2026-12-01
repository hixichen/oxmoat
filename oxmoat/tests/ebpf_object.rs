//! The embedded eBPF object must contain no global subprograms other than the
//! program entry points: kernels before 6.8 reject global subprograms with
//! pointer arguments (DESIGN §19.1). This runs wherever the object is built.

#![cfg(target_os = "linux")]

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/oxmoat-ebpf"));

#[test]
fn object_has_no_global_subprograms() {
    let bad = oxmoat_core::verifier::global_subprograms(OBJECT);
    assert!(
        bad.is_empty(),
        "global eBPF subprograms with pointer arguments (pre-6.8 verifier rejects them): {bad:?}"
    );
}
