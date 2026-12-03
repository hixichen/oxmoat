//! Compile the vendored gVisor seccheck protobuf definitions.
//!
//! `protox` is a pure-Rust protobuf compiler, so the build needs no system
//! `protoc`; `prost-build` then emits the Rust types. The vendored files are
//! pinned to one gVisor commit (`third_party/gvisor/README.md`).

use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/gvisor");
    let protos = [
        "pkg/sentry/seccheck/points/common.proto",
        "pkg/sentry/seccheck/points/container.proto",
        "pkg/sentry/seccheck/points/sentry.proto",
        "pkg/sentry/seccheck/points/syscall.proto",
    ]
    .map(|name| root.join(name));

    for proto in &protos {
        println!("cargo:rerun-if-changed={}", proto.display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        root.join("README.md").display()
    );

    let descriptors = protox::compile(protos.iter(), [&root])
        .unwrap_or_else(|err| panic!("compiling vendored gVisor protos: {err}"));
    let mut config = prost_build::Config::new();
    config
        .compile_fds(descriptors)
        .unwrap_or_else(|err| panic!("generating gVisor protobuf types: {err}"));
}
