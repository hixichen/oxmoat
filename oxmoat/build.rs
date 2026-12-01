//! Builds the eBPF object on Linux and embeds it in the agent via `OUT_DIR`.
//! On other hosts this is a no-op so the agent (and `policy check/compile`)
//! still builds and tests. A placeholder file is written so that
//! `cargo check --target x86_64-unknown-linux-gnu` (type-checking the
//! Linux-only agent modules on a macOS host) can resolve the `include_bytes!`.

fn main() {
    #[cfg(target_os = "linux")]
    build_ebpf();
    #[cfg(not(target_os = "linux"))]
    write_placeholder();
}

#[cfg(target_os = "linux")]
fn build_ebpf() {
    // aya-build mirrors every stderr line of the inner `cargo build` as a
    // `cargo::warning`. Suppress its progress output so a successful build has
    // no warning lines; rustc diagnostics still arrive via `--message-format=json`.
    std::env::set_var("CARGO_TERM_QUIET", "true");
    std::env::set_var("CARGO_TERM_COLOR", "never");
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=CARGO_MANIFEST_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let ebpf_dir = format!("{manifest_dir}/../oxmoat-ebpf");
    println!("cargo:rerun-if-changed={ebpf_dir}/src");
    println!("cargo:rerun-if-changed={ebpf_dir}/Cargo.toml");
    let package = aya_build::Package {
        name: "oxmoat-ebpf",
        root_dir: &ebpf_dir,
        no_default_features: false,
        features: &[],
    };
    if let Err(err) = aya_build::build_ebpf([package], aya_build::Toolchain::default()) {
        println!("cargo::error=failed to build oxmoat-ebpf: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn write_placeholder() {
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let path = std::path::Path::new(&out_dir).join("oxmoat-ebpf");
    if let Err(err) = std::fs::write(&path, []) {
        println!("cargo::error=writing {}: {err}", path.display());
        std::process::exit(1);
    }
}
