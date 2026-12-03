//! Oxmoat agent and CLI entry point.
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "linux")]
mod attach_probe;
#[cfg(target_os = "linux")]
mod baseline;
#[cfg(target_os = "linux")]
mod bpf_sys;
#[cfg(target_os = "linux")]
mod cgroup_attach;
mod cli;
#[cfg(target_os = "linux")]
mod enrich;
#[cfg(target_os = "linux")]
mod events;
#[cfg(target_os = "linux")]
mod firecracker;
#[cfg(target_os = "linux")]
mod fmod;
#[cfg(target_os = "linux")]
mod fswatch;
#[cfg(target_os = "linux")]
mod gvisor;
#[cfg(target_os = "linux")]
mod loadall;
#[cfg(target_os = "linux")]
mod loader;
mod logging;
#[cfg(target_os = "linux")]
mod memory;
#[cfg(target_os = "linux")]
mod mode_socket;
#[cfg(target_os = "linux")]
mod ports;
#[cfg(target_os = "linux")]
mod probe;
#[cfg(target_os = "linux")]
mod selftest;
#[cfg(target_os = "linux")]
mod server;
#[cfg(target_os = "linux")]
mod sinks;
#[cfg(target_os = "linux")]
mod ssh;
#[cfg(target_os = "linux")]
mod telemetry;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    if !(cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        && cfg!(target_endian = "little"))
    {
        eprintln!(
            "oxmoat: unsupported architecture {}; x86_64 and aarch64, 64-bit little-endian only (DESIGN §23)",
            std::env::consts::ARCH
        );
        return ExitCode::FAILURE;
    }
    let cli = cli::Cli::parse();
    match cli::dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oxmoat: {err:#}");
            ExitCode::FAILURE
        }
    }
}
