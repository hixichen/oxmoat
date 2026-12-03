//! Platform-independent oxmoat logic: policy, decoding, detection, cgroup
//! parsing, and syscall tables. This crate has no `aya` and no `procfs`, so it
//! builds and tests on macOS and Linux alike.
#![forbid(unsafe_code)]

pub mod audit;
pub mod baseline;
pub mod btf;
pub mod caps;
pub mod cgroup;
pub mod config;
pub mod container;
pub mod control;
pub mod decode;
pub mod detect;
pub mod event;
pub mod firecracker;
pub mod fswatch;
pub mod gvisor;
pub mod health;
pub mod http;
pub mod limits;
pub mod memory;
pub mod metrics;
pub mod modes;
pub mod policy;
pub mod ports;
pub mod setattr;
pub mod sha256;
pub mod ssh;
pub mod syscalls;
pub mod tracepoint;
pub mod verifier;
