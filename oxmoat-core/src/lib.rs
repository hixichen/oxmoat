//! Platform-independent oxmoat logic: policy, decoding, detection, cgroup
//! parsing, and syscall tables. This crate has no `aya` and no `procfs`, so it
//! builds and tests on macOS and Linux alike.

pub mod btf;
pub mod caps;
pub mod config;
pub mod container;
pub mod decode;
pub mod detect;
pub mod event;
pub mod fswatch;
pub mod health;
pub mod http;
pub mod limits;
pub mod memory;
pub mod metrics;
pub mod policy;
pub mod setattr;
pub mod ssh;
pub mod syscalls;
pub mod tracepoint;
pub mod verifier;
