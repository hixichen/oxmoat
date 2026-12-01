//! This file exists to give `oxmoat-ebpf` a library target so the crate can be
//! checked as part of the workspace on non-Linux hosts. The programs live in
//! `src/main.rs` and are only compiled for `bpfel-unknown-none`.

#![no_std]
