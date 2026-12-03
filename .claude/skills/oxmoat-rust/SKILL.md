---
name: oxmoat-rust
description: Rust coding rules for the Oxmoat agent's user-space crates (oxmoat-core, oxmoat-common, oxmoat). Use when writing or reviewing Rust outside the eBPF programs, adding tests, touching the loader/event pump/fswatch, or deciding where logic belongs.
---

# Oxmoat Rust (user space)

CLAUDE.md and DESIGN.md are authoritative; this skill adds how to write the code well.
General reference: Microsoft's Pragmatic Rust Guidelines
(https://microsoft.github.io/rust-guidelines, MIT; agent text at `/agents/all.txt`) and the
Rust API Guidelines (https://rust-lang.github.io/api-guidelines). Guideline IDs below refer
to the Microsoft set.

## Where code goes
- Pure logic (parsing, matching, decisions, limits, rate formulas, scan planning) lives in
  `oxmoat-core` and is unit-tested on macOS. The `oxmoat` crate only does I/O and calls it.
  If a decision is a `bool` you can compute from inputs, it belongs in core with a test
  (example: `fswatch::forced_rescan_allowed`).
- Shared kernel/user structs live only in `oxmoat-common`, `#[repr(C)]`, with a size
  assert and a C-layout test in `oxmoat-common/tests/abi.rs`.
- Linux-only code is `#[cfg(target_os = "linux")]`; arch-specific code is
  `#[cfg(target_arch = ...)]` for exactly `x86_64` and `aarch64`.

## Errors and panics (M-PANIC-IS-STOP, M-PANIC-ON-BUG, M-APP-ERROR)
- Libraries: `thiserror`; the binary: `anyhow` with `.context("what was being done")`.
- No `unwrap()`/`expect()` outside tests unless the invariant is documented at the call.
- A poisoned mutex is recovered with `unwrap_or_else(|p| p.into_inner())`, never unwrapped.
- Never turn an error into silence. `let _ =` is only for best-effort cleanup, with a
  comment saying why ignoring is safe.

## Bounded work (M-HOTPATH, M-THROUGHPUT)
Every loop over the filesystem, `/proc`, cgroupfs, a socket or a map must have an explicit
bound and must not do more work than its inputs can match.
- Never widen a search root to a parent "just in case". A missing prefix means nothing to
  do. (Regression: `/var/lib/etcd/**` walked all of `/var/lib`: 19 s of startup.)
- Anything an event can trigger (rescans, lookups) is rate-limited, preferably relative to
  its own measured cost.
- Log the cost (`scan_ms`, counts) of every startup phase that can grow with the host.
- The event pump must drain before it stops: read the shutdown flag, drain once more, emit
  final stats, then exit. Losing records at shutdown lost kill records.

## Unsafe (M-UNSAFE, M-UNSOUND)
- First choice: no `unsafe`. Use `std` or `rustix` (sockets, `SO_PEERCRED`, `sysconf`-style
  values), never hand-written `libc` FFI. `oxmoat-core` is `#![forbid(unsafe_code)]`.
- Raw `bpf(2)` goes through `oxmoat/src/bpf_sys.rs` only (`zeroed`, `bpf_call`, `bpf_fd`,
  `object_info`, `attach_raw`, `set_prog_name`). Write union fields directly; never take
  `&mut` to a union member.
- Every `unsafe` block has a `// SAFETY:` comment directly above it stating the invariant;
  `clippy::undocumented_unsafe_blocks` is denied in `oxmoat` and `oxmoat-common`.
- A safe function must be sound for every input its signature allows. Bytes-to-struct helpers
  take `T: Plain`, never `T: Copy` (an enum or `bool` from arbitrary bytes is UB).
- Shared kernel/user structs have no implicit padding: add explicit `_pad` fields (mirrored in
  `oxmoat_abi.h`) so every byte sent to a map is initialised. `oxmoat-common/tests/padding.rs`
  fails otherwise. Enums never implement `Plain`/`aya::Pod`.
- `fork()` is only safe from a single-threaded process: never from inside the tokio
  runtime. The child calls `_exit`, never returns into Rust destructors.
- Inline asm: Rust defaults to Intel syntax. AT&T text needs `options(att_syntax)`.
  `cargo check` and clippy do not assemble it; only codegen does. Check x86_64 from macOS
  with `cargo build -p oxmoat --target x86_64-unknown-linux-gnu`; it should fail only at the
  final link.

## Logging (M-LOG-STRUCTURED)
`tracing` with fields, not formatted strings: `info!(watched, scan_ms, "watched inodes
updated")`. Events go only through `oxmoat-core::event::Event` as JSON Lines.

## Tests (M-TAUTOLOGICAL-TESTS)
- A bug fix comes with a test that fails before the fix. Prove it once: revert the fix,
  watch the test fail, restore it.
- Assert ground truth, not the implementation's own output. For performance bugs, assert
  the amount of work done (entries visited, calls made), not wall time.
- Tests must not read workspace files at runtime: use `include_str!` or `tempfile`.
- Golden files are updated deliberately, never to make a failing test pass.
- Prefer `proptest` for parsers and decoders, and keep a fuzz target for every wire format.

## Gates before reporting done
`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` on macOS; then the VM gates in CLAUDE.md. Use
`CARGO_TARGET_DIR=$HOME/target` in the VM. If you build a second tree (e.g. a clean
`git archive` copy), give it its own target dir: concurrent builds of different trees in one
target dir produce bogus errors.
