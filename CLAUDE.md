# CLAUDE.md — guidance for AI coding agents working on Oxmoat

Read `DESIGN.md` before changing code. It is the source of truth. If an implementation needs
to deviate from it, update DESIGN.md in the same change and explain why.

## Project
Rust + eBPF (Aya) runtime security agent. Workspace crates:
- `oxmoat-common`: `#![no_std]`, `#[repr(C)]`, `Copy` structs shared with the kernel. It has no
  allocation and no std. `aya::Pod` impls go behind the `user` feature.
- `oxmoat-ebpf`: kernel programs. Target `bpfel-unknown-none`, nightly, `#![no_std] #![no_main]`.
  It is **not** a default workspace member.
- `oxmoat-core`: all pure logic (policy, compile, decode, detectors, syscall tables, cgroup parsing).
  It must build and test on **macOS and Linux**. It has no `aya` and no `procfs`.
- `oxmoat`: agent and CLI. Linux-specific code goes behind `#[cfg(target_os = "linux")]`. On other
  OSes the binary still builds and supports `policy check`, `policy compile` and `version`.

## Commands
```bash
# Fast inner loop on macOS (blaze: incremental, caches unchanged tests). Not authoritative.
blaze check
blaze test                              # whole workspace; `-p <pkg>` for one crate
blaze build -p oxmoat -o target/blaze/oxmoat   # ALWAYS pass -o: the default output ./oxmoat
                                        # collides with the oxmoat/ crate dir and fails

# Authoritative gates (must be green before reporting anything as done):
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                 # core + common + agent unit tests (any OS)
cargo run -p oxmoat -- policy check policies/default.yaml
# x86_64 codegen (Rust + the x86 C object); must fail only at the final Linux link:
cargo build -p oxmoat --target x86_64-unknown-linux-gnu
```
blaze only targets the native host (and wasm64): it cannot build the `bpfel-unknown-none`
eBPF object, cross/musl binaries or release artifacts. Those, clippy and CI always use cargo.
Tests must not read workspace files at runtime (blaze runs them sandboxed): embed fixtures with
`include_str!`/`include_bytes!`, or create them in a `tempfile` dir.

Linux builds and runtime tests run in the Lima VM `oxmoat` (repo mounted at `/oxmoat`):
```bash
limactl shell oxmoat -- bash -lc 'source ~/.cargo/env; cd /oxmoat; export CARGO_TARGET_DIR=$HOME/target; cargo build --release'
sudo $HOME/target/release/oxmoat doctor     # inside the VM
sudo testbed/vm-test.sh                     # end-to-end scenarios (scripts/ forwards)
```
Keep code that only compiles on Linux small and `cfg`-gated; push the logic into `oxmoat-core`.

### Disk hygiene
`[profile.dev]` keeps line tables only for workspace crates and no debuginfo for deps (full
DWARF was ~80% of `target/`). cargo never prunes old `target/debug/incremental/*` sessions or
artifacts for flag combinations no longer used, so `target/` regrows over weeks: run
`cargo clean` when it passes ~2 GB. Blaze's store is `~/.blaze` (`blaze gc --max-gb 2`).

## Rules
- Kernel/user shared structs are defined **only** in `oxmoat-common`. Never redefine them.
  Add `const _: () = assert!(size_of::<T>() == N);` for every shared struct.
- Kernel code: no unbounded loops, fixed-size buffers, check every `bpf_probe_read*` result,
  and return early on the hot path (`sys_enter`). Every LSM program must return 0 (allow) on any
  internal error. Fail open, never block by accident.
- Enforcement safety rails from DESIGN.md §5.3 are mandatory: never block the host pid 1, the
  agent's tgid or kernel threads, and always honor `break_glass` and audit mode.
- Never assume a kernel feature exists. Every program attach goes through
  `oxmoat_core::caps::plan()` (DESIGN.md §14). Each attach method (LSM / fentry / kprobe /
  tracepoint) is a separate eBPF program, and only programs in the plan are loaded. A missing
  feature degrades with a `warn` and must never crash the agent.
- Default mode is `audit`. No code path may enable enforcement unless the policy or CLI asks for it.
- Errors: `thiserror` in libraries, `anyhow` in the binary. No `unwrap()`/`expect()` outside tests,
  except for invariants that are documented.
- Logging uses `tracing`. Events are JSON Lines from `oxmoat-core::event::Event`. Don't print events
  any other way.
- Every new policy field needs parse, validation, compile and test coverage in `oxmoat-core`.
- Add sample policies under `policies/<category>/` with a header comment, list them in
  `policies/README.md` and `docs/POLICY.md`, and pin them in `oxmoat-core/tests/examples.rs`
  (`testbed/doc-check.sh` enforces all four). Test fixtures go in `testbed/policies/`.
- Keep dependencies to those listed in DESIGN.md §2 unless there is a strong reason; note it in
  DESIGN.md.

## Milestones
Work through DESIGN.md §13 in order, one milestone per commit. Each milestone must leave
`cargo fmt --check`, `cargo clippy` and `cargo test --workspace` green on macOS.
`MILESTONES.md` tracks status, commit, verification results and open items for every
milestone: update it in the same commit that lands a milestone or changes its status.

## Skills
Project skills live in `.claude/skills/` (Claude Code and omp both load them):
`oxmoat-rust` for user-space Rust, `oxmoat-ebpf` for the kernel programs (Rust and C).
They hold the coding rules and the regressions behind them; read the matching one before
changing that kind of code.

## Coverage
`testbed/verify.sh` gates `oxmoat-core` at ≥ 85 % lines and reports `oxmoat-common` and
`oxmoat` (unit tests only; the agent's kernel-facing code is covered by vm-test scenarios,
which cargo coverage does not count).
