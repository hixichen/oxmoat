---
name: oxmoat-ebpf
description: Rules for Oxmoat's kernel programs, both the Aya Rust ones (oxmoat-ebpf, oxmoat-ebpf-fmod) and the CO-RE C ones (oxmoat-ebpf-c/*.bpf.c). Use when writing, reviewing or testing any eBPF code, a verdict (block/kill), a map shared with user space, or a test that loads BPF.
---

# Oxmoat eBPF (kernel side)

eBPF cannot panic the kernel: the verifier rejects unsafe code, and `BPF_CORE_READ` /
`bpf_probe_read_kernel` are fault-safe. The real failure modes, each release-blocking:
1. A **false block or kill** of a legitimate process.
2. A **bypass**: a verdict that can be skipped.
3. A **verifier rejection** on one of the seven test-bed kernels (5.15 to 7.0) or x86_64 CI.

## Verdict rules
- **Fail open on unknown.** A bounded walk that runs out of depth, a failed read or a missing
  map entry means *allow*, plus a counter. Only proven facts block. (Regression: a jail path
  walk that hit its 32-level bound reported an escape and blocked.)
- **Verdict before everything else.** Decide and execute block/kill before rate limiting,
  scope-for-events lookups and `bpf_ringbuf_reserve`. The rate limiter and a full ring only
  drop the event record, never the verdict. (Regression: draining the per-tgid bucket with
  native syscalls made `int 0x80` invisible.)
- **Mandatory rails** on every verdict: never host pid 1, the agent's tgid or kernel
  threads; honor break-glass and audit mode; policy mask and selector apply.
- **Identity is not a pid.** A tgid can be reused. State keyed by pid that can cause a kill
  must also store and check the task's start time, or be removed on exit by a program that
  is guaranteed to be attached. If removal can fail, enforcement must be off.
- **Paths are mount-aware or not trusted.** A `d_parent` walk stops at the filesystem root,
  not the mount. A bind-mounted file never reaches the expected root inode. Compare against
  `{vfsmount, dentry}` (follow `mnt_parent`/`mnt_mountpoint`) or fail open.
- **Exemptions are narrow.** Allow by exact identity (device number, inode), not by class
  ("any char device" let host `/dev/mem` through).

## CO-RE C (`oxmoat-ebpf-c/`)
- Every read of a field that may be absent on a supported kernel is guarded by
  `bpf_core_field_exists`. Missing field: feature off + doctor WARN, never a load failure.
- No unbounded loops. `#pragma unroll` with a small constant bound, or a bounded `for`.
- Check every helper return. Every `bpf_ringbuf_reserve` is submitted or discarded on
  every path.
- Hard-coded syscall numbers come in pairs (x86_64 and aarch64, generic table). Verify each
  against the kernel tables and name it in a comment.
- Hot paths (`sys_enter`, `file_open`) classify first and return early. Read syscall
  arguments only for syscalls that survived classification.
- Token buckets advance their clock by whole tokens. Resetting `last = now` on every call
  starves a steady caller forever.
- Build flags are `-Wall -Wextra -Wshadow -Wpointer-arith -Wundef -Werror`, and
  `clang --analyze` must be clean (verify.sh `c-analyze`, both arches).
- Struct layout shared with Rust: update `include/oxmoat_abi.h`, `oxmoat-common`, and
  `oxmoat-common/tests/abi.rs` together.

## Aya Rust
- `#![no_std]`, fixed-size buffers, every `bpf_probe_read*` result checked.
- One attach method per program (LSM / fentry / kprobe / tracepoint). Load only what
  `caps::plan()` selects. A missing feature degrades with a warning.
- Never instrument the kernel object: build scripts strip `RUSTC_WRAPPER` and the
  cargo-llvm-cov variables before the nested eBPF build.

## Tests required for any kernel change
1. A `BPF_PROG_TEST_RUN` case in `oxmoat selftest bpf` for every decision that can be driven
   from a crafted context. Kill cases run in a **forked child** and assert SIGKILL, never in
   the test process.
2. A source guard in `oxmoat/tests/c_guards.rs` for properties the test bed cannot isolate
   (field-exists guards, verdict-before-rate-limit ordering, fail-open on exhaustion).
3. A vm-test scenario in audit **and** enforce mode that asserts no false block.
4. `doctor --load-all` on all seven targets, and x86_64 codegen from macOS.
5. A regression test that fails before the fix (revert, watch it fail, restore).

## Test-bed safety (these have happened)
- Never write to `cgroup.procs` except through a helper that validates the pid (numeric,
  > 1, expected comm and uid). Writing pid 1 moved systemd out of `init.scope` and wedged
  the VM's job queue.
- Recursive deletes only on mktemp `/tmp/oxmoat-*` paths, with `--one-file-system`, after
  `findmnt -R` shows nothing mounted below. Unmount jail/bind mounts first.
- Stop agents only with `pgrep -x oxmoat` + `sudo kill -INT`; wait for exit before starting
  another (one agent per host: the mode socket refuses a second).
- Pin the checksum of every downloaded test binary in the script itself, not a checksum
  fetched from the same server.
