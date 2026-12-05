# Milestones

Tracker for M0–M15. Scope is defined in DESIGN.md §13; this file records status, the commit
that delivered each milestone, how it was verified and what is still open. Update it in the
same commit that lands a milestone or changes its status.

Verification gate for a milestone (DESIGN §19): `cargo fmt --check`, `cargo clippy -D warnings`
and `cargo test --workspace` on macOS; `testbed/verify.sh` (all steps) in the dev VM; full
vm-test suites on all seven test-bed kernels (`testbed/matrix/run-targets.sh`); x86_64 CI.

## Status

| # | Milestone | Status | Commit | Date |
|---|---|---|---|---|
| M0 | Skeleton: workspace, shared types, policy parse/validate/compile, CLI, `doctor` | Done | `3a8e07a` | 2026-11-30 |
| M1 | Exec & process tracking (G6, observe) | Done | `3a8e07a` | 2026-11-30 |
| M2 | Files: LSM file hooks, inode watch, fswatch rescans (G3, G5) | Done | `3a8e07a` | 2026-11-30 |
| M3 | Syscalls: `sys_enter` filters + rate limit (G1) | Done | `3a8e07a` | 2026-11-30 |
| M3.5 | Capability probing & attach fallback (§14) | Done | `3a8e07a` | 2026-11-30 |
| M4 | Enforcement: LSM verdicts, kprobe override, kill, break-glass | Done | `3a8e07a` | 2026-11-30 |
| M5 | Container path prefix rules (G4) | Done | `3a8e07a` | 2026-11-30 |
| M6 | SSH auth: libpam uprobes + correlation (G5) | Done | `3a8e07a` | 2026-11-30 |
| M7 | Packaging: static musl, systemd, container image, k8s, CI | Done | `75c8d33` | 2026-11-30 |
| M8 | Operability: test bed, SAFETY.md, health/metrics/logs, Helm, `doctor --load-all` | Done | `2c91723` | 2026-12-01 |
| M8.5 | Kernel portability + footprint: matrix green 5.15–7.0, verifier ≤ 50 %, memory budget | Done | `7354427` | 2026-12-01 |
| M9 | Tetragon `TracingPolicy` support, `AgentConfig`, `fmod_ret` enforcement ladder | Done | `22d4198` | 2026-12-01 |
| M10 | Test expansion L2–L11, attach-authoritative probing, CI x86_64 e2e | Done | `ec680a0` | 2026-12-01 |
| M11 | Detection: drift, container escape, ports, per-rule modes, Tetragon annotations, observability contract | Done | `67c63f1` | 2026-12-01 |
| M12 | Multi-arch hardening, 64-bit only (x86_64 + aarch64), 32-bit guard, CI deadlines | Done | `0ce86e1` | 2026-12-02 |
| M13 | Real CO-RE in C: exec, file, syscall programs; one merged BPF object, no pins | Done | `1e477d3` | 2026-12-02 |
| M14 | gVisor runtime monitoring source (seccheck remote sink, like Falco) | Done | `7df7bb7` | 2026-12-02 |
| M15 | Firecracker jailer escape detection | Done | `887763d` | 2026-12-02 |

M0–M6 and M3.5 landed together in the initial commit. M14 and M13 were swapped from the
original order at the user's request.

## Releases

| Version | Contents |
|---|---|
| 0.2.0 | M0–M15, plus a review of the whole codebase against the `oxmoat-rust` / `oxmoat-ebpf` skills (see below) |
| 0.1.0 | Initial workspace version (M0–M6) |

0.2.0 review fixes (beyond M15):
- SSH TCP-peer lookups are budgeted (burst 20, then 10/s): each SSH auth event re-parsed the whole
  `/proc/<pid>/net/tcp` table, so a brute force could make the agent burn CPU. Skips are counted
  in `oxmoat_ssh_peer_lookups_skipped_total`.
- `aya::Pod` removed from the four shared enums (`EventKind`, `Action`, `Mode`, `Scope`): an
  undefined discriminant read from a map would be undefined behaviour. The shared structs carry
  them as raw integers.
- `fmod_ret` loading reports extern/call relocation failures instead of ignoring them.
- Every `unsafe` block in user space states its invariant (`// SAFETY:`), and `fork_child`
  documents its single-thread requirement.
- Test bed: the `stress` load generator forks explicitly and the scenario asserts the work it
  did (on Python 3.14 the default `forkserver` start method crashed the generator and the
  scenario passed in 4 s with no load); the leak check ignores unnamed programs (Ubuntu 22.04's
  systemd attaches unnamed cgroup programs mid-suite; every agent program is named);
  `run-targets.sh` honours an explicit `OXMOAT_STRESS` and `run.sh` forwards
  `OXMOAT_VMTEST_ONLY`.

0.2.0 verification:

| Check | Result |
|---|---|
| macOS gates | fmt, clippy `-D warnings`, 383 tests |
| `testbed/verify.sh` (dev VM, 6.8) | all steps PASS after re-rendering the Helm goldens for the new version |
| Full suites, seven targets | 0 failures (same per-target counts as M15) |
| 5-minute enforce-mode stress, all seven targets | no blocks/kills/compat events, no ERROR logs, 0 kernel drops, RSS flat (~13 MB) |
| Fuzzing, 9 targets x 60 s | ~27.8 M executions, 0 crashes |
| 15-minute soak | RSS +170 KiB between halves (plateau), fds and map memory flat, 0 drops |
| Crash scan of every agent log | no panic, segfault or core dump |
| Coverage | oxmoat-core 89.87 %, oxmoat-common 64.00 %, oxmoat 18.35 % (unit tests) |

## Verification records

### Post-0.2.0 hardening (`6e62dff` and the leak-check fix after it)
rustix instead of libc FFI, `bpf_sys`, explicit struct padding, kernel-stability checks
(`churn`, kernel log + taint), capability-only container scenario, standard Helm chart.

| Check | Result |
|---|---|
| CI on `6e62dff` | all 8 jobs green (incl. new helm job, x86_64 e2e, container image) |
| `testbed/verify.sh` (dev VM, 6.8) | 17/17 PASS |
| Full suites + 5-minute stress, seven targets | all pass after the test-bed fix below; RSS flat 12.8–13.9 MB |
| `churn` (25 cycles, 5 by SIGKILL) | PASS on all seven kernels; no programs or maps left, log and taint clean |

The first seven-kernel run reported two false leaks; both were test-bed bugs, not agent leaks:
- ubuntu26 (systemd 258): systemd's `restrict_filesystems` LSM program and networkd's
  `sysctl_monitor` were loaded mid-suite. The leak checks now ignore objects held open by a
  process other than the agent (`bpftool -j ... show` holder pids).
- rocky10 / al2023: the `libbpf_global` / `libbpf_det_bind` maps were bpftool's own libbpf
  feature probes, created with fresh ids by every snapshot. Maps named `libbpf_*` / `pid_iter*`
  are ignored; failures now print the id and name of every surviving map.

Policy library: `policies/` is reorganised by area (`kubernetes/`, `container/`, `host/`,
`sandbox/`, `agent-config/`, `baseline/`) with a catalog (`policies/README.md`). Every file
has a header (detects / why / how to enforce), starts in audit, and is pinned by
`examples.rs` (21 files); `doc-check.sh` fails on an uncatalogued or unpinned sample. Test
fixtures and the unsafe-on-a-real-node part of the Tetragon corpus moved to
`testbed/policies/`. Native policy names follow the new file stems
(`k8s-control-plane` → `control-plane-node`).

License (2026-12-05, owner's decision; briefly PolyForm Noncommercial, then changed the same
day): the project is AGPL-3.0-only, with a commercial license available (`COMMERCIAL.md`). The
eBPF programs are GPL-2.0-only and declare `"GPL"` to the kernel (was `"Dual MIT/GPL"`);
`oxmoat-common` is AGPL-3.0-only OR GPL-2.0-only. Releases up to 0.2.0 stay MIT OR Apache-2.0.

History: the generated fuzz corpus (`fuzz/corpus/`, 3545 files, added in M10) was removed from
all of history and `main` force-pushed (pack 24 MB → 2 MB). A second rewrite removed the
AI co-author trailers from every commit message (owner's request). Every commit id changed;
the ids in this file are the rewritten ones.


### M12 (`0ce86e1`)
- Event mode follows the kernel verdict; obs-check on all targets; vm-test deadlines
  everywhere; supported targets are exactly x86_64 and aarch64, 64-bit little-endian.
- Known at push: the x86 compat detection read `thread_info.flags` bit 17, which is
  `TIF_NOTIFY_SIGNAL` since Linux 5.11 (fixed in M13).

### M13 (`1e477d3`)
- C hardening review found and fixed: the 32-bit kill was skipped once a task's event rate
  limit was spent; file/exec blocks depended on ring-buffer space; an optional BTF field was
  read unguarded; truncated paths silently matched nothing; agent self-events; a token
  bucket that never refilled under a steady flood; syscall arguments read before the
  ignore check on every syscall.
- `oxmoat selftest bpf` (BPF_PROG_TEST_RUN): 16 cases, 0 failures on all seven kernels.
- verify.sh 16/16 including the new `c-analyze` step. 5-minute enforce stress on
  ubuntu24-6.8 and al2023-6.18: nothing blocked or killed, RSS ~12 MB.

| Target | Kernel | Pass | Skip | Fail |
|---|---|---|---|---|
| ubuntu22-5.15 | 5.15.0-204 | 35 | 24 | 0 |
| debian12-6.1 | 6.1.0-54 | 35 | 24 | 0 |
| ubuntu24-6.8 | 6.8.0-151 | 59 | 0 | 0 |
| ubuntu24-6.8-nolsm | 6.8.0-151 | 45 | 14 | 0 |
| rocky10-6.12 | 6.12.0-264 | 54 | 5 | 0 |
| al2023-6.18 | 6.18.62 | 57 | 2 | 0 |
| ubuntu26-7.0 | 7.0.0-44 | 58 | 1 | 0 |

Post-push CI fixes: `c03e10c` (bpftool from linux-tools), `5204341` (x86 inline asm syntax),
`2065479` (sshd on runners), `f169f6b`/`5983c82` (readable CI failure annotations),
`325b141`/`d6730d7` (startup waits), `f52f81c` (32-bit enforce check), `0b94d46` (agent
drains the ring buffer before stopping: kill records were lost on SIGINT), `691a27a`
(`sys_enter` attached whenever the 32-bit guard can fire, so audit mode alerts).

x86_64 CI fully green at `691a27a`: the C programs load on the runner's kernel 7.0, the
`[kill]` scenario passes, and `testbed/x86_64-compat.sh` shows `int 0x80` SIGKILLed with an
`action: killed` event in enforce mode and the ptrace (nr 26) alert in audit mode.

### M14 (`7df7bb7`)
- Fuzzing of the wire decoder: 392,983 runs, 0 crashes. 20 concurrent fake sandboxes at
  ~185k msg/s: ~50 MiB total (RSS + BPF memlock).
- Real pinned `runsc` scenario PASS on all seven kernels; runsc archive digests pinned in
  `testbed/vm-test.sh`.
- verify.sh 16/16. Full suites: all targets 0 failures (al2023 re-run after the end-of-suite
  leak-check grace period).

| Target | Kernel | Pass | Skip | Fail |
|---|---|---|---|---|
| ubuntu22-5.15 | 5.15.0-204 | 36 | 24 | 0 |
| debian12-6.1 | 6.1.0-54 | 36 | 24 | 0 |
| ubuntu24-6.8 | 6.8.0-151 | 60 | 0 | 0 |
| ubuntu24-6.8-nolsm | 6.8.0-151 | 46 | 14 | 0 |
| rocky10-6.12 | 6.12.0-264 | 55 | 5 | 0 |
| al2023-6.18 | 6.18.62 | 58 | 2 | 0 |
| ubuntu26-7.0 | 7.0.0-44 | 59 | 1 | 0 |

Follow-up `42da60b`: the watched-inode scan walked far beyond its patterns (19 s of a 35 s
startup on the x86 CI runner); now bounded, and event-triggered rescans are rate-limited.

### M15 (`887763d`)

- Ten detector signals (`F1`…`F10`) plus a jailer-config finding; `firecracker_escape` in both
  event formats; `oxmoat firecracker list`; `/readyz` + four metrics.
- Kernel side: `JAILED` (tgid → root dev/ino, group-leader `start_boottime`, uid/gid). Every
  lookup (exec, file, syscall, SIGSYS) verifies the start time and deletes a pid-reuse entry.
  F1 denies in `bprm_check_security`; F3 walks `(mount, dentry)` like `d_path` against the
  task's `fs->root` and denies in `file_open`; F5 SIGKILLs namespace syscalls in `sys_enter`
  (including `fsconfig`/`fsmount`); the jail syscall set is force-observed; a
  `raw_tp/signal_generate` SIGSYS hook covers F7. The jailer-config fallback disables
  enforcement when `sched_process_exit` is missing, and F1/F3 deny only when the CO-RE LSM
  hooks attached.
- Review fixes: an unknown/over-deep F3 walk fails open and counts
  `firecracker_walk_unknown`; a bind-mounted drive resolves through `mnt_parent`/
  `mnt_mountpoint`; the blanket char-device exemption is replaced by an explicit rdev set;
  pre-existing VMMs are seeded into `JAILED` from the startup `/proc` scan (bounded, logged
  `scan_ms`); stale entries are dropped by the start-time check.
- Testbed scenario `firecracker` (real pinned jailer + static fake exec file; release and
  static binaries): F1–F10 fire once each, a benign jail produces zero findings,
  `list`/`/readyz`/metrics are checked, the `--no-seccomp` boot is F7, a 40-deep in-jail file
  produces nothing, an 80-deep file is allowed and counted, a bind-mounted drive is opened in
  audit and enforce, a leaked host `/dev/null` fd is a blocked F3 in enforce, and a jail that
  predates the agent still produces F5.
- Scenario `firecracker-real` on `oxmoat-fc` (nested KVM): proof-of-boot results are recorded
  below.
- `oxmoat selftest bpf`: 22 cases on aarch64 (24 on x86_64; the two compat cases report SKIP
  on aarch64), including jail class forcing, the two new F5 numbers, a namespace kill in a
  forked child, audit/break-glass non-kills, and a start-time mismatch that neither forces nor
  kills. `doctor --load-all`: 54 programs, 54 loaded, 0 failed, max 258,393 processed
  instructions, max stack 352 B.
- Gates: macOS `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings`
  and `cargo test --workspace` green; `testbed/verify.sh` full **16/16 PASS** in the dev VM
  (fmt, clippy, test, release, static, helm lint/golden, c-analyze, verifier, matrix,
  coverage, obs-check, vm-test release+static, benign, leak check). Blaze was unusable this
  round (wasm64 self-compilation failure inside `oxmoat-core`); cargo was used instead.
- x86_64: `cargo build -p oxmoat --target x86_64-unknown-linux-gnu` on macOS compiles the Rust
  and the x86 CO-RE C object and stops only at the expected final Linux link (`ld: unknown
  options: --as-needed ...`). x86 runtime (verifier, compat cases) still needs x86 CI.
- `firecracker-real` on `oxmoat-fc` (nested KVM): PASS. Real Firecracker v1.17.0 under the real
  jailer booted a busybox initramfs from the jail root and, in a third boot, from a directory
  bind-mounted into the jail: both produced **zero** findings; `firecracker list` reported
  seccomp 2 on every thread; `--no-seccomp` produced F7.
- Memory (6.8 aarch64 dev VM): 200 tracked jails add **2,724 KiB** VmRSS (≈13.6 KiB/jail, with
  4 seccomp threads each); the kernel `JAILED` map reports **116,192 B (113.5 KiB)** memlock at
  1024 × 40-byte values; an idle detecting agent has VmRSS ≈5.9 MiB and
  `oxmoat_bpf_map_memory_bytes` 3,359,480 B.

Per-target full suites. ubuntu22, ubuntu24-nolsm, rocky10 and al2023 are from the M15 run;
debian12, ubuntu24 and ubuntu26 were re-run after the `e53c235` fswatch fix, because the M15 run
stopped early on those two at `ssh-auth`:

| Target | Kernel | Pass | Skip | Fail |
|---|---|---|---|---|
| ubuntu22-5.15 | 5.15.0-204 | 36 | 26 | 0 |
| debian12-6.1 | 6.1.0-57 | 36 | 26 | 0 |
| ubuntu24-6.8 | 6.8.0-151 | 60 | 2 | 0 |
| ubuntu24-6.8-nolsm | 6.8.0-151 | 46 | 16 | 0 |
| rocky10-6.12 | 6.12.0-264 | 55 | 7 | 0 |
| al2023-6.18 | 6.18.62 | 58 | 4 | 0 |
| ubuntu26-7.0 | 7.0.0-44 | 59 | 3 | 0 |

The `ssh-auth` failure was a regression from `42da60b`, not M15: its 250 ms floor between
forced rescans refused the rescan that names an sshd drop-in written right after startup, so
the event carried an empty path. Fixed by `e53c235` (cost-relative limit only).
The `firecracker` scenario SKIPs on the matrix targets (their static images have no C
compiler for the fake VMM); it runs in the dev VM, in `verify.sh` and on x86_64 CI.
`firecracker-real` needs `/dev/kvm`: it runs on `oxmoat-fc` and on the x86_64 CI runner.
x86_64 CI at `3919d0e`: all jobs green, 61 vm-test scenarios PASS, only the opt-in `stress`
skipped, so both Firecracker scenarios and the gVisor scenario run on x86_64.

Incidents during M15 development, both fixed in the test bed: an ad-hoc `cgroup.procs`
write moved host PID 1 out of `init.scope` on the dev VM (repaired with
`systemctl daemon-reexec`; cgroup moves now validate the pid), and a recursive delete
without `--one-file-system` inside a jail directory (no damage).

## Open items

| Item | Milestone | Notes |
|---|---|---|
| gVisor socket parent directory permissions | M14 | A pre-existing socket directory's mode is not checked. Low risk: `bind` refuses existing paths. |
| No-LSM coverage on 7.0 | test bed | ubuntu26 auto-updated to 7.0.0-44 with BPF LSM active; no-LSM is now covered by ubuntu24-6.8-nolsm only. |
| Kernel warning on 5.15 | M8.5 | Tracing programs reference `BPF_F_NO_PREALLOC` hash maps, so 5.15 prints a one-time run-time-allocation WARNING at load. Harmless (lookups only) but alarming; preallocating those maps on kernels < 6.1 would remove it (SAFETY.md §4). |
| Firecracker fake-VMM scenario on the aarch64 matrix | M15 | The static target images have no C compiler, so `firecracker` SKIPs on the seven aarch64 targets; it runs in the dev VM, `verify.sh` and x86_64 CI. Shipping a prebuilt fake VMM would cover the matrix. |
| Unknown jail start time keeps an entry valid | M15 | `oxj_start_matches` treats a 0 start time as a match. Only reachable if the exit hook is missing, where enforcement is already off; `start_boottime` exists on every supported kernel. |
| Valgrind: three remaining error contexts | 0.2.x | The uninitialised padding bytes sent to BPF maps are fixed (explicit `_pad` fields; `oxmoat-common/tests/padding.rs`); a re-run shows 0 such reports and 0 bytes lost. Left: 2 "conditional jump on uninitialised value" contexts inside aya's `UProbe::attach` and 1 in `cli::dispatch` from a stack value, likely memory the kernel writes through `bpf()` commands Valgrind does not model (it logs `unhandled eBPF command 28`). To confirm with a debug-info build. |
