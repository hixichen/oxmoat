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
| M0 | Skeleton: workspace, shared types, policy parse/validate/compile, CLI, `doctor` | Done | `0494019` | 2026-11-30 |
| M1 | Exec & process tracking (G6, observe) | Done | `0494019` | 2026-11-30 |
| M2 | Files: LSM file hooks, inode watch, fswatch rescans (G3, G5) | Done | `0494019` | 2026-11-30 |
| M3 | Syscalls: `sys_enter` filters + rate limit (G1) | Done | `0494019` | 2026-11-30 |
| M3.5 | Capability probing & attach fallback (§14) | Done | `0494019` | 2026-11-30 |
| M4 | Enforcement: LSM verdicts, kprobe override, kill, break-glass | Done | `0494019` | 2026-11-30 |
| M5 | Container path prefix rules (G4) | Done | `0494019` | 2026-11-30 |
| M6 | SSH auth: libpam uprobes + correlation (G5) | Done | `0494019` | 2026-11-30 |
| M7 | Packaging: static musl, systemd, container image, k8s, CI | Done | `ff9774c` | 2026-11-30 |
| M8 | Operability: test bed, SAFETY.md, health/metrics/logs, Helm, `doctor --load-all` | Done | `1d81e80` | 2026-12-01 |
| M8.5 | Kernel portability + footprint: matrix green 5.15–7.0, verifier ≤ 50 %, memory budget | Done | `7046045` | 2026-12-01 |
| M9 | Tetragon `TracingPolicy` support, `AgentConfig`, `fmod_ret` enforcement ladder | Done | `256ba88` | 2026-12-01 |
| M10 | Test expansion L2–L11, attach-authoritative probing, CI x86_64 e2e | Done | `0fa3df4` | 2026-12-01 |
| M11 | Detection: drift, container escape, ports, per-rule modes, Tetragon annotations, observability contract | Done | `af76e0d` | 2026-12-01 |
| M12 | Multi-arch hardening, 64-bit only (x86_64 + aarch64), 32-bit guard, CI deadlines | Done | `e8a00c7` | 2026-12-02 |
| M13 | Real CO-RE in C: exec, file, syscall programs; one merged BPF object, no pins | Done | `66624c1` | 2026-12-02 |
| M14 | gVisor runtime monitoring source (seccheck remote sink, like Falco) | Done | `58d53ea` | 2026-12-02 |
| M15 | Firecracker jailer escape detection | In progress | — | — |

M0–M6 and M3.5 landed together in the initial commit. M14 and M13 were swapped from the
original order at the user's request.

## Verification records

### M12 (`e8a00c7`)
- Event mode follows the kernel verdict; obs-check on all targets; vm-test deadlines
  everywhere; supported targets are exactly x86_64 and aarch64, 64-bit little-endian.
- Known at push: the x86 compat detection read `thread_info.flags` bit 17, which is
  `TIF_NOTIFY_SIGNAL` since Linux 5.11 (fixed in M13).

### M13 (`66624c1`)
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

Post-push CI fixes: `e70c92f` (bpftool from linux-tools), `1481deb` (x86 inline asm syntax),
`fbf7d57` (sshd on runners), `3cf9be0`/`db69a05` (readable CI failure annotations),
`91dddd6`/`891b3cd` (startup waits), `5a0aa32` (32-bit enforce check), `79263c4` (agent
drains the ring buffer before stopping: kill records were lost on SIGINT), `96c78c9`
(`sys_enter` attached whenever the 32-bit guard can fire, so audit mode alerts).

x86_64 CI fully green at `96c78c9`: the C programs load on the runner's kernel 7.0, the
`[kill]` scenario passes, and `testbed/x86_64-compat.sh` shows `int 0x80` SIGKILLed with an
`action: killed` event in enforce mode and the ptrace (nr 26) alert in audit mode.

### M14 (`58d53ea`)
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

Follow-up `e0fac84`: the watched-inode scan walked far beyond its patterns (19 s of a 35 s
startup on the x86 CI runner); now bounded, and event-triggered rescans are rate-limited.

## Open items

| Item | Milestone | Notes |
|---|---|---|
| gVisor socket parent directory permissions | M14 | A pre-existing socket directory's mode is not checked. Low risk: `bind` refuses existing paths. |
| No-LSM coverage on 7.0 | test bed | ubuntu26 auto-updated to 7.0.0-44 with BPF LSM active; no-LSM is now covered by ubuntu24-6.8-nolsm only. |
| Fuzz corpus in git history | M10 | Rewriting history needs a force push and the owner's consent. |
