# Oxmoat safety argument

Oxmoat runs eBPF programs inside the kernel and, in `enforce` mode, can deny operations or kill
processes. This document explains **why it cannot crash the kernel**, what *can* still go wrong
on a production node, how each risk is contained, and how the claims are checked. Statements
marked **(evidence)** are backed by a test or command you can run; see `testbed/README.md`.

> **Scope of the guarantee.** The verifier guarantees that *Oxmoat's programs* are memory-safe and
> terminate. It does not protect against bugs in the kernel's own BPF/kprobe machinery. One such
> bug is known and gated: `bpf_override_return` firing on arm64 5.15 livelocks the kernel (§4).
> This is why every attach method is matrix-tested per kernel before it is enabled there.

## 1. Why an eBPF agent cannot crash the kernel

Oxmoat ships **no kernel module**. Everything that runs in kernel context is eBPF bytecode, and
the kernel refuses to load a program unless its **verifier** proves, before the first instruction
runs, that the program:

| Property | How the verifier enforces it |
|---|---|
| terminates | every loop has a provable bound; the total explored path budget is 1M instructions; programs with unbounded loops are rejected |
| never touches invalid memory | every pointer is typed and range-tracked; map values, the stack (512 B max) and the context are bounds-checked; kernel memory is only read via `bpf_probe_read_kernel*`, which handles faults and returns an error instead of oopsing |
| never writes kernel memory | programs can only write their own stack, map values and ring-buffer records; there is no arbitrary-write helper |
| calls only allowed helpers | each program type has a fixed helper allow-list (e.g. `bpf_d_path` only in specific LSM/fentry hooks, `bpf_override_return` only on error-injectable functions) |
| returns legal values | LSM / fmod_ret programs must provably return `0` or a negative errno in `[-4095, 0]` |
| holds no leaked references | ring-buffer reservations must be submitted or discarded on every path |

If any check fails the program **does not load**; it cannot "partially" run. A verifier rejection
surfaces as an agent startup error or a downgraded feature, never as kernel instability.
**(evidence)** `oxmoat doctor --load-all` loads every program variant without attaching and
prints the verifier's instruction count and stack depth per program; the testbed runs it on every
kernel in the matrix.

Further structural guarantees of how Oxmoat uses eBPF:
- **No pinning by default.** Programs and maps are owned by the agent's file descriptors. When the
  agent exits for any reason — including `SIGKILL`, OOM kill or a panic — the kernel detaches and
  frees them. Enforcement cannot outlive the agent. **(evidence)** vm-test `kill`, `systemd` and
  `container-image` scenarios assert that no agent program remains after stop.
- **Bounded work per event.** No program loops over unbounded data: path walks are capped
  (8 components in-container, fixed buffers), prefix matching uses fixed-size FNV hashes, and the
  `sys_enter` hot path is an O(1) array lookup with an early return for ignored syscalls.
- **Bounded memory.** All maps have fixed `max_entries`; the ring buffer has a fixed size and
  drops (counted) instead of blocking when full.
- **CO-RE substitute without guessing.** Kernel struct offsets come from the running kernel's BTF
  (`/sys/kernel/btf/vmlinux`); if an offset cannot be resolved the dependent feature is disabled
  with a WARN rather than reading at a guessed offset. Reads are `bpf_probe_read_kernel`, so even a
  wrong offset yields wrong *data*, not a crash.

## 2. What can still go wrong, and the containment for each

eBPF safety is about kernel *integrity*. Operational risk remains, mostly from enforcement:

| Risk | Containment |
|---|---|
| A block rule denies something critical (lock-out, broken node) | **`mode: audit` is the default**: no code path enforces unless the operator asks for it. In audit, events say `would_block: true` so a policy can be proven harmless before enforcing. |
| Blocking pid 1, the agent itself, or kernel threads | Hard-coded rails in every verdict path: never deny host pid 1, the agent's tgid, or tasks with `PF_KTHREAD`. **(evidence)** unit + VM tests. |
| Need to stop enforcement *now* | **Break-glass**: `SIGUSR1` sets a flag the kernel checks on every verdict → everything becomes observe immediately, with a WARN and an `agent` event. Stopping or killing the agent also ends enforcement (no pinning). |
| Internal error inside a verdict program (failed read, missing map entry) | **Fail open**: every LSM / fmod_ret / override program returns `0` (allow) on any internal error. |
| Weaker mechanisms have weaker semantics | Each rule records its enforcement rung (LSM → fmod_ret → kprobe override → kill-only); `doctor`, the attach plan, metrics and events show it. `requireEnforcement` refuses to start rather than silently enforcing less. |
| `Sigkill` kills after the fact | Documented: kill-only rungs terminate the task but the current operation may complete; use `Override` for prevention. |
| Kernel feature missing / different kernel | Every attach goes through the probe + plan (DESIGN §14/§16). Missing features degrade with a WARN; they never crash the agent, and never cause a program to load that the kernel does not support. |
| Performance impact on hot paths | O(1) early return on `sys_enter`; per-syscall rate limiting; file matching keyed by inode, not string compare; drops are counted (`oxmoat_events_dropped_total`). |
| kprobes on internal functions change between kernels | kprobes are a fallback rung only, and only on symbols verified present in `kallsyms`; overrides only on functions the kernel lists in `error_injection/list`, and only on kernels where the override rung passed the matrix (it livelocks arm64 5.15 — §4). |
| Agent compromise (it runs privileged) | Static `scratch` image with no shell; systemd unit with `ProtectSystem=strict`, `NoNewPrivileges`, minimal capability set; K8s mounts host paths read-only except `/sys/fs/bpf`; no network listener except the local health/metrics endpoint (GET-only, size- and time-limited). |

## 3. How the claims are verified

| Claim | Check |
|---|---|
| file blocking works without `lsm=bpf` | vm-test `enforce-fmod-ret`: a `fmod_ret/security_file_open` shell returns EPERM with BPF LSM inactive; `doctor --load-all` verifies the 11 fmod_ret programs |
| every program passes the verifier on supported kernels | `oxmoat doctor --load-all` on each kernel via `testbed/matrix/run.sh` (5.15, 6.3, 6.5, 6.7, 7.0) and on the 6.8 dev VM: 0 failed everywhere; only probe-predicted skips on 5.15 (no arm64 trampolines) |
| programs vanish when the agent stops or is killed | vm-test leak checks after every scenario (`kill`, `systemd`, `container-image`) |
| audit mode never blocks | vm-test `enforce-audit` (same rules, operations succeed, `would_block: true`) |
| enforcement is precise (no collateral blocks) | vm-test `enforce*`: normal file I/O, ssh login and package tools keep working while enforcing |
| break-glass disables enforcement immediately | vm-test `enforce` break-glass step + unit tests |
| fallback works when LSM is off | vm-test `kprobe`/`fentry`/`enforce-kprobe-*` scenarios force lower rungs; real-reboot test with `lsm=` without `bpf` |
| the test suite itself cannot damage the host | `testbed/vm-test.sh` refuses to run if real `/etc/kubernetes/pki` exists, deletes only `mktemp` dirs under `/tmp/oxmoat-*` via `safe_rm_rf` (no mounts below, `--one-file-system`), never bind-mounts host system directories |

Verifier report on the 6.8 baseline (`sudo oxmoat doctor --load-all --json`,
47 program variants — 36 in the main object plus 11 `fmod_ret` shells — all loaded and
unloaded without attaching):

| Metric | Value | Limit |
|---|---|---|
| program variants loaded | 47 (0 skipped, 0 failed) | — |
| max verifier-processed instructions | 260,446 (`inode_setattr_lsm_idmap`, 26 %) | 1,000,000 (target ≤ 500,000) |
| max stack use (object instruction scan) | 200 B | 512 B |
| max jited size | 15,480 B | — |
| max translated (xlated) size | 20,152 B | — |

Matrix (`testbed/matrix/run.sh`, static binary): 5.15 17 loaded / 20 skipped / 0 failed (9 PASS,
12 SKIP, 0 FAIL); 6.3 17/20/0 with max 150,934 (9/12/0); 6.5 and 6.7 47/0/0 with max 263,845
(21/0/0); 7.0 47/0/0 with max 386,790 (21/0/0); 6.8 47/0/0 with max 260,446 (21/0/0 with both
binaries). Kernels before 5.16 do not expose `verified_insns`, so 5.15 reports no count. The
extra skip on 5.15/6.3 is the fmod_ret object, predicted unavailable without BPF trampolines.
The `stock` row (Ubuntu 6.8 with `bpf` in `lsm=`) is 47/0/0 with max 260,446 and 21/0/0;
`stock-nolsm` (same kernel, `bpf` removed from `lsm=`) is 36 loaded / 11 skipped / 0 failed (the
11 are the LSM variants) with max 260,444 and 14 PASS / 7 SKIP / 0 FAIL. Its `enforce-fmod-ret`
scenario PASSes: a `fmod_ret/security_file_open` shell denies the read with EPERM with BPF LSM
inactive.

The instruction count comes from `bpf_prog_info.verified_insns` (kernel ≥5.16);
`oxmoat-core::verifier` also parses the verifier log's `processed N insns
(limit M)` stats line for older kernels and failed loads. Stack use is scanned
from each program's frame-pointer offsets because `bpf_prog_info` does not
expose it; the kernel's 512 B limit remains the hard bound.

## 4. Known limits (honest list)

- **Kernel matrix (M8.5):** every program loads on 5.15, 6.3, 6.5, 6.7, 7.0 and 6.8. On 5.15 the
  probe predicts 19 skips (all LSM and fentry variants) because arm64 kernels before 6.0 have no BPF
  trampolines; there is no file blocking on that kernel, as documented in DESIGN §23. Kernels before
  5.16 do not expose `verified_insns`, so the processed count is unavailable (the loads still
  succeed). The previous failures were all *refusals to load*, never runtime instability.
- Container path rules are capped at **12 prefixes** (DESIGN §19.1) to stay inside the verifier
  budget on 6.3; policies with more are rejected at validation time.
- **`fmod_ret` needs BPF trampolines.** The `BPF_MODIFY_RETURN` shells are loaded only when
  the probe predicts BTF + trampolines (arm64 ≥ 6.0, not the 6.3 `CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS`
  build); the loader then proves it with a real load+attach. Without them the file/exec rule
  degrades to observe/kill and the syscall rung falls back to the kprobe override. The fmod
  object is loaded through raw `bpf(2)` because aya 0.16 has no fmod_ret type; it reuses the main
  object's maps and is subject to the same verifier and fail-open rules.
- **Known kernel hazard: `bpf_override_return` on arm64 5.15.** On the 5.15.0 arm64 mainline kernel,
  the kprobe + `bpf_override_return` syscall rung **livelocks the guest** (all vCPUs at 100 %, SSH
  dead, no lockup report) the first time the override fires (a denied `ptrace`). Bisected by the
  coordinator: attaching the program is harmless (20 s idle with it attached, no effect); the hang
  needs the override to fire; it reproduces with preallocated maps too, so it is not caused by
  `BPF_F_NO_PREALLOC`. The programs passed the verifier, so this is a kernel bug in that
  arm64 error-injection path, but **Oxmoat is what triggers it**, which is why the rung is gated
  rather than tried: the probe reports `override_return` unavailable on arm64 kernels without BPF
  trampolines (< 6.0, and Ubuntu mainline 6.3), the plan degrades with a WARN, and the scenario
  SKIPs. Verified working: arm64 6.5, 6.7, 6.8, 7.0. **Not yet tested: arm64 6.0–6.2/6.4 and x86_64
  5.15** — the gate allows the rung there, so those kernels must pass the override scenario in the
  matrix before `enforce` with kprobe override is used on them. This rung is only reached in
  `enforce` mode when BPF LSM is unavailable; the default `audit` mode never calls
  `bpf_override_return`.
- Ubuntu mainline 6.3 cannot attach LSM/fentry programs: `CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS`
  returns ENOTSUPP from `bpf_tracing_prog_attach`, so the probe treats its trampolines as
  unavailable and those scenarios SKIP with that reason.
- On 5.15 the kernel prints a one-time `WARNING: ... trace type BPF program uses run-time
  allocation` stack trace at load, because tracing programs reference `BPF_F_NO_PREALLOC` hash maps.
  Oxmoat's programs only *look up* those maps (no in-kernel allocation), so this is noise, not a
  hazard — but it alarms operators; TODO: preallocate those maps on kernels < 6.1.
- `path_chmod` events carry `(dev, ino)`; user space resolves the path from the watched-inode map
  instead of the kernel calling `bpf_d_path` (not legal outside sleepable hooks on 6.3–6.7).
- Verified end-to-end (full vm-test suite): 6.8 aarch64 (Ubuntu 24.04), with and without BPF LSM.
  x86_64 has not run yet (DESIGN §23).
- Kernels older than 5.8 (no ring buffer) cannot load the object yet (DESIGN §14.3).
- eBPF guarantees kernel memory safety, not policy correctness: a policy that blocks a critical
  path in `enforce` mode will do exactly that. Always roll out in `audit` first.
