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
- **Nothing is ever pinned.** Programs and maps are owned by the agent's file descriptors. When the
  agent exits for any reason — including `SIGKILL`, OOM kill or a panic — the kernel detaches and
  frees them. Enforcement cannot outlive the agent. The Rust and CO-RE C programs are one
  statically linked ELF (`bpftool gen object`, DESIGN §25.3), so maps are shared natively and the
  agent never writes bpffs. **(evidence)** vm-test `kill`, `no-pin`, `systemd` and
  `container-image` scenarios assert that no agent program remains and no `/sys/fs/bpf/oxmoat*`
  path exists while running or after `SIGKILL`.
- **Bounded work per event.** No program loops over unbounded data: path walks are capped
  (8 components in-container, fixed buffers), prefix matching uses fixed-size FNV hashes, and the
  `sys_enter` hot path is an O(1) array lookup with an early return for ignored syscalls.
- **Bounded memory.** All maps have fixed `max_entries`; the ring buffer has a fixed size and
  drops (counted) instead of blocking when full.
- **CO-RE substitute without guessing.** The exec, file and syscall struct walkers are compiled in
  C with real CO-RE relocations (`oxmoat-ebpf-c`, DESIGN §25): the loader rewrites every field
  access against the running kernel's BTF, and a missing field or type fails the load instead of
  producing a guessed offset. The remaining fmod_ret shells and the kprobe override use offsets
  resolved from the same BTF (`/sys/kernel/btf/vmlinux` or `--btf`); if an offset cannot be
  resolved the dependent feature is disabled with a WARN rather than reading at a guessed offset.
  The 32-bit compat marker is `thread_info.status & TS_COMPAT` on x86_64 (never the unrelated
  `flags` bit 17, which is `TIF_NOTIFY_SIGNAL`) and `thread_info.flags & TIF_32BIT` on aarch64;
  a missing field disables the guard with a doctor WARN. Reads are
  `bpf_probe_read_kernel`, so even a wrong offset yields wrong *data*, not a crash.

### 1.1 Kernel stability: how we test that Oxmoat does not crash or destabilise the kernel

The verifier rules out the classic crash: an eBPF program cannot dereference a bad pointer,
loop forever or write kernel memory. What it cannot rule out is a **bug in the kernel itself**:
in the verifier, a helper, a BPF link or trampoline, or the teardown of programs and maps. Those
bugs exist (they are fixed in stable kernels every year) and they surface as an oops, a
`WARNING:`, a lockup, an RCU stall or a tainted kernel. Oxmoat is therefore tested for kernel
side effects, not only for its own behaviour:

| Residual risk | Test | Runs on | Pass criterion |
|---|---|---|---|
| A program the kernel rejects or mis-verifies | `oxmoat doctor --load-all` loads every program variant | all 7 kernels (5.15–7.0) and x86_64 CI | every planned program loads; verifier instruction count and stack depth recorded per program |
| Any oops, `BUG:`, `WARNING:`, soft/hard lockup, RCU stall, hung task, GPF, list/refcount corruption, KASAN/UBSAN report or panic message | kernel-health check: kernel log position and `/proc/sys/kernel/tainted` recorded at the start of every vm-test suite and compared at the end | every vm-test run (7 kernels, dev VM, `verify.sh`, x86_64 CI) | no new matching kernel line and no new taint bit; the one documented 5.15 warning is allowlisted |
| Attach/detach and teardown bugs (links, trampolines, map and program freeing) | `churn`: 25 start/stop cycles in enforce mode, every fifth by `SIGKILL`, then the kernel-health check | every vm-test run | no leaked program or map, clean kernel log and taint mask |
| Problems that only appear under sustained load | `stress`: 5 minutes of file, exec and ioctl load in enforce mode with a policy that matches nothing | all 7 kernels (`OXMOAT_STRESS=1`) | no block, kill or compat event; 0 kernel drops; RSS flat; clean kernel log |
| Slow leaks and drift | `soak`: 15 minutes at a nominal event rate | dev VM | memory, file descriptors and map memory plateau; 0 drops |
| A wrong decision in kernel code (a false kill or block) | `oxmoat selftest bpf`: `BPF_PROG_TEST_RUN` of the syscall program with crafted contexts; kill cases run in a forked child | all 7 kernels and x86_64 CI | 22 (aarch64) / 24 (x86_64) cases pass; only the child is killed |
| Garbage reaching the kernel through maps | fuzzing of every user-space parser (9 targets); every shared struct proven padding-free (`oxmoat-common/tests/padding.rs`); Valgrind memcheck of the live agent | dev VM, test VM | 0 crashes; no implicit padding; no uninitialised bytes passed to `bpf(2)` |

The checks have positive controls: a synthetic `WARNING:` written to the kernel log makes the
kernel-health check fail, and a deliberate leak makes LeakSanitizer report it.

**Not covered yet (honest gaps):** a run on a debug kernel with KASAN, KCSAN and lockdep (the
strongest detector of kernel memory and locking bugs triggered by our programs; planned as an
extra matrix target booted with `testbed/matrix/boot-kernel.sh`), kernels older than 5.15, and
x86_64 kernels other than the CI runner's.

Run it yourself:

```bash
sudo testbed/vm-test.sh                                    # includes churn and the kernel-health check
sudo OXMOAT_VMTEST_ONLY="churn" testbed/vm-test.sh         # just the churn scenario
OXMOAT_STRESS=1 testbed/matrix/run-targets.sh              # all seven kernels, with stress
sudo testbed/soak.sh 15
```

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
| Agent compromise (it runs privileged) | Static `scratch` image with no shell; systemd unit with `ProtectSystem=strict`, `ProtectKernelTunables=yes`, `NoNewPrivileges`, minimal capability set; every K8s host path (including `/sys/fs/bpf`) is mounted read-only; no network listener except the local health/metrics endpoint (GET-only, size- and time-limited). The agent never writes bpffs: the Rust and CO-RE C programs are one statically linked object (DESIGN §25.3). |
| The gVisor socket is a new local attack surface (a sandbox is untrusted) | The listener is an `AF_UNIX` `SOCK_SEQPACKET` socket `0660 root:<gid>` in a `0750` directory; `SO_PEERCRED` must match the configured uid (default root) **before** the handshake; connections are capped (default 256) and each has a 16 KiB reusable buffer plus an exact-size allocation only up to the 1 MiB protocol ceiling; header size, protobuf and message type are validated, unknown/oversize/malformed datagrams are counted and skipped, and a handshake timeout frees the slot. The socket never feeds the kernel verdict path: gVisor events are always audit (DESIGN §26), so a malicious sandbox can only make its own events noisy. A regular file or symlink at the socket path is refused rather than replaced. |
| A runtime mode switch is abused | The control socket is a Unix socket at `/run/oxmoat.sock`, mode 0600, and every request is checked with `SO_PEERCRED` for uid 0. It never listens on the network, never reads a body, accepts one bounded line, and writes one JSON line back. Every successful switch is an `agent` `mode_switch` event and an INFO log with peer pid/uid and old → new mode. The HTTP endpoint stays read-only. |
| A per-rule mode bug silently enforces an audit rule | The kernel stores one policy bitmask (`POLICY_MASK`); a verdict requires `CONFIG.mode == enforce` **and** `rule.policy_bits & POLICY_MASK != 0` **and** the safety rails. Selector-audit rules carry no bits, so they cannot be promoted by a later policy switch. A missing/zero mask fails open (audit), never closed. vm-test `modes` proves one audit and one enforce policy in the same run: the enforce rule returns EPERM, the audit rule only reports `would_block`. |
| Cgroup egress/device enforcement (no BPF LSM) | `cgroup/connect4/6`, `sendmsg4/6` and `cgroup/dev` attach only to an **explicit absolute cgroup path**; there is no whole-host default. Every program fails open (missing rule match, failed read, audit mode or break-glass allows). Attached as `bpf_link` (kernel ≥ 5.7), so the kernel detaches them when the agent dies; nothing is pinned. Device programs coexist with the runtime's own program (link multi semantics); a deny from any program wins. On 5.15 the `cgroup/dev` verifier rejects task helpers, so the device program gates on global mode + break-glass only and emits a minimal event header; its explicit cgroup scope is the containment. Kernel 6.18 accepts the device link but does not invoke it (counter stays 0); vm-test SKIPs the device half with that reason and the operator sees `oxmoat_cgroup_device_total 0`. vm-test `cgroup-enforcement` proves deny + detach-without-LSM on the `-nolsm` kernels. |
| Compat (32-bit) syscalls bypass number-based rules | Oxmoat supports 64-bit workloads only, so any compat syscall is anomalous by definition. The kernel detects `thread_info.status & TS_COMPAT` (x86_64) or `thread_info.flags & TIF_32BIT` (aarch64) with CO-RE and emits one rate-limited `compat_syscall` event (raw number, no table). The built-in `builtin-no-32bit` rule resolves like every other rule (agent ∧ policy masks); in enforce mode `sys_enter` sends `SIGKILL` on the first compat syscall with the same rails and break-glass, and an attached LSM/fmod_ret shell also denies the current operation. A kernel whose only rung is the native-wrapper override still kills the task, but the current syscall may complete. `doctor` reports `compat_syscalls` and `compat_guard`; CI `32-bit syscall guard` proves `int 0x80` → SIGKILL/action `killed` (enforce) and alert only (audit). |
| Drift/escape/ports make the agent noisy or grow memory | All three are user-space observers on Bounded data: drift keeps a 4096-entry dedup and a fixed-size baseline; the port inventory is rebuilt from `/proc` with bounded entries; escape detection is a pure function of the event. None can block or kill by itself; they emit events/metrics only. vm-test `benign` runs them with the enforcing policy and requires zero false positives. |
| Corrupt baseline file | `oxmoat-core::baseline` validates the version, absolute exe paths, field set (`deny_unknown_fields`) and caps the entry set by the file itself; a bad file refuses startup with the YAML error. Fuzz target `baseline` and proptest round-trip cover arbitrary text. |
| Firecracker detectors block the wrong thing or grow memory | Identity and all ten decisions are pure and fail open: no resolvable jail root `(dev, ino)` / `/proc` / namespace means no event. Only F1 (`bprm_check_security`) and F3 (`file_open`) can deny, both through the §16 LSM/fmod_ret rung; F5 is a `sys_enter` SIGKILL (current syscall may complete). Audit mode, break-glass and the safety rails are unchanged. The jail table is bounded at 256 (oldest evicted) and the periodic rescan is bounded by that table and each jail's threads; scan time is logged. |

## 3. How the claims are verified

| Claim | Check |
|---|---|
| file blocking works without `lsm=bpf` | vm-test `enforce-fmod-ret`: a `fmod_ret/security_file_open` shell returns EPERM with BPF LSM inactive; `doctor --load-all` verifies the 11 fmod_ret programs |
| a capability is only reported when it can attach | `oxmoat/src/attach_probe.rs` try-loads **and try-attaches** a trivial program for LSM, fentry and fmod_ret (then detaches); vm-test `attach-coverage` asserts every feature the plan reports has ≥ 1 attached program and produces its event; on Debian 12 (6.1) the LSM/fentry rungs fail attach and files run through the kprobe fallback |
| a blind feature never reports healthy | `AttachPlan.attached`/`.unavailable` in `/readyz`, `oxmoat_feature_programs{feature}` in `/metrics`; readiness fails when no rung attaches; vm-test `fault-missing-lsm`, `fault-missing-ringbuf`, `fault-missing-btf` |
| every program passes the verifier on supported kernels | `oxmoat doctor --load-all` on each kernel via `testbed/matrix/run.sh` (5.15, 6.3, 6.5, 6.7, 7.0) and on the 6.8 dev VM: 0 failed everywhere; only probe-predicted skips on 5.15 (no arm64 trampolines) |
| programs vanish when the agent stops or is killed | vm-test leak checks after every scenario (`kill`, `systemd`, `container-image`) |
| audit mode never blocks | vm-test `enforce-audit` (same rules, operations succeed, `would_block: true`) |
| enforcement is precise (no collateral blocks) | vm-test `enforce*`: normal file I/O, ssh login and package tools keep working while enforcing |
| break-glass disables enforcement immediately | vm-test `enforce` break-glass step + unit tests |
| fallback works when LSM is off | vm-test `kprobe`/`fentry`/`enforce-kprobe-*` scenarios force lower rungs; real-reboot test with `lsm=` without `bpf` |
| a mode switch cannot be used by a non-root process | vm-test `modes` connects as `nobody` and requires rejection; unit tests cover the control protocol; the socket is 0600. |
| the gVisor source cannot block or destabilise the host | `cargo test -p oxmoat --bin oxmoat gvisor::tests` (handshake, unknown/garbage/oversize, wrapped drops, peer uid, cap, disconnect, socket refusal, cleanup) and vm-test `gvisor` with a real `runsc`; events carry `mode: audit`, `would_block`, `reason: gvisor_async` |
| drift/escape/ports do not block or leak | vm-test `drift`, `escape`, `ports`; `benign` runs them with enforcement and asserts no blocks/allow-listed events; the port monitor uses a fixed interval and inventory. |
| cgroup egress/device rules deny only what the config names | `AgentConfig` requires an absolute `egress.cgroup`/`devices.cgroup` when rules exist (`cgroup::compile` rejects a missing or relative path; there is no root-cgroup default). Scope is per cgroup; the host's own traffic is untouched. |
| a mode switch cannot change what a record says | `header_flags::ENFORCED_RULE` is set by the kernel at decision time; user space does not infer the mode from its current state, so a blocked read followed by `mode set audit` still reports `enforce` (vm-test race in `obs-check`). |
| Firecracker detectors fire on escapes and not on a real VMM | vm-test `firecracker` (real jailer + fake exec: F1–F10 once, benign 0) and `firecracker-real` on `oxmoat-fc` (real Firecracker boot: 0 findings, seccomp 2 on every thread; `--no-seccomp` → F7); `cargo test -p oxmoat-core firecracker::` and the `firecracker` proptest/fuzz target |
| the test suite itself cannot damage the host | `testbed/vm-test.sh` refuses to run if real `/etc/kubernetes/pki` exists, deletes only `mktemp` dirs under `/tmp/oxmoat-*` via `safe_rm_rf` (no mounts below, `--one-file-system`), never bind-mounts host system directories, and moves a process between cgroups only after validating it is the test's own process (numeric pid > 1, expected comm and uid: an unvalidated write once moved host PID 1 out of `init.scope`) |

Verifier report on the 6.8 baseline (`sudo oxmoat doctor --load-all`,
54 program variants — the Rust main object including the five cgroup programs, the 11
`fmod_ret` shells, 22 CO-RE C programs (exec, all file hooks, both `sys_enter`
transports) and the `firecracker_signal` SIGSYS hook — all loaded and unloaded without
attaching):

| Metric | Value | Limit |
|---|---|---|
| program variants loaded | 54 (0 skipped, 0 failed) | — |
| max verifier-processed instructions | 258,393 (`fmod:file_open_fmod`, 25.8 %) | 1,000,000 (target ≤ 500,000) |
| max stack use (object instruction scan) | 200 B | 512 B |
| max jited size | 19,360 B | — |
| max translated (xlated) size | 30,200 B | — |

Matrix, measured at M13 (`testbed/matrix/run-targets.sh`, static binary, `doctor --load-all`; counts
include the five cgroup programs and the CO-RE C programs): Ubuntu 22.04 5.15
21 loaded / 21 skipped / 0 failed (no `verified_insns` before 5.16; C kprobe/tp load), full
vm-test 34/22/0; Debian 12 6.1 21/21/0, max 195,853 (19.6 %), full vm-test 34/22/0;
Ubuntu 24.04 6.8 52/0/0, max 258,393 (25.8 %); the same kernel without `lsm=bpf` 41/11/0,
max 258,393; Rocky 10 6.12 51/1/0, max 354,124 (35.4 %); Amazon Linux 2023 6.18 52/0/0,
max 386,470 (38.6 %); Ubuntu 26.04 7.0 41/11/0, max 389,920 (39.0 %). Every target is at
most 39.0 % of the 1M-instruction budget. Kernels before 5.16 do not expose `verified_insns`,
so 5.15 reports no count. Every SKIP names the missing capability; there are no unexpected
load failures. The dev VM's 6.8 runs the full suite with both release and static binaries (56/0/0 each).
At M15 every target still loads every planned program (`load_all ok` on all seven; 54 programs
on 6.8, max 258,393 processed instructions); current per-target suite results are in
[MILESTONES.md](MILESTONES.md).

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
- **Arm64 6.1 (Debian 12) and 6.3 cannot attach LSM/fentry/fmod_ret programs** although they
  load them. Debian's 6.1 kernel returns ENOTSUPP (524) from `bpf_raw_tracepoint_open`; Ubuntu
  mainline 6.3's `CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS` build does the same. The probe's
  try-load+try-attach step now detects this at startup, the plan falls back to kprobe file hooks,
  `doctor` says so, and `attach-coverage` proves file events still arrive. File *blocking* is
  unavailable on those kernels (kprobe cannot veto `security_*`) and those rules are downgraded
  with a WARN or refused with `requireEnforcement`.
- On 5.15 the kernel prints a one-time `WARNING: ... trace type BPF program uses run-time
  allocation` stack trace at load, because tracing programs reference `BPF_F_NO_PREALLOC` hash maps.
  Oxmoat's programs only *look up* those maps (no in-kernel allocation), so this is noise, not a
  hazard — but it alarms operators. Known limitation, not yet fixed: preallocating those maps on
  kernels < 6.1 would remove the warning (tracked in [MILESTONES.md](MILESTONES.md) open items).
- `path_chmod` events carry `(dev, ino)`; user space resolves the path from the watched-inode map
  instead of the kernel calling `bpf_d_path` (not legal outside sleepable hooks on 6.3–6.7).
- Verified end-to-end (full vm-test suite): 6.8 aarch64 (Ubuntu 24.04), with and without BPF LSM;
  mainline 5.15/6.3/6.5/6.7/7.0; Debian 12 (6.1) and Rocky 9 (5.14). x86_64 runtime coverage is
  the CI `e2e (x86_64)` job (real x86_64 kernel); the `32-bit syscall guard` step proves
  the compat ptrace block in enforce mode and the `compat_syscall` alert in audit mode when
  `doctor` reports `compat_syscalls` plus `bpf_lsm`/`fmod_ret`, SKIPs on a kernel that
  cannot enforce, and FAILs if enforcement is predicted but the compat syscall bypasses it
  (DESIGN §23.2).
- Kernels older than 5.8 (no ring buffer) cannot load the object yet (DESIGN §14.3). The
  PerfEventArray reader exists but does not deliver records on the tested kernels; with no ring
  buffer the agent refuses to start with a clear error rather than run blind. vm-test
  `fault-missing-ringbuf` asserts the refusal and the absence of leaked programs.
- **Firecracker enforcement limits.** F1/F3 deny only where the LSM (or fmod_ret) file/exec hook attached; otherwise the rule is reported as downgraded and only events are produced. F5 is kill-only from `sys_enter`, so the namespace syscall may complete. F2/F4/F6–F10 are observe-only by design. The kernel registers membership only for an exec named `firecracker` whose uid is non-zero and whose filesystem root is not the host root; custom `execNames` are recognised by user space but do not get kernel-side F1/F3 enforcement. Host-side file tampering (`/proc/<pid>/mem`) is reported only when a setns/ptrace rule observes it; the file hook cannot attribute `/proc` opens to a jail without a path.
- **Drift/escape/ports are heuristic observers.** Drift uses the process identity the kernel and
  `/proc` expose (exe path, dev/inode, parent, uid, container id); a workload that replaces a
  binary in place is reported (`exe_replaced`), a legitimate deployment during a learning window
  is learned. The escape detector is conservative: host-only activity never alerts, and a
  container runtime's own namespace setup is not attributed to a workload. The port inventory's
  "widely open" flag means bound to `0.0.0.0`/`::`; it does not evaluate nftables, cloud security
  groups or NetworkPolicy. None of these features blocks by itself.
- **gVisor enforcement is impossible through the remote sink.** The Sentry
  sends points after serving the syscall, so Oxmoat records `would_block` with
  `reason: gvisor_async` instead of denying. Real blocking inside a sandbox
  needs gVisor's seccomp policy or `runsc` options. The source is opt-in per
  sandbox (pod-init config); a sandbox started without it is invisible, which
  `/readyz` shows as zero connections.
- eBPF guarantees kernel memory safety, not policy correctness: a policy that blocks a critical
  path in `enforce` mode will do exactly that. Always roll out in `audit` first.

## 5. Rust `unsafe`

**Why any `unsafe` exists.** Rust's safety guarantee stops at the kernel boundary. Each remaining
`unsafe` block does one thing the type system cannot check, and states its invariant in a
`// SAFETY:` comment:

| Where | Sites | Why it cannot be safe Rust |
|---|---|---|
| Kernel programs (`oxmoat-ebpf`, `oxmoat-ebpf-fmod`, Rust) | 76 | Every aya-ebpf helper (`bpf_probe_read_kernel`, map access, context reads) is `unsafe` by API. The kernel verifier, not the Rust compiler, is the safety boundary here (§1). The CO-RE C programs are covered by the same verifier. |
| `oxmoat/src/bpf_sys.rs` | 3 | The raw `bpf(2)` syscall for what aya cannot express (`fmod_ret` programs, the attach probe): zeroing a kernel ABI struct, the syscall, and owning the returned descriptor. One module, one invariant per helper. |
| `oxmoat-common` | 3 | `Plain`/`aya::Pod` for the 24 shared structs (one macro), and `read_struct`/`as_bytes` over them. Sound because every shared struct is proven padding-free and integer-only. |
| `oxmoat/src/gvisor.rs` | 2 | `tokio::AsyncFd::register`: tokio made it `unsafe` because it cannot prove the descriptor stays open; we pass an owned descriptor. |
| `oxmoat/src/loader.rs` | 1 block | glibc `malloc_trim`, an `extern "C"` call with no safe wrapper. |
| `oxmoat/src/selftest.rs` | 16 | The `oxmoat selftest bpf` harness only: `fork` (to run kill cases in a child), a 32-bit `mmap`, and the `int 0x80` shim that issues a real 32-bit syscall. Not on the agent's run path. |

**What was removed.** The agent went from 70 to 23 `unsafe` sites, and `oxmoat-common` from 26 to 3.
Hand-written libc socket code (the gVisor listener, the mode socket, peer credentials, page size,
clock ticks) now uses the safe `rustix` wrappers. The duplicated raw `bpf(2)` helpers in
`fmod.rs` and `attach_probe.rs` were merged into `bpf_sys.rs`, and union references were replaced
by direct field writes. `aya::Pod` was removed from four enums, where an undefined discriminant
read from a map would be undefined behaviour. `read_struct` and `as_bytes` were narrowed from
`T: Copy` to the sealed `T: Plain`.

**Enforced by the compiler, not by review.**
- `oxmoat-core`, all the logic, is `#![forbid(unsafe_code)]`.
- `oxmoat` and `oxmoat-common` deny `clippy::undocumented_unsafe_blocks`: an `unsafe` block or
  impl without a `// SAFETY:` comment fails `cargo clippy`.
- `oxmoat-common/tests/padding.rs` fails if any shared struct gains implicit padding. That test
  found four structs with hidden padding bytes, which were copied into BPF maps uninitialised;
  they now have explicit, zeroed `_pad` fields mirrored in `oxmoat_abi.h`.
- Unit tests run under LeakSanitizer and the agent under Valgrind memcheck (`MILESTONES.md`).

New `unsafe` follows `.claude/skills/oxmoat-rust/SKILL.md`: prefer a safe crate (`rustix`,
`std`); otherwise isolate it in the smallest helper with one invariant.

