# Oxmoat testbed

Everything that proves the agent works lives here: the test layers, the Lima VM
definition that reproduces the verification host, the end-to-end suites, and
the verifier report. See [../SAFETY.md](../SAFETY.md) for the safety argument
behind the eBPF claims.

## Test layers

| Layer | Runs on | Command | What it proves |
|---|---|---|---|
| Unit (policy, decode, BTF, tracepoint formats, fswatch, detectors, new HTTP/metrics/health/verifier helpers) | any OS | `cargo test --workspace` (or `blaze test` for the fast loop) | Pure logic, parsing and limits, no kernel needed |
| ABI (L1) | any OS with `cc` | `cargo test -p oxmoat-common --test abi` | `oxmoat-ebpf-c/include/oxmoat_abi.h` matches the Rust `EventHeader`/`ExecEvent`/`Config` layout (generated `_Static_assert`s, skips without `cc`) |
| Property (L2) | any OS | `cargo test -p oxmoat-core --test proptest_properties` (`PROPTEST_CASES=10000` nightly) | Policy YAML (native + Tetragon), verifier stats, `/proc`/tracefs parsers, HTTP, metrics, globs, decode never panic and are deterministic |
| Fuzz (L3) | VM, nightly | `testbed/fuzz.sh 120` | `fuzz/` cargo-fuzz crate: policy, HTTP, control socket, baseline, ring-buffer decode, BTF; checked-in corpora; no crash |
| Golden (L4) | any OS | `cargo test -p oxmoat-core --test golden` (`UPDATE_GOLDEN=1` regenerates) | Tetragon reports, both event formats, `policy compile`, the gVisor pod-init JSON; Helm render is checked by `verify.sh` |
| gVisor listener (L5) | VM, root/non-root | `cargo test -p oxmoat --bin oxmoat gvisor::tests` | Real `SOCK_SEQPACKET` fake sandbox: handshake ok/bad version, unknown/garbage/oversize, wrapped `dropped_count`, peer uid, 300 connections against the cap, mid-stream disconnect, non-socket path refusal, cleanup |
| Firecracker jail (L6) | VM, root | `testbed/vm-test.sh` scenario `firecracker` | Pinned real `jailer` (`v1.17.0`, sha256 in the script) runs a static fake `firecracker` in a real jail (mktemp base, temporary uid/gid). F1/F2/F4–F8 fire once with the right jail id; F3 uses a leaked directory fd over an abstract Unix socket; a benign run with seccomp mode 2 and allowed devices produces zero findings. On `oxmoat-fc`, real Firecracker boots a busybox initramfs under the jailer: zero findings, `firecracker list` shows seccomp 2, `--no-seccomp` and a host ptrace produce findings; no `/dev/kvm` is a SKIP. The fake helper is compiled with `cc -static`; a target without a C compiler SKIPs this scenario (the static oxmoat build does not carry a compiler). |
| gVisor real sandbox (L6) | VM, root | `testbed/vm-test.sh` scenario `gvisor` | Pinned `runsc` (`--network=none --pod-init-config=… do …`) sends real points; matching gvisor events; the host eBPF did not see the inner exec; SKIP with the runsc error when the kernel cannot run a platform |
| False positives (L7) | VM, root | `testbed/benign.sh` | package dry-run, compile, ssh, podman, log rotation, allow-listed PKI rotation → 0 blocks / 0 allow-listed events |
| Performance (L9) | VM, root | `testbed/perf.sh` | syscall/open/exec overhead vs. no agent, events/s, drops, RSS + map memlock (JSON) |
| Soak (L10) | VM, root | `testbed/soak.sh 15` | memory/fd/map growth plateaus, no drops at the nominal rate |
| Test matrix | any OS | `testbed/check-matrix.sh` | every DESIGN feature ID has a `TEST-MATRIX.md` row |
| CLI contract | any OS | `cargo test -p oxmoat --test cli` | Exit codes, `policy check/translate/compile`, `version`, Linux-only errors |
| Manifest/chart invariants | any OS | `cargo test -p oxmoat --test deploy_manifests` | hostPID, privileged/capabilities, read-only host mounts, probes, resources, policy compiles for both arches, golden chart render |
| Helm lint/render | VM (helm 3.16.3) | `helm lint deploy/helm/oxmoat` and the render-vs-golden diff in `verify.sh` | The chart renders what `deploy/k8s` contains |
| Observability contract | VM, root, **every target** | `testbed/obs-check.sh` | every required log message, event field and metric series; valid exposition; no non-JSON log lines ([OBSERVABILITY.md](../OBSERVABILITY.md)); only the enforcement outcome is gated on `doctor` |
| Preflight | any Linux | `testbed/preflight.sh` | the §16 rungs this kernel should provide, read-only, no root; `run.sh` fails a target when an `expect` line is unavailable in `doctor` |
| Tetragon baseline | dev VM, opt-in | `OXMOAT_TETRAGON=1 testbed/compare-tetragon.sh` | pinned+sha256 release tarball, same policy corpus, RSS/map memory, open/exec overhead, event count (DESIGN §24.2) |
| Verifier report | VM, root | `testbed/verifier-report.sh` | Every program variant (main object + fmod_ret) passes the verifier; records processed insns, jited/xlated size and stack use |
| VM end-to-end | VM, root | `testbed/vm-test.sh` | Real eBPF attach, events, enforcement, packaging, health endpoint |
| Static binary | VM | `testbed/vm-test.sh` with `OXMOAT_BIN=target/<target>/release/oxmoat` | The musl/static artifact has the same behavior |
| Kernel matrix | `oxmoat-matrix` Lima VM (repo read-only) | `testbed/matrix/run.sh` (see below) | every program loads (or is skipped by the probe) and every scenario PASSes or SKIPs with a reason on 5.15, 6.3, 6.5, 6.7, 7.0 (+ 6.8 dev VM) |
| Distro definitions | CI/VM definitions | `limactl validate testbed/lima/kernels/*.yaml` | Ubuntu 22.04, Debian 12, Rocky 9, LSM-disabled variants |
| Distro kernels | `oxmoat-debian12`, `oxmoat-rocky9` | `MATRIX_VM=oxmoat-debian12 testbed/matrix/run.sh current` | the same suite on Debian 12 (6.1) and Rocky 9 (5.14) |
| x86_64 | GitHub Actions ubuntu-24.04 | CI `e2e (x86_64)` | static build, `doctor`, `doctor --load-all`, vm-test with capability-aware SKIPs, `32-bit syscall guard`: `int 0x80` killed in enforce (`action: killed`) / alerted in audit, SKIP when the kernel or BTF marker is absent (DESIGN §23.2) |
| Coverage | VM | `cargo llvm-cov -p oxmoat-core --summary-only --fail-under-lines 85` | `oxmoat-core` line coverage gate in `verify.sh`/CI |

Exactly one command runs everything in order and prints a PASS/FAIL table:

```bash
# inside the VM
cd /oxmoat && testbed/verify.sh            # full
cd /oxmoat && testbed/verify.sh --quick    # skips both vm-test suites

# from macOS (wraps limactl shell oxmoat)
testbed/verify.sh --from-mac
```

## Commands from macOS and the VM

macOS (fast, no kernel):

```bash
blaze test                         # whole workspace, cached
cargo test --workspace             # authoritative on macOS
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p oxmoat -- policy check policies/default.yaml
```

VM (authoritative for Linux, eBPF and packaging):

```bash
limactl shell oxmoat -- bash -lc 'source ~/.cargo/env; cd /oxmoat; \
  export CARGO_TARGET_DIR=$HOME/target; cargo test --workspace'
limactl shell oxmoat -- bash -lc 'source ~/.cargo/env; cd /oxmoat; \
  export CARGO_TARGET_DIR=$HOME/target; cargo build --release -p oxmoat'
limactl shell oxmoat -- bash -lc 'cd /oxmoat && sudo testbed/vm-test.sh'
limactl shell oxmoat -- bash -lc 'cd /oxmoat && testbed/verifier-report.sh'
```

`testbed/vm-test.sh` and `testbed/verifier-report.sh` accept `--from-mac`;
`testbed/verify.sh --from-mac` runs the whole gate through Lima. `blaze` cannot
build eBPF, cross targets or release artifacts; use `cargo` for those.

The Linux build also needs `clang`/`llvm` with the BPF target and `bpftool` for the CO-RE
objects and the static link (`oxmoat-ebpf-c`, DESIGN §25). The exec programs appear
as `c:oxmoat_exec_*`; the file and syscall programs keep their normal names. A
relocation or link failure fails the build/report like any verifier rejection. The reference `vmlinux.h` headers are committed, so the
build is hermetic; `oxmoat-ebpf-c/scripts/gen-vmlinux.sh` documents regeneration.

## Kernel matrix

`testbed/matrix/targets.txt` is the six-target bed on real distro/cloud kernels: Ubuntu 22.04
(5.15), Debian 12 (6.1), Ubuntu 24.04 (6.8 with `lsm=…,bpf` and without), Rocky 10 (6.12),
Amazon Linux 2023 (6.18) and Ubuntu 26.04 (7.0). `run-targets.sh` starts one VM at a time and
stops it afterwards; `run.sh`/`boot-kernel.sh` still switch kernels inside `oxmoat-matrix`.
Every repository is mounted **read-only**.

```sh
# one-time setup (macOS)
sed "s#__REPO__#$PWD#" testbed/matrix/matrix.yaml > /tmp/oxmoat-matrix.yaml
limactl create --name=oxmoat-matrix /tmp/oxmoat-matrix.yaml && limactl start oxmoat-matrix
limactl shell oxmoat-matrix -- sudo /oxmoat/testbed/matrix/install-kernels.sh   # sha256-verified

# build the static binary in the dev VM first (testbed/verify.sh or scripts/build-static.sh), then:
testbed/matrix/run-targets.sh          # all six targets: start VM, doctor, load-all, vm-test, stop
testbed/matrix/run-targets.sh debian12-6.1   # a subset
MATRIX_VM=oxmoat-debian12 testbed/matrix/run.sh current
SUITE=0 testbed/matrix/run-targets.sh  # boot + doctor + verifier report only
```

`run.sh` restarts only `oxmoat-matrix` (it refuses to touch the dev VM), copies the binary to `/tmp`
in the VM, and writes per-kernel `host.txt`, `doctor.txt`, `load-all.txt`, `suite.log` plus
`summary.tsv` to `$OUT`. `summary.tsv` counts PASS, SKIP and FAIL separately.

M15 results (static binary, full suites; `doctor --load-all` was `ok` on every target).
History per milestone, including per-target verifier maxima: [MILESTONES.md](../MILESTONES.md)
and DESIGN §19.1.

| Target | kernel | vm-test PASS / SKIP / FAIL |
|---|---|---|
| ubuntu22-5.15 | 5.15.0-204 | 36 / 26 / 0 |
| debian12-6.1 | 6.1.0-57 | 36 / 26 / 0 |
| ubuntu24-6.8 | 6.8.0-151 | 60 / 2 / 0 |
| ubuntu24-6.8-nolsm | 6.8.0-151 | 46 / 16 / 0 |
| rocky10-6.12 | 6.12.0-264 | 55 / 7 / 0 |
| al2023-6.18 | 6.18.62 | 58 / 4 / 0 |
| ubuntu26-7.0 | 7.0.0-44 | 59 / 3 / 0 |

On 6.8 the agent loads 54 programs with at most 258,393 processed instructions (25.8 % of the
verifier budget). The fake-VMM `firecracker` scenario needs a C compiler, which the static
target images lack, so it SKIPs there; it runs in the dev VM, `verify.sh` and x86_64 CI.
`firecracker-real` needs `/dev/kvm`: it runs on `oxmoat-fc` and on x86_64 CI, whose runner has
KVM. The CI e2e job posts a notice with the PASS count and every SKIP reason (at M15: 61 PASS,
only the opt-in `stress` skipped).

The `gvisor` scenario PASSes where the pinned `runsc` platform runs and SKIPs with
runsc's own error otherwise; it never changes the host kernel or installs runsc.
SKIPs are predicted by the probe (no BPF trampolines on 5.15/5.14 and Debian 6.1; no
`override_return` on Debian/Rocky; no `lsm=bpf` on stock-nolsm/Ubuntu 26). The AL2023 VM in this
round had no repository mount and no podman, so the suite ran from a copy of the tree and skipped
`ssh-auth` (no sshpass) and `container-image` (no podman).

On 5.15 and 6.3 arm64 the 23 skips are predicted by the probe: LSM, fentry and fmod_ret need
working BPF trampolines (arm64 ≥ 6.0, and Ubuntu mainline 6.3's
`CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS` build returns ENOTSUPP). Scenarios that need those features
report `SKIP: kernel lacks <feature>` instead of failing;
the `degraded` scenario asserts that a forced `files=kprobe` plan starts, serves `/readyz` with
`"degraded": true`, and keeps running. Root causes and design changes: DESIGN §19.1, SAFETY §4.

## vm-test scenarios

Each scenario starts a fresh agent, drives real kernel activity, then stops the
agent and asserts the JSON Lines events and the leak state. Both the release and
the static binary run every scenario.

| Scenario | Proves |
|---|---|
| `default` | exec with kernel attribution (ppid/pid_ns/mnt_ns), a file read through the chosen rung (fentry when available, LSM/kprobe otherwise), `nsenter` container-exec, an exec-session id on the subtree, capabilities event, aya-log bridge, events never on stderr |
| `kprobe` / `fentry` | the same file observation through `files=kprobe` and `files=fentry`, with the expected `source` |
| `pki-default`, `pki-kprobe`, `pki-fentry` | k8s PKI read/write/rename/chmod/chown/unlink/create classification, `allow_exe` silence, agent self-noise silence, inode rescan after rotation |
| `syscall-raw`, `syscall-tp` | raw tracepoint and tracepoint fallback; decoded `unshare`/`setns`/`mount`; per-tgid rate limiting and drop stats |
| `enforce` | LSM file block (with `allow_exe`), ptrace EPERM, container-exec block, break-glass disables the verdict, blocked counters |
| `enforce-audit` | the same rules in audit mode never deny; events carry `would_block` |
| `enforce-fmod-ret` | a file open is denied with EPERM by a `fmod_ret/security_file_open` shell when BPF LSM is inactive (or forced); the blocked event carries `source=fmod_ret`; SKIPs with the probe reason where trampolines are missing |
| `enforce-kprobe-downgrade` | without BPF LSM a block rule is downgraded to observe and reports `would_block` |
| `enforce-kprobe-override` | syscall rules use `kprobe` + `bpf_override_return` when forced |
| `kill` | `Sigkill` rules terminate the task and the kernel kill counter rises |
| `container-paths` | in-container path prefixes emit bin-drift and service-account token events; host writes do not match; an 11-component and a 100-byte path emit `path_truncated` without blocking; a bind-mounted file reports its fs-relative path |
| `bpf-selftest` | `oxmoat selftest bpf`: `BPF_PROG_TEST_RUN` filter/scope/rails/argument/rate-limit cases and the compat kill path (forked child dies with SIGKILL on x86_64, SKIP on aarch64) |
| `stress` | `OXMOAT_STRESS=1`: five minutes of file/exec/ioctl load in enforce mode with a policy that matches nothing; zero blocks/kills/compat events, no ERROR logs, kernel drops 0, RSS stable |
| `ssh-auth` | libpam uprobe auth success/failure plus the ssh session correlation and `sshd_config.d` write |
| `health` | `/healthz` 200, `/readyz` 200 with the plan JSON, `/metrics` exposes build info and counters that rise after an exec, 404/405, and the port closes on stop; periodic `stats` INFO line |
| `systemd` | the shipped unit verifies, starts with `--listen`, serves `/healthz`, emits exec/file events, and leaves no BPF programs behind after SIGINT; `install.sh --destdir/--uninstall` |
| `container-image` | the `scratch` image reaches the LSM attach plan, publishes `127.0.0.1:<port>:9464` and serves `/readyz`, sees host exec and PKI reads, leaves no container/image |
| `attach-coverage` | every feature the plan reports (`exec`, `files`, `syscalls`) has ≥ 1 attached program in `/readyz`, the matching `oxmoat_feature_programs` metric, and produces its event; passes on Debian 12 via the kprobe fallback |
| `matrix-<feature>-<rung>-<mode>` | table-driven L6: files/exec rungs `lsm|fentry|kprobe`, syscall transports `rawtp|tp`, modes `audit|enforce`, break-glass where the rung blocks; asserts the positive event, the expected allow/deny, and no collateral blocks |
| `modes` | M11: one audit + one enforce policy in one run; enforce blocks, audit only reports `would_block`; root-only socket get/set promotes one policy; metrics/modes/readiness |
| `drift` | M11: `snapshot`, detect a new exe, learn mode writes the baseline without alerting |
| `escape` | M11: a throwaway mount namespace re-enters `unshare`; `container_escape{signal=host_namespace}` |
| `ports` | M11: loopback + wildcard listeners appear in `/ports`, emit `port_listen`, and are counted |
| `obs-check` | the full observability contract (logs, events, metrics, exposition validity, readiness) on **every** kernel; enforcement assertions follow `doctor` (blocked, or `would_block` + WARN/metric when the kernel cannot block) |
| `mode-race` | a blocked read followed immediately by `mode set audit` still reports `mode=enforce` (20 iterations under CPU load; `header_flags::ENFORCED_RULE`) |
| `cgroup-enforcement` | cgroup v2 egress deny (connect on a loopback port) and device deny (a temp `char 1:3` node) for a process moved into a temp cgroup; sampled `egress`/`device` events; detach after SIGINT; passes on LSM-less kernels; no cgroup/temp file left |
| `preflight-compare` | (inside `testbed/matrix/run.sh`) every `expect feature=1` from `preflight.sh` has `[ok] feature` in `doctor`; summary.tsv has a `preflight` column |
| `gvisor` | M14: downloads the pinned `runsc` release into a mktemp dir (sha512), starts the agent with `--gvisor-socket`, runs a workload that execs `cat`, opens a watched path, connects to loopback and ptraces; asserts `source=gvisor` events and that the inner exec is absent from host eBPF events; SKIPs with the runsc error when the kernel cannot run a platform |
| `container-paths-enforce` | the `container-paths` checks in enforce mode: truncated paths and bind-mounted files never block |
| `no-pin` | M13: the agent shares maps through one statically linked ELF; no `/sys/fs/bpf/oxmoat*` exists while it runs or after a SIGKILL that skips cleanup |
| `compat-noise` | io_uring task work sets x86 `TIF_NOTIFY_SIGNAL` (flags bit 17); a 64-bit task doing it produces zero `compat_syscall` events and is never killed in enforce mode |
| `memory` | M8.5 budget: VmRSS plus summed map memlock, idle and after an event storm; fails above 256 MiB, warns above 64 MiB |
| `firecracker-real` | M15: real Firecracker v1.17.0 under the real pinned jailer boots a busybox initramfs (from the jail root and from a bind-mounted directory) with zero findings; `--no-seccomp` produces F7. SKIPs without `/dev/kvm` (runs on `oxmoat-fc`) |
| `fault-*` | L8: SIGKILL mid-enforce, one-page ring-buffer overflow (drops counted), simulated missing LSM/BTF/ring buffer, unreadable policy, occupied port, sink write error → fail open (or refuse cleanly), WARN/metric, no leaked program |

## Reading a failure

Each scenario prints its PASS line with the directory that holds its evidence:

- `events.jsonl` — the agent's JSON Lines output for that scenario.
- `agent.log` — the JSON (or text) tracing output. Search for `"level":"WARN"`,
  `"message":"stats"`, `"health and metrics endpoint listening"`, and the
  attach plan line.
- `.log.pid` — the agent pid used to deliver `SIGINT`.

On a FAIL, `fail_scenario` prints `[name] FAIL: reason`, then one plain line per recorded event
(`  ev: kind op=… path=… action=… src=…`), then the raw JSON. Every agent start prints
`agent started in N ms`; a start over 5 s also prints the slow phases
(`slow startup: +Xs before <log message>`). CI turns the FAIL lines, the slow-startup lines and
the non-JSON tail into check-run annotations (they are public; raw job logs are not).

Useful knobs: `OXMOAT_VMTEST_ONLY="name1 name2"` runs only those scenarios;
`OXMOAT_STARTUP_SECS` (default 60) is the agent startup deadline; `OXMOAT_SCENARIO_TIMEOUT`
(default 300) the per-scenario watchdog; `OXMOAT_STRESS=1` enables the 5-minute stress run;
`OXMOAT_BIN` selects the agent binary (required under `sudo`, where `cargo` is not on `PATH`).

`testbed/verify.sh` keeps one log per step under the `/tmp/oxmoat-verify.*`
directory it prints in the summary. A failed step's last 30 lines are echoed.
`testbed/verifier-report.sh` writes `report.json` and `doctor.log` under
`/tmp/oxmoat-verifier.*`; `jq .programs` shows per-program status and reason.

If the agent did not start, `agent.log` normally names the missing capability,
the failed attach, or the verifier rejection. If a scenario fails after an
exec/file action, grep `events.jsonl` for the rule name or path before assuming
an attach problem.

## Cleanup guarantees and safety guards

The suite is designed for a throwaway VM and must never damage a real node.
`SAFETY.md` §2–§3 is the authoritative list; the enforced guards are:

- Refuses to start if real `/etc/kubernetes/pki` or the fake
  `kube-apiserver`/`oxmoat-allow-cat` helpers already exist.
- Every recursive delete goes through `safe_rm_rf`: only paths created by
  `mktemp` under `/tmp/oxmoat-*`, never when mounts exist below, and always with
  `rm -rf --one-file-system`.
- Host system directories are never bind-mounted read-write. The container
  scenario mounts `/sys/kernel/{btf,debug,tracing,security}` and
  `/etc/kubernetes` and `/sys/fs/bpf` read-only; the repository is never
  mounted into the container.
- Nothing is ever pinned: the Rust and CO-RE C programs are one statically
  linked object and the agent never writes bpffs. Stopping the agent (including
  `SIGKILL`) frees every program; the suite compares `bpftool prog list`
  before/after every scenario, asserts no `/sys/fs/bpf/oxmoat*` exists, and
  checks again at the end.
- The only systemd unit touched is `/etc/systemd/system/oxmoat-vmtest.service`,
  copied from the shipped unit and removed in a trap followed by
  `systemctl daemon-reload`; it is never enabled.
- The only podman image/container are `localhost/oxmoat:vmtest` and
  `oxmoat-vmtest`; both are removed in a trap.
- Agents are stopped with `pgrep -x oxmoat` + `sudo kill -INT`, never
  `pkill -f`; `stop_agent` gives SIGINT 10 s and then SIGKILL, so a wedged
  agent cannot hang the suite.
- Every scenario has a 300 s deadline (`OXMOAT_SCENARIO_TIMEOUT`; `stress` uses
  `OXMOAT_STRESS_TIMEOUT`, default 420 s) and the whole
  suite a 3600 s global watchdog (`OXMOAT_VMTEST_WATCHDOG`); a timeout names the
  scenario in the FAIL line.
- The cgroup scenario creates exactly one cgroup,
  `/sys/fs/cgroup/oxmoat-vmtest-<pid>`: it is emptied with `cgroup.kill` and
  removed with `rmdir` in the scenario and again in the trap. No other cgroup is
  touched.
- Temporary users, ssh drop-ins, pods, images, units, files and the
  health/metrics ports are removed or closed before the suite exits.
