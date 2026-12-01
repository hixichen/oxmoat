# Oxmoat testbed

Everything that proves the agent works lives here: the test layers, the Lima VM
definition that reproduces the verification host, the end-to-end suites, and
the verifier report. See [../SAFETY.md](../SAFETY.md) for the safety argument
behind the eBPF claims.

## Test layers

| Layer | Runs on | Command | What it proves |
|---|---|---|---|
| Unit (policy, decode, BTF, tracepoint formats, fswatch, detectors, new HTTP/metrics/health/verifier helpers) | any OS | `cargo test --workspace` (or `blaze test` for the fast loop) | Pure logic, parsing and limits, no kernel needed |
| CLI contract | any OS | `cargo test -p oxmoat --test cli` | Exit codes, `policy check/translate/compile`, `version`, Linux-only errors |
| Manifest/chart invariants | any OS | `cargo test -p oxmoat --test deploy_manifests` | hostPID, privileged/capabilities, read-only host mounts, probes, resources, policy compiles for both arches, golden chart render |
| Helm lint/render | VM (helm 3.16.3) | `helm lint deploy/helm/oxmoat` and the render-vs-golden diff in `verify.sh` | The chart renders what `deploy/k8s` contains |
| Verifier report | VM, root | `testbed/verifier-report.sh` | Every program variant (main object + fmod_ret) passes the verifier; records processed insns, jited/xlated size and stack use |
| VM end-to-end | VM, root | `testbed/vm-test.sh` | Real eBPF attach, events, enforcement, packaging, health endpoint |
| Static binary | VM | `testbed/vm-test.sh` with `OXMOAT_BIN=target/<target>/release/oxmoat` | The musl/static artifact has the same behavior |
| Kernel matrix | `oxmoat-matrix` Lima VM (repo read-only) | `testbed/matrix/run.sh` (see below) | every program loads (or is skipped by the probe) and every scenario PASSes or SKIPs with a reason on 5.15, 6.3, 6.5, 6.7, 7.0 (+ 6.8 dev VM) |
| Distro definitions | CI/VM definitions | `limactl validate testbed/lima/kernels/*.yaml` | Ubuntu 22.04, Debian 12, Rocky 9, LSM-disabled variants (not run yet) |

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

## Kernel matrix

One extra Lima VM, `oxmoat-matrix`, holds several Ubuntu mainline arm64 kernels
(`testbed/matrix/kernels.txt`: 5.15, 6.3, 6.5, 6.7, 7.0) on an Ubuntu 24.04 userland, all booted with
`lsm=…,bpf`. The repository is mounted **read-only** there.

```sh
# one-time setup (macOS)
sed "s#__REPO__#$PWD#" testbed/matrix/matrix.yaml > /tmp/oxmoat-matrix.yaml
limactl create --name=oxmoat-matrix /tmp/oxmoat-matrix.yaml && limactl start oxmoat-matrix
limactl shell oxmoat-matrix -- sudo /oxmoat/testbed/matrix/install-kernels.sh   # sha256-verified

# build the static binary in the dev VM first (testbed/verify.sh or scripts/build-static.sh), then:
testbed/matrix/run.sh                 # every kernel: boot, doctor, doctor --load-all, vm-test
testbed/matrix/run.sh 6.5 7.0         # a subset
SUITE=0 testbed/matrix/run.sh         # boot + doctor + verifier report only (~4 min)
```

`run.sh` restarts only `oxmoat-matrix` (it refuses to touch the dev VM), copies the binary to `/tmp`
in the VM, and writes per-kernel `host.txt`, `doctor.txt`, `load-all.txt`, `suite.log` plus
`summary.tsv` to `$OUT`. `summary.tsv` counts PASS, SKIP and FAIL separately.

M9 results (static binary; scanned by `doctor --load-all`, whose per-program verifier log tail is
printed under the table and included in `--json`; the count includes the 11 fmod_ret programs):

| Kernel | loaded / skipped / failed | max processed insns | vm-test PASS/SKIP/FAIL |
|---|---|---|---|
| 5.15 | 17 / 20 / 0 | not exposed before 5.16 | 9 / 12 / 0 |
| 6.3 | 17 / 20 / 0 | 150,934 (15 %) | 9 / 12 / 0 |
| 6.5 | 47 / 0 / 0 | 263,845 (26 %) | 21 / 0 / 0 |
| 6.7 | 47 / 0 / 0 | 263,845 (26 %) | 21 / 0 / 0 |
| 7.0 | 47 / 0 / 0 | 386,790 (39 %) | 21 / 0 / 0 |
| stock (6.8 + lsm=bpf) | 47 / 0 / 0 | 260,446 (26 %) | 21 / 0 / 0 |
| stock-nolsm (6.8, no bpf in lsm=) | 36 / 11 / 0 | 260,444 (26 %) | 14 / 7 / 0 (`enforce-fmod-ret` PASS) |
| 6.8 (dev VM) | 47 / 0 / 0 | 260,446 (26 %) | 21 / 0 / 0 (release + static) |

On 5.15 and 6.3 arm64 the 20 skips are predicted by the probe: LSM, fentry and fmod_ret need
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
| `default` | exec with kernel attribution (ppid/pid_ns/mnt_ns), LSM file read, `nsenter` container-exec, capabilities event, aya-log bridge, events never on stderr |
| `kprobe` / `fentry` | the same file observation through `files=kprobe` and `files=fentry`, with the expected `source` |
| `pki-default`, `pki-kprobe`, `pki-fentry` | k8s PKI read/write/rename/chmod/chown/unlink/create classification, `allow_exe` silence, agent self-noise silence, inode rescan after rotation |
| `syscall-raw`, `syscall-tp` | raw tracepoint and tracepoint fallback; decoded `unshare`/`setns`/`mount`; per-tgid rate limiting and drop stats |
| `enforce` | LSM file block (with `allow_exe`), ptrace EPERM, container-exec block, break-glass disables the verdict, blocked counters |
| `enforce-audit` | the same rules in audit mode never deny; events carry `would_block` |
| `enforce-fmod-ret` | a file open is denied with EPERM by a `fmod_ret/security_file_open` shell when BPF LSM is inactive (or forced); the blocked event carries `source=fmod_ret`; SKIPs with the probe reason where trampolines are missing |
| `enforce-kprobe-downgrade` | without BPF LSM a block rule is downgraded to observe and reports `would_block` |
| `enforce-kprobe-override` | syscall rules use `kprobe` + `bpf_override_return` when forced |
| `kill` | `Sigkill` rules terminate the task and the kernel kill counter rises |
| `container-paths` | in-container path prefixes emit bin-drift and service-account token events; host writes do not match |
| `ssh-auth` | libpam uprobe auth success/failure plus the ssh session correlation and `sshd_config.d` write |
| `health` | `/healthz` 200, `/readyz` 200 with the plan JSON, `/metrics` exposes build info and counters that rise after an exec, 404/405, and the port closes on stop; periodic `stats` INFO line |
| `systemd` | the shipped unit verifies, starts with `--listen`, serves `/healthz`, emits exec/file events, and leaves no BPF programs behind after SIGINT; `install.sh --destdir/--uninstall` |
| `container-image` | the `scratch` image reaches the LSM attach plan, publishes `127.0.0.1:<port>:9464` and serves `/readyz`, sees host exec and PKI reads, leaves no container/image |

## Reading a failure

Each scenario prints its PASS line with the directory that holds its evidence:

- `events.jsonl` — the agent's JSON Lines output for that scenario.
- `agent.log` — the JSON (or text) tracing output. Search for `"level":"WARN"`,
  `"message":"stats"`, `"health and metrics endpoint listening"`, and the
  attach plan line.
- `.log.pid` — the agent pid used to deliver `SIGINT`.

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
  `/etc/kubernetes` read-only and only `/sys/fs/bpf` writable; the repository is
  never mounted into the container.
- BPF programs are attached without pinning. Stopping the agent (including
  `SIGKILL`) frees them; the suite compares `bpftool prog list` before/after
  every scenario and at the end.
- The only systemd unit touched is `/etc/systemd/system/oxmoat-vmtest.service`,
  copied from the shipped unit and removed in a trap followed by
  `systemctl daemon-reload`; it is never enabled.
- The only podman image/container are `localhost/oxmoat:vmtest` and
  `oxmoat-vmtest`; both are removed in a trap.
- Agents are stopped with `pgrep -x oxmoat` + `sudo kill -INT`, never
  `pkill -f`.
- Temporary users, ssh drop-ins, pods, images, units, files and the
  health/metrics ports are removed or closed before the suite exits.
