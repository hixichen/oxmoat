# Oxmoat

**A Rust + eBPF moat around your Linux hosts and Kubernetes control plane.**
See every syscall. Block the ones that matter.

Oxmoat is a node agent built on [Aya](https://aya-rs.dev) (pure-Rust eBPF). It watches
security-relevant kernel activity and can block it using BPF LSM.

> Status: **v0.2.0**. Milestones M0–M15 are implemented and verified on seven kernels (5.15–7.0)
> and x86_64 CI. Design: [DESIGN.md](DESIGN.md). Progress and test results:
> [MILESTONES.md](MILESTONES.md).

## Features

| Capability | Observe | Enforce |
|---|---|---|
| System call monitoring (filtered by syscall, container/host scope, rate-limited) | ✅ | ✅ block / kill |
| Host file monitoring: Kubernetes PKI (`/etc/kubernetes/pki`), kubeconfigs, etcd, kubelet PKI | ✅ | ✅ |
| Container filesystem folders (binary drift, service-account tokens, `/etc`) | ✅ | ✅ |
| sshd config / host keys / `authorized_keys` / PAM config changes | ✅ | ✅ |
| SSH authentication results (libpam uprobes) | ✅ | — |
| Container exec from outside the app's process tree (`kubectl exec`, `crictl exec`, `nsenter`) | ✅ | ✅ |
| Process snapshot & drift (baseline detect/learn, `process_drift`) | ✅ | — |
| Container-escape signals (host namespace, mounts, host knobs, runtime sockets, `/proc` escape) | ✅ | ✅ via the same rules |
| Listening-port inventory, wildcard flagging, `/ports` | ✅ | — |
| Per-rule audit/enforce modes, root-only runtime switch, promotion report | ✅ | ✅ |
| Per-container egress deny by CIDR/port and device deny, without BPF LSM (`AgentConfig egress:`/`devices:`) | ✅ sampled events + counters | ✅ (`cgroup/connect*`, `sendmsg*`, `cgroup/dev`) |
| 32-bit compat syscall guard (`builtin-no-32bit`: one `compat_syscall` event; no 32-bit model) | ✅ | ✅ SIGKILL from `sys_enter`; an attached LSM/fmod_ret hook also denies the operation |
| gVisor sandboxes (`runsc` seccheck remote sink): exec/file/network/syscall points, same policy rules and detectors | ✅ (audit only) | — inside gVisor; `would_block` + `reason: gvisor_async` (DESIGN §26) |
| Firecracker jailer escape (exec, files outside the jail, namespace/mount and dangerous syscalls, seccomp off/SIGSYS, cgroup/namespace drift, host tampering) | ✅ `firecracker_escape` | ✅ exec/file deny (LSM), namespace syscalls SIGKILL (DESIGN §27) |

Enforcement defaults to **audit mode** (`would_block: true` in events). It is switched on per rule or globally.

## Requirements

- Linux with BTF (`/sys/kernel/btf/vmlinux`), **x86_64 or aarch64, 64-bit only** (little-endian);
  see *Tested kernels* below for what actually works today. Other architectures are refused at
  startup
- For enforcement: `CONFIG_BPF_LSM=y` and `bpf` in the `lsm=` boot parameter. On
  vendor kernels where that cannot be set, file/exec enforcement falls back to
  `fmod_ret/security_*` (kernel ≥ 5.7 x86_64 / ≥ 6.0 arm64) and egress/device
  rules use cgroup v2 programs, which need no LSM. `testbed/preflight.sh`
  prints which rungs a node provides before anything is installed.
- Root, or capabilities `CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE`

Run `oxmoat doctor` to check a node.

**Build prerequisites** (not runtime): `clang`/`llvm` with the BPF target and
`bpftool` (libbpf static linker). The struct-walking programs
programs are written in C with real CO-RE (`oxmoat-ebpf-c/`, DESIGN §25) and are compiled
by `oxmoat/build.rs` with `clang -target bpf -O2 -g` and linked with the Rust object by
`bpftool gen object`; a missing clang/bpftool fails the Linux
build with a clear error. The Rust eBPF object still needs nightly + `bpf-linker`. The
checked-in reference `vmlinux.h` headers make the build hermetic; regenerate them with
`oxmoat-ebpf-c/scripts/gen-vmlinux.sh` only when changing the reference kernels.

## Tested kernels and resource use

Supported: **x86_64 and aarch64, 64-bit only** (little-endian). Other
architectures are refused at startup.

Full vm-test suite per kernel (`testbed/matrix/run-targets.sh`, aarch64, real distro/cloud
kernels) at M15. Pass / skip / fail; skips are capability-aware and print their reason:

| Target | Pass / Skip / Fail | Notes |
|---|---|---|
| Ubuntu 22.04 (5.15) | 36 / 26 / 0 | no BPF trampolines on arm64 < 6.0: kprobe/tracepoint paths |
| Debian 12 (6.1) | 36 / 26 / 0 | LSM/fentry load but cannot attach; the attach probe selects kprobe hooks |
| Ubuntu 24.04 (6.8, `lsm=bpf`) | 60 / 2 / 0 | full LSM enforcement |
| Ubuntu 24.04 (6.8, no `lsm=bpf`) | 46 / 16 / 0 | file/exec enforcement via `fmod_ret`, cgroup egress/device |
| Rocky 10 (6.12) | 55 / 7 / 0 | no `override_return`, no sshpass |
| Amazon Linux 2023 (6.18) | 58 / 4 / 0 | no podman/sshpass in the image |
| Ubuntu 26.04 (7.0) | 59 / 3 / 0 | |
| x86_64 (CI `e2e (x86_64)`) | green | static build, `doctor --load-all`, vm-test, and the 32-bit guard: `int 0x80` killed in enforce, alerted in audit |

History per milestone: [MILESTONES.md](MILESTONES.md). Both Firecracker scenarios run on x86_64 CI
(the runner has `/dev/kvm`; 61 scenarios PASS there, only the opt-in `stress` SKIPs) and in the dev
VM; `firecracker-real` also runs on the nested-KVM VM `oxmoat-fc`. The fake-VMM `firecracker`
scenario needs a C compiler, which the static matrix images lack.

The kernel always *refuses* programs or attaches it cannot support; the agent keeps running and
reports the degraded feature, so these are coverage limits, not stability risks (see
[SAFETY.md](SAFETY.md)). The CO-RE C programs (exec, file, syscall) load on every target (LSM/fentry
variants are probe-skipped where trampolines are missing); `doctor --load-all` loads all 54
program variants with at most 258,393 processed instructions (25.8 % of the verifier budget).

Memory (6.8, 4 CPUs, measured, flat under load): **13.1 MiB user RSS + 3.0 MiB kernel BPF maps =
16.1 MiB** for the static binary, and **45.2 + 3.0 = 48.2 MiB** for the glibc build (glibc retains
freed BTF arena pages; both are below the 64 MiB goal). Budget: **hard limit 256 MiB per node**
including kernel memory (charged to the pod's cgroup on ≥ 5.11; the Helm chart and systemd unit set
that limit). Details: [MEMORY.md](MEMORY.md).

## Roadmap

Designed in [DESIGN.md](DESIGN.md) §13; status, commits and test results per milestone are in
[MILESTONES.md](MILESTONES.md). Implemented:
- **M0–M6** policy engine, exec/process tracking, file and syscall monitoring, enforcement,
  container paths, SSH auth; **M3.5** capability probing and attach fallback (§14).
- **M7–M8.5** packaging (static musl, systemd, container image, Helm), operability
  (health/metrics/logs, test bed), kernel matrix 5.15–7.0 and the memory budget.
- **M9** Tetragon `TracingPolicy` compatibility and the `fmod_ret` enforcement ladder (§15–16).
- **M10** test layers L2–L11 (property, fuzz, golden, fault, perf, soak, coverage).
- **M11** process drift, container escape, listening ports, per-rule modes (§16.1, §20–22).
- **M12** 64-bit only (x86_64/aarch64) with one 32-bit syscall guard, footprint cuts, cgroup
  egress/device enforcement (§23–24).
- **M13** every struct-walking program (exec, file, syscall) in CO-RE C, linked into one BPF
  object with the Rust programs; no bpffs pins (§25).
- **M14** gVisor runtime monitoring through the seccheck remote sink (§26).
- **M15** Firecracker jailer escape detection (§27).

## Build

```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # 0.13.0; CI downloads the pinned prebuilt instead
sudo apt-get install -y clang llvm linux-tools-generic  # CO-RE C objects + bpftool (DESIGN §25)
# Ubuntu has no `bpftool` package; point the build at the linux-tools copy if the
# /usr/sbin/bpftool wrapper does not match the running kernel:
export BPFTOOL="$(ls /usr/lib/linux-tools/*/bpftool | sort -V | tail -1)"
cargo build --release               # builds the Rust and C eBPF objects and embeds them
```

Fully static musl binaries (eBPF object embedded, `.BTF` retained for verifier logs):

```bash
# On a Linux host of the same architecture (aarch64 dev VM, or CI's native runners):
scripts/build-static.sh --target aarch64-unknown-linux-musl
scripts/build-static.sh --target x86_64-unknown-linux-musl
```

The script verifies `file`/`ldd` (static) and that the embedded object still carries `.BTF`.
Cross-architecture builds need a target-prefixed cross linker; without one the script fails
with a clear message, so x86_64-musl is produced on CI's x86_64 runner.

On macOS (or any non-Linux machine), only the platform-independent crates build:

```bash
cargo test -p oxmoat-core -p oxmoat-common
cargo run -p oxmoat -- policy check policies/default.yaml
# x86_64 codegen check (Rust + the x86 C object); fails only at the final Linux link:
cargo build -p oxmoat --target x86_64-unknown-linux-gnu
```

## Testing

`testbed/` has one script per layer; `testbed/verify.sh` runs the authoritative gate in the VM
(fmt, clippy, workspace tests, release + static builds, Helm golden, verifier report, test-matrix
completeness, coverage, then the full vm-test suite with both binaries).

```bash
cargo test --workspace                                   # L1
cargo test -p oxmoat-core --test proptest_properties     # L2 (PROPTEST_CASES=10000 nightly)
testbed/fuzz.sh 120                                      # L3, 120 s per target
UPDATE_GOLDEN=1 cargo test -p oxmoat-core --test golden  # L4 regenerate
sudo testbed/vm-test.sh                                  # L6/L8 (matrix + fault-*)
sudo testbed/benign.sh                                   # L7
sudo testbed/perf.sh                                     # L9 JSON
sudo testbed/soak.sh 15                                  # L10
testbed/matrix/run.sh                                    # L11 (7 kernels)
MATRIX_VM=oxmoat-debian12 testbed/matrix/run.sh current  # distro kernels
testbed/check-matrix.sh                                  # feature ID coverage
sudo oxmoat selftest bpf                                 # BPF_PROG_TEST_RUN cases for the C programs
cargo llvm-cov -p oxmoat-core --summary-only --fail-under-lines 85
```

Feature → test mapping: [testbed/TEST-MATRIX.md](testbed/TEST-MATRIX.md).
Observability contract (logs, events, metrics): [OBSERVABILITY.md](OBSERVABILITY.md).

Tetragon policies can carry Oxmoat-only behavior in `metadata.annotations`; `spec` stays exactly
Tetragon's, so the same file loads in both products:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: k8s-pki
  annotations:
    oxmoat.dev/mode: enforce
    oxmoat.dev/selector-modes: "0=audit,1=enforce"
    oxmoat.dev/severity: critical
    oxmoat.dev/min-enforcement: lsm
    oxmoat.dev/require-enforcement: "true"
    oxmoat.dev/owner: platform-security
    oxmoat.dev/runbook: https://runbooks.example/k8s-pki
spec:
  kprobes:
    - call: security_file_open
      # ... unchanged Tetragon selectors ...
```

Unknown `oxmoat.dev/*` keys are validation errors; other annotations are ignored.

M11 commands:

```bash
oxmoat snapshot -o baseline.yaml                    # capture (Linux)
oxmoat run --policy-dir /etc/oxmoat/policies.d \
  --baseline detect=baseline.yaml --ports-interval 60
oxmoat mode get                                     # /run/oxmoat.sock, root only
oxmoat mode set enforce --policy k8s-pki
oxmoat mode set audit                               # agent level
oxmoat audit report --events /var/log/oxmoat/events.jsonl
oxmoat ports --json
```

## Install

### Static binary

```bash
sudo install -D -m 0755 target/aarch64-unknown-linux-musl/release/oxmoat /usr/local/bin/oxmoat
sudo install -D -m 0644 policies/default.yaml /etc/oxmoat/policy.yaml
sudo oxmoat doctor
sudo oxmoat run --policy /etc/oxmoat/policy.yaml        # audit by default
```

### systemd

`scripts/install.sh` copies the binary, unit, default policy and env file. It never enables or
starts the unit unless `--now` is passed; `--uninstall` removes them again (a modified policy is
kept). `--destdir` stages an install without touching the running system.

```bash
sudo scripts/install.sh                 # install, do not start
sudo scripts/install.sh --now           # enable + start oxmoat.service
sudo scripts/install.sh --uninstall
```

The unit (`deploy/systemd/oxmoat.service`) runs as `Type=simple`, restarts on failure, sends
events to the journal (stdout), and hardens the service with `ProtectSystem=strict`,
`ProtectHome=read-only`, `NoNewPrivileges`, `LimitMEMLOCK=infinity` and exactly the eBPF
capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_SYS_RESOURCE`, `CAP_SYS_PTRACE`,
`CAP_DAC_READ_SEARCH`). Use `deploy/systemd/oxmoat.env` for `RUST_LOG`. For file sinks, the unit
creates `/var/log/oxmoat` via `LogsDirectory=oxmoat`.

### Kubernetes

The Helm chart `deploy/helm/oxmoat` is the source of truth; `deploy/k8s/` is its default render
as plain YAML.

```bash
helm install oxmoat deploy/helm/oxmoat --namespace oxmoat --create-namespace
# Without Helm:
kubectl apply -f deploy/k8s/
```

That creates the `oxmoat` namespace, a ServiceAccount with no RBAC and no API token, the agent
config and policy ConfigMaps, a headless metrics Service and a DaemonSet with `hostPID: true`.
The default security context is **capability-only** (`privileged: false`): all capabilities are
dropped except `BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_RESOURCE`, `SYS_PTRACE` and
`DAC_READ_SEARCH`, with a read-only root filesystem and read-only host mounts
(`/sys/kernel/{btf,debug,tracing,security}`, `/sys/fs/bpf`, `/etc/kubernetes`,
`/var/lib/{etcd,kubelet,containerd,docker}`, `/etc/ssh`). The agent never writes `/sys/fs/bpf`.
Startup, liveness (`/healthz`) and readiness (`/readyz`) probes, the 256 MiB memory limit,
all-taint tolerations and the `system-node-critical` priority class are set by default.
`securityContext.privileged: true` is the documented escape hatch for kernels or runtimes that
reject the capability-only path. The vm-test scenario `container-image-caps` runs the image with
exactly this security context and checks that the agent attaches and reports events.

`deploy/k8s/` is generated by `scripts/render-k8s.sh` (`--check` verifies it); do not edit it by
hand.

### gVisor sandboxes

Inside a gVisor (`runsc`) sandbox the host kernel sees only the Sentry's own
syscalls, so eBPF cannot see the workload. Oxmoat acts as the consumer of
gVisor's seccheck `remote` sink (like Falco's gVisor integration) and maps its
points onto the same events and policies.

```bash
# 1. Write the sandbox-side session config (all points the mapper understands)
oxmoat gvisor config --socket /run/oxmoat/gvisor.sock \
  > /etc/oxmoat/gvisor-pod-init.json

# 2. Point the runtime at it (Docker/podman; containerd and GKE recipes are
#    in deploy/gvisor/README.md)
sudo runsc install --runtime=runsc-oxmoat -- \
  --pod-init-config=/etc/oxmoat/gvisor-pod-init.json

# 3. Start the agent with the listener (root-only socket, root peer by default)
sudo oxmoat run --policy policies/kubernetes/control-plane-node.yaml \
  --gvisor-socket /run/oxmoat/gvisor.sock
```

`/readyz` reports `gvisor{listening,connections,sandboxes,...}` and `/metrics`
exposes `oxmoat_gvisor_*` counters. gVisor events are always `mode: audit`
because the remote sink is asynchronous: a matching block rule records
`would_block: true` with `reason: gvisor_async`; real blocking inside a sandbox
must use gVisor's own seccomp/`runsc` options. The source is off unless
`--gvisor-socket` (or `gvisor.enabled: true` in the AgentConfig) is set.
See DESIGN §26 and `deploy/gvisor/`.

### Firecracker hosts

Oxmoat detects jailer escapes without configuration changes on a node that
runs Firecracker. The default `firecracker:` section watches `/srv/jailer`
(configurable with `chrootBaseDirs`) and recognises the jail from the pivoted
root in `/proc/<pid>/mountinfo`, the `--id` argv, and the namespace/uid drop.
`oxmoat firecracker list [--json]` shows live jails and their per-thread
seccomp state; `/readyz` and `/metrics` expose the same. F1 (exec), F3 (file
access outside the jail root) and F5 (namespace/root change) can enforce on
kernels with BPF LSM; everything else is audit-only. See DESIGN.md §27 and
SAFETY.md for the exact limits.

### Install with Helm

The chart (Helm 3, `apiVersion: v2`, Kubernetes >= 1.25) deploys the capability-only DaemonSet,
a no-RBAC ServiceAccount, the agent and policy ConfigMaps (inline values, an existing ConfigMap, or
both), a headless or ClusterIP metrics Service, and an optional ServiceMonitor, PodMonitor and
NetworkPolicy. Every value is covered by a draft-07 JSON schema, so unknown keys and bad values fail
`helm lint` and `helm template` instead of rendering silently.

```bash
helm lint --strict deploy/helm/oxmoat
helm install oxmoat deploy/helm/oxmoat --namespace oxmoat --create-namespace
helm test oxmoat --namespace oxmoat
```

Start in `audit` (the default). `values.mode` is the agent-level cap: a policy whose own document
says `mode: enforce` only enforces when the cap is `enforce`. The chart README
(`deploy/helm/oxmoat/README.md`) explains why each capability is needed and lists every value,
with examples (enforce, Prometheus Operator, existing ConfigMaps, gVisor, air-gapped) and
GKE/EKS/AKS notes. CI and `testbed/verify.sh` lint the chart and every example, check that bad
values are rejected, diff the renders against the goldens, and check that `deploy/k8s` matches the
chart.

The image is built from `deploy/Containerfile` (`FROM scratch`):

```bash
podman build -f deploy/Containerfile -t localhost/oxmoat:dev \
  --build-arg BINARY=target/aarch64-unknown-linux-musl/release/oxmoat \
  --build-arg POLICY=policies/default.yaml .
```


## Policies

Two document formats load side by side:

- **Tetragon `TracingPolicy`** (`apiVersion: cilium.io/v1alpha1`) — the documented
  format. The supported subset is kprobes, LSM hooks, syscall tracepoints and the
  libpam uprobes, with `matchArgs` (path and integer operators), `matchBinaries`,
  `matchNamespaces` and `matchActions` (`Post`, `NoPost`, `Sigkill`, `Override`,
  `NotifyEnforcer`). Anything else is a validation error naming its YAML path.
- **Native `oxmoat.dev/v1alpha1 Policy`** — the internal IR, still accepted and used
  by the shipped examples.

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: k8s-pki
spec:
  lsmhooks:
    - hook: file_open
      args: [{ index: 0, type: file }]
      selectors:
        - matchArgs:
            - { index: 0, operator: Prefix, values: [/etc/kubernetes/pki] }
          matchActions: [{ action: Post }]
```

The hook name is semantic, not an attach point: the agent picks LSM, `fmod_ret`,
kprobe override or kill-only from what the running kernel can do (DESIGN §16), and
`/readyz`, `doctor` and the translation report name the rung per rule. A policy only
enforces when the agent mode is `enforce` **and** the policy does not carry the
annotation `oxmoat.dev/mode: audit`; the most conservative level wins.

```bash
oxmoat policy check policies/kubernetes/pki.tetragon.yaml     # validate + translation summary
oxmoat policy translate policies/container/escape.tetragon.yaml --json  # per-selector report
oxmoat policy compile policies/default.yaml --arch aarch64
oxmoat run --config /etc/oxmoat/oxmoat.yaml --policy-dir /etc/oxmoat/policies.d
oxmoat run --policy policies/default.yaml --event-format tetragon
```

`AgentConfig` (`kind: AgentConfig`) carries agent settings — mode, sinks, listen
address, limits, event format, policy directory and the Oxmoat-only `containerExec`
and `ssh` detectors — separately from rule policies. `--event-format tetragon`
writes Tetragon-compatible `process_exec`/`process_kprobe`/`process_uprobe` JSON
with Oxmoat-only fields under `oxmoat`; the default remains the native schema.

## Operating

Oxmoat exposes a deliberately small local endpoint (loopback by default;
`--listen off` disables it). It is GET-only, reads at most 4 KiB of request
head, never reads a request body, times out after 2 s, serves at most 16
connections and closes every connection.

```bash
oxmoat run --policy /etc/oxmoat/policy.yaml --listen 127.0.0.1:9464
curl -sS localhost:9464/healthz      # 200 while the event loop ticks (<10 s)
curl -sS localhost:9464/readyz       # 200 + JSON attach-plan summary when ready
curl -sS localhost:9464/metrics      # Prometheus text exposition 0.0.4
```

`/healthz` answers 503 when the event loop has not ticked for 10 s; `/readyz`
answers 503 until policies are loaded and the attach plan is applied. `/metrics`
has a bounded label set (`oxmoat_events_total{kind,action,source,severity}`,
`oxmoat_events_dropped_total{reason}`, `oxmoat_verdicts_total{action}`,
`oxmoat_attach_method{feature,method,degraded}`,
`oxmoat_enforce_method{rule,method}`, counters/gauges for programs, rules,
mode, break-glass, the process cache, sink errors and the last event-loop tick)
plus `oxmoat_build_info{version,commit,target,static}` and
`oxmoat_kernel_info{release,arch}`.

Logs use `tracing`: JSON on stderr by default when stderr is not a TTY
(systemd/Kubernetes/CI), text on an interactive terminal. `RUST_LOG` or
`--log-level` controls verbosity; `--log-format json|text` forces a format.
Events are never written to the log stream. A periodic `stats` INFO line
(default every 60 s, `--stats-interval`) mirrors the kernel counters:

```json
{"level":"INFO","fields":{"message":"stats","events_read":41,"kernel_events":41,
 "kernel_drops":0,"watch_matches":0,"syscall_rate_limited":0,"blocked":0,
 "killed":0,"process_cache_entries":2},"target":"oxmoat::loader"}
{"level":"INFO","fields":{"message":"attach plan",
 "plan":"exec=tracepoint files=fentry ssh=uprobe syscalls=raw_tp ..."}}
```

Each attached feature logs one INFO line with its method; every downgrade logs
WARN with the rule name. **Break-glass:** `SIGUSR1` sets the kernel flag checked
on every verdict, so everything becomes observe immediately; a WARN and an
`agent` event are emitted. Either stop the agent or send `SIGINT` to end
enforcement; nothing is pinned, so the programs disappear with the process.
Cgroup egress and device rules live in an `AgentConfig` (`--config`) and are scoped
to one explicit cgroup v2 directory:

```yaml
apiVersion: oxmoat.dev/v1alpha1
kind: AgentConfig
mode: enforce
egress:
  cgroup: /sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice
  rules:
    - {cidr: 169.254.169.254/32, ports: [80, 443], action: block}   # metadata service
devices:
  cgroup: /sys/fs/cgroup/system.slice
  rules:
    - {kind: char, major: "195", minor: "*", access: rw, action: block}  # no NVIDIA nodes
```

`oxmoat doctor` reports `cgroup_v2`, `compat_syscalls` (a warning-level note: the
kernel accepts 32-bit syscalls; Oxmoat kills/alerts them but does not model them),
`compat_guard` (the arch's BTF compat marker was resolved), `page_size` and
`byte_order`; `testbed/preflight.sh` gives the same picture read-only.

See [SAFETY.md](SAFETY.md) and the [testbed](testbed/README.md) for the full
safety argument and the verification commands.

## Usage

```bash
sudo ./target/release/oxmoat run --policy policies/default.yaml          # audit
sudo ./target/release/oxmoat run --policy policies/kubernetes/control-plane-node.yaml --mode enforce
sudo ./target/release/oxmoat run --config /etc/oxmoat/oxmoat.yaml --policy-dir /etc/oxmoat/policies.d
oxmoat policy check policies/default.yaml
oxmoat policy translate policies/container/escape.tetragon.yaml
oxmoat doctor
```

Events are written as JSON Lines:

```json
{"v":1,"kind":"container_exec","action":"observed","severity":"high",
 "process":{"pid":91822,"comm":"sh","exe":"/bin/sh"},"parent":{"comm":"runc:[2:INIT]"},
 "container":{"id":"3f1c…","runtime":"containerd"},"via":"kubectl/crictl exec"}
```

## Layout

| Crate | Purpose |
|---|---|
| `oxmoat-common` | `no_std` types shared between the kernel and user space |
| `oxmoat-ebpf` | Rust eBPF programs: fork/exit tracepoints, kprobe override rung, libpam uprobes, cgroup egress/device |
| `oxmoat-ebpf-c` | CO-RE C programs: exec, file and syscall hooks (LSM/fentry/kprobe/tracepoint variants), statically linked with the Rust object |
| `oxmoat-ebpf-fmod` | `fmod_ret/security_*` variants loaded by the raw BPF syscall loader |
| `oxmoat-core` | Platform-independent logic: policy, decoding, detectors, gVisor wire/event mapping |
| `oxmoat` | Agent and CLI (including the gVisor `SOCK_SEQPACKET` listener) |
| `third_party/gvisor` | Pinned seccheck `.proto` files and Apache-2.0 LICENSE |

Deployment artifacts live in `deploy/`: `Containerfile`, `helm/oxmoat`, `k8s/*.yaml`,
`gvisor/` (runtime/pod-init recipes), `systemd/oxmoat.service` and `systemd/oxmoat.env`. `scripts/install.sh` installs the host
(systemd) variant. Verification lives in [testbed/](testbed/README.md); the safety
argument is [SAFETY.md](SAFETY.md).

## License

Source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md): free for
personal, research, educational and other noncommercial use. **Commercial use requires a paid
license**: see [COMMERCIAL.md](COMMERCIAL.md).

The eBPF kernel programs (`oxmoat-ebpf`, `oxmoat-ebpf-fmod`, `oxmoat-ebpf-c`) are GPL-2.0-only,
which the kernel requires for GPL-only helpers and BPF LSM programs; `oxmoat-common` is under
either license. Releases up to 0.2.0 were published under MIT OR Apache-2.0 and keep those
terms.
