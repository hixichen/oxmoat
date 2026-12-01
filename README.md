# Oxmoat

**A Rust + eBPF moat around your Linux hosts and Kubernetes control plane.**
See every syscall. Block the ones that matter.

Oxmoat is a node agent built on [Aya](https://aya-rs.dev) (pure-Rust eBPF). It watches
security-relevant kernel activity and can block it using BPF LSM.

> Status: early development (design v0.1). See [DESIGN.md](DESIGN.md).

## Features

| Capability | Observe | Enforce |
|---|---|---|
| System call monitoring (filtered by syscall, container/host scope, rate-limited) | ✅ | ✅ block / kill |
| Host file monitoring: Kubernetes PKI (`/etc/kubernetes/pki`), kubeconfigs, etcd, kubelet PKI | ✅ | ✅ |
| Container filesystem folders (binary drift, service-account tokens, `/etc`) | ✅ | ✅ |
| sshd config / host keys / `authorized_keys` / PAM config changes | ✅ | ✅ |
| SSH authentication results (libpam uprobes) | ✅ | — |
| Container exec from outside the app's process tree (`kubectl exec`, `crictl exec`, `nsenter`) | ✅ | ✅ |

Enforcement defaults to **audit mode** (`would_block: true` in events). It is switched on per rule or globally.

## Requirements

- Linux ≥ 5.15, x86_64 or aarch64, with BTF (`/sys/kernel/btf/vmlinux`)
- For enforcement: `CONFIG_BPF_LSM=y` and `bpf` in the `lsm=` boot parameter
- Root, or capabilities `CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE`

Run `oxmoat doctor` to check a node.

## Build

```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # 0.13.0; CI downloads the pinned prebuilt instead
cargo build --release               # builds the eBPF object and embeds it in the agent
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

```bash
kubectl apply -f deploy/k8s/
```

That creates the `oxmoat` namespace, a ServiceAccount with no RBAC (no API access), the policy
ConfigMap and a DaemonSet with `hostPID: true`, `privileged: true`, read-only host mounts
(`/sys/kernel/btf`, `/sys/kernel/debug`, `/sys/kernel/tracing`, `/sys/kernel/security`,
`/etc/kubernetes`, `/var/lib/{etcd,kubelet,containerd,docker}`, `/etc/ssh`) and a writable
`/sys/fs/bpf`. It tolerates all taints so control-plane nodes are covered; events go to stdout.
Edit `deploy/k8s/configmap.yaml`, then `kubectl rollout restart ds/oxmoat -n oxmoat`.

The image is built from `deploy/Containerfile` (`FROM scratch`):

```bash
podman build -f deploy/Containerfile -t localhost/oxmoat:dev \
  --build-arg BINARY=target/aarch64-unknown-linux-musl/release/oxmoat \
  --build-arg POLICY=policies/default.yaml .
```


## Usage

```bash
sudo ./target/release/oxmoat run --policy policies/default.yaml          # audit
sudo ./target/release/oxmoat run --policy policies/k8s-control-plane.yaml --mode enforce
oxmoat policy check policies/default.yaml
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
| `oxmoat-ebpf` | eBPF programs (tracepoints, LSM, kprobes, uprobes) |
| `oxmoat-core` | Platform-independent logic: policy, decoding, detectors |
| `oxmoat` | Agent and CLI |

Deployment artifacts live in `deploy/`: `Containerfile`, `k8s/*.yaml`, `systemd/oxmoat.service`
and `systemd/oxmoat.env`. `scripts/install.sh` installs the host (systemd) variant.

## License

Dual-licensed: the user-space code is Apache-2.0 or MIT; the eBPF programs are GPL-2.0, which the kernel requires for LSM and helper access.
