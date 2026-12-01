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
cargo install bpf-linker
cargo build --release              # builds the eBPF object and embeds it in the agent
```

On macOS (or any non-Linux machine), only the platform-independent crates build:

```bash
cargo test -p oxmoat-core -p oxmoat-common
cargo run -p oxmoat -- policy check policies/default.yaml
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

## Deploy on Kubernetes

```bash
kubectl apply -f deploy/daemonset.yaml
```

## Layout

| Crate | Purpose |
|---|---|
| `oxmoat-common` | `no_std` types shared between the kernel and user space |
| `oxmoat-ebpf` | eBPF programs (tracepoints, LSM, kprobes, uprobes) |
| `oxmoat-core` | Platform-independent logic: policy, decoding, detectors |
| `oxmoat` | Agent and CLI |

## License

Dual-licensed: the user-space code is Apache-2.0 or MIT; the eBPF programs are GPL-2.0, which the kernel requires for LSM and helper access.
