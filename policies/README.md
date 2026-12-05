# Oxmoat policy library

Ready-to-use policies, grouped by what they protect. Every file here:

- loads with `oxmoat policy check <file>` and is pinned by a test
  (`oxmoat-core/tests/examples.rs`, `golden.rs`), so a sample can never rot;
- starts in **audit**: it reports `would_block: true` and never blocks or kills
  until you promote it;
- opens with a comment block: what it detects, why, and how to enforce it.

The full guide (formats, every rule kind, rollout, troubleshooting) is
[docs/POLICY.md](../docs/POLICY.md).

## Layout

```
policies/
├── default.yaml            built-in default (installed to /etc/oxmoat/policy.yaml)
├── kubernetes/             control-plane secrets, kubeconfigs, exec into pods
├── container/              kernel attack surface, escapes, drift, runtime sockets
├── host/                   node-wide baseline, sshd, credential files
├── sandbox/                Firecracker microVM hosts
├── agent-config/           AgentConfig documents (node settings, detectors, sinks)
└── baseline/               process baseline for drift detection
```

Every file uses `apiVersion: oxmoat.dev/v1alpha1`; the `kind` says the format:

- `Policy`: Oxmoat's native rule document.
- `TracingPolicy`: Cilium Tetragon's schema. **Bring your Tetragon policies as
  they are**: change only `apiVersion: cilium.io/v1alpha1` to
  `oxmoat.dev/v1alpha1` (or leave it; both are accepted and translate
  identically). `oxmoat policy translate <file>` shows how each selector maps to
  a kernel hook.
- `AgentConfig` and the baseline document configure the node, not rules.

Test fixtures and the rest of the Tetragon translation corpus are not samples
and live in [`testbed/policies/`](../testbed/policies/).

## Catalog

| File | Kind | Detects | Enforce action |
|---|---|---|---|
| [`default.yaml`](default.yaml) | Policy | Risky syscalls (ptrace, module load, bpf, mount, namespaces, kexec), runtime config writes, container binary drift and SA-token reads | `block` ptrace in containers |
| [`kubernetes/control-plane-node.yaml`](kubernetes/control-plane-node.yaml) | Policy | `default.yaml` plus control-plane PKI, kubeconfigs and etcd data, with `allow_exe` for the control-plane binaries | `block` ptrace in containers; file rules observe |
| [`kubernetes/control-plane-pki.yaml`](kubernetes/control-plane-pki.yaml) | Policy | PKI, kubeconfigs and etcd data only | observe (switch rules to `block` to enforce) |
| [`kubernetes/kubectl-exec.yaml`](kubernetes/kubectl-exec.yaml) | Policy | `kubectl exec` / `docker exec` / `nsenter` into a container (`containerExec`) | `block` |
| [`kubernetes/pki.yaml`](kubernetes/pki.yaml) | TracingPolicy | Opens under `/etc/kubernetes/pki` | observe |
| [`kubernetes/kubeconfig.yaml`](kubernetes/kubeconfig.yaml) | TracingPolicy | Opens under `/etc/kubernetes` | observe |
| [`kubernetes/serviceaccount-token.yaml`](kubernetes/serviceaccount-token.yaml) | TracingPolicy | Service-account token reads from inside a container | observe |
| [`container/kernel-guard.yaml`](container/kernel-guard.yaml) | Policy | ptrace, module loading and bpf from containers | `block` |
| [`container/kernel-guard-tracing.yaml`](container/kernel-guard-tracing.yaml) | TracingPolicy | Same as `kernel-guard.yaml`, TracingPolicy format | `Override` → `block` |
| [`container/drift-token.yaml`](container/drift-token.yaml) | Policy | Binary drift under `/usr/bin` etc. and SA-token reads, by in-container path | observe |
| [`container/escape.yaml`](container/escape.yaml) | TracingPolicy | Escape signals: setns/unshare/mount from containers, open_by_handle_at, module/bpf/kexec/keyctl/userfaultfd, core_pattern and runtime-socket opens | observe |
| [`container/runtime-sockets.yaml`](container/runtime-sockets.yaml) | TracingPolicy | Opens of the Docker, containerd and CRI-O sockets | `Override` → `block` |
| [`container/mount-block.yaml`](container/mount-block.yaml) | TracingPolicy | `mount` from a non-host mount namespace (needs the LSM rung) | `Override` → `block` |
| [`host/audit-baseline.yaml`](host/audit-baseline.yaml) | Policy | Broad observe-only baseline: install this first on any node | observe |
| [`host/sshd-protection.yaml`](host/sshd-protection.yaml) | Policy | sshd config, host keys, authorized_keys, PAM; failed/successful logins | observe |
| [`host/sensitive-files.yaml`](host/sensitive-files.yaml) | TracingPolicy | Opens of `/etc/shadow`, `/etc/gshadow`, root's authorized_keys | observe |
| [`sandbox/firecracker-escape.yaml`](sandbox/firecracker-escape.yaml) | TracingPolicy | Syscalls a jailed Firecracker VMM never needs (Tetragon-expressible subset) | observe |
| [`agent-config/agent-config.yaml`](agent-config/agent-config.yaml) | AgentConfig | Every node setting: mode, sinks, limits, detectors, ports, cgroup egress/devices | — |
| [`agent-config/firecracker-node.yaml`](agent-config/firecracker-node.yaml) | AgentConfig | Firecracker jailer detector (F1–F10) | built-in `block` rules |
| [`agent-config/gvisor-node.yaml`](agent-config/gvisor-node.yaml) | AgentConfig | gVisor (runsc) seccheck source | — |
| [`baseline/process-baseline.yaml`](baseline/process-baseline.yaml) | Baseline | Known executables, for `--baseline detect=FILE` | — |

## Using a sample

```bash
oxmoat policy check policies/container/kernel-guard.yaml       # validate
oxmoat policy compile policies/container/kernel-guard.yaml     # see the kernel maps
oxmoat policy translate policies/container/escape.yaml # selector → kernel hook

# Install: copy into the policy directory the agent loads
sudo install -m 0644 policies/container/kernel-guard.yaml /etc/oxmoat/policies.d/
```

On Kubernetes, put the files in the chart's `policies` value (see
`deploy/helm/oxmoat/README.md`).

## From audit to enforce

1. Run in audit until the events show no legitimate workload matching
   (`would_block: true` records are exactly what enforce would stop).
2. Promote one document: set `mode: enforce` in a native file, or
   `oxmoat.dev/mode: enforce` in a Tetragon file's annotations.
3. Start the agent with `--mode enforce` (the agent-wide cap; with every policy
   still in audit nothing blocks), or switch at runtime:
   `oxmoat mode set enforce --policy <name>`.
   The name is the file stem for native files (`kernel-guard`) and
   `metadata.name` for Tetragon files.
4. Roll back with `oxmoat mode set audit`; in an emergency `kill -USR1 <agent pid>`
   engages break-glass (every verdict allows until the agent restarts).

## Writing a new sample

- Put it in the category it protects; name it after the threat, not the
  mechanism. Use `apiVersion: oxmoat.dev/v1alpha1` for every kind.
- Start the file with the standard header: what it detects, why, false-positive
  notes, and how to enforce it.
- Keep it in audit.
- Add it to the table above and to `oxmoat-core/tests/examples.rs`;
  `testbed/doc-check.sh` fails if a file here is missing from either.
