# oxmoat Helm chart

Deploys the Oxmoat runtime security agent as a DaemonSet: one pod on every
Linux node, watching host and container syscalls, file and exec events through
eBPF, with `audit` mode as the default.

The chart is the source of truth for the Kubernetes deployment. `deploy/k8s/`
is generated from this chart by `scripts/render-k8s.sh`; `deploy/helm/oxmoat/tests/golden/`
holds the renders that CI diffs. Do not edit `deploy/k8s/` by hand.

## What it deploys

| Object | Purpose |
|---|---|
| `Namespace` | Optional (`namespace.create`), only when the release namespace is not `default`. |
| `ServiceAccount` | No RBAC, token not automounted: the agent never calls the Kubernetes API. |
| `ConfigMap` `<name>-config` | `oxmoat.yaml` agent config rendered from `mode`, `listen`, `agentConfig`. Skipped when `agentConfig.existingConfigMap` is set. |
| `ConfigMap` `<name>-policies` | Inline `policies` plus `extraPolicies`, loaded with `--policy-dir`. Skipped when there are no inline policies. |
| `Service` `<name>-metrics` | ClusterIP or headless metrics endpoint on port 9464. |
| `DaemonSet` `<name>` | The agent, with the security posture below. |
| `ServiceMonitor` / `PodMonitor` | Optional, only when enabled and `monitoring.coreos.com/v1` is installed. |
| `NetworkPolicy` | Optional, ingress to the metrics port only. |
| Test `Pod` | `helm.sh/hook: test`; checks `/readyz` through the metrics Service. |

## Prerequisites

- Kubernetes **1.25+**, Helm 3, Linux nodes.
- Kernel **5.8+** for the BPF ring buffer. BTF (`/sys/kernel/btf/vmlinux`) for
  CO-RE relocations; without it the agent starts but disables the affected
  features with a WARN.
- **BPF LSM optional.** With `lsm=bpf` on the kernel command line the agent
  attaches file/exec LSM hooks. Without it, it falls back to `fentry`/`fmod_ret`
  or kprobes; file *blocking* may be unavailable (DESIGN sections 14 and 23).
  The attach plan and every downgrade are reported by `/readyz`, `doctor` and
  the startup `capabilities` event.
- cgroup v2 for per-cgroup egress/device rules.
- A namespace that permits host-level pods: the pod uses `hostPID`, host
  `hostPath` mounts and an explicit privileged-adjacent capability set. For
  Pod Security Admission label the namespace
  `pod-security.kubernetes.io/enforce=privileged`.
- The agent image is a static binary on `scratch` (no shell, libc or package
  manager).

## Install, upgrade, uninstall

```bash
# Namespace is created from values.namespace (default: the release namespace).
helm install oxmoat deploy/helm/oxmoat --namespace oxmoat --create-namespace

# Audit first. Confirm the events, then enforce one policy.
helm upgrade --install oxmoat deploy/helm/oxmoat \
  --namespace oxmoat --atomic --wait

helm test oxmoat --namespace oxmoat

helm uninstall oxmoat --namespace oxmoat
```

In an air-gapped cluster mirror `tests.image.repository` (busybox) or set
`tests.enabled=false`; the test pod is the only object that needs another image.

`helm uninstall` needs no cleanup step: the agent never pins programs or maps,
so every program disappears when the pod exits, including on `SIGKILL`.

Static manifests, for clusters without Helm:

```bash
kubectl apply -f deploy/k8s/
```

Regenerate them after changing the chart:

```bash
scripts/render-k8s.sh          # rewrite deploy/k8s/
scripts/render-k8s.sh --check  # fail if deploy/k8s/ is stale
```

## Security context and why

The defaults are least privilege where the agent's documented needs allow it:

| Setting | Default | Why |
|---|---|---|
| `privileged` | `false` | The explicit capability set below is enough for BPF on kernels that support it. Set `true` only when the runtime/kernel rejects the unprivileged path (some hardened container runtimes, or kernels that require a privileged attach); the README's troubleshooting section explains how to confirm it. |
| `runAsUser` / `runAsGroup` | `0` / `0` | BPF map/program creation and host `/proc` access are root-only. The values schema refuses a non-zero UID. |
| `readOnlyRootFilesystem` | `true` | The scratch image is immutable. Only an `emptyDir` at `/run` is writable, for the root-only mode socket. |
| `allowPrivilegeEscalation` | `false` | The agent uses no setuid/setcap path. It is forced to `true` by Kubernetes when `privileged: true`. |
| `seccompProfile.type` | `Unconfined` | `bpf(2)` and `perf_event_open` are filtered by the container-runtime default seccomp profile unless the process has `CAP_SYS_ADMIN`. Kubernetes cannot extend a seccomp profile, so the default must be `Unconfined`; the capability drop, read-only root filesystem and host mounts are the compensating controls. |
| `appArmorProfile` | empty | Optional node AppArmor profile (`runtime/default`, `localhost/<profile>`). Applied as the pod annotation before 1.30 and in `securityContext` from 1.30. |
| `capabilities.drop` | `ALL`, then add below | Every capability must be justified. |
| `capabilities.add` | `BPF PERFMON SYS_ADMIN SYS_RESOURCE SYS_PTRACE DAC_READ_SEARCH` | See the next table. |

Capability set, matching `deploy/systemd/oxmoat.service` and DESIGN section 10:

| Capability | Used for |
|---|---|
| `BPF` | `bpf(2)`: loading programs and creating maps (`CAP_BPF`). |
| `PERFMON` | `perf_event_open` for tracepoint/kprobe/uprobe attach and the `PerfEventArray` fallback; BPF link creation for tracing programs. |
| `SYS_ADMIN` | BPF LSM and `bpf_raw_tracepoint_open` attach paths that the kernel still gates on `CAP_SYS_ADMIN`; the probe verifies each attach with a real load+attach. |
| `SYS_RESOURCE` | Raising `RLIMIT_MEMLOCK` and the locked-memory accounting for BPF maps on kernels where the memcg bypass is not available. |
| `SYS_PTRACE` | Reading `/proc/<pid>/ns/*`, `/proc/<pid>/maps` and memory-related metadata for other processes (container-escape and Firecracker detectors), and validating peer credentials. |
| `DAC_READ_SEARCH` | Reading host files whose owner is not root, for example an etcd data directory owned by the `etcd` user. Without it those default file rules produce permission errors. |

`CAP_MAC_ADMIN` is not needed for BPF LSM on the tested kernels; `CAP_SYS_MODULE`
is never needed (no modules); `CAP_NET_ADMIN` is not used (no nftables).

**`hostPID: true` is required.** Policy paths and events are host paths, but
`/proc` enrichment (exec/cmdline/container id), the process baseline,
Firecracker jail discovery, the port inventory and peer-credential matching all
read host pids. Without the host PID namespace the agent only sees its own
namespace and those features are blind. Set `hostPID: false` only for a
deliberately reduced deployment, and expect degraded detection.

**Host mounts are read-only.** They are mounted at their real host paths so
policy paths, inotify keys and events match what the host wrote: BTF, debugfs,
tracefs, securityfs (to read `/sys/kernel/security/lsm`), `/sys/fs/bpf`
(compatibility; the agent never writes it), `/etc/kubernetes`, `/etc/ssh`,
`/var/lib/{etcd,kubelet,containerd,docker}`. `scripts/render-k8s.sh` and the
Rust tests reject `/`, `/proc`, `/dev`, `/etc`, `/usr`, `/var`, `/sys` and the
repository path. The single exception is the opt-in gVisor socket directory
(`gvisor.enabled=true`): a dedicated `/run/...` path mounted read-write so
`runsc` can connect; it is not a host system directory.

**No RBAC.** The agent source contains no Kubernetes client; the ServiceAccount
mounts no token and the chart ships no Role/ClusterRole. Add RBAC only if you
add your own log shipper or operator.

**Memory.** `resources.limits.memory: 256Mi` is the hard budget from DESIGN
section 11.1: BPF map memory is charged to the pod cgroup, so exceeding it
OOM-kills the agent pod, not the node. Keep the limit at 256Mi unless the
design is re-measured.

## Values

Every value is validated by `values.schema.json` (draft-07): wrong types,
unknown top-level keys, a non-`linux` node selector, `latest`, a writable host
mount and out-of-range numbers fail `helm lint`/`helm template` instead of
silently rendering.

| Value | Default | Description |
|---|---|---|
| `nameOverride` | `""` | Override the chart name in resource names. |
| `fullnameOverride` | `""` | Override the fully qualified resource name. |
| `namespace.create` | `true` | Create the Namespace object. |
| `namespace.name` | `""` | Namespace to create; defaults to the release namespace. `default` creates nothing. |
| `image.repository` | `ghcr.io/hixichen/oxmoat` | Image repository. |
| `image.tag` | `""` | Tag; defaults to `Chart.appVersion`. `latest` is rejected. |
| `image.digest` | `""` | `sha256:...` digest; takes precedence over the tag. |
| `image.pullPolicy` | `IfNotPresent` | Pull policy. |
| `image.imagePullSecrets` | `[]` | Pull secrets (`name` entries). |
| `mode` | `audit` | Agent-level cap: `audit` or `enforce`. |
| `policies` | one audit policy | Map of file base name to policy YAML. |
| `extraPolicies` | `[]` | Additional policy documents, rendered as `extra-<n>.yaml`. |
| `existingPolicyConfigMap` | `""` | Existing ConfigMap projected next to the inline policies. |
| `agentConfig.existingConfigMap` | `""` | Existing ConfigMap with an `oxmoat.yaml` key, used instead of the rendered config. |
| `agentConfig.logLevel` | `info` | `--log-level`; `RUST_LOG` wins. |
| `agentConfig.logFormat` | `json` | `json` or `text` on stderr. |
| `agentConfig.statsInterval` | `60` | Seconds between `stats` INFO lines. |
| `agentConfig.eventFormat` | `oxmoat` | Event schema: `oxmoat` or `tetragon`. |
| `agentConfig.requireEnforcement` | `false` | Refuse to start when a block/kill rule cannot be enforced. |
| `gvisor.enabled` | `false` | Enable the gVisor seccheck remote sink. |
| `gvisor.socketDir` | `/run/oxmoat` | Host socket directory, mounted read-write. |
| `gvisor.socket` | `/run/oxmoat/gvisor.sock` | Socket path shared with `runsc`. |
| `gvisor.allowedUid` | `0` | Accepted `SO_PEERCRED` uid. |
| `gvisor.socketGid` | `0` | Socket group owner. |
| `gvisor.maxConnections` | `256` | Maximum concurrent sandbox connections (1-4096). |
| `modeSocket.enabled` | `true` | Root-only Unix socket for `oxmoat mode set`. |
| `modeSocket.path` | `/run/oxmoat.sock` | Mode socket path inside the pod. |
| `listen.address` | `0.0.0.0` | Health/metrics bind address. |
| `listen.port` | `9464` | Health/metrics port. |
| `service.enabled` | `true` | Create the metrics Service. |
| `service.headless` | `true` | `clusterIP: None` (set `false` for a normal ClusterIP). |
| `service.port` | `9464` | Service port. |
| `service.annotations` | `{}` | Service annotations. |
| `metrics.serviceMonitor.enabled` | `false` | Create a ServiceMonitor (requires the Prometheus Operator CRDs). |
| `metrics.serviceMonitor.interval` | `30s` | Scrape interval. |
| `metrics.serviceMonitor.scrapeTimeout` | `10s` | Scrape timeout. |
| `metrics.serviceMonitor.labels` | `{}` | Extra ServiceMonitor labels. |
| `metrics.serviceMonitor.relabelings` | `[]` | Relabeling rules, passed through. |
| `metrics.serviceMonitor.metricRelabelings` | `[]` | Metric relabeling rules, passed through. |
| `metrics.podMonitor.enabled` | `false` | Create a PodMonitor (requires the Prometheus Operator CRDs). |
| `metrics.podMonitor.interval` | `30s` | Scrape interval. |
| `metrics.podMonitor.scrapeTimeout` | `10s` | Scrape timeout. |
| `metrics.podMonitor.labels` | `{}` | Extra PodMonitor labels. |
| `metrics.podMonitor.relabelings` | `[]` | Relabeling rules, passed through. |
| `networkPolicy.enabled` | `false` | Allow ingress only to the metrics port. |
| `networkPolicy.ingressFrom` | `[]` | `NetworkPolicyPeer` sources; empty allows every source on the metrics port. |
| `resources.requests` | `100m` / `128Mi` | CPU/memory requests. |
| `resources.limits` | `500m` / `256Mi` | CPU/memory limits; memory is the DESIGN hard budget. |
| `probes.startup.*` | enabled, 5 s / 5 s / 60 failures | Startup probe on `/healthz`; 300 s budget for slow hosts. |
| `probes.liveness.*` | enabled, 10 s / 30 s / 3 failures | Liveness probe on `/healthz`. |
| `probes.readiness.*` | enabled, 5 s / 10 s / 3 failures | Readiness probe on `/readyz` (attach plan health). |
| `securityContext.privileged` | `false` | Privileged escape hatch; see above. |
| `securityContext.runAsUser` | `0` | Fixed to root by the schema. |
| `securityContext.runAsGroup` | `0` | Container group. |
| `securityContext.readOnlyRootFilesystem` | `true` | Fixed to true by the schema. |
| `securityContext.allowPrivilegeEscalation` | `false` | Forced true only with `privileged`. |
| `securityContext.seccompProfile.type` | `Unconfined` | Required for `bpf(2)`; see above. |
| `securityContext.seccompProfile.localhostProfile` | `""` | Profile name for type `Localhost`. |
| `securityContext.appArmorProfile` | `""` | Optional AppArmor profile. |
| `securityContext.capabilities.drop` | `[ALL]` | Capabilities to drop. |
| `securityContext.capabilities.add` | six eBPF capabilities | See the capability table. |
| `priorityClassName` | `system-node-critical` | Eviction priority for every node agent. |
| `updateStrategy.maxUnavailable` | `10%` | RollingUpdate budget. |
| `minReadySeconds` | `10` | Readiness soak before a rollout continues. |
| `revisionHistoryLimit` | `5` | Retained DaemonSet revisions. |
| `terminationGracePeriodSeconds` | `30` | Above the 2 s SIGINT drain; SIGTERM exits immediately and the kernel detaches everything. |
| `hostPID` | `true` | Required for host `/proc` visibility. |
| `dnsPolicy` | `ClusterFirst` | Pod DNS policy. |
| `nodeSelector` | `{}` | Extra selectors; `kubernetes.io/os: linux` is always added and enforced. |
| `affinity` | `{}` | Passed through. |
| `tolerations` | all taints (`operator: Exists`) | Run on control-plane and custom-tainted nodes. |
| `podAnnotations` | `{}` | Extra pod annotations. |
| `podLabels` | `{}` | Extra pod labels. |
| `extraEnv` | `[]` | Extra `EnvVar` entries. |
| `extraArgs` | `[]` | Extra agent arguments. |
| `extraVolumes` | `[]` | Extra volumes. |
| `extraVolumeMounts` | `[]` | Extra mounts. |
| `hostMounts` | 11 read-only host paths | See the security section; `readOnly` must be true. |
| `serviceAccount.create` | `true` | Create the ServiceAccount. |
| `serviceAccount.name` | `""` | ServiceAccount name; defaults to the fullname. |
| `serviceAccount.annotations` | `{}` | ServiceAccount annotations (for example IRSA). |
| `serviceAccount.automountServiceAccountToken` | `false` | No token; no API calls. |
| `tests.enabled` | `true` | Render the `helm test` pod. Use `--skip-tests` for static manifests. |
| `tests.image.repository` | `docker.io/library/busybox` | Test image with a shell and `wget`. |
| `tests.image.tag` | `1.36.1` | Pin the test image. |
| `tests.image.pullPolicy` | `IfNotPresent` | Test image pull policy. |
| `tests.service` | `""` | Service the test probes; defaults to `<fullname>-metrics`. |

## Examples

The `examples/` directory contains complete values files; all pass
`helm lint --strict`.

**Audit (default).** Nothing blocks; rules emit `would_block` when they match:

```bash
helm install oxmoat deploy/helm/oxmoat --namespace oxmoat --create-namespace
```

**Enforce one policy.** The top-level `mode` is the agent cap; a policy whose
document says `mode: enforce` is promoted, everything else stays audit:

```bash
helm upgrade --install oxmoat deploy/helm/oxmoat -n oxmoat \
  -f deploy/helm/oxmoat/examples/enforce.yaml
```

**Prometheus Operator.** Scrape `/metrics` with a ServiceMonitor or PodMonitor,
optionally restricting ingress to the monitoring namespace:

```bash
helm upgrade --install oxmoat deploy/helm/oxmoat -n oxmoat \
  -f deploy/helm/oxmoat/examples/prometheus-operator.yaml
```

**Existing ConfigMaps.** Keep policies and agent config in GitOps-managed
ConfigMaps. The policy ConfigMap is projected next to any inline policies; the
agent config ConfigMap must contain `oxmoat.yaml`:

```yaml
policies: {}
existingPolicyConfigMap: oxmoat-policies-custom
agentConfig:
  existingConfigMap: oxmoat-config-custom
```

Checksum annotations only cover ConfigMaps rendered by the chart. After
changing an existing ConfigMap, roll the pods with
`kubectl rollout restart ds/oxmoat -n oxmoat`.

**gVisor.** Enable the seccheck remote sink, install `deploy/gvisor/pod-init.json`
on the node, and keep the socket directory dedicated:

```bash
helm upgrade --install oxmoat deploy/helm/oxmoat -n oxmoat \
  -f deploy/helm/oxmoat/examples/gvisor.yaml
```

**Digest-pinned / air-gapped.** See `examples/airgap.yaml`; the digest wins over
the tag.

### GKE, EKS, AKS notes

- **GKE Standard / COS**: the node kernel usually lacks `lsm=bpf`, so file
  blocking falls back or is unavailable; run `doctor --load-all` on one node
  first. GKE **Autopilot** rejects `hostPID`, hostPath mounts and the
  capability set: use Standard nodes. For **GKE Sandbox** (gVisor), use
  `gvisor.enabled=true` and install the pod-init config in the node image.
- **EKS**: AL2023/Bottlerocket nodes have BTF and BPF; `lsm=bpf` may not be on
  the kernel command line, so expect the fentry/fmod_ret or kprobe rungs.
  **Fargate has no node access and cannot run this DaemonSet.**
- **AKS**: Ubuntu 22.04/24.04 nodes with kernel 5.15/6.8 work; Azure Linux
  kernels vary. Use a privileged-PSA namespace, and enable
  `metrics.serviceMonitor.enabled` only if the Prometheus Operator CRDs exist.
- **kind/k3s**: usable for manifest smoke tests, not for kernel coverage. kind
  nodes are containers; the host kernel's BPF LSM and available capabilities
  depend on the container runtime that created the node.

## Troubleshooting

- **CrashLoop with `Operation not permitted` on `bpf()`**: the runtime seccomp
  profile or capability set is rejecting the load. Check `seccompProfile.type`
  is `Unconfined`, the six capabilities are present, then try
  `securityContext.privileged=true` for that node pool.
- **Startup probe timeout on a large node**: loading and attaching every
  program can take tens of seconds. Raise
  `probes.startup.failureThreshold`; the endpoint only starts after attach
  completes, so this is the correct knob, not `initialDelaySeconds`.
- **`/readyz` reports "features with no attached programs"**: the kernel lacks
  BPF LSM/fentry or the runtime rejected the attach. Run
  `kubectl exec ds/oxmoat -n oxmoat -- /oxmoat doctor --load-all` and compare
  with the attach plan in the startup logs. Missing features degrade with a
  WARN; the pod stays running.
- **Pod stuck `ContainerCreating`**: a `hostPath` with `type: Directory` is
  absent on that node (for example tracefs or securityfs). Remove the unused
  mount or change its type in `hostMounts`; do not mount `/`, `/proc`, `/etc`,
  `/sys` or the repository.
- **Events show `would_block` but nothing is blocked**: `mode` is `audit`, or
  the policy document itself says `mode: audit`. Both caps must allow enforce.
- **OOMKilled**: the 256Mi limit is a hard DESIGN budget. Inspect
  `oxmoat_bpf_memlock_bytes` and the kernel `stats` lines; lowering the limit
  is not supported.
- **No metrics in Prometheus**: the ServiceMonitor/PodMonitor are skipped when
  the `monitoring.coreos.com/v1` API is absent; a NetworkPolicy may be blocking
  the scrape; headless Services still produce Endpoints, but the selector must
  match the pod labels.
