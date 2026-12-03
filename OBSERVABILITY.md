# Oxmoat observability contract

`oxmoat` emits JSON Lines events on its sinks, JSON `tracing` logs on stderr
(unless `--log-format text`), and Prometheus text on `/metrics`. This file is
the contract; `testbed/obs-check.sh` runs the whole lifecycle on every kernel
in the test bed and fails when any item below is missing, duplicated, or not
valid JSON.

## Lifecycle logs (stable `message` strings)

| Message | Level | Key fields | When |
|---|---|---|---|
| `policy loaded` | INFO | `policy`, `source`, `format`, `mode`, `effective_rules`, `sha256` | once per policy document |
| `mode resolution` | INFO | `requested`, `policies`, `rules` | once, after the attach plan |
| `attach plan` | INFO | `plan`, per-feature methods | once |
| `feature attached` | INFO | `feature`, `method`, `degraded`, `programs` | once per feature with programs |
| `feature has no attached programs` | WARN | `feature`, `method`, `degraded` | a needed feature is blind |
| `rule downgraded to observe …` | WARN | `rule` | capability or `min-enforcement` downgrade |
| `enforcement was requested but no rule resolves to enforce` | WARN | – | startup |
| `policy-level audit downgraded enforcement …` | WARN | `policy`, `rules` | an enforce request meets an audit policy |
| `break glass engaged` | WARN | `signal`, `state` | first `SIGUSR1` (exactly one line per signal) |
| `break glass already engaged; enforcement stays off until restart` | WARN | `signal` | every later `SIGUSR1` |
| `enforcement mode changed` | INFO | `scope`, `policy`, `old`, `new`, `mask`, `peer_pid`, `peer_uid` | every `oxmoat mode set` |
| `shutdown summary` | INFO | `uptime_secs`, `exit_reason`, `kernel_events`, `drops`, `would_block`, `programs_detached` | `SIGINT`/pump stop; the same data is the `agent` `stopped` event |
| `health and metrics endpoint listening` | INFO | `address` | after bind |
| `gvisor listener ready` | INFO | `socket`, `allowed_uid`, `socket_gid`, `max_connections` | the gVisor remote-sink listener bound (DESIGN §26) |
| `gvisor sandbox connected` | INFO | `peer_pid`, `peer_uid`, `version` | a sandbox completed the handshake |
| `gvisor sandbox disconnected` | INFO | `peer_pid`, `peer_uid`, `messages`, `drops`, `unknown`, `reason` | connection ended |
| `gvisor handshake failed` | WARN | `peer_pid`, `peer_uid`, `version`/`error` | bad handshake or version |
| `firecracker SIGSYS hook attached` | INFO | – | SIGSYS F7 hook attached |
| `firecracker escape signal` | WARN | `signal`, `jail`, `pid`, `detail` | every reported signal (one per jail and detector) |
| `oxmoat started` | INFO | `mode`, rule/program counts | once |

A line that is not valid JSON on stderr with `--log-format json` is a contract
violation. Events never appear on stderr.

## Events

Every event carries `mode` (the effective §16.1 mode at emission). Blocked and
`would_block` events also carry `rule`, `policy`, and `enforce_method`. The
kernel sets `header_flags::ENFORCED_RULE` when the rule resolved to enforce at
decision time, so a blocked record read after `mode set audit` still says
`mode: "enforce"`; `reason` explains a verdict that did not enforce
(`break_glass`, `downgraded`).
Exec events report the **new** image: `process.comm` is the basename of the
executed file, and the pre-exec comm is `previous_comm`.

| Kind | Extra required fields |
|---|---|
| `exec` | `exec.filename`, `exec.vpid`, `exec.flags`, `process.comm` = new image |
| `file` | `op`, `path`, `rule`, `mode`, `policy`, `enforce_method` |
| `syscall` | `syscall`, `args`, `rule` (when a policy covers it) |
| `compat_syscall` | `syscall_nr` (raw 32-bit number), `arch`, `rule: "builtin-no-32bit"`, `mode`; no name and no argument decode (DESIGN §23.2) |
| `container_exec` | `via`, `parent`, `exec_session_id` |
| `ssh_auth` / `ssh_session` | `result`, `user`, `rhost`, `pam_func`, `pam_retval` |
| `agent` `started` | `message.policies[]` with `name`, `mode`, `sha256`, `source` |
| `agent` `capabilities` | `message.capabilities`, `message.plan` |
| `agent` `mode_switch` | `message` with `scope`, `policy`, `old`, `new`, `mask`, peers |
| `agent` `break_glass` | `message`, `reason=break_glass`, `mode: "audit"` |
| `agent` `stopped` | `message` JSON with `uptime_secs`, `exit_reason`, `kernel_events`, `drops`, `would_block`, `programs_detached`. On SIGINT the pump first drains every record the kernel already emitted, then writes a final `agent` stats event, then `stopped`, so a kill or block that happened just before shutdown is never lost |
| `container` (gVisor) | `op: start`, `container{id,runtime:gvisor}`, `path` (cwd), `gvisor.point` |
| `process` (gVisor) | `op: clone\|fork`, `process`, `detail`, `gvisor.point` |
| `network` (gVisor) | `op: connect\|bind\|listen\|accept\|socket\|socketpair`, `net{family,proto,addr,port}`, `syscall` |

gVisor events carry `source: "gvisor"`, `mode: "audit"` always, and a `gvisor`
object (`point`, `message_type`, thread/group ids and start times, `cwd`,
`euid`, `is_exec_session`). A matching block/kill rule adds `rule`, `policy`,
`severity`, `would_block: true`, `reason: "gvisor_async"` and
`enforce_method: "gvisor_async"`; the operation itself is never denied
(DESIGN §26.5).
| `process_drift` | `drift.reason` (`new_exe`, `new_parent`, `new_user`, `exe_replaced`), `drift.scope`, `drift.exe` |
| `container_escape` | `signal` (`host_namespace`, `container_mount`, `host_control_write`, …), `detail` |
| `firecracker_escape` | `signal` (`F1_exec` … `F10_host_tamper`), `detail`, `rule` (`firecracker-*`), `policy: builtin`, `mode`; `would_block` for a block rule that did not deny; `firecracker{jail,root,uid,gid,cgroup,seccomp,mnt_ns,pid_ns,net_ns}` |
| `port_listen` / `port_close` | `port.{proto,family,addr,port,exposure,netns,allowed}` |
| `egress` | `net.{family,proto,addr,port}`, `rule: "egress"`, `action`; one record per 64 decisions per CPU |
| `device` | `device.{kind,major,minor,access}`, `rule: "device"`; sampled |

Both formats (`--event-format oxmoat|tetragon`) carry the same information; the
Tetragon subset puts Oxmoat-only fields under `"oxmoat"`.

## Metrics

All names are `oxmoat_*`. No series may repeat a `(name, labelset)`; HELP and
TYPE appear once per name. `testbed/obs-check.sh` parses the entire exposition.

| Metric | Labels | Meaning |
|---|---|---|
| `build_info` | `version, commit, target, static` | build facts |
| `start_time_seconds`, `kernel_info` | – / `release,arch` | identity |
| `events_total` | `kind,action,source,severity` | events emitted; `kind="compat_syscall"` counts 32-bit syscalls |
| `events_dropped_total` | `reason=ringbuf\|rate_limit\|sink` | losses |
| `kernel_events_total`, `kernel_matches_total` | – | kernel counters |
| `kernel_blocked_total`, `kernel_killed_total` | – | kernel-side denials/kills (all rules) |
| `kernel_path_truncated_total` | – | in-container paths the dentry walk could not complete; the matching `path_truncated` event is rate-limited (DESIGN §5.4) |
| `ssh_peer_lookups_skipped_total` | – | SSH events whose remote-host lookup was skipped by the lookup budget (burst 20, then 10/s); `rhost` is empty on those events |
| `verdicts_total` | `rule,action=blocked\|killed\|would_block\|observed` | **policy-rule** outcomes only; agent/drift/escape/port/cgroup events are not counted. Before the first verdict one zero sample `{rule="none",action="observed"}` keeps the family visible (`none` is a sentinel, never an event rule) |
| `attach_method` | `feature,method,degraded` | chosen rung |
| `programs_attached` | `feature,method` | attached programs (labeled) |
| `programs_attached_total` | – | sum |
| `feature_available` | `feature` | 0/1 |
| `feature_programs` | `feature` | attached programs (0 = blind) |
| `attach_failures_total` | `feature,method` | failed attach attempts |
| `enforce_method` | `rule,method` | chosen rung per enforce rule |
| `policies_loaded` | – | documents |
| `policy_load_errors_total` | `reason` | load failures |
| `policy_rules` | `action` | compiled rules |
| `mode` | `policy,rule,mode` | effective mode; a built-in rule uses `policy="builtin"` |
| `mode_requested` | `policy,mode` | policy-level request |
| `agent_mode` | `mode` | agent-level mode |
| `mode_switches_total` | `scope=agent\|break_glass\|<policy>` | runtime switches; break-glass is a mode switch |
| `break_glass` | – | 0/1 |
| `watched_inodes` | – | inode watch size |
| `process_cache_entries` | – | /proc cache |
| `sink_errors_total` | `sink` | write failures |
| `http_requests_total` | `path,code` | health/metrics requests |
| `event_loop_last_tick_seconds` | – | liveness |
| `memory_rss_bytes`, `bpf_map_memory_bytes` | – | footprint |
| `drift_total` | `reason,scope` | baseline drift |
| `container_escape_total` | `signal` | escape signals |
| `firecracker_jails` | – | jails currently tracked (enabled only) |
| `firecracker_seccomp_disabled` | – | jailed threads whose seccomp mode is not filter |
| `firecracker_walk_unknown_total` | – | F3 walks that could not prove inside/outside (allowed, fail open) |
| `firecracker_findings_total` | `detector,severity` | firecracker findings by detector rule and severity |
| `listening_ports` | `proto,exposure,netns_kind` | inventory |
| `ports_unexpected` | – | wildcard listeners not allow-listed |
| `gvisor_connections` | – | current gVisor sandbox connections |
| `gvisor_sandboxes_total` | – | sandboxes that completed the handshake |
| `gvisor_messages_total` | `type` | wire messages by gVisor point type (`none` sentinel before the first) |
| `gvisor_dropped_total` | – | sum of `dropped_count` deltas reported by sandboxes |
| `gvisor_decode_errors_total` | `reason` = `header\|truncated\|protobuf\|oversize\|handshake\|version\|none` | messages skipped |
| `gvisor_unknown_messages_total` | – | valid headers whose type this build does not know |
| `gvisor_refused_total` | `reason` = `peer_uid\|connections` | sandboxes refused before the handshake |

The gVisor series appear only when the source is enabled (`gvisor.enabled` or
`--gvisor-socket`); `oxmoat_gvisor_messages_total{type="none"}` and
`oxmoat_gvisor_decode_errors_total{reason="none"}` keep the families visible
before the first message. The `firecracker_*` series appear only when
`firecracker.enabled` is true; `firecracker_findings_total` has no sample
until the first finding (a zero-sample would need a sentinel detector label).

## Endpoints

- `GET /healthz` — 200 while the event loop and reader tick.
- `GET /readyz` — 200 with the attach plan JSON, including `mode`,
  `policy_modes`, `rule_modes` and, when enabled, `gvisor{enabled,socket,
  listening,connections,sandboxes,messages,drops,decode_errors,unknown}`.
- `GET /metrics` — the exposition above.
- `GET /ports` — the listening-socket inventory as JSON.
- A `POST` (or any non-GET) is answered 405 and counted in
  `http_requests_total{path="method",code="405"}`.
