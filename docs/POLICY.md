# Oxmoat policy guide

This guide is the operator reference for rule documents, node configuration, and the safe
promotion path from audit to enforcement. It is written against the code in `oxmoat-core` and
`oxmoat/src/cli.rs`; every field is checked against that code, every command is from the CLI,
and every file in `policies/` is pinned by `oxmoat-core/tests/examples.rs`. The catalog is
`policies/README.md`.

Read `DESIGN.md` §7, §15, §16, §20–§22, §26 and §27 for the design rationale. This file tells
you what to type.

---

## 1. Mental model

### 1.1 Four document kinds

| `kind` | `apiVersion` | Purpose | Checked by |
|---|---|---|---|
| `Policy` | `oxmoat.dev/v1alpha1` | Native rule document: syscalls, host files, container paths, SSH | `oxmoat policy check/compile` on any OS |
| `TracingPolicy` / `TracingPolicyNamespaced` | `oxmoat.dev/v1alpha1` or `cilium.io/v1alpha1` | Tetragon's schema, translated to the native IR; both API groups are identical | `oxmoat policy check/translate/compile` on any OS |
| `AgentConfig` | `oxmoat.dev/v1alpha1` | Node settings: mode, sinks, listen, limits, detectors, ports, cgroup rules, gVisor, Firecracker | `oxmoat run --config` (Linux); no `policy check` |
| baseline (no `kind`) | — | Process identity snapshot for drift detection | `oxmoat run --baseline` / `oxmoat snapshot` |

Rule documents and `AgentConfig` are separate on purpose: the platform team owns agents,
application/security teams own rules. `--policy` and `--policy-dir` load rule documents;
`--config` loads one `AgentConfig`. Multi-document YAML is allowed in a rule file.

### 1.2 What a rule matches

Every rule has the same shape:

| Part | Meaning |
|---|---|
| **selector** | The event class and its filters: syscall name + optional integer arg, a file path/glob + ops, a container path prefix, an exec tree, or a PAM symbol |
| **scope** | `all`, `containers`, or `host`; evaluated from the task's mount namespace against the host mount namespace |
| **action** | `observe` (event only), `block` (deny the operation), `kill` (send `SIGKILL`) |
| **name** | Unique across the merged policy; ASCII letters, digits, `-`, `_`, `.`, `/` |
| **severity** | `info`, `low`, `medium` (default), `high`, `critical`; copied to events |
| **suppress** | Native only; Tetragon `NoPost`. Evaluate the rule but emit no event |

`block` and `kill` are requests, not guarantees. Whether a rule can enforce depends on the
agent mode, the policy mode, the selector mode, the action, and the rung the probed kernel
supports. `/readyz`, `oxmoat doctor --policy FILE` and the translation report name the rung.

### 1.3 The mode cap: most conservative wins

Three levels cap each other:

```
agent mode  ∧  policy mode  ∧  selector mode  ∧  action ∈ {block, kill}  ∧  rung available
```

1. **Agent mode** — `--mode audit|enforce`, otherwise `AgentConfig.mode`, otherwise `audit`.
   This is the global cap. `--mode` has the highest precedence.
2. **Policy mode** — native `mode: audit|enforce`; Tetragon `oxmoat.dev/mode: audit|enforce`.
   Default `audit`.
3. **Selector mode** — Tetragon `oxmoat.dev/selector-modes: "0=audit,2=enforce"`. Native
   documents have no selector-level mode field. A selector set to `audit` clears the rule's
   policy bit permanently; a runtime promotion cannot override it.
4. **Action** — an `observe` rule never gets a verdict, even if every mode says enforce.
5. **Rung** — if no LSM/fmod_ret/kprobe-override/kill path is available, the rule is downgraded
   to observe (`would_block: true`) unless `requireEnforcement` refuses startup.

Consequences:

- Starting the agent with `--mode enforce` while every policy is still `mode: audit` blocks
  nothing. The agent cap is enforce, but each policy cap is audit.
- Starting the agent in `audit` and setting a policy to `enforce` also blocks nothing until the
  agent level is enforce.
- `oxmoat mode set enforce --policy NAME` changes one policy bit; it does not change the agent
  level. Use `oxmoat mode set enforce` first if the agent started in audit.
- `requireEnforcement: true` turns a missing rung into a startup error instead of a silent
  observe downgrade. The Tetragon-only `oxmoat.dev/min-enforcement` annotation does the same per
  policy.

### 1.4 Audit, `would_block`, and enforcement

In **audit**, the kernel runs the same verdict function as enforce and only skips returning the
errno and sending the signal. The event carries:

- `action: "observed"`;
- `would_block: true` for a rule whose action is `block`/`kill` and whose decision was deny;
- `mode: "audit"`;
- `reason: "audit"`, `"downgraded"` or `"break_glass"` where applicable.

`would_block: true` therefore means “this rule decided to block/kill, but this record was not
enforced”. It is also set in enforce mode when the rule was downgraded (no rung) or break-glass
is engaged. A record that really was denied has `action: "blocked"` and never carries
`would_block`.

`would_block: false` on an `observe` rule is expected: observe rules never decide to block.

### 1.5 Enforcement ladder per kernel

The agent probes the running kernel and chooses one rung per rule. Nothing is assumed from the
kernel version.

| Rung | Mechanism | What it can enforce | Requirements | Strength |
|---|---|---|---|---|
| 1 | `lsm/<hook>` returning `-EPERM` | files, exec, ptrace, bpf, mount, container paths, built-in guards | BPF LSM active (`lsm=…,bpf`), BTF | strong, race-free |
| 2 | `fmod_ret/security_<hook>` returning `-EPERM` | same decision point as LSM, including the fmod file/exec shells | BTF + BPF trampoline (x86_64 ≥ 5.7, arm64 ≥ 6.0); the agent try-loads and try-attaches it | strong |
| 3 | `kprobe` + `bpf_override_return` on the syscall wrapper | syscall `block` rules only | `CONFIG_BPF_KPROBE_OVERRIDE` and the symbol in `/sys/kernel/debug/error_injection/list` | weak (syscall entry, TOCTOU) |
| 4 | any observe hook + `bpf_send_signal(SIGKILL)` | `kill` rules | `bpf_send_signal` (≥ 5.3) | kill-only; the current operation may complete |
| — | `cgroup/connect*`, `cgroup/sendmsg*`, `cgroup/dev` | `AgentConfig.egress` and `.devices` | cgroup v2 BPF (≥ 4.17); no LSM needed | deny by destination/device |

Rule-kind specifics:

| Rule kind | Can block? | How |
|---|---|---|
| Host file ops | yes | LSM (1) → fmod_ret (2). kprobe file hooks are observe-only. A partial hook attach downgrades every op the attached hooks do not cover. |
| Container path prefixes | yes | Same file rung; evaluated in the file hooks only when the task is in a container. |
| Container exec (`containerExec`) | yes | `bprm_check_security` LSM (1) → fmod_ret (2). kprobe exec is observe-only/weak. |
| Syscall rules | yes | LSM (1) / fmod_ret (2) only for `ptrace`, `bpf` and `mount`; every other syscall needs the kprobe override (3). |
| Syscall rule with `arg` | yes, conditionally | The ptrace/bpf/mount LSM hooks do not receive the syscall arguments, so a block+arg rule needs kprobe override (3). Without it, the rule is audit/downgraded. |
| Syscall `kill` | yes, kill-only | Rung 4 on the syscall hook. `/readyz` reports `kill` or `audit`. |
| SSH auth | no | libpam uprobes are observe-only by construction. |
| SSH config/files | yes | Same as host files, but the built-in rule is observe-only. |
| 32-bit compat guard | yes | Built-in `builtin-no-32bit`, evaluated in the syscall LSM/fmod shells. In audit it reports `would_block`. |
| Container escape detector | no | Emits `container_escape` signals; blocking comes from the corresponding syscall/file rules or the Firecracker built-ins. |
| Firecracker F1/F3/F5 | yes | Built-in block rules: F1 exec and F3 file deny through the LSM; F5 reports the syscall kill rung. Audit by default. |
| Ports | no | Inventory and `allowed: false` signal only. |
| Process drift | no | Emits `process_drift`; no exec denial is wired in v0. |
| gVisor | no direct verdict | gVisor events feed the same detectors and rules; enforcement semantics depend on the mapped operation. |

If the chosen rung is weaker than `oxmoat.dev/min-enforcement` (a Tetragon annotation; there is
no native YAML field), the agent clears the rule's policy bit, logs a WARN, and lists the rule
as downgraded. `requireEnforcement: true` refuses startup instead.

### 1.6 Safety rails and break-glass

The verdict function always allows:

- the host pid 1;
- the agent's own tgid;
- kernel threads (`PF_KTHREAD`);
- everything when `BREAK_GLASS` is set.

`SIGUSR1` engages break-glass immediately: `CONFIG.break_glass = 1`, every subsequent verdict
allows, and would-have-been-blocked records carry `would_block: true` plus
`break_glass: true`. Enforcement stays off until the agent exits and is restarted. `SIGUSR1`
again only logs “already engaged”. Agent exit sets the same flag before detaching.

---

## 2. Formats

### 2.1 Native `oxmoat.dev/v1alpha1 Policy`

Minimal document:

```yaml
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
scope: all
```

#### Top level

| Key | Type | Default | Allowed values / rule | Error when wrong |
|---|---|---|---|---|
| `apiVersion` | string | required | exactly `oxmoat.dev/v1alpha1` | `unsupported apiVersion "…" (expected "oxmoat.dev/v1alpha1")` |
| `kind` | string | required | exactly `Policy` | `unsupported kind "…" (expected "Policy")` |
| `mode` | string | `audit` | `audit`, `enforce` | serde: `invalid policy YAML: unknown variant …` |
| `scope` | string | `all` | `all`, `containers`, `host` | serde variant error |
| `compat` | any | absent | **removed**; any presence is an error | `32-bit compat is not supported; see DESIGN §23` |
| `output` | list | `[stdout]` | non-empty; `stdout` or `{file: /absolute/path}` | `output must list at least one sink`; `output.file: path "…" must be absolute` |
| `syscalls` | mapping | empty | see below | — |
| `files` | list | empty | see below | — |
| `containerPaths` | list | empty | see below | — |
| `ssh` | mapping | `{config: false, auth: false}` | see below | — |
| `containerExec` | mapping | `{action: observe}` | see below | — |
| `requireEnforcement` | bool | `false` | refuse startup when a block/kill rule has no rung | serde type error |

#### `syscalls`

| Key | Type | Default | Rule | Error |
|---|---|---|---|---|
| `observe` | list of syscall names | empty | known on at least one supported arch; duplicates rejected | `rule "syscalls.observe": unknown syscall "…"`; `… duplicate syscall …` |
| `rules[].name` | string | required | unique across the document; `[A-Za-z0-9._/-]` | `rule name "…" may only contain …`; `duplicate rule name "…"` |
| `rules[].syscalls` | list | required | non-empty, known, no duplicates | `syscall rule "…": syscalls must not be empty`; `unknown syscall`; `duplicate syscall` |
| `rules[].scope` | string | document `scope` | `all`, `containers`, `host` | serde variant error |
| `rules[].action` | string | required | `observe`, `block`, `kill` | serde variant error |
| `rules[].arg` | mapping | absent | `{index: 0..5, operator: equal\|notequal\|mask, value: u64}` | `matchArgs index N is out of range (0..5)` |
| `rules[].suppress` | bool | `false` | evaluate but emit no event | serde type error |

`arg` is an integer argument condition. A rule with an arg condition blocks only through the
kprobe-override rung; the LSM ptrace/bpf/mount hooks do not carry the syscall arguments.

#### `files[]` (host files)

| Key | Type | Default | Rule | Error |
|---|---|---|---|---|
| `name` | string | required | unique | `duplicate rule name` |
| `paths` | list of globs | required | non-empty, absolute, unique within the rule | `paths must not be empty`; `path "…" must be absolute`; `invalid glob "…"`; `duplicate path` |
| `ops` | list | required | non-empty, no duplicates, from `read write rename unlink chmod chown create truncate` | `ops must not be empty`; `duplicate op Write` |
| `allow_exe` | list of absolute paths | empty | executables **exempted** | `allow_exe: path "…" must be absolute` |
| `match_exe` | list of absolute paths | empty | only these executables; mutually exclusive with `allow_exe` | `allow_exe and match_exe cannot be combined` |
| `exclude_paths` | list of absolute globs | empty | paths excluded from `paths` | `path "…" must be absolute` |
| `action` | string | required | `observe`, `block`, `kill` | serde variant error |
| `severity` | string | `medium` | `info low medium high critical` | serde variant error |
| `suppress` | bool | `false` | no event | serde type error |

Host rules are expanded to inodes at load and re-expanded every 30 s and after create/rename/
unlink events under a watched directory. The total number of file rules (including the built-in
`ssh-config` rule) is limited to 32: `files: N rules exceed the kernel EXE_ALLOW limit of 32`.
Two file rules with different actions may not overlap on the same path and operation:
`file rules "a" and "b" conflict on path "…": block vs observe`.

#### `containerPaths[]`

| Key | Type | Default | Rule | Error |
|---|---|---|---|---|
| `name` | string | required | unique | `duplicate rule name` |
| `prefixes` | list of strings | required | non-empty, absolute, literal (no `* ? [`), ≤ 128 bytes, unique | `prefixes must not be empty`; `must be absolute`; `is literal; globs are not supported`; `prefix is N bytes, limit is 128`; `duplicate prefix` |
| `ops` | list | required | same values as file ops | `ops must not be empty` |
| `action` | string | required | `observe`, `block`, `kill` | serde variant error |
| `severity` | string | `medium` | same values | serde variant error |
| `suppress` | bool | `false` | no event | serde type error |

The sum of all prefixes across the merged policy is limited to 12:
`containerPaths: N prefixes exceed the kernel limit of 12`. Prefix matching is literal and hashed
in the kernel; it is evaluated only when the task's mount namespace differs from the host's.
The path walk is bounded at 8 components and 64 bytes per component; a truncated walk emits a
`path_truncated` file event and matches nothing.

#### `ssh`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `config` | bool | `false` | Adds the built-in observe-only `ssh-config` file rule (writes to sshd config, host keys, authorized_keys, PAM config). Counts toward the 32-file-rule limit. |
| `auth` | bool | `false` | Attaches libpam uprobes (`pam_authenticate`, `pam_acct_mgmt`) and emits `ssh_auth` events. Observe-only. |

#### `containerExec`

| Key | Type | Default | Rule | Error |
|---|---|---|---|---|
| `action` | string | `observe` | `observe`, `block`; **`kill` is rejected** | `containerExec.action: kill is not supported (use observe or block)` |
| `ignore_parent_comm` | list of strings | empty | each 1..15 bytes, no NUL | `must be a non-empty comm of at most 15 bytes` |
| `binaries` | list of absolute paths | empty | only these execs are candidates | `containerExec binary: path "…" must be absolute` |
| `exclude_binaries` | list of absolute paths | empty | these execs are exempt | same |

`containerExec` fires when a process in a container execs outside the container's original
process tree. The action is capped by the agent/policy modes like every other rule.

#### Cross-field conflicts

- Two syscall rules whose scopes overlap may not list the same syscall with different actions:
  `rules "a" and "b" conflict on syscall "ptrace": block vs observe`.
- Two file rules (or container path rules) with different actions may not overlap on the same
  path/prefix and operation.
- All rule names share one namespace across syscall, file, container path and the built-in
  `ssh-config` rule.
- At most 64 policy documents may be merged: `N policy documents exceed the limit of 64 (policy bitmask)`.

### 2.2 `TracingPolicy` (Tetragon schema)

The documented format is Tetragon's. Both `apiVersion: oxmoat.dev/v1alpha1` and
`apiVersion: cilium.io/v1alpha1` are accepted and select the identical schema and translation
(a test translates every corpus document under both). To move a Tetragon policy to Oxmoat,
change only its `apiVersion`, or keep it: the same file then still loads in Tetragon. The
samples in `policies/` use `oxmoat.dev/v1alpha1`. Oxmoat parses the CRD subset with `deny_unknown_fields`
and a shape pre-pass that reports the exact YAML path of the first unsupported field. It then
translates selectors to the native IR. The hook name is **semantic**, not an attach point:
`security_file_open` becomes a file rule, and the agent chooses LSM, fmod_ret, fentry, kprobe
or kill-only from what the kernel can do.

Minimal document:

```yaml
apiVersion: oxmoat.dev/v1alpha1   # or cilium.io/v1alpha1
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

#### Supported hooks

| Section | Supported names | Translation |
|---|---|---|
| `kprobes[].call` | `sys_<name>`, `__x64_sys_<name>`, `__arm64_sys_<name>` with `syscall: true` (or the name contains `sys_`) | syscall rule for `<name>`; integer `matchArgs` supported if the hook is a syscall |
| `kprobes[].call` | `security_file_open`, `security_file_permission`, `fd_install`, `security_mmap_file`, unlink/rename/chmod/setattr/truncate/create/mknod variants | file rule with the corresponding ops |
| `kprobes[].call` | `security_bprm_check`, `bprm_check_security` | container-exec detector |
| `kprobes[].call` | `ptrace_access_check`, `bpf`, `sb_mount` | syscall rule (`ptrace`, `bpf`, `mount`) |
| `lsmhooks[].hook` | `file_open`, `file_permission`, `inode_unlink`, `path_unlink`, `inode_rename`, `path_rename`, `path_chmod`, `inode_setattr`, `path_truncate`, `inode_create`, `bprm_check_security`, `ptrace_access_check`, `bpf`, `sb_mount` | same semantic mapping |
| `tracepoints` | `raw_syscalls/sys_enter` or `syscalls/sys_enter_<name>` | syscall rule; raw sys_enter requires `matchArgs` index 4 (`id`) with `Equal` and a numeric syscall id |
| `uprobes` | `path` containing `libpam`, symbols `pam_authenticate` / `pam_acct_mgmt` | SSH auth detector; observe-only, no selectors |

Anything else is a validation error, never ignored:
`kprobe "…" is not in the supported subset`, `hook "…" does not map to a syscall`,
`argument type "…" is not supported`, `tracepoint … is not supported`.

#### Selectors and limits

| Field | Rule | Limit |
|---|---|---|
| `selectors` | at most 5 per hook | `6 selectors exceed the limit of 5` |
| `matchArgs` | at most 5 per selector; at most one integer match arg per selector | `… exceed the limit of 5`; `at most one integer matchArg is supported per selector` |
| `matchArgs[].operator` | `Equal`, `NotEqual`, `Prefix`, `NotPrefix`, `Postfix`, `NotPostfix`, `Mask` | `operator "…" is not supported` |
| `matchArgs[].values` | at most 8 values; each ≤ 256 bytes | `… values exceed the limit of 8`; `value exceeds 256 bytes` |
| `matchBinaries[].operator` | `In`, `NotIn`, `Prefix`, `NotPrefix`; values absolute | `binary "…" must be an absolute path` |
| `matchBinaries[].followChildren` | accepted; each process is still matched by its own executable | — |
| `matchNamespaces[].namespace` | `Mnt`, `Pid` | `namespace "…" is not supported (Mnt, Pid)` |
| `matchNamespaces[].operator` | `In`, `NotIn` | `namespace operator "…" is not supported` |
| `matchNamespaces[].values` | non-empty strings; **documentation only** — the translator uses the operator (`NotIn` → container scope, `In` → host scope) | `must list at least one namespace inode` |
| `matchActions[].action` | `Post` (default), `NoPost`, `Sigkill`, `Override`, `NotifyEnforcer` | `action "…" is not supported` |
| `matchActions[].argError` | must be negative; Oxmoat always returns `EPERM` and notes another errno in the report | `argError must be a negative errno` |
| `matchActions[].argUrl` | not supported | `argUrl is not supported` |

Path `matchArgs` on file hooks use the first declared arg of type `file`, `path` or `string`
(index 0 when `args` is omitted). `Equal`/`Prefix`/`Postfix` become globs;
`NotEqual`/`NotPrefix`/`NotPostfix` become `exclude_paths`. In-container selectors accept only
`Equal`/`Prefix`: `in-container path rules only support Equal/Prefix`. A file selector with no
path `matchArgs` becomes `/**` and the report carries a note.

`Override` (with a negative `argError`) becomes `block`; `NotifyEnforcer` is accepted as
`Override`; `Sigkill` becomes `kill`; `NoPost` sets `suppress`. Every errno is returned as
`EPERM`; another negative value is reported as a note.

Rejected in v0 (error): `matchCapabilities`, `matchCapabilityChanges`,
`matchNamespaceChanges`, `matchPIDs`, `matchCEL`, `matchData`, `matchReturnArgs`, `returnArg`,
network/socket args (`SAddr`, `DPort`, …), `GetUrl`, `DnsLookup`, `Signal`, `Set`,
`UpdateState`, `TrackSock`, `options`, `podSelector`, `containerSelector`, and arbitrary kernel
functions outside the table above.

#### Oxmoat annotations

Annotations are the only Oxmoat extension; `spec` stays Tetragon-shaped. Unknown
`oxmoat.dev/*` keys are an error; non-`oxmoat.dev/*` annotations are ignored.

| Annotation | Values | Meaning |
|---|---|---|
| `oxmoat.dev/mode` | `audit` (default), `enforce` | Policy-level mode |
| `oxmoat.dev/selector-modes` | `"<n>=<audit\|enforce>[,…]"` | Per-selector override; `n` counts selectors across kprobes, lsmhooks, tracepoints, then uprobes; the generated rule name ends in the same `n` |
| `oxmoat.dev/severity` | `info low medium high critical` | Default severity for the policy's rules |
| `oxmoat.dev/min-enforcement` | `lsm`, `fmod_ret`, `override`/`kprobe`, `kill` | Weakest acceptable rung; weaker rungs are downgraded to audit with a WARN |
| `oxmoat.dev/require-enforcement` | `"true"`, `"false"` | Refuse to start if the policy cannot enforce |
| `oxmoat.dev/owner`, `oxmoat.dev/runbook` | 1..256 bytes | Copied into events |

Errors: `unknown Oxmoat annotation key oxmoat.dev/foo`, `must be audit or enforce`,
`must be lsm, fmod_ret, override, or kill`, `must be 1..=256 bytes`.

### 2.3 `AgentConfig`

`AgentConfig` carries node settings, not rules. There is no `policy check` for it:
`oxmoat policy check` rejects `kind: AgentConfig` with
`unsupported kind "AgentConfig" (expected Policy, TracingPolicy, or TracingPolicyNamespaced)`.
It is parsed and validated by `oxmoat run --config FILE` on Linux, and by the test suite on any
OS.

| Key | Type | Default | Rule |
|---|---|---|---|
| `apiVersion` | string | required | `oxmoat.dev/v1alpha1` |
| `kind` | string | required | `AgentConfig` |
| `mode` | string | `audit` | `audit`, `enforce`; `--mode` overrides it |
| `output` | list | `stdout` | if set, non-empty; `stdout` or `{file: /absolute}` |
| `listen` | string | `127.0.0.1:9464` | non-empty; `off` disables the endpoint |
| `statsInterval` | u64 | `60` | ≥ 1 second |
| `ringbufSize` | u32 | 2097152 | power of two, ≥ 4096 |
| `eventFormat` | string | `oxmoat` | `oxmoat`, `tetragon` |
| `policiesDir` | path | — | absolute directory of `*.yaml`/`*.yml` rule documents |
| `requireEnforcement` | bool | `false` | refuse startup when a block/kill rule has no rung |
| `detectors.containerExec` | mapping | absent | same fields as native `containerExec` |
| `detectors.ssh` | mapping | absent | `{config: bool, auth: bool}` |
| `detectors.containerEscape` | mapping | `{enabled: true, action: observe}` | `enabled` bool; `action` is accepted but the detector emits observe-only events (blocking stays with rules) |
| `ports.allow` | list | empty | `[{port: u16, proto: tcp\|udp, exe: /abs, addr: …}]` |
| `egress` | mapping | empty | `{cgroup: /abs, rules: [...]}`; see below |
| `devices` | mapping | empty | `{cgroup: /abs, rules: [...]}`; see below |
| `gvisor` | mapping | disabled | see below |
| `firecracker` | mapping | enabled | see below |

#### `egress`

| Key | Type | Rule |
|---|---|---|
| `cgroup` | path | required when `rules` is non-empty; absolute |
| `rules[].cidr` | string | IPv4 or IPv6 address/prefix; a bare address means a host route |
| `rules[].ports` | list of u16 | each port becomes one kernel entry; port 0 rejected |
| `rules[].port` | u16 | single-port shorthand, merged with `ports` |
| `rules[].proto` | string | `any` (default), `tcp`, `udp` |
| `rules[].action` | string | `observe` (counter + sampled events), `block`; `kill` rejected |

`egress.rules` may have at most 64 entries; because each port expands to its own entry, the
compiled map is also capped at 64: `egress rules expand to more than 64 entries`.

#### `devices`

| Key | Type | Rule |
|---|---|---|
| `cgroup` | path | required when `rules` is non-empty; absolute |
| `rules[].kind` | string | `any`, `char`, `block` |
| `rules[].major`, `.minor` | string | a number or `"*"` |
| `rules[].access` | string | `r`, `w`, `m` in any combination (`rw`, `rwm`, …); empty means any |
| `rules[].action` | string | `observe`, `block`; `kill` rejected |

At most 32 device rules: `devices.rules has N entries (limit 32)`.

#### `gvisor`

| Key | Type | Default | Rule |
|---|---|---|---|
| `enabled` | bool | `false` | — |
| `socket` | path | `/run/oxmoat/gvisor.sock` | absolute when enabled |
| `allowedUid` | u32 | `0` | peer uid accepted at `SO_PEERCRED` |
| `socketGid` | u32 | `0` | group owner of the socket |
| `maxConnections` | u32 | `256` | 1..=4096 |

Errors: `gvisor.socket "…" must be an absolute path`,
`gvisor.maxConnections N must be between 1 and 4096`.

#### `firecracker`

| Key | Type | Default | Rule |
|---|---|---|---|
| `enabled` | bool | `true` | — |
| `chrootBaseDirs` | list of paths | `[/srv/jailer]` | non-empty, absolute, no `.`/`..` |
| `execNames` | list of strings | `[firecracker]` | non-empty |
| `allowedDevices` | list of paths | `[/dev/kvm, /dev/net/tun, /dev/nitro_enclaves, /dev/userfaultfd]` | absolute |
| `allowPaths` | list of paths | empty | absolute |
| `allowUserfaultfd` | bool | `false` | — |
| `requireSeccomp` | bool | `true` | emit F7 on `--no-seccomp` |

Firecracker detection adds three built-in block rules owned by the `builtin` policy:
`builtin-firecracker-exec`, `builtin-firecracker-file`, `builtin-firecracker-syscall`. They start
in audit and report `would_block`; F1/F3 deny only through the CO-RE LSM shells, F5 reports the
`sys_enter` kill rung.

### 2.4 Baseline document

```yaml
version: 1
entries:
  - scope: host
    exe: /usr/sbin/sshd
    parent_exe: /usr/sbin/sshd
    user: 0
```

`version` must be `1`. Each entry needs `scope` (`host` or `container`) and an absolute `exe`;
optional fields are `exe_dev`, `exe_ino`, `parent_exe`, `user`, `cmd_pattern`, `container`.
Unknown fields are rejected. `exe_dev`/`exe_ino` detect a replaced binary at the same path.

Baselines are not compiled and are not loaded by `--policy`. Use:

```bash
oxmoat snapshot -o baseline.yaml
oxmoat run --policy-dir /etc/oxmoat/policies.d --baseline detect=baseline.yaml
oxmoat run --policy-dir /etc/oxmoat/policies.d --baseline learn=baseline.yaml --learn-for 24h
```

`snapshot` captures the current host/container processes. `detect` checks every exec event
against the baseline and emits one `process_drift` per new identity (bounded dedup). `learn`
adds observed exec identities for the window, then writes the file and switches to detect.

---

## 3. Rule kinds with minimal examples

All snippets are lifted from the validated samples in `policies/`.

### 3.1 Syscalls

```yaml
syscalls:
  observe: [ptrace, bpf, mount]
  rules:
    - name: deny-ptrace-in-containers
      syscalls: [ptrace]
      scope: containers
      action: block
```

`observe` adds the syscall to `SYSCALL_FILTER`; the event is emitted for every matching call
(subject to scope and the rate limit). `rules[]` can `observe`, `block` or `kill`. Add an
integer condition with:

```yaml
      arg: {index: 0, operator: equal, value: 16}   # ptrace(PTRACE_ATTACH)
```

Operators are `equal`, `notequal`, `mask`. `index` is 0..5. A block+arg rule needs the kprobe
override rung; without it the rule is downgraded to audit.

### 3.2 Host files

```yaml
files:
  - name: k8s-pki
    paths: [/etc/kubernetes/pki/**, /etc/kubernetes/*.conf]
    ops: [read, write, rename, unlink, chmod, chown, create]
    allow_exe: [/usr/local/bin/kube-apiserver, /usr/local/bin/etcd]
    action: observe
    severity: critical
```

Paths are absolute globs. `allow_exe` exempts executables (inode match); `match_exe` restricts
to them; `exclude_paths` removes subtrees. Use `exclude_paths` instead of very broad `paths`.
Host file rules can `block`: LSM rung 1 or fmod_ret rung 2. kprobe file hooks are observe-only.

### 3.3 Container paths

```yaml
containerPaths:
  - name: container-binary-drift
    prefixes: [/bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, /lib, /lib64, /usr/lib]
    ops: [write, create, rename, chmod]
    action: observe
    severity: high
```

Literal in-container prefixes, no globs, ≤ 128 bytes each, ≤ 12 prefixes across the merged
policy. They
match only when the task is in a container and can block on the file rung.

### 3.4 Container exec

```yaml
containerExec:
  action: block
  ignore_parent_comm: [containerd-shim, runc, crun, conmon, dockerd, kubelet]
  binaries: [/bin/sh, /bin/bash, /bin/dash, /usr/bin/nsenter]
```

Fires when an exec inside a container is outside the container's original process tree.
`kill` is invalid. Block uses `bprm_check_security` (LSM/fmod_ret).

### 3.5 SSH

```yaml
ssh:
  config: true
  auth: true
```

`config` adds the built-in observe-only `ssh-config` file rule covering sshd config,
`sshd_config.d/**`, host keys, authorized_keys and PAM files. `auth` attaches libpam uprobes and
emits `ssh_auth` events. Neither can block.

### 3.6 Built-in 32-bit guard

Every compile includes `builtin-no-32bit` with action `block`. There is no YAML field to
disable it. The kernel compares the architecture's compat marker (`TS_COMPAT` on x86_64,
`TIF_32BIT` on aarch64) on the syscall path. In audit it emits a compat event with
`would_block`; in enforce the syscall is denied where the LSM/fmod shells are attached, and the
loader reports the kill fallback when they are not. `oxmoat doctor` reports `compat_guard`.

### 3.7 Process drift / baseline

```yaml
version: 1
entries:
  - scope: host
    exe: /usr/sbin/sshd
    parent_exe: /usr/sbin/sshd
    user: 0
```

Drift is checked on exec events. `snapshot` records the processes that already exist;
`--baseline learn=FILE --learn-for DURATION` extends the file from observed execs; `detect`
emits `process_drift` with `drift.reason` `new_exe`, `new_parent`, `new_user` or
`exe_replaced`. No enforcement is wired in v0: the event is the signal.

### 3.8 Container escape

```yaml
apiVersion: oxmoat.dev/v1alpha1
kind: TracingPolicy
metadata:
  name: container-escape
  annotations:
    oxmoat.dev/mode: audit
spec:
  kprobes:
    - call: sys_setns
      selectors:
        - matchNamespaces:
            - {namespace: Mnt, operator: NotIn, values: ["4026531841"]}
          matchActions: [{action: Post}]
```

The same document also covers `unshare`, `mount`, `open_by_handle_at`, module load, bpf,
kexec, keyctl, userfaultfd, and file hooks for `core_pattern`, `uevent_helper` and runtime
sockets. The `AgentConfig.detectors.containerEscape` table emits the same signals from event
attribution. The detector never blocks; use the corresponding file/syscall rules for verdicts.

### 3.9 Listening ports

```yaml
kind: AgentConfig
ports:
  allow:
    - {port: 22, proto: tcp}
    - {port: 6443, proto: tcp, exe: /usr/local/bin/kube-apiserver}
    - {port: 2379, proto: tcp, addr: 127.0.0.1}
```

A wildcard listener in the host netns (including hostNetwork pods) that matches no allow entry
is reported as `allowed: false`, severity high. Ports are inventory only; there is no blocking
field in `ports.allow`.

### 3.10 Firecracker

```yaml
kind: AgentConfig
firecracker:
  enabled: true
  chrootBaseDirs: [/srv/jailer]
  execNames: [firecracker]
  allowedDevices: [/dev/kvm, /dev/net/tun]
  allowUserfaultfd: false
  requireSeccomp: true
```

Jails are recognised by chroot base + exec name + a non-root uid/gid with a pivoted root. The
built-in F1/F3/F5 rules are audit by default; F1/F3 deny through the LSM, F5 reports the
`sys_enter` kill rung. Unknown jail state fails open.

### 3.11 gVisor

```yaml
kind: AgentConfig
gvisor:
  enabled: true
  socket: /run/oxmoat/gvisor.sock
  allowedUid: 0
  socketGid: 0
  maxConnections: 256
```

The sandbox is the client; Oxmoat binds the `SOCK_SEQPACKET` socket. gVisor events carry
`source: "gvisor"` and feed the same detectors, rules and sinks. eBPF remains authoritative for
host and non-gVisor containers.

### 3.12 Cgroup egress and devices

```yaml
kind: AgentConfig
egress:
  cgroup: /sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice
  rules:
    - {cidr: 169.254.169.254/32, ports: [80, 443], action: block}
devices:
  cgroup: /sys/fs/cgroup/system.slice
  rules:
    - {kind: char, major: "195", minor: "*", access: rw, action: block}
```

These are cgroup v2 BPF programs, not BPF LSM. The cgroup is required and must be absolute;
there is no host-wide default. `ports` expands to one entry per port; 64 egress entries and 32
device rules maximum. `kill` is rejected for both.

---

## 4. Safe rollout

### 4.1 Write and check

Start every rule document in `mode: audit` (or `oxmoat.dev/mode: audit`). Validate on the
workstation; these commands work on macOS because they only use `oxmoat-core`:

```bash
oxmoat policy check policies/kubernetes/control-plane-pki.yaml
oxmoat policy translate policies/container/escape.yaml
oxmoat policy translate policies/container/escape.yaml --json
oxmoat policy compile policies/container/kernel-guard.yaml --arch aarch64
oxmoat policy compile policies/container/kernel-guard.yaml --arch x86_64
```

`policy check` prints the merged document count, mode, output count, and per-arch counts for
syscall filter entries, syscall rules, file rules and container path rules. For Tetragon
documents it also prints each selector's generated rule, action, scope, ladder and notes.
`policy translate` only accepts files that contain at least one Tetragon document.
`policy compile` prints the complete `CompiledPolicy` as JSON.

For `AgentConfig`, there is no check subcommand: validate it with `oxmoat run --config FILE`
(Linux) or the test suite. the files in `policies/agent-config/` are parsed and validated in
`oxmoat-core/tests/examples.rs`.

### 4.2 Run in audit

```bash
sudo oxmoat run \
  --config /etc/oxmoat/oxmoat.yaml \
  --policy-dir /etc/oxmoat/policies.d \
  --mode audit \
  --listen 127.0.0.1:9464
```

Check readiness and the effective modes:

```bash
curl -sS localhost:9464/readyz
oxmoat mode get
```

`/readyz` returns 503 until policies are loaded and the attach plan is applied. Its JSON contains
`mode`, `policy_modes`, `rule_modes`, `enforce_methods` and `downgraded_rules`; a rule with no
rung appears as `audit` and in the downgraded list. `oxmoat doctor --policy FILE` prints the
same per-rule rung table on Linux.

### 4.3 Measure

```bash
oxmoat audit report --events /var/log/oxmoat/events.jsonl
```

The report is per rule: `would_block`, `blocked`, distinct exes and containers, up to five
samples, `candidate-for-enforce` (no hits in the log) and `needs-tuning` (more than 8 exes or
more than 3 containers). A rule with zero hits is either safe to promote or dead; confirm with
the audit samples before promoting.

### 4.4 Promote one policy

Keep every policy document in `mode: audit`, start the agent with the agent cap already in
enforce, then promote one policy at a time:

```bash
# The agent cap is the global switch; with all policies still audit, nothing blocks.
sudo oxmoat run --config /etc/oxmoat/oxmoat.yaml --policy-dir /etc/oxmoat/policies.d --mode enforce

# Promote exactly one document by its policy name (the file stem for native files,
# metadata.name for Tetragon).
oxmoat mode set enforce --policy control-plane-pki
oxmoat mode get
```

If the agent is already running with `--mode audit`, first lift the agent cap, then promote the
policy:

```bash
oxmoat mode set enforce
oxmoat mode set enforce --policy control-plane-pki
```

If a policy has `requireEnforcement: true` (or `oxmoat.dev/require-enforcement: "true"`), the
agent refuses to start when any of its block/kill rules has no rung. Otherwise the rule is
downgraded and reported.

### 4.5 Break-glass and rollback

```bash
kill -USR1 <oxmoat-pid>                 # all verdicts allow until restart
oxmoat mode set audit --policy control-plane-pki      # one policy back to audit
oxmoat mode set audit                   # agent-wide audit
```

After `SIGUSR1`, enforcement stays off until the agent exits and is restarted; a second
`SIGUSR1` only logs that break-glass is already engaged. On exit the programs detach, so
enforcement also stops. To roll back a policy without a restart, use `mode set audit`; to
roll back the whole node, stop the agent.

---

## 5. Performance and safety notes

| Rule kind | Hook / work | Cost and limits |
|---|---|---|
| Syscall `observe`/`rules` | `raw_syscalls/sys_enter` (or tracepoint fallback) | O(1) array lookup; ignored syscalls return before pointer reads. Per-tgid token bucket: 100 events/s, burst 100; overflow increments `syscall_rate_limited`. Strings are copied only for the syscalls in the string plan. |
| Syscall `arg` | same + integer compare | One arg condition per syscall in `SYSCALL_ARG_MATCH` (observation) and `ENFORCE_ARG_MATCH` (kprobe override). Block+arg needs the kprobe override rung. |
| Host files | inode map + file hooks | fswatch expands globs at load, rescans every 30 s, and rescans after create/rename/unlink. Watch exact paths; a broad `/var/lib/**` walks the tree and can dominate startup. Default map: 8192 inodes. Max 32 file rules (shared `EXE_ALLOW` bits, includes `ssh-config`). |
| Container paths | per-file-hook prefix hash | 12 prefixes total, 128 bytes each. Evaluated only in a container mount namespace. Path walk: 8 components / 64 bytes per component; truncation emits `path_truncated` and matches nothing. |
| Container exec | `sched_process_exec` + parent tree | No `/proc` scan. One event per exec; the detector is user space and rate-free, so keep `binaries`/`ignore_parent_comm` narrow. |
| SSH config | host file rules | One extra file rule; same fswatch cost as any host rule. |
| SSH auth | libpam uprobes | Entry/return probes; low volume. Observe-only. |
| Baseline | startup snapshot + exec checks | `snapshot` walks `/proc` once. `detect` checks exec events; dedup is bounded (4096 entries). No periodic `/proc` rescan is wired in v0. |
| Container escape | event observation | Pure table lookup per syscall/file/exec event; no extra kernel hooks. |
| Ports | `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` | Every 60 s by default (`--ports-interval`, 0 disables), host netns plus one representative pid per container netns. Cost grows with process count; socket-inode→pid mapping is the expensive part. |
| Firecracker | `/proc` scan + 2 s rescan | Startup scan is bounded; jail table is 256 entries, pid reuse checked by start time. Fails open on unknown state. |
| gVisor | one AF_UNIX listener | One connection per sandbox, `maxConnections` 1..=4096. No host `/proc` scan. |
| Cgroup egress | `cgroup/connect*`, `sendmsg*` | 64 compiled entries; each `ports` value is one entry. Attach with `BPF_F_ALLOW_MULTI`; verify coexistence with the CNI. |
| Cgroup devices | `cgroup/dev` | 32 rules. runc/crun may already attach a device program; cgroup v2 denies if any attached program denies. Test on the target runtime. |

Other global limits: 64 policy documents (policy bitmask), 512 scoped cgroups, 4096 rate
buckets, 2 MiB default ring buffer. Ring-buffer drops and rate-limit drops are counted in the
periodic `stats` line and metrics; a full ring buffer or rate limiter drops the *event*, never
the block/kill verdict.

Broad rules are the usual performance mistake:

- `syscalls.observe` over every syscall multiplies event volume even though each lookup is
  cheap.
- A file rule on `/etc/**` or `/var/lib/**` expands to thousands of inodes and re-walks them.
- A container prefix like `/` matches every file operation in every container.
- `containerExec` without `binaries`/`ignore_parent_comm` fires on every runtime exec.

---

## 6. Troubleshooting

### 6.1 Common validation errors

| Error (exact text) | Cause and fix |
|---|---|
| `unsupported apiVersion "…" (expected "oxmoat.dev/v1alpha1")` | Native policy version typo. |
| `unsupported apiVersion "…" (expected "oxmoat.dev/v1alpha1" or "cilium.io/v1alpha1")` | TracingPolicy version typo; both of those are accepted. |
| `unsupported kind "…"` | Native rules need `kind: Policy`; Tetragon needs `TracingPolicy`/`TracingPolicyNamespaced`; node settings need `AgentConfig`. |
| `unsupported kind "AgentConfig" (expected Policy, TracingPolicy, or TracingPolicyNamespaced)` | You passed an AgentConfig to `policy check`. Validate it with `oxmoat run --config` on Linux. |
| `32-bit compat is not supported; see DESIGN §23` | Remove `compat:`; the built-in guard is automatic. |
| `output must list at least one sink` | `output: []`; remove it or list `stdout`/a file sink. |
| `output.file: path "…" must be absolute` | File sinks need an absolute path. |
| `invalid policy YAML: unknown field …` | Typo in a native document. Every struct uses `deny_unknown_fields`. |
| `field "…" is not supported` (Tetragon) | The shape pre-pass names the exact YAML path; the field is outside the supported subset. |
| `rule name "…" may only contain ASCII letters, digits, '-', '_', '.', and '/'` | Rename the rule. |
| `duplicate rule name "…"` | Names are unique across syscall, file, container path and built-in `ssh-config` rules. |
| `rule "…": unknown syscall "…"` | Check the spelling against `oxmoat-core/src/syscalls/{x86_64,aarch64}.rs`. A syscall present only on one arch validates but is skipped on the other with a WARN. |
| `syscall rule "…": matchArgs index N is out of range (0..5)` | Argument indices are 0..5. |
| `file rule "…": path "…" must be absolute` | Prefix every `paths`/`exclude_paths` entry with `/`. |
| `file rule "…": invalid glob "…"` | Fix the glob (`globset` syntax). |
| `file rule "…": allow_exe and match_exe cannot be combined` | Pick one; use `exclude_paths` or a second rule for the other case. |
| `files: N rules exceed the kernel EXE_ALLOW limit of 32` | Split the policy or remove rules; `ssh.config: true` counts as one. |
| `containerPaths: N prefixes exceed the kernel limit of 12` | Reduce prefixes; each string in `prefixes` counts. |
| `container path rule "…": prefix "…" is literal; globs are not supported` | Container path rules are prefix-only; use a host file rule for globs. |
| `container path rule "…": prefix is N bytes, limit is 128` | Shorten the prefix. |
| `rules "a" and "b" conflict on syscall "ptrace": block vs observe` | Two overlapping scopes disagree on the action. Merge them or make one `scope: host` and one `containers`. |
| `file rules "a" and "b" conflict on path "…": block vs observe` | Overlapping path+op with different actions. Narrow one rule or align the actions. |
| `containerExec.action: kill is not supported (use observe or block)` | Use `block`; the exec hook has no kill rung. |
| `containerExec.ignore_parent_comm: "…" must be a non-empty comm of at most 15 bytes` | Task comms are ≤ 15 bytes; fix the runtime name. |
| `unknown Oxmoat annotation key oxmoat.dev/…` | Typo in an annotation; only the keys in §2.2 are accepted. |
| `metadata.annotations.oxmoat.dev/selector-modes: entry "…" must be <index>=<audit\|enforce>` | Format is `0=audit,2=enforce`; indices are 0..63 and unique. |
| `in-container path rules only support Equal/Prefix` | `Not*` and `Postfix` path operators cannot be expressed by the 12-prefix kernel map. |
| `raw_syscalls/sys_enter requires matchArgs index 4 (syscall id) with Equal` | Use `syscalls/sys_enter_<name>` or add the id selector. |
| `ringbufSize N must be a power of two of at least 4096 bytes` | Use e.g. 2097152. |
| `policiesDir "…" must be an absolute path` | AgentConfig paths are absolute. |
| `ports.allow[0].proto must be tcp or udp` | Only those two protocols are accepted. |
| `egress.cgroup is required when egress.rules is not empty` | Set an explicit cgroup v2 directory. |
| `egress.rules has N entries (limit 64)` / `egress rules expand to more than 64 entries` | Reduce rules or ports. |
| `devices.rules has N entries (limit 32)` | Reduce device rules. |
| `gvisor.maxConnections N must be between 1 and 4096` | Fix the bound. |

### 6.2 “My rule never fires”

1. **Mode.** In audit, a block rule produces `would_block: true`, not `action: blocked`. If the
   event is absent entirely, check `mode get` / `/readyz`: agent, policy and selector must all
   resolve to enforce for a verdict, and a block rule still emits the observed record in audit.
2. **Scope.** `scope: containers` requires a known host mount namespace. If the host namespace
   inode is unknown (`0`), only `scope: all` matches. Host-only activity never matches
   `containers`.
3. **File paths.** fswatch must resolve the glob to inodes. A path that does not exist at load
   and is never created under a watched directory produces no events. A directory rule checks
   the object's inode and its immediate parent, not an arbitrary depth; watch the tree with
   `**` or use a container path rule. Check the startup `watched` count and `scan_ms`.
4. **Container paths.** They match only inside a container, and only literal prefixes. A glob
   is a validation error; an in-container path beyond 8 components/64-byte components is
   truncated and matches nothing (look for `path_truncated`).
5. **Executable filters.** `allow_exe` exempts the listed executables; `match_exe` restricts to
   them. Paths are absolute and matched by executable inode, so a copy at another path does not
   inherit the exemption.
6. **Args.** A block rule with `arg` needs the kprobe-override rung. On LSM-only kernels the
   rule is downgraded; `/readyz` shows `audit` and the event says `reason: "downgraded"`.
7. **Suppression.** Native `suppress: true` or Tetragon `NoPost` evaluates the rule but emits
   nothing. Remove it while debugging.
8. **Architecture.** A syscall known on one arch is accepted by validation but skipped on the
   other arch with a WARN. Check the target arch in `policy check`.
9. **Tetragon translation.** Read `policy translate` (or `policy check`) notes. A file selector
   with no path `matchArgs` becomes `/**`; a wrong arg index yields no path values; a
   `matchNamespaces` value is documentation only — the operator decides container vs host
   scope.
10. **Rate limit.** More than 100 events/s per tgid are dropped and counted as
    `syscall_rate_limited`. The verdict still happens; the event may not be in the ring buffer.
11. **Container exec.** The detector only fires for a process attributed to a container whose
    exec is outside the app's tree. A host process, or a parent comm in `ignore_parent_comm`, is
    exempt.

### 6.3 “It fires too much”

- Narrow `syscalls.observe` to the operations you will act on; every listed syscall emits.
- Add `scope: containers` (or `host`) to syscall/file rules; `all` matches both.
- Use `allow_exe` for known consumers and `exclude_paths` for noisy subtrees; prefer exact
  paths over `/**`.
- For container drift, restrict prefixes or add `scope`/workload-specific policies; container
  path rules cannot exclude paths, so split the policy if one workload installs packages.
- Use `containerExec.binaries` to limit candidates and `ignore_parent_comm` for runtimes/CI.
- Use `suppress: true` / `NoPost` only when you want the verdict but not the event; for tuning,
  keep the event and filter downstream.
- `oxmoat audit report` marks a rule `needs-tuning` when it sees more than 8 distinct exes or
  more than 3 containers. Start there.

### 6.4 Reading `/readyz` and `doctor`

```bash
curl -sS localhost:9464/readyz
oxmoat doctor --policy policies/container/kernel-guard.yaml
oxmoat mode get
```

`/readyz` (200 when ready) carries the attach plan plus live modes:

- `mode` — agent level;
- `policy_modes` — per-document effective mode;
- `rule_modes` — per-rule effective mode (including built-ins);
- `enforce_methods` — `[{rule, method}]` where method is `lsm`, `fmod_ret`,
  `kprobe_override`, `kill` or `audit`;
- `downgraded_rules` — rules that could not enforce;
- `attach_failures` / `unavailable` — features that failed to attach.

`oxmoat doctor --policy FILE` prints the planned feature methods and an “enforcement rung per
rule” block on Linux; `--load-all` additionally try-loads every program variant and reports
verifier statistics. `oxmoat mode get` reads the root-only control socket and prints the same
agent/policy/rule modes without HTTP.

---

## 7. Sample index

The library lives in `policies/`, one directory per area (`kubernetes/`, `container/`, `host/`,
`sandbox/`, `agent-config/`, `baseline/`); `policies/README.md` is the full catalog. Each file is
a native Policy or a TracingPolicy (the `kind` says which; all use `oxmoat.dev/v1alpha1`). Every
rule sample is audit by default; the comment block at the top of each file says what it detects
and how to promote it.
`oxmoat-core/tests/examples.rs` embeds every file, asserts its rule counts, and compiles the rule
documents for both x86_64 and aarch64. Test fixtures are in `testbed/policies/`, not here.

| File | Kind | What it does | Mode |
|---|---|---|---|
| `default.yaml` | Policy | Installed default: risky syscalls, runtime config writes, container drift and token reads | audit |
| `host/audit-baseline.yaml` | Policy | Observe ptrace/module/bpf/mount/namespace syscalls and four runtime config files; safe first install | audit |
| `host/sshd-protection.yaml` | Policy | Built-in sshd config/authorized_keys rule and libpam auth uprobes | audit |
| `host/sensitive-files.yaml` | TracingPolicy | Opens of shadow/gshadow and root's authorized_keys | audit |
| `kubernetes/control-plane-node.yaml` | Policy | `default.yaml` plus control-plane PKI, kubeconfigs and etcd data | audit |
| `kubernetes/control-plane-pki.yaml` | Policy | PKI, kubeconfigs and etcd data with `allow_exe` for control-plane binaries | audit |
| `kubernetes/kubectl-exec.yaml` | Policy | `containerExec` for kubectl/docker exec and nsenter, plus `setns` observation | audit |
| `kubernetes/pki.yaml` | TracingPolicy | Opens under /etc/kubernetes/pki | audit |
| `kubernetes/kubeconfig.yaml` | TracingPolicy | Opens under /etc/kubernetes | audit |
| `kubernetes/serviceaccount-token.yaml` | TracingPolicy | Service-account token reads from containers | audit |
| `container/kernel-guard.yaml` | Policy | Block ptrace, module loading and bpf from containers (dormant in audit) | audit |
| `container/kernel-guard-tracing.yaml` | TracingPolicy | Tetragon equivalent of `kernel-guard.yaml`, with `Override`/`EPERM` and a per-selector audit override | audit |
| `container/drift-token.yaml` | Policy | Container binary/library drift and service-account token reads | audit |
| `container/escape.yaml` | TracingPolicy | Namespace/mount/open_by_handle_at/kernel-surface escape signals and host-control file hooks; shows `oxmoat.dev/*` annotations | audit |
| `container/runtime-sockets.yaml` | TracingPolicy | Docker/containerd/CRI-O socket opens (`Override`, held in audit) | audit |
| `container/mount-block.yaml` | TracingPolicy | `mount` from containers (`Override`, `min-enforcement: lsm`) | audit |
| `sandbox/firecracker-escape.yaml` | TracingPolicy | Syscalls a jailed Firecracker VMM never needs | audit |
| `agent-config/firecracker-node.yaml` | AgentConfig | Firecracker jail detector, chroot base, exec names, device allow-list | audit |
| `agent-config/agent-config.yaml` | AgentConfig | Full node settings: sinks, listen, ring buffer, detectors, port allow-list, cgroup egress/devices | audit |
| `agent-config/gvisor-node.yaml` | AgentConfig | gVisor seccheck listener and container-escape detector | audit |
| `baseline/process-baseline.yaml` | Baseline | Process identities for `--baseline detect=FILE` | n/a |

### Verification

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -q -p oxmoat -- policy check policies/host/audit-baseline.yaml
cargo run -q -p oxmoat -- policy translate policies/container/escape.yaml
```
