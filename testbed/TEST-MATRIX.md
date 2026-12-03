# Oxmoat test matrix

Feature ID → tests at every applicable layer (DESIGN §12.1). `testbed/check-matrix.sh`
fails when a DESIGN feature ID has no row here; a feature without a row is not done.

Layer IDs: **L1** unit (`cargo test`), **L2** property (`proptest`), **L3** fuzz
(`testbed/fuzz.sh`), **L4** golden (`cargo test -p oxmoat-core --test golden`),
**L5** CLI/manifests, **L6** kernel e2e (`testbed/vm-test.sh`), **L7** false
positives (`testbed/benign.sh`), **L8** fault injection (`vm-test.sh` `fault-*`),
**L9** performance (`testbed/perf.sh`), **L10** soak (`testbed/soak.sh`),
**L11** kernel matrix (`testbed/matrix/run.sh`, distro VMs).

| Feature ID | Feature (DESIGN) | L1 | L2 | L3 | L4 | L5 | L6 | L7 | L8 | L9 | L10 | L11 | CI |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| G1 | Syscall monitoring (§5.2) | syscalls::tests, decode | event_decode, proc_and_tracefs | decode | events.json | - | syscall-raw, syscall-tp, matrix-syscalls-rawtp, matrix-syscalls-tp | benign | fault-rate-limited (syscall-raw), fault-ringbuf-full | perf | soak | matrix+distro | e2e (x86_64) |
| G2 | Blocking / verdicts (§5.3) | caps::tests partial_file_hook…, fmod::tests | - | - | - | - | enforce, enforce-fmod-ret, enforce-audit, enforce-kprobe-downgrade, enforce-kprobe-override, matrix-files-*, matrix-exec-* | benign | fault-sigkill, fault-sink-error | perf | soak | matrix+distro | e2e (x86_64) |
| G3 | Host file monitoring / K8s PKI (§5.4) | policy::tests, fswatch::tests | path_and_glob_matching | policy (decode), fuzz decode | tetragon, events | - | pki-default, pki-kprobe, pki-fentry | benign PKI rotation | fault-missing-lsm | perf | soak | matrix+distro | e2e (x86_64) |
| G4 | Container filesystem folders (§5.5) | caps::tests container_path_rules…, policy::tests | path_and_glob_matching | - | policy-compile | - | container-paths | benign | - | - | - | matrix+distro | e2e (x86_64) |
| G5 | sshd config & authentication (§5.6) | ssh::tests, policy::tests | - | - | policy-compile (ssh policies) | - | ssh-auth | benign ssh login | - | - | - | matrix+distro | e2e (x86_64) |
| G6 | Container exec not from the process tree (§5.7) | detect::container_exec tests | - | - | events.json (container_exec) | - | default, enforce, enforce-audit, matrix-exec-* | benign | - | - | - | matrix+distro | e2e (x86_64) |
| C1 | Capability probing & attach fallback (§14) | caps::tests (matrix of kernels) | - | - | - | - | degraded, attach-coverage | - | fault-missing-lsm, fault-missing-ringbuf, fault-missing-btf | - | - | matrix+distro | e2e (x86_64) |
| C2 | Real CO-RE C programs (§25) | abi.rs (Rust↔C layout), c_header_matches_rust_layouts | - | - | - | - | default, enforce, matrix-exec-*, file/syscall scenarios, bpf-selftest, stress, no-pin | - | fault-missing-btf | perf | soak | matrix+distro (`doctor --load-all` loads all C programs) | e2e (x86_64) |
| E1 | Enforcement ladder (§16) + cgroup egress/devices (§24.3) | caps::tests rungs, cgroup::tests (CIDR/ports/devices) | - | - | - | - | enforce-fmod-ret, enforce-kprobe-override, enforce-kprobe-downgrade, matrix-*, cgroup-enforcement (LSM-less too) | benign | fault-sigkill | perf | soak | matrix+distro + preflight | e2e (x86_64) |
| P1 | Native policy format (§7) | policy::tests | native_policy_yaml_never_panics | policy | policy-compile | cli.rs | attach-coverage | benign | fault-unreadable-policy | - | - | - | coverage |
| P2 | Tetragon TracingPolicy compatibility (§15) | tetragon::tests corpus | tetragon_policy_yaml_never_panics | policy | tetragon-reports, policy-compile | cli.rs translate | - | - | - | - | - | - | coverage |
| H1 | Health, metrics, logs (§17) | http::tests, metrics::tests, health::tests, telemetry stopped/verdict scope | http_request_parsing, metrics_rendering | http | - | - | health, obs-check (all targets), mode-race | - | fault-port-in-use | perf | soak | matrix+distro | e2e (x86_64) |
| D1 | Packaging: systemd, container, Helm (§10, §18) | - | - | - | helm golden (deploy/helm/…/tests/golden) | deploy_manifests.rs, cli.rs | systemd, container-image | - | - | - | - | - | static-musl, container |
| A1 | 64-bit arch + 32-bit guard (§23) | syscalls::tests (TS_COMPAT/flags bit 17), compile::tests compat_option_is_rejected/compat_guard_*, btf thread_info/interp | syscall_tables_round_trip | - | policy-compile (both arches) | deploy_manifests (both arches), cli.rs | kprobe, fentry, enforce-fmod-ret, syscall-raw, syscall-tp, compat-noise | - | - | perf | soak | matrix+distro + preflight | e2e (x86_64), 32-bit syscall guard |
| R1 | Event transport: ringbuf / PerfEventArray (§14.3) | decode::tests | event_decode | decode | events.json | - | syscall-raw, syscall-tp | - | fault-missing-ringbuf, fault-ringbuf-full | perf | soak | matrix+distro | e2e (x86_64) |
| S1 | Safety rails: audit default, break-glass, fail-open (§5.3, SAFETY) | caps::tests, enforce tests, fmod::tests | - | - | - | - | enforce-audit, enforce break-glass, kill | benign | fault-sigkill, fault-unreadable-policy, fault-sink-error | - | - | matrix+distro | e2e (x86_64) |
| F1 | Filesystem watch & inode rescans (§5.4) | fswatch::tests | path_and_glob_matching | - | - | - | pki-default (rotation/rescan), pki-kprobe, pki-fentry | - | - | perf | soak | matrix+distro | e2e (x86_64) |
| M1 | Modes model: agent/policy/selector, socket switch (§16.1) | modes::tests, compile per-rule tests, control::tests, effective_event_mode | control_request_never_panics | control, baseline | events.json | cli.rs | modes, obs-check, mode-race, matrix-modes-* | benign | fault-* | - | - | matrix+distro | e2e (x86_64) |
| D2 | Process snapshot & drift (§20) | baseline::tests, capture | baseline round-trip | baseline | - | - | drift | benign | fault-corrupt-baseline | - | - | matrix+distro | e2e (x86_64) |
| X1 | Container escape detection (§21) | container_escape::tests | arbitrary observation | - | events.json | - | escape | benign | - | - | - | matrix+distro | e2e (x86_64) |
| N1 | Listening ports (§22) | ports::tests | proc_net never panics | - | events.json | ports | ports | benign | - | perf | soak | matrix+distro | e2e (x86_64) |
| V1 | gVisor runtime monitoring source (§26) | gvisor::wire/point/eval/config tests, gvisor::tests listener | gvisor wire/round-trip | gvisor_wire | gvisor events + pod-init (both formats) | gvisor config CLI | gvisor (real runsc), gvisor listener L5 | (source off by default) | gvisor listener negatives (unknown/oversize/peer uid/non-socket) | - | - | matrix+distro (gvisor scenario PASS or runsc-reported SKIP) | e2e (x86_64) |
| FC1 | Firecracker jailer escape detection (§27) | firecracker::tests, config::tests, decode, c_guards | firecracker_proc_and_identity_never_panic | firecracker | events.json (firecracker_escape) | firecracker list (CLI) | firecracker (real jailer + fake exec; real Firecracker on oxmoat-fc) | benign (no jail traffic) | jail-dir vanishes/pid reuse/200 jails (firecracker scenario) | firecracker (bounded scan) | soak | matrix+distro (scenario (a) PASS/SKIP) | e2e (x86_64) |
