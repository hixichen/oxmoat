# Oxmoat memory report

**Budget: total memory < 256 MiB per node (hard limit). 64 MiB is a goal, not a limit.**
"Total" means user-space RSS plus kernel BPF map memory. On Linux ≥ 5.11 both are charged to the
agent's memory cgroup, so a pod or systemd memory limit covers both.

| Level | Value | Meaning | Enforced by |
|---|---|---|---|
| **Hard limit** | **256 MiB** | Must never exceed, on any supported node (any CPU count, 4 KiB or 64 KiB pages, any load). | Helm/DaemonSet `limits.memory: 256Mi`; vm-test `memory` scenario **fails** above it |
| Request / typical | 128 MiB | Scheduling reservation; today's agent fits inside it. | Helm/DaemonSet `requests.memory: 128Mi` |
| Goal | ≤ 64 MiB | Efficiency target from the GPU-node review (§24 in DESIGN.md). Worth reaching, not a release gate. | vm-test `memory` scenario **warns** above it |

## 1. Measured

Measured on kernel 6.8 aarch64 in the dev VM (4 CPUs, 4 KiB pages) with the `k8s-control-plane.yaml`
policy. Taken after 10 s idle, then again after a 3,000-operation exec/file storm (the vm-test
`memory` scenario). Memory does not grow under load.

### Before (M8 binary)

| Component | Measured | Why |
|---|---|---|
| Heap | 49 MiB | Kernel BTF (6.8 MB) parsed at startup and never returned |
| BPF map mappings | 32 MiB | 16 MiB ring buffer mapped twice (wrap-around layout) |
| Binary text | 7.4 MiB | Embedded eBPF object + BTF |
| **User-space RSS** | **92 MiB** | |
| Kernel BPF maps (`memlock`, 18 maps) | **24.5 MiB** | 16 MiB ring; preallocated 64 K-entry maps |
| Threads | 6 | Multi-threaded tokio runtime |
| **Total** | **≈ 117 MiB** | 46 % of the limit, 1.8 × the goal |

### After M8.5 (both binaries, idle and after the storm — no growth)

| Measure | glibc release | static musl |
|---|---|---|
| User-space RSS | **46.4 MiB** | **12.0 MiB** |
| Kernel BPF maps (`memlock`) | **3.0 MiB** | **3.0 MiB** |
| **Total** | **49.4 MiB** | **15.0 MiB** |
| Threads | 2 | 2 |
| % of the 256 MiB limit | 19 % | 6 % |
| 64 MiB goal | **met** | **met** |

RSS varies by ±2 MiB between runs (allocator and page-cache state); the total stays far below
both limits. Per matrix kernel (static binary, same policy, idle = after storm): 5.15 12.4 MiB (11.7 RSS + 0.7
BPF); 6.3 14.1 (13.4 + 0.7); 6.5 14.7 (11.8 + 3.0); 6.7 14.8 (11.8 + 3.0); 7.0 15.8 (12.8 + 3.0);
stock 6.8 and stock-nolsm 15.0 (12.0 + 3.0).
On 5.15 and 6.3 the summed fdinfo `memlock` is only 0.6 MiB although the same 2 MiB ring buffer is
created. The cause is not confirmed: 6.3 is newer than 5.16, so "older kernels don't report it" does
not explain both. Until it is, read those two BPF figures as a lower bound (≤ +2.4 MiB).

The glibc heap retains ≈ 35 MiB of freed arena even after `malloc_trim(0)`; musl unmaps the BTF
blocks outright. This is an allocator difference, not a leak: both are flat under load. Kernel maps:
2 MiB ring + 8,192 watch inodes, 512 cgroups and 1,024 executable allow entries with
`BPF_F_NO_PREALLOC` (only live entries), 4,096 preallocated LRU rate buckets.

M9 adds a second embedded object (`oxmoat-ebpf-fmod`, 1.3 MiB) to support `fmod_ret`; it is
file-backed text, not heap, and the 6.8 measurement above (46.4 MiB RSS) already includes it.

**Verdict: inside budget, goal met.**

## 2. How memory scales

| Factor | Effect | Worst case covered by the limit |
|---|---|---|
| CPU count | `STATS`, plus ≈3 KiB of path scratch (path, hashes, zero source, inode key) per CPU. | 192 CPUs ≈ 0.6 MiB |
| PerfEventArray fallback (kernels without ring buffer) | 1 page per CPU | 192 CPUs × 64 KiB pages = 12 MiB |
| Page size 64 KiB (arm64) | Ring buffer and map sizes are rounded up to pages. | A few MiB |
| Watched files, cgroups, rules | Bounded by each map's `max_entries`. With `BPF_F_NO_PREALLOC`, memory is used only by live entries. | Configurable; defaults in DESIGN §24.1 |
| Event rate | Ring buffer size is fixed. Events beyond it are dropped and counted (`oxmoat_events_dropped_total`). Memory does not grow. | 0 |
| Process cache | LRU, 10 k entries | ≈ 2–3 MiB |

There are no unbounded allocations on the event path. A burst of events increases drops, not memory.

## 3. Reductions implemented in M8.5

| Change | Effect (measured) |
|---|---|
| Ring buffer 16 → 2 MiB by default; `--ringbuf-size` (power of two, ≥ page size, validated) | 14 MiB kernel + 28 MiB mapped RSS |
| Parsed kernel BTF dropped after offset resolution and program load; `malloc_trim(0)` on glibc | 49 → 35 MiB glibc heap; musl returns it entirely (49 → ≈ 4 MiB) |
| `BPF_F_NO_PREALLOC` + node-scale `max_entries` (8,192 inodes / 512 cgroups / 4,096 rate buckets) | 24.5 → 3.0 MiB kernel |
| `current_thread` tokio runtime | 6 → 2 threads |
| `oxmoat_memory_rss_bytes`, `oxmoat_bpf_map_memory_bytes` gauges on `/metrics` | live visibility |

Measured result: **51.3 MiB glibc / 14.3 MiB static, flat under load** — the 64 MiB goal is met.

## 4. What happens at the limit

- In Kubernetes, the 256 Mi limit is a memcg limit. If the agent exceeds it, the kernel OOM-kills the
  **agent only**, never the workload.
- Oxmoat does not pin programs or maps. When the process dies, its programs detach and its maps are freed.
  Nothing is left blocking in the kernel; enforcement is fail-open (SAFETY.md §2).
- The DaemonSet restarts the pod. Restarts and `container_memory_working_set_bytes` are the signals to alert on.
- **systemd:** set `MemoryMax=256M` (and optionally `MemoryHigh=192M`) in the unit so a bare-host
  install has the same limit as Kubernetes.

## 5. How it is measured

- **vm-test `memory` scenario:**
  1. Start the agent and measure after 10 s idle.
  2. Run the exec/file storm and measure again.
  3. In each measurement, read `VmRSS` from `/proc/<pid>/status` and sum `memlock` over
     `/proc/<pid>/fdinfo/*` for the BPF map fds.
  4. Fail if the total is over 256 MiB. Warn if it is over 64 MiB.
  5. Print the numbers.
- Both binaries (glibc release and static musl) are measured. The kernel matrix (5.15–7.0) reports the
  same numbers for each kernel.
- Live monitoring: `oxmoat_memory_rss_bytes` (VmRSS) and `oxmoat_bpf_map_memory_bytes` (summed
  `memlock` over open BPF fds) on `/metrics`; the vm-test `memory` scenario asserts both are present.

Numbers in this file are updated each time they are re-measured. DESIGN.md §11.1 and §24.1 hold the
design rationale.

## 6. M11 detection features

The M11 features are user-space observers with bounded state:

| Feature | State | Bound |
|---|---|---|
| Process baseline | one entry per distinct (scope, exe, parent, user, container); YAML file loaded once | operator-controlled file; dedup LRU 4,096 reported identities |
| Drift detection | baseline + dedup | 4,096 identities + the baseline file |
| Container escape | none (pure function per event) | — |
| Listening ports | inventory rebuilt from `/proc` every 60 s (`--ports-interval`) | one entry per listening socket; no growth between scans |
| Mode state | one bit per policy (≤64) + one mode per rule | rule count from the policy |

There is no new BPF map: per-rule mode is packed into the existing `WATCH_INODES`,
`CONTAINER_PATH_RULES`, `ENFORCE`/`LSM_ENFORCE` entries and one 8-byte `POLICY_MASK`
array. Measured on 6.8 with the `test-smoke` policy (M11 `memory` scenario, idle and
after the storm): **release 47.2 MiB RSS + 3.0 MiB BPF = 50.2 MiB**, **static
12.9 + 3.0 = 15.9 MiB**; flat under load (the full M11 vm-test suite, 52/52 PASS). Both remain inside the 64 MiB goal and far
inside the 256 MiB hard limit.

## 7. Performance and soak (M10, re-measured in M12)

M12 hot-path changes: no `sys_enter` attach without a syscall rule; no task-flags
probe in audit mode; no container path walk or `f_path.dentry` read when
`CONFIG.has_container_rules == 0`; fentry for observe-only file plans. Measured on
6.8 aarch64, release, `test-smoke`, `PERF_RUNS=7`:

| Benchmark | M10 | M12 |
|---|---|---|
| syscall loop | +7.0 % | ≈0 % (6.6 % in one run; `sys_enter` is not attached) |
| open/close | +42.3 % | **13–21 %** (29 % if observe is forced onto LSM) |
| fork+exec | −10.0 % (noise) | 3.1 % |

Per program (`bpf_stats_enabled`): `file_open_fentry` ≈102 ns per
non-matching open; the remaining open overhead is the hook call itself. Cgroup
programs verify at 36k–41k instructions. The 5 % open budget is still missed; see
DESIGN §11.1 and `testbed/compare-tetragon.sh`.


`testbed/perf.sh` (6.8 aarch64, glibc release, 4 CPUs, median of 5 runs; `syscall` =
200k `getpid`, `open` = 200k open/close, `exec` = 300 fork+exec+wait):

| Benchmark | Baseline | With agent | Overhead |
|---|---|---|---|
| syscall loop | measured per run | measured per run | **+7.0 %** (M10) / ≈0 % (M12) |
| open/close loop | measured per run | measured per run | **+42.3 %** (M10) / **13.4 %** (M12) |
| fork+exec loop | measured per run | measured per run | **−10.0 %** (noise) / 3.1 % (M12) |

Event throughput: **22,377 events/s**, 0 ring-buffer drops. Agent at the time of the run:
51.4 MiB RSS + 3.0 MiB BPF memlock = **54.6 MiB**. The `open` micro-benchmark exceeds the 5 %
budget because every `security_file_open` call runs the LSM hook (inode/dev map lookup) even for
unwatched files; the number is reported as measured, not tuned. The syscall loop is +7 % for the
same reason (one `sys_enter` program call per syscall). Absolute overhead per operation is in the
low hundreds of nanoseconds; the real workload test is `testbed/benign.sh`.

`testbed/soak.sh 15` (15 min, 4 KiB pages, 101 samples): RSS +720 KiB, fds +0, BPF memlock +0
between the first and second half medians; **0 drops** at the nominal rate; no restart. Verdict:
plateau (well inside the ±2 MiB allocator variance), no leak.


## 8. M12 features

| Feature | State | Bound |
|---|---|---|
| 32-bit compat syscall guard | x86_64 `thread_info.status & TS_COMPAT` (never flags bit 17 = TIF_NOTIFY_SIGNAL), aarch64 `thread_info.flags & TIF_32BIT`, both CO-RE; one `compat_syscall` event; SIGKILL from `sys_enter` in enforce mode (`action: killed`); built-in `builtin-no-32bit`; `COMPAT_ENFORCE[1]` | one 8-byte map entry and ~1 CO-RE read per syscall; the `i386`/`arm` tables (≈860 entries) are gone |
| Cgroup egress/device enforcement | `AgentConfig egress:`/`devices:`; programs attached to one explicit cgroup v2 directory via `bpf_link` | 64 egress rules / 32 device rules (Array maps), sampled events |
| Exec-session audit | `exec_session_id` on every exec in a `container_exec` subtree | session map bounded by tracked processes, entries removed on exit |
| Preflight | `testbed/preflight.sh`, compared with `doctor` in `run.sh` | read-only, no allocation |
| Tetragon baseline | `testbed/compare-tetragon.sh`, pinned v1.4.0 + sha256 | opt-in, mktemp dir, SIGINT + removal |

M12 memory (6.8, `memory` scenario, flat after the storm): **release 45.2 MiB RSS +
3.0 MiB BPF = 48.2 MiB**, **static 13.1 + 3.0 = 16.1 MiB**. Both inside the 64 MiB
goal.

M12 follow-up (64-bit only, DESIGN §23): the i386/AArch32 tables (~860 static
entries, ≈30 KiB of user `.rodata`) are gone. On the 6.8 dev VM, static binary
**19,419,960 → 19,596,512 B**; the embedded eBPF object **4,405,000 → 4,516,360 B**,
of which loaded `.text` is only **10,464 → 13,928 B** (the rest is BTF/DWARF metadata
that never enters the kernel). Idle user RSS with the default audit policy, 5 s
after start: **14,052 → 14,020 KiB** (allocator noise, no measurable growth).

Tetragon v1.4.0 comparison (same VM/workload/policy, `testbed/compare-tetragon.sh`):
Tetragon 123.0 MiB RSS + 64.1 MiB BPF, +61 % open / +37 % exec, 457 records;
Oxmoat 45.5 MiB RSS + 3.0 MiB BPF, +24 % open / +5 % exec, 218 records.

## 9. M13: real CO-RE in C

The exec, file and syscall struct walkers moved to `oxmoat-ebpf-c` (DESIGN §25). No map was
added: the C objects weak-declare the shared maps and `bpftool gen object` statically links
them with the Rust object into one ELF, so both halves use the same kernel maps with no
bpffs pin. Only the fmod_ret shells and the kprobe override still read `KernelOffsets`
(35 fields) / fork-exit `TpOffsets` (5).

| Metric (6.8 aarch64 dev VM) | M12 | M13 |
|---|---|---|
| static binary (aarch64 musl) | 19,596,512 B | **19,159,216 B** (−437,296, −2.2 %) |
| embedded Rust object | 4,516,360 B | 4,179,864 B |
| embedded C objects (stripped, BTF kept) | — | 77 KB exec + 193 KB file + syscall |
| statically linked object | — | 355,656 B (one ELF; no bpffs pin) |
| CO-RE exec programs, processed insns (6.8) | — | lsm 663, fentry 524, kprobe 524, tp 496 |
| CO-RE exec programs, processed insns (6.1) | — | kprobe 1,005, tp 947 (LSM/fentry probe-skipped) |
| user-space RSS (perf run, static) | 12–13 MiB | unchanged within allocator noise |

`testbed/perf.sh` (static, `PERF_RUNS=5`, one run): exec overhead **+2.4 %** (M12: 3.1 %,
noise), open +26.6 %, syscall +9.2 % (the syscall/open numbers vary 10–30 % between runs on
this 4-vCPU VM; no C program runs on those paths). Per program (`bpf_stats_enabled`):
`oxmoat_exec_tp` **530 ns/run** over 22 k execs; `on_fork`/`on_exit` 360–380 ns/run.
The exec tracepoint emits a 608-byte record with three string reads, so the number is not
comparable to the Rust `on_fork` shell (different work), but it is stable and the end-to-end
exec benchmark is inside noise.

The C object is DWARF-stripped at build time (`llvm-objcopy --strip-debug`); `.BTF` and
`.BTF.ext` are kept, so CO-RE relocations and verifier line info still work. This is why
the binary is smaller than M12 despite the second object.

## 10a. M15: Firecracker jail detection

State is bounded and user-space only for detection: the jail table holds at
most 256 `JailRecord`s (id/pid/root dev+ino/uid+gid/cgroup/three ns inodes/
start time plus one seccomp byte per thread), the "already reported" set is one
`(jail, signal)` pair per signal, and the 2 s rescan walks the table and each
jail's `/proc/<tgid>/task`. The kernel adds one `JAILED` hash map (1024 entries,
40-byte value): `bpftool` reports **116,192 B (113.5 KiB) of memlock**; there
is no per-event allocation.

Measured on the 6.8 aarch64 dev VM: filling the user-space table with 200
records (4 seccomp threads each, full id/root/cgroup strings) raises a test
process's VmRSS by **2,724 KiB** (≈13.6 KiB/jail), so 200 jails fit well inside
the 256-record cap. An idle agent with Firecracker detection enabled has
VmRSS ≈5.9 MiB and `oxmoat_bpf_map_memory_bytes` ≈3.2 MiB (all maps and
programs). Idle/storm RSS is unchanged within allocator noise under the
`firecracker` scenario's benign run.

## 10. M14: gVisor remote sink

The gVisor source adds no BPF map and no event-path allocation. Each of the
(default) 256 allowed connections keeps a 16 KiB reusable receive buffer; a
message larger than that allocates an exact-size temporary up to the 1 MiB
protocol ceiling and is freed immediately. Decoded points are mapped and
written to the existing sink; the process tracker is an LRU-bounded map
(10,000 `(container_id, tgid) → executable` entries, cleared when full).

Measured on the 6.8 aarch64 dev VM with the release binary, 20 concurrent fake
sandboxes speaking the real `SOCK_SEQPACKET` protocol for 14 s:

| Measure | Value |
|---|---|
| messages decoded | 2,594,703 (≈185 k/s, no drops, 0 decode errors) |
| sandboxes | 20 |
| user-space RSS | **46.9 MiB** (46,932 KiB, flat between the two samples 4 s apart) |
| BPF map memlock | **3.06 MiB** (3,210,472 B, unchanged) |
| total | **≈ 50 MiB** (inside the 64 MiB goal and far inside the 256 MiB limit) |

At that rate the `current_thread` runtime is saturated (a `/metrics` scrape
takes longer than its 2 s budget); the eBPF pump runs on its own blocking
thread and is unaffected. Real sandboxes send orders of magnitude less: the
real-`runsc` scenario (`testbed/vm-test.sh` `gvisor`) produced ≈2,500 points
for a short workload. The idle listener costs no measurable RSS.
