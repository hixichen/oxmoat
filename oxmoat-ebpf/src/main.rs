//! Kernel-side entry points (M1: process lifecycle; M2: LSM file hooks).
//!
//! Built for `bpfel-unknown-none` by `aya-build`. On any other host target the
//! crate compiles to a stub so the workspace can be linted and tested on macOS.

#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]
// Suppress LLVM's implicit `mem*` builtins. aya-ebpf exports them as GLOBAL
// BTF subprograms with pointer arguments, which kernels before 6.8 reject;
// with this attribute the object contains only the explicit stores and helper
// copies in `helpers` (DESIGN §19.1).
#![cfg_attr(target_arch = "bpf", no_builtins)]

#[cfg(target_arch = "bpf")]
mod cgroup;
#[cfg(target_arch = "bpf")]
mod enforce;
#[cfg(target_arch = "bpf")]
mod enforce_core;
#[cfg(target_arch = "bpf")]
mod exec;
#[cfg(target_arch = "bpf")]
#[allow(dead_code)] // shared with the fmod_ret object
mod helpers;
#[cfg(target_arch = "bpf")]
mod ssh;
#[cfg(target_arch = "bpf")]
mod syscall;

#[cfg(target_arch = "bpf")]
use aya_ebpf::macros::map;
#[cfg(target_arch = "bpf")]
use aya_ebpf::maps::{Array, HashMap, LruHashMap, PerCpuArray, PerfEventArray, RingBuf};
#[cfg(target_arch = "bpf")]
use oxmoat_common::{
    consts::{
        ARG_MATCH_LEN, CONTAINER_PATH_RULES_MAX, ENFORCE_LEN, EVENTS_BUFFER_BYTES, LSM_ENFORCE_LEN,
        STATS_LEN, SYSCALL_FILTER_LEN,
    },
    ArgMatch, Config, DeviceRule, EgressRule, InodeKey, JailedTask, PathRule, PathScratch,
    TokenBucket, TpOffsets, WatchRule,
};

/// Loader-provided configuration and BTF-resolved field offsets.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

/// Tracepoint record offsets parsed from this kernel's tracefs `format` files.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static TP_OFFSETS: Array<TpOffsets> = Array::with_max_entries(1, 0);

/// Watched inodes resolved by the agent's fswatch loop. User-populated, so
/// `BPF_F_NO_PREALLOC`: memory follows live entries (DESIGN §24.1).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static WATCH_INODES: HashMap<InodeKey, WatchRule> =
    HashMap::with_max_entries(8192, aya_ebpf::bindings::BPF_F_NO_PREALLOC);

/// Per-syscall level (`syscall_action`): 0 ignore, 1 observe, 2 enforce.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static SYSCALL_FILTER: Array<u8> = Array::with_max_entries(SYSCALL_FILTER_LEN, 0);

/// Optional cgroup filter for syscall events (`CONFIG.cgroup_scope` selects it).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static CGROUP_SCOPE: HashMap<u64, u8> =
    HashMap::with_max_entries(512, aya_ebpf::bindings::BPF_F_NO_PREALLOC);

/// Per-tgid syscall token buckets (DESIGN §5.2).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static RATE: LruHashMap<u32, TokenBucket> = LruHashMap::with_max_entries(4096, 0);

/// Packed `(rule_action, scope, policy bits)` per syscall nr (DESIGN §5.3).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static ENFORCE: Array<u64> = Array::with_max_entries(ENFORCE_LEN, 0);

/// Packed `(rule_action, scope, policy bits)` per `lsm_class` for syscall LSM hooks.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static LSM_ENFORCE: Array<u64> = Array::with_max_entries(LSM_ENFORCE_LEN, 0);

/// Packed decision for the built-in `builtin-no-32bit` rule (DESIGN §23.2).
/// One entry: there is no per-number compat table.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static COMPAT_ENFORCE: Array<u64> = Array::with_max_entries(1, 0);

/// Runtime enforce mask: one bit per policy document (DESIGN §16.1).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static POLICY_MASK: Array<u64> = Array::with_max_entries(1, 0);

/// Integer argument filter for syscall observation (Tetragon `matchArgs`).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static SYSCALL_ARG_MATCH: Array<ArgMatch> = Array::with_max_entries(ARG_MATCH_LEN, 0);

/// Integer argument filter for the kprobe override verdict.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static ENFORCE_ARG_MATCH: Array<ArgMatch> = Array::with_max_entries(ARG_MATCH_LEN, 0);

/// In-container path prefix rules: evaluated from the task root whenever the
/// task is in a non-host mount namespace (DESIGN §5.5).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static CONTAINER_PATH_RULES: Array<PathRule> =
    Array::with_max_entries(CONTAINER_PATH_RULES_MAX, 0);

/// `pam_authenticate` / `pam_acct_mgmt` entry → tid → function id, consumed by
/// the shared uretprobe (DESIGN §5.6).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static PAM_INFLIGHT: HashMap<u32, u64> = HashMap::with_max_entries(1024, 0);

/// Per-CPU scratch for the in-container path walk (DESIGN §5.5).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static PATH_SCRATCH: PerCpuArray<PathScratch> = PerCpuArray::with_max_entries(1, 0);

/// Executable inodes allow-listed per file rule (bitmask of rule ids).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static EXE_ALLOW: HashMap<InodeKey, u32> =
    HashMap::with_max_entries(1024, aya_ebpf::bindings::BPF_F_NO_PREALLOC);

/// Recognised jailed Firecracker VMMs, keyed by tgid (DESIGN §27.1). The C
/// exec hook fills a record from `task->fs->root`; threads share the tgid key,
/// so membership is inherited without another map.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static JAILED: HashMap<u32, JailedTask> = HashMap::with_max_entries(1024, 0);

/// Per-CPU counters reported as the periodic `agent` event (DESIGN §11).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STATS_LEN, 0);

/// All kernel records go through one ring buffer so user-space ordering
/// matches kernel ordering. Kernels without ring buffers (pre-5.8) use
/// `PERF_EVENTS` instead; `CONFIG.transport` selects the one `emit()` writes.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static EVENTS: RingBuf = RingBuf::with_byte_size(EVENTS_BUFFER_BYTES, 0);

/// Cgroup egress rules (DESIGN §24.3). Indexed by rule number; zeroed entries
/// never match because `action == 0`.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static EGRESS_RULES: Array<EgressRule> =
    Array::with_max_entries(oxmoat_common::consts::EGRESS_RULES_MAX, 0);

/// Cgroup device rules (DESIGN §24.3).
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static DEVICE_RULES: Array<DeviceRule> =
    Array::with_max_entries(oxmoat_common::consts::DEVICE_RULES_MAX, 0);

/// PerfEventArray fallback transport (DESIGN §14.3). `max_entries` is set to
/// the online CPU count by the loader at load time.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static PERF_EVENTS: PerfEventArray<u32> = PerfEventArray::new(0);

// The kernel requires a GPL-compatible license for the helpers used here
// (probe reads, tracepoints, LSM): this crate is GPL-2.0-only. User space is
// PolyForm Noncommercial 1.0.0 (see COMMERCIAL.md).
#[cfg(target_arch = "bpf")]
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}
