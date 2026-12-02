//! `BPF_MODIFY_RETURN` (fmod_ret) shells for the file/exec/syscall decision
//! functions (DESIGN §16). Loaded by `oxmoat::fmod` with a raw BPF syscall
//! because aya 0.16 has no fmod_ret attach type; the ELF itself is parsed and
//! relocated by `aya-obj`, so map relocations and BPF-to-BPF calls are the same
//! as in the main object.
//!
//! These programs are built only for the BPF target.

#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]
#![cfg_attr(target_arch = "bpf", no_builtins)]
// The shared decision modules contain functions used only by the main object.
#![cfg_attr(target_arch = "bpf", allow(dead_code))]

#[cfg(target_arch = "bpf")]
mod enforce_core;
#[cfg(target_arch = "bpf")]
mod exec_core;
#[cfg(target_arch = "bpf")]
mod file_core;
#[cfg(target_arch = "bpf")]
mod helpers;
#[cfg(target_arch = "bpf")]
mod program;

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
    ArgMatch, Config, InodeKey, PathRule, PathScratch, TokenBucket, WatchRule,
};

// Maps shared with the main object. The raw loader resolves these symbols to
// the main object's existing map file descriptors; it never creates the maps
// declared here.
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static CONFIG: Array<Config> = Array::with_max_entries(1, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static CGROUP_SCOPE: HashMap<u64, u8> =
    HashMap::with_max_entries(512, aya_ebpf::bindings::BPF_F_NO_PREALLOC);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static ENFORCE: Array<u64> = Array::with_max_entries(ENFORCE_LEN, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static LSM_ENFORCE: Array<u64> = Array::with_max_entries(LSM_ENFORCE_LEN, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static POLICY_MASK: Array<u64> = Array::with_max_entries(1, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static COMPAT_ENFORCE: Array<u64> = Array::with_max_entries(1, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static SYSCALL_ARG_MATCH: Array<ArgMatch> = Array::with_max_entries(ARG_MATCH_LEN, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static ENFORCE_ARG_MATCH: Array<ArgMatch> = Array::with_max_entries(ARG_MATCH_LEN, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static WATCH_INODES: HashMap<InodeKey, WatchRule> =
    HashMap::with_max_entries(8192, aya_ebpf::bindings::BPF_F_NO_PREALLOC);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static EXE_ALLOW: HashMap<InodeKey, u32> =
    HashMap::with_max_entries(1024, aya_ebpf::bindings::BPF_F_NO_PREALLOC);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static CONTAINER_PATH_RULES: Array<PathRule> =
    Array::with_max_entries(CONTAINER_PATH_RULES_MAX, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static RATE: LruHashMap<u32, TokenBucket> = LruHashMap::with_max_entries(4096, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STATS_LEN, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static PATH_SCRATCH: PerCpuArray<PathScratch> = PerCpuArray::with_max_entries(1, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static SYSCALL_FILTER: Array<u8> = Array::with_max_entries(SYSCALL_FILTER_LEN, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static EVENTS: RingBuf = RingBuf::with_byte_size(EVENTS_BUFFER_BYTES, 0);
#[cfg(target_arch = "bpf")]
#[map]
pub(crate) static PERF_EVENTS: PerfEventArray<u8> = PerfEventArray::new(0);

#[cfg(target_arch = "bpf")]
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}
