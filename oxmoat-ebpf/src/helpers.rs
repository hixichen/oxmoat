//! Shared kernel-side helpers: task/namespace/inode readers and emission.
//!
//! Every kernel pointer is read with `bpf_probe_read_kernel`; a failed read or
//! an unresolved BTF offset makes the caller fall back (to `/proc` on the user
//! side) rather than guess.

use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
    bpf_get_current_uid_gid, bpf_ktime_get_boot_ns, bpf_probe_read_kernel,
    bpf_probe_read_kernel_buf, bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_str_bytes,
};
use aya_ebpf::maps::ring_buf::RingBufEntry;
use oxmoat_common::{
    arch_kind, consts, header_flags, is_agent as is_agent_tgid, may_enforce, rule_action,
    rule_enforces, scope_matches, stats, transport, unpack_enforcement, Action, Config,
    EventHeader, EventKind, InodeKey, KernelOffsets, Scope, TokenBucket, WatchRule, FNV_OFFSET1,
    FNV_OFFSET2, FNV_PRIME,
};

/// Borrow `CONFIG[0]` in place instead of copying the 128-byte struct onto the
/// BPF stack. The loader writes it once before any program is attached.
#[inline(always)]
pub(crate) fn config_ref() -> Option<&'static Config> {
    crate::CONFIG.get_ptr(0).map(|ptr| unsafe { &*ptr })
}

/// Whether the current thread group is the agent itself. Every program drops
/// these records: the agent's own fswatch rescans otherwise feed events back
/// into the watch loop.
#[inline(always)]
pub(crate) fn is_agent() -> bool {
    let Some(config) = config_ref() else {
        return false;
    };
    let (tgid, _) = current_pids();
    is_agent_tgid(config.agent_tgid, tgid)
}

/// Debug logging requested by `--ebpf-debug` (used by the fork tracepoint,
/// which keeps the aya-log bridge exercised after exec moved to C).
#[inline(always)]
pub(crate) fn debug_enabled() -> bool {
    config_ref().is_some_and(|config| config.debug != 0)
}

/// Current task's `task_struct` pointer.
#[inline(always)]
pub(crate) fn current_task() -> *const u8 {
    unsafe { bpf_get_current_task() as *const u8 }
}

/// `(tgid, pid)` of the current task from the helper (host view).
#[inline(always)]
pub(crate) fn current_pids() -> (u32, u32) {
    let value = bpf_get_current_pid_tgid();
    ((value >> 32) as u32, value as u32)
}

#[inline(always)]
pub(crate) fn read_u32(base: *const u8, offset: u32) -> Option<u32> {
    if !KernelOffsets::is_present(offset) {
        return None;
    }
    let source = base.wrapping_add(offset as usize).cast::<u32>();
    unsafe { bpf_probe_read_kernel(source) }.ok()
}

#[inline(always)]
pub(crate) fn read_u64(base: *const u8, offset: u32) -> Option<u64> {
    if !KernelOffsets::is_present(offset) {
        return None;
    }
    let source = base.wrapping_add(offset as usize).cast::<u64>();
    unsafe { bpf_probe_read_kernel(source) }.ok()
}

#[inline(always)]
pub(crate) fn read_ptr(base: *const u8, offset: u32) -> Option<*const u8> {
    let value = read_u64(base, offset)?;
    if value == 0 {
        None
    } else {
        Some(value as *const u8)
    }
}

/// Copy a fixed-size NUL-padded string out of a kernel struct.
///
/// Used by the fmod_ret object's shared exec decision (`exec_bprm.rs`); the
/// main object moved exec to the CO-RE C object (DESIGN §25).
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn read_comm(base: *const u8, offset: u32, out: &mut [u8; 16]) -> bool {
    if !KernelOffsets::is_present(offset) {
        return false;
    }
    let source = base.wrapping_add(offset as usize);
    // `bpf_probe_read_kernel_str_bytes` always NUL-terminates `out`; the
    // returned slice is unused because callers read the array.
    unsafe { bpf_probe_read_kernel_str_bytes(source, out) }.is_ok()
}

/// Copy a NUL-terminated kernel string reached through a pointer field at
/// `offset` into `out`. Fails closed (returns false, leaves `out` untouched)
/// when the offset or pointer is missing.
///
/// Shared with the fmod_ret exec decision (DESIGN §25).
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn read_kernel_str<const N: usize>(
    base: *const u8,
    offset: u32,
    out: &mut [u8; N],
) -> bool {
    let Some(source) = read_ptr(base, offset) else {
        return false;
    };
    unsafe { bpf_probe_read_kernel_str_bytes(source, out) }.is_ok()
}

/// Zero 16 bytes with two direct stores. The verifier sees the stack slots
/// initialised, which a helper-written buffer does not guarantee before 6.8.
#[inline(always)]
pub(crate) fn zero_comm(comm: &mut [u8; consts::COMM_LEN]) {
    unsafe {
        core::ptr::write_volatile(comm.as_mut_ptr().cast::<u64>(), 0);
        core::ptr::write_volatile(comm.as_mut_ptr().add(8).cast::<u64>(), 0);
    }
}

/// Six zeroed syscall arguments, written with direct stores (no `memset`, no
/// loop, no uninitialised value).
#[inline(always)]
pub(crate) fn zeroed_args() -> [u64; 6] {
    let mut args = core::mem::MaybeUninit::<[u64; 6]>::uninit();
    unsafe {
        let ptr = args.as_mut_ptr().cast::<u64>();
        core::ptr::write_volatile(ptr, 0);
        core::ptr::write_volatile(ptr.add(1), 0);
        core::ptr::write_volatile(ptr.add(2), 0);
        core::ptr::write_volatile(ptr.add(3), 0);
        core::ptr::write_volatile(ptr.add(4), 0);
        core::ptr::write_volatile(ptr.add(5), 0);
        args.assume_init()
    }
}

/// A zeroed 16-byte comm field, written with two direct stores.
#[inline(always)]
pub(crate) fn zeroed_comm() -> [u8; consts::COMM_LEN] {
    let mut comm = core::mem::MaybeUninit::<[u8; consts::COMM_LEN]>::uninit();
    unsafe {
        let ptr = comm.as_mut_ptr().cast::<u64>();
        core::ptr::write_volatile(ptr, 0);
        core::ptr::write_volatile(ptr.add(1), 0);
        comm.assume_init()
    }
}

/// Zero a typed slice (arrays of bytes or integers) without LLVM's `memset`.
#[inline(always)]
pub(crate) fn zero_slice<T>(out: &mut [T]) {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<u8>(), core::mem::size_of_val(out))
    };
    zero_bytes(bytes);
}

/// Zero a byte slice without LLVM's `memset`.
///
/// `memset` is linked as a GLOBAL BTF subprogram with a pointer argument, and
/// kernels before 6.8 reject those. `write_volatile` keeps the loop from being
/// recognised as a memset idiom, so the object carries no `mem*` functions.
#[inline(always)]
pub(crate) fn zero_bytes(out: &mut [u8]) {
    if out.len() <= consts::SCRATCH_PATH_BYTES {
        if let Some(scratch) = crate::PATH_SCRATCH.get_ptr(0) {
            // SAFETY: per-CPU map value owned by this CPU; `zero` is never
            // written, so the read always produces zeroes.
            let zero = unsafe { core::ptr::addr_of!((*scratch).zero).cast::<u8>() };
            let _ = unsafe { bpf_probe_read_kernel_buf(zero, out) };
            return;
        }
    }
    // Only reachable when the per-CPU scratch map is missing (it is declared
    // in this object). A byte loop here is not acceptable: the old verifier
    // explores its failure path at every call site and exceeds 1M instructions.
    if let Some(first) = out.first_mut() {
        *first = 0;
    }
}

/// `real_parent` of `task`.
#[inline(always)]
pub(crate) fn real_parent(task: *const u8, offsets: &KernelOffsets) -> Option<*const u8> {
    read_ptr(task, offsets.task_real_parent)
}

/// `real_parent->tgid`.
#[inline(always)]
pub(crate) fn task_ppid(task: *const u8, offsets: &KernelOffsets) -> Option<u32> {
    let parent = real_parent(task, offsets)?;
    read_u32(parent, offsets.task_tgid)
}

/// `task->nsproxy->mnt_ns->ns.inum`.
#[inline(always)]
pub(crate) fn task_mnt_ns(task: *const u8, offsets: &KernelOffsets) -> Option<u32> {
    let nsproxy = read_ptr(task, offsets.task_nsproxy)?;
    let mnt_ns = read_ptr(nsproxy, offsets.nsproxy_mnt_ns)?;
    read_u32(mnt_ns, offsets.mnt_namespace_ns_inum)
}

/// Policy scope (`all` / `containers` / `host`) evaluated from the mount
/// namespace, as §5.2 specifies. An unresolved namespace never matches a
/// scoped policy.
#[inline(always)]
pub(crate) fn in_scope(config: &Config) -> bool {
    if config.scope == Scope::All as u8 {
        return true;
    }
    let Some(mnt_ns) = task_mnt_ns(current_task(), &config.offsets) else {
        return false;
    };
    if config.host_mnt_ns == 0 {
        return true;
    }
    if config.scope == Scope::Containers as u8 {
        mnt_ns != config.host_mnt_ns
    } else {
        mnt_ns == config.host_mnt_ns
    }
}

/// Whether the current process is an sshd process (`sshd`, `sshd-session`,
/// `sshd-auth`). G5 uprobes fire process-wide, so the kernel filters here.
#[inline(always)]
pub(crate) fn current_comm_is_sshd() -> bool {
    let mut comm = zeroed_comm();
    if unsafe { aya_ebpf::helpers::generated::bpf_get_current_comm(comm.as_mut_ptr().cast(), 16) }
        != 0
    {
        return false;
    }
    comm[0] == b's'
        && comm[1] == b's'
        && comm[2] == b'h'
        && comm[3] == b'd'
        && (comm[4] == 0 || comm[4] == b'-')
}

/// Whether the current task is in a non-host mount namespace (DESIGN §5.5).
#[inline(always)]
pub(crate) fn in_container(config: &Config) -> bool {
    if config.host_mnt_ns == 0 {
        return false;
    }
    match task_mnt_ns(current_task(), &config.offsets) {
        Some(mnt_ns) => mnt_ns != 0 && mnt_ns != config.host_mnt_ns,
        None => false,
    }
}

/// Optional cgroup allow-list for syscall events. Only consulted when the
/// loader marked the map active (`CONFIG.cgroup_scope`).
#[inline(always)]
pub(crate) fn cgroup_allowed(config: &Config) -> bool {
    if config.cgroup_scope == 0 {
        return true;
    }
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    crate::CGROUP_SCOPE
        .get_ptr(&cgroup_id)
        .is_some_and(|value| unsafe { *value } != 0)
}

/// Per-tgid token bucket (DESIGN §5.2). Returns `false` when the record must
/// be dropped; the caller counts it in `STATS`.
#[inline(always)]
pub(crate) fn rate_allow(tgid: u32) -> bool {
    let now = unsafe { bpf_ktime_get_boot_ns() };
    if let Some(ptr) = crate::RATE.get_ptr_mut(&tgid) {
        // SAFETY: the map value is only mutated by this program for this key.
        let bucket = unsafe { &mut *ptr };
        let elapsed = now.saturating_sub(bucket.last_ts_ns);
        // `elapsed * rate / 1e9` without a 128-bit intermediate: BPF linking
        // fails when LLVM emits `__multi3` (no compiler-rt in the object).
        let refill = if bucket.rate_per_sec == 0 {
            0
        } else {
            elapsed / (1_000_000_000 / bucket.rate_per_sec.min(1_000_000_000))
        };
        bucket.tokens = bucket.tokens.saturating_add(refill).min(bucket.burst);
        bucket.last_ts_ns = now;
        if bucket.tokens == 0 {
            false
        } else {
            bucket.tokens -= 1;
            true
        }
    } else {
        let bucket = TokenBucket {
            tokens: consts::SYSCALL_RATE_BURST.saturating_sub(1),
            last_ts_ns: now,
            rate_per_sec: consts::SYSCALL_RATE_PER_SEC,
            burst: consts::SYSCALL_RATE_BURST,
        };
        let _ = crate::RATE.insert(&tgid, &bucket, 0);
        true
    }
}

/// Maximum path components walked for a container path. Deeper paths are
/// reported as unavailable rather than silently truncated.
pub(crate) const MAX_PATH_COMPONENTS: usize = 8;
/// Longest single dentry name captured (a longer name disables the walk).
const MAX_COMPONENT_BYTES: usize = 64;

/// Build the in-container absolute path of `dentry` by walking `d_parent`
/// until the dentry is its own parent (the task root / filesystem root).
///
/// Names are read leaf-first into pointer/length arrays on the stack, then
/// copied root-first into `out` (a per-CPU scratch buffer; a 256-byte path
/// does not fit next to these arrays on the 512-byte BPF stack). Returns the
/// path length, or 0 when any offset is missing, the walk is too deep, or a
/// read fails. Mount crossings are not resolved: container roots are mount
/// roots (`d_parent == self`), which is the case this rule type targets.
///
/// No runtime array indexing is used: a panic path would link Rust's panic
/// subprograms, which end in a call and are rejected by the BPF verifier.
#[inline(always)]
pub(crate) fn dentry_path(
    dentry: *const u8,
    offsets: &KernelOffsets,
    out: &mut [u8; consts::SCRATCH_PATH_BYTES],
) -> usize {
    let d_parent = offsets.dentry_d_parent;
    let d_name = offsets.dentry_d_name;
    let qstr_len = offsets.qstr_len;
    let qstr_name = offsets.qstr_name;
    if !KernelOffsets::is_present(d_parent)
        || !KernelOffsets::is_present(d_name)
        || !KernelOffsets::is_present(qstr_len)
        || !KernelOffsets::is_present(qstr_name)
    {
        return 0;
    }
    // Only `0..depth` is ever read, but initialising the arrays with direct
    // stores keeps the verifier happy on 5.15 without emitting `memset`.
    let mut names = core::mem::MaybeUninit::<[*const u8; MAX_PATH_COMPONENTS]>::uninit();
    let mut lens = core::mem::MaybeUninit::<[u32; MAX_PATH_COMPONENTS]>::uninit();
    unsafe {
        let names_ptr = names.as_mut_ptr().cast::<*const u8>();
        let lens_ptr = lens.as_mut_ptr().cast::<u32>();
        let mut i = 0;
        while i < MAX_PATH_COMPONENTS {
            core::ptr::write_volatile(names_ptr.add(i), core::ptr::null());
            core::ptr::write_volatile(lens_ptr.add(i), 0);
            i += 1;
        }
    }
    let mut names = unsafe { names.assume_init() };
    let mut lens = unsafe { lens.assume_init() };
    let mut depth = 0usize;
    let mut current = dentry;
    let mut root_reached = false;
    while depth < MAX_PATH_COMPONENTS {
        let Some(parent) = read_ptr(current, d_parent) else {
            return 0;
        };
        if parent == current {
            root_reached = true;
            break;
        }
        let Some(len) = read_u32(current, d_name.wrapping_add(qstr_len)) else {
            return 0;
        };
        let Some(name) = read_ptr(current, d_name.wrapping_add(qstr_name)) else {
            return 0;
        };
        if len == 0 || len as usize >= MAX_COMPONENT_BYTES {
            return 0;
        }
        let (Some(name_slot), Some(len_slot)) = (names.get_mut(depth), lens.get_mut(depth)) else {
            return 0;
        };
        *name_slot = name;
        *len_slot = len;
        depth += 1;
        current = parent;
    }
    if !root_reached {
        return 0;
    }
    zero_bytes(out);
    let Some(first_byte) = out.first_mut() else {
        return 0;
    };
    *first_byte = b'/';
    let mut pos = 1usize;
    let mut first_component = true;
    for (&name, &len) in names.iter().zip(lens.iter()).take(depth).rev() {
        // Mask the length so the verifier sees a bounded helper size.
        let len = (len as usize) & (MAX_COMPONENT_BYTES - 1);
        // The verifier needs `pos` bounded independently of `len` for writes
        // and for the helper's 64-byte maximum destination size. Paths deeper
        // than this fail closed (no rule match) rather than guessing.
        if pos > out.len() - MAX_COMPONENT_BYTES - 1 {
            return 0;
        }
        if !first_component {
            let Some(slot) = out.get_mut(pos) else {
                return 0;
            };
            *slot = b'/';
            pos += 1;
        } else {
            first_component = false;
        }
        // One helper call per component beats a 64-iteration copy loop, whose
        // verifier state count was the dominant cost of this program.
        let dst = unsafe { core::slice::from_raw_parts_mut(out.as_mut_ptr().add(pos), len) };
        if unsafe { bpf_probe_read_kernel_buf(name, dst) }.is_err() {
            return 0;
        }
        pos += len;
    }
    pos
}

/// Build the in-container path in `PATH_SCRATCH` from a raw dentry address.
///
/// Scalar arguments only, so the subprogram loads on kernels before 6.8. The
/// hook body calls it once instead of inlining the whole walk (which made the
/// old verifier lose stack-slot initialisation in the LSM `file_open` variant).
#[inline(never)]
pub(crate) fn dentry_path_scratch(dentry: u64) -> u32 {
    let Some(config) = config_ref() else {
        return 0;
    };
    let Some(scratch) = crate::PATH_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: per-CPU value owned by this CPU; `bytes` is the destination.
    let bytes = unsafe { &mut (*scratch).bytes };
    dentry_path(dentry as *const u8, &config.offsets, bytes) as u32
}

/// Prefix hashes of `path[..len]` for every `len` up to `PREFIX_BYTES`.
///
/// One constant-trip pass; the rule matcher then compares two u64s per rule.
#[inline(always)]
pub(crate) fn fill_prefix_hashes(
    path: &[u8; consts::SCRATCH_PATH_BYTES],
    hash1: &mut [u64; consts::HASH_SLOTS],
    hash2: &mut [u64; consts::HASH_SLOTS],
) {
    let mut first = FNV_OFFSET1;
    let mut second = FNV_OFFSET2;
    hash1[0] = first;
    hash2[0] = second;
    let mut i = 0usize;
    while i < consts::PREFIX_BYTES {
        let byte = u64::from(path[i]);
        first = (first ^ byte).wrapping_mul(FNV_PRIME);
        second = (second ^ byte.rotate_left(1)).wrapping_mul(FNV_PRIME);
        hash1[i + 1] = first;
        hash2[i + 1] = second;
        i += 1;
    }
}

/// Copy `dentry->d_name.name` (bounded by `qstr.len`) into `out`.
#[inline(always)]
pub(crate) fn dentry_name(
    dentry: *const u8,
    offsets: &KernelOffsets,
    out: &mut [u8; consts::PATH_BYTES],
) -> usize {
    zero_bytes(out);
    if dentry.is_null() || !KernelOffsets::is_present(offsets.dentry_d_name) {
        return 0;
    }
    let qstr = dentry.wrapping_add(offsets.dentry_d_name as usize);
    let Some(len) = read_u32(qstr, offsets.qstr_len) else {
        return 0;
    };
    let Some(name) = read_ptr(qstr, offsets.qstr_name) else {
        return 0;
    };
    let len = (len as usize).min(out.len() - 1);
    if len == 0 {
        return 0;
    }
    // A fixed destination keeps the helper's size argument constant for the
    // verifier; `qstr.len` then truncates the result if it were not NUL-terminated.
    if unsafe { bpf_probe_read_kernel_str_bytes(name, out) }.is_err() {
        zero_bytes(out);
        return 0;
    }
    out[len] = 0;
    len
}

// `struct pt_regs` syscall-argument register offsets by ABI. The BPF target
// cannot know its host arch, so `CONFIG.arch` selects the layout at runtime.
const X86_64_ARG_OFFSETS: [u32; 6] = [112, 104, 96, 56, 72, 64];
const AARCH64_ARG_OFFSETS: [u32; 6] = [0, 8, 16, 24, 32, 40];

/// Read the six syscall arguments from a raw tracepoint's `pt_regs *`.
#[inline(always)]
pub(crate) fn syscall_args_from_regs(regs: *const u8, config: &Config, args: &mut [u64; 6]) {
    if regs.is_null() {
        return;
    }
    let offsets = if config.arch == arch_kind::X86_64 {
        &X86_64_ARG_OFFSETS
    } else {
        &AARCH64_ARG_OFFSETS
    };
    for (index, offset) in offsets.iter().enumerate() {
        if let Some(value) = read_u64(regs, *offset) {
            args[index] = value;
        }
    }
}

#[inline(always)]
fn pid_numbers(pid: *const u8, offsets: &KernelOffsets) -> Option<(*const u8, u32)> {
    let level = read_u32(pid, offsets.pid_level)?;
    if level > 31 || !KernelOffsets::is_present(offsets.pid_numbers) {
        return None;
    }
    if !KernelOffsets::is_present(offsets.upid_size) || offsets.upid_size == 0 {
        return None;
    }
    let numbers = pid.wrapping_add(offsets.pid_numbers as usize);
    let upid = numbers.wrapping_add(level as usize * offsets.upid_size as usize);
    Some((upid, level))
}

/// `task_active_pid_ns(task)->ns.inum`.
#[inline(always)]
pub(crate) fn task_pid_ns(task: *const u8, offsets: &KernelOffsets) -> Option<u32> {
    let pid = read_ptr(task, offsets.task_thread_pid)?;
    let (upid, _) = pid_numbers(pid, offsets)?;
    let ns = read_ptr(upid, offsets.upid_ns)?;
    read_u32(ns, offsets.pid_namespace_ns_inum)
}

/// `pid_nr_ns(task->thread_pid, task_active_pid_ns(task))`.
///
/// Shared with the fmod_ret exec decision (DESIGN §25).
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn task_vpid(task: *const u8, offsets: &KernelOffsets) -> Option<u32> {
    let pid = read_ptr(task, offsets.task_thread_pid)?;
    let (upid, _) = pid_numbers(pid, offsets)?;
    read_u32(upid, offsets.upid_nr)
}

/// G6: current task is in a container and its real parent is in a different
/// pid namespace (the host side).
///
/// Shared with the fmod_ret exec decision (DESIGN §25).
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn exec_from_outside(task: *const u8, config: &Config) -> bool {
    let offsets = config.offsets;
    if config.host_pid_ns == 0 {
        return false;
    }
    let Some(child) = task_pid_ns(task, &offsets) else {
        return false;
    };
    let Some(parent_task) = real_parent(task, &offsets) else {
        return false;
    };
    let Some(parent) = task_pid_ns(parent_task, &offsets) else {
        return false;
    };
    child != config.host_pid_ns && parent != child
}

/// Fill the header's kernel-attributed fields. Field values stay zero when the
/// corresponding BTF offset is missing; user space then uses `/proc`.
/// Scalar wrappers used by [`fill_header`].
///
/// Writing the header inline made LLVM spill a register at `-0x50` and reload
/// it from `-0x58` in the LSM `file_open` variant, which the 6.3–6.7 verifiers
/// reject as an uninitialised stack read. Keeping the namespace arithmetic in
/// scalar-argument subprograms gives each one a small, correct frame.
#[inline(never)]
fn task_ppid_scalar(task: u64) -> u32 {
    let Some(config) = config_ref() else {
        return 0;
    };
    task_ppid(task as *const u8, &config.offsets).unwrap_or(0)
}

#[inline(never)]
fn task_mnt_ns_scalar(task: u64) -> u32 {
    let Some(config) = config_ref() else {
        return 0;
    };
    task_mnt_ns(task as *const u8, &config.offsets).unwrap_or(0)
}

#[inline(never)]
fn task_pid_ns_scalar(task: u64) -> u32 {
    let Some(config) = config_ref() else {
        return 0;
    };
    task_pid_ns(task as *const u8, &config.offsets).unwrap_or(0)
}

#[inline(always)]
pub(crate) fn fill_header(header: &mut EventHeader) {
    let task = current_task() as u64;
    header.ppid = task_ppid_scalar(task);
    header.mnt_ns = task_mnt_ns_scalar(task);
    header.pid_ns = task_pid_ns_scalar(task);
}

/// Fill every field of `header`, including the kernel-attributed ones.
///
/// Programs that emit large records call this on the ring-buffer reservation
/// itself (`EventHeader` stays off the stack, which is capped at 512 bytes).
#[inline(always)]
pub(crate) fn write_header(header: &mut EventHeader, kind: EventKind, source: u8) {
    let (tgid, tid) = current_pids();
    let uid_gid = bpf_get_current_uid_gid();
    header.kind = kind as u16;
    header.action = Action::Observed as u8;
    header.source = source;
    header.flags = config_ref().map_or(0, |config| {
        if config.break_glass != 0 {
            header_flags::BREAK_GLASS
        } else {
            0
        }
    });
    header.ts_ns = unsafe { bpf_ktime_get_boot_ns() };
    header.pid = tgid;
    header.tid = tid;
    header.ppid = 0;
    header.uid = uid_gid as u32;
    header.gid = (uid_gid >> 32) as u32;
    header._pad1 = 0;
    header.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    header.mnt_ns = 0;
    header.pid_ns = 0;
    // Call the generated helper directly: aya's `bpf_get_current_comm()`
    // zero-initialises a `[0u8; 16]`, which LLVM turns into a GLOBAL `memset`
    // call. Kernels before 6.8 reject global subprograms with pointer
    // arguments, so the object must contain no such call (DESIGN §19.1).
    let comm = header.comm.as_mut_ptr().cast();
    if unsafe { aya_ebpf::helpers::generated::bpf_get_current_comm(comm, 16) } != 0 {
        zero_comm(&mut header.comm);
    }
    fill_header(header);
}

/// Build the common event header from current-task helpers.
///
/// Only for records small enough to live on the stack (`ForkEvent`,
/// `ExitEvent`); large events are filled in place in the ring buffer.
#[inline(always)]
pub(crate) fn header(kind: EventKind, source: u8) -> EventHeader {
    let mut header = core::mem::MaybeUninit::<EventHeader>::uninit();
    // SAFETY: `write_header` writes every field before the value is read.
    let header_ref = unsafe { &mut *header.as_mut_ptr() };
    write_header(header_ref, kind, source);
    unsafe { header.assume_init() }
}

/// Resolve `(dev, ino)` for an inode address in a scalar-argument subprogram
/// and stash it in `PATH_SCRATCH`.
///
/// Keeping the `Option` chain inline made LLVM spill a register at `-0x50` and
/// reload it from `-0x58` in the LSM `file_open` variant; the 6.3–6.7 verifier
/// rejects that as an uninitialised stack read. A separate scalar-argument
/// frame is both correct and cheaper to verify.
#[inline(never)]
fn inode_key_scratch(inode: u64, i_ino: u32, i_sb: u32, sb_dev: u32) -> bool {
    let base = inode as *const u8;
    let Some(ino) = read_u64(base, i_ino) else {
        return false;
    };
    let Some(super_block) = read_ptr(base, i_sb) else {
        return false;
    };
    let Some(dev) = read_u32(super_block, sb_dev) else {
        return false;
    };
    let Some(scratch) = crate::PATH_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: per-CPU value owned by this CPU.
    unsafe {
        (*scratch).key = InodeKey {
            dev: u64::from(dev),
            ino,
        };
    }
    true
}

/// Resolve an inode address into `PATH_SCRATCH.key`.
#[inline(always)]
pub(crate) fn set_inode_key(inode: *const u8, offsets: &KernelOffsets) -> bool {
    inode_key_scratch(
        inode as u64,
        offsets.inode_i_ino,
        offsets.inode_i_sb,
        offsets.super_block_s_dev,
    )
}

/// `(dev, ino)` of a dentry's parent directory, in `PATH_SCRATCH.key`.
#[inline(always)]
pub(crate) fn parent_inode_key(dentry: *const u8, offsets: &KernelOffsets) -> bool {
    let Some(parent) = read_ptr(dentry, offsets.dentry_d_parent) else {
        return false;
    };
    let Some(inode) = read_ptr(parent, offsets.dentry_d_inode) else {
        return false;
    };
    set_inode_key(inode, offsets)
}

/// `(dev, ino)` of a `file *`'s inode, in `PATH_SCRATCH.key`.
#[inline(always)]
pub(crate) fn file_inode_key(file: *const u8, offsets: &KernelOffsets) -> bool {
    let Some(inode) = read_ptr(file, offsets.file_f_inode) else {
        return false;
    };
    set_inode_key(inode, offsets)
}

/// Look up the watch rule for `PATH_SCRATCH.key`.
#[inline(always)]
pub(crate) fn watch_rule_current() -> Option<WatchRule> {
    let scratch = crate::PATH_SCRATCH.get_ptr(0)?;
    // SAFETY: `key` was written by this CPU; passing a map-value pointer keeps
    // LLVM from spilling a stack-key address the old verifier sees unset.
    let key = unsafe { &(*scratch).key };
    crate::WATCH_INODES.get_ptr(key).map(|ptr| unsafe { *ptr })
}

/// Copy the key currently in `PATH_SCRATCH.key` to `PATH_SCRATCH.event`.
#[inline(always)]
pub(crate) fn save_event_key() {
    if let Some(scratch) = crate::PATH_SCRATCH.get_ptr_mut(0) {
        // SAFETY: per-CPU value owned by this CPU.
        unsafe { (*scratch).event = (*scratch).key };
    }
}

/// The event's `(dev, ino)`.
#[inline(always)]
pub(crate) fn event_key() -> (u64, u64) {
    match crate::PATH_SCRATCH.get_ptr(0) {
        // SAFETY: written by `save_event_key` on this CPU.
        Some(scratch) => unsafe { ((*scratch).event.dev, (*scratch).event.ino) },
        None => (0, 0),
    }
}

/// Look up the watch rule for a dentry's *parent* directory only.
///
/// Used by `file_open` after the file inode missed: the file's inode has
/// already been resolved, so re-reading it in `watch_dentry` would be duplicate
/// work. The parent rule catches a file created/replaced after the last inode
/// rescan (PKI rotation).
#[inline(always)]
pub(crate) fn watch_parent(dentry: *const u8, offsets: &KernelOffsets) -> Option<WatchRule> {
    let parent = read_ptr(dentry, offsets.dentry_d_parent)?;
    let inode = read_ptr(parent, offsets.dentry_d_inode)?;
    if !set_inode_key(inode, offsets) {
        return None;
    }
    save_event_key();
    watch_rule_current()
}

/// Look up the watch rule for a dentry's inode, then for its parent directory.
#[inline(always)]
pub(crate) fn watch_dentry(dentry: *const u8, offsets: &KernelOffsets) -> Option<WatchRule> {
    let inode = read_ptr(dentry, offsets.dentry_d_inode);
    let mut have_event = false;
    if let Some(inode) = inode {
        if set_inode_key(inode, offsets) {
            save_event_key();
            have_event = true;
            if let Some(rule) = watch_rule_current() {
                return Some(rule);
            }
        }
    }
    // A negative dentry (`inode_create`) has no inode yet; the parent
    // directory is the watched object.
    if !parent_inode_key(dentry, offsets) {
        return None;
    }
    if !have_event {
        save_event_key();
    }
    watch_rule_current()
}

/// Bit assigned to a file-rule id in `EXE_ALLOW`.
#[inline(always)]
pub(crate) fn rule_bit(rule_id: u32) -> u32 {
    if rule_id == 0 || rule_id > 32 {
        0
    } else {
        1u32 << (rule_id - 1)
    }
}

/// Whether the current task's executable is allow-listed for `rule_id`.
#[inline(always)]
pub(crate) fn exe_allowed(rule_id: u32) -> bool {
    let bit = rule_bit(rule_id);
    if bit == 0 {
        return false;
    }
    let Some(config) = config_ref() else {
        return false;
    };
    let offsets = &config.offsets;
    let task = current_task();
    let Some(mm) = read_ptr(task, offsets.task_mm) else {
        return false;
    };
    let Some(file) = read_ptr(mm, offsets.mm_struct_exe_file) else {
        return false;
    };
    if !file_inode_key(file, offsets) {
        return false;
    }
    let Some(scratch) = crate::PATH_SCRATCH.get_ptr(0) else {
        return false;
    };
    // SAFETY: key written on this CPU by `file_inode_key`.
    let key = unsafe { &(*scratch).key };
    crate::EXE_ALLOW
        .get_ptr(key)
        .is_some_and(|ptr| (unsafe { *ptr } & bit) != 0)
}

/// LSM verdict from a boolean: the constant `-EPERM` or `0`.
///
/// The fence in the allow arm stops LLVM from if-converting the two constant
/// returns into `return -blocked`; the verifier rejects that because it cannot
/// prove the 64-bit negation stays in `[-4095, 0]`.
#[inline(always)]
pub(crate) fn verdict(blocked: bool) -> i32 {
    if blocked {
        -(oxmoat_common::EPERM as i32)
    } else {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        0
    }
}

/// Whether the current task used the 32-bit compat ABI (DESIGN §23.2).
///
/// x86_64 tests `TS_COMPAT` in `task_struct.thread_info.status`; aarch64
/// tests `TIF_32BIT` in `thread_info.flags`. On x86, `flags` bit 17 is
/// `TIF_NOTIFY_SIGNAL` (set by io_uring task work) and is never consulted.
/// A missing BTF offset or `CONFIG.compat_flag == 0` disables detection; the
/// agent reports the guard as unavailable at startup instead of guessing.
#[inline(never)]
pub(crate) fn is_compat(config: &Config) -> bool {
    if config.compat_flag == 0 {
        return false;
    }
    let offset = if config.arch == arch_kind::X86_64 {
        config.offsets.task_thread_info_status
    } else {
        config.offsets.task_thread_info_flags
    };
    if !KernelOffsets::is_present(offset) {
        return false;
    }
    let value = read_u32(current_task(), offset).unwrap_or(0);
    value & config.compat_flag != 0
}

/// Whether the built-in `builtin-no-32bit` guard denies the current task's
/// compat syscall right now: enforce mode, break-glass clear, safety rails,
/// selector scope and the policy mask all have to agree (DESIGN §23.2).
///
/// This is the same decision as every other rule; there is no per-number
/// compat table. Callers are the syscall LSM/fmod shells and the override
/// probe, so the guard can only veto syscalls that reach one of those hooks.
#[inline(always)]
pub(crate) fn compat_guard_enforces(config: &Config) -> bool {
    if !enforcement_possible(config) || !is_compat(config) {
        return false;
    }
    match crate::COMPAT_ENFORCE.get_ptr(0) {
        Some(value) => {
            let (action, scope, bits) = unpack_enforcement(unsafe { *value });
            action == rule_action::BLOCK
                && rule_scope_allows(config, scope)
                && policy_enforces(bits)
        }
        None => false,
    }
}

/// Cheap precondition for `enforcement_active`: global mode and break-glass
/// only, no task dereference. False in the default audit mode.
#[inline(always)]
pub(crate) fn enforcement_possible(config: &Config) -> bool {
    config.mode == oxmoat_common::Mode::Enforce as u8
        && config.break_glass == 0
        && enforcement_active(config)
}

/// Whether the mandatory safety rails allow a verdict right now (DESIGN §5.3).
#[inline(always)]
pub(crate) fn enforcement_active(config: &Config) -> bool {
    let (tgid, _) = current_pids();
    let flags = read_u32(current_task(), config.offsets.task_flags).unwrap_or(0);
    may_enforce(
        config.mode,
        config.break_glass,
        config.agent_tgid,
        tgid,
        flags,
    )
}

/// Whether a rule scope applies to the current task's mount namespace.
#[inline(always)]
pub(crate) fn rule_scope_allows(config: &Config, scope: u8) -> bool {
    if scope == Scope::All as u8 {
        return true;
    }
    match task_mnt_ns(current_task(), &config.offsets) {
        Some(mnt_ns) => scope_matches(scope, mnt_ns, config.host_mnt_ns),
        None => false,
    }
}

/// Whether the syscall observation filter (`SYSCALL_ARG_MATCH`) allows `nr`.
#[inline(always)]
pub(crate) fn syscall_arg_allows(nr: u32, args: &[u64; 6]) -> bool {
    match crate::SYSCALL_ARG_MATCH.get_ptr(nr) {
        Some(match_) => oxmoat_common::arg_match_allows(unsafe { *match_ }, args),
        None => true,
    }
}

/// Whether the kprobe override argument filter (`ENFORCE_ARG_MATCH`) allows `nr`.
#[inline(always)]
pub(crate) fn enforce_arg_allows(nr: u32, args: &[u64; 6]) -> bool {
    match crate::ENFORCE_ARG_MATCH.get_ptr(nr) {
        Some(match_) => oxmoat_common::arg_match_allows(unsafe { *match_ }, args),
        None => true,
    }
}

/// Packed `(action, scope, policy bits)` for a syscall number from `ENFORCE`.
#[inline(always)]
pub(crate) fn syscall_enforcement(nr: u32) -> Option<(u32, u8, u64)> {
    crate::ENFORCE
        .get_ptr(nr)
        .map(|value| unpack_enforcement(unsafe { *value }))
}

/// Packed `(action, scope, policy bits)` for an `lsm_class` from `LSM_ENFORCE`.
#[inline(always)]
pub(crate) fn lsm_enforcement(class: u32) -> Option<(u32, u8, u64)> {
    crate::LSM_ENFORCE
        .get_ptr(class)
        .map(|value| unpack_enforcement(unsafe { *value }))
}

/// Whether any policy that owns `bits` is currently enforcing.
#[inline(always)]
pub(crate) fn policy_enforces(bits: u64) -> bool {
    match crate::POLICY_MASK.get_ptr(0) {
        Some(mask) => rule_enforces(unsafe { *mask }, bits),
        None => false,
    }
}

/// Copy a bounded user string. Returns the captured length (0 on failure).
#[inline(always)]
pub(crate) fn read_user_str(src: u64, out: &mut [u8; consts::SYSCALL_STR_BYTES]) -> usize {
    zero_bytes(out);
    if src == 0 {
        return 0;
    }
    // TBI/MTE tagged pointers (arm64) carry an address tag in the top byte;
    // `bpf_probe_read_user*` requires the untagged address (DESIGN §23.6).
    let src = src & 0x00ff_ffff_ffff_ffff;
    match unsafe { bpf_probe_read_user_str_bytes(src as *const u8, out) } {
        Ok(bytes) => bytes.len().min(out.len()),
        Err(_) => {
            zero_bytes(out);
            0
        }
    }
}

/// The `struct pt_regs *` a syscall wrapper receives as its first argument.
///
/// On a kprobe the program context is *not* the syscall `pt_regs` on aarch64
/// (it is the perf user-register block), but every `<prefix>sys_<name>`
/// wrapper takes the real `pt_regs` in its first argument.
#[inline(always)]
pub(crate) fn probe_syscall_regs(ctx: &aya_ebpf::programs::ProbeContext) -> *const u8 {
    ctx.arg::<u64>(0)
        .map_or(core::ptr::null(), |value| value as *const u8)
}

/// Read the syscall number from the syscall `pt_regs`.
///
/// x86_64 keeps it in `orig_ax` (offset 120). aarch64 keeps it in
/// `pt_regs.syscallno` (a 32-bit member at the BTF-resolved offset; 280 on the
/// 5.15+ layouts). `regs[8]` is *not* usable: inside the C wrapper x8 has
/// already been clobbered by the caller.
#[inline(always)]
pub(crate) fn syscall_nr_from_regs(regs: *const u8, config: &Config) -> Option<u32> {
    if config.arch == arch_kind::X86_64 {
        return read_u64(regs, 120).map(|value| value as u32);
    }
    let offset = if config.syscall_nr_offset != 0 {
        config.syscall_nr_offset
    } else {
        280
    };
    read_u32(regs, offset)
}

/// Increment a `STATS` counter by one when `cond` holds, without branching on
/// `cond` at the call site (a branch there splits verifier state).
#[inline(always)]
pub(crate) fn bump_if(counter: u32, cond: bool) {
    if let Some(ptr) = crate::STATS.get_ptr_mut(counter) {
        unsafe { *ptr = (*ptr).wrapping_add(cond as u64) };
    }
}

/// Increment a `STATS` counter for the current CPU and return the new value
/// (used by the sampled cgroup events).
#[inline(always)]
pub(crate) fn bump_count(counter: u32) -> u64 {
    if let Some(ptr) = crate::STATS.get_ptr_mut(counter) {
        // SAFETY: per-CPU value owned by this CPU.
        unsafe {
            *ptr = (*ptr).wrapping_add(1);
            *ptr
        }
    } else {
        0
    }
}

/// Increment a `STATS` counter for the current CPU.
#[inline(always)]
pub(crate) fn bump(counter: u32) {
    if let Some(ptr) = crate::STATS.get_ptr_mut(counter) {
        unsafe { *ptr = (*ptr).wrapping_add(1) };
    }
}

/// Reserve space for one record in the `EVENTS` ring buffer.
///
/// Large events are built directly in this reservation, so no 300+ byte
/// struct is ever placed on the 512-byte BPF stack.
#[inline(always)]
pub(crate) fn reserve<T: 'static>() -> Option<RingBufEntry<T>> {
    crate::EVENTS.reserve::<T>(0)
}

/// Submit a reservation created by [`reserve`].
#[inline(always)]
pub(crate) fn commit<T: 'static>(entry: RingBufEntry<T>) {
    entry.submit(0);
    bump(stats::EVENTS);
}

/// Submit a reservation through the transport selected in `CONFIG.transport`.
///
/// PerfEventArray output needs the program context; the record is still built
/// in the ring-buffer reservation, which avoids putting large structs on the
/// BPF stack.
#[inline(always)]
pub(crate) fn commit_with_context<T: 'static>(entry: RingBufEntry<T>, ctx: *mut core::ffi::c_void) {
    let perf = config_ref().is_some_and(|config| config.transport == transport::PERF_EVENT_ARRAY);
    if !perf {
        commit(entry);
        return;
    }
    let size = core::mem::size_of::<T>();
    let result = unsafe {
        aya_ebpf::helpers::bpf_perf_event_output(
            ctx,
            core::ptr::addr_of!(crate::PERF_EVENTS).cast_mut().cast(),
            aya_ebpf::bindings::BPF_F_CURRENT_CPU as u64,
            entry.as_ptr().cast_mut().cast(),
            size as u64,
        )
    };
    entry.discard(0);
    // A failed perf output must show up as a drop, never as a delivered event.
    if result == 0 {
        bump(stats::EVENTS);
    } else {
        dropped();
    }
}

/// Count a record that could not be reserved.
#[inline(always)]
pub(crate) fn dropped() {
    bump(stats::EVENTS_DROPPED);
}

/// Submit a fixed-size record through the selected transport.
#[inline(always)]
pub(crate) fn emit<T: Copy + 'static>(event: T, ctx: *mut core::ffi::c_void) {
    match reserve::<T>() {
        Some(mut entry) => {
            entry.write(event);
            commit_with_context(entry, ctx);
        }
        None => dropped(),
    }
}
