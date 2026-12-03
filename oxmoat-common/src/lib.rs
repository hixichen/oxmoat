//! `#![no_std]`, `#[repr(C)]`, `Copy` structs shared verbatim between the eBPF
//! programs (`oxmoat-ebpf`) and user space (`oxmoat`, `oxmoat-core`).
//!
//! Every struct written into a BPF map or the EVENTS ring buffer is padding-free
//! by construction (explicit `_pad` fields instead of implicit alignment holes)
//! so that `aya::Pod` is a sound impl where the `user` feature is enabled.
#![deny(clippy::undocumented_unsafe_blocks)]
//
// Kernel code depends on oxmoat-common only through the `oxmoat-ebpf` crate; this
// crate itself must stay free of allocation and std.
#![no_std]

use core::mem::size_of;

// ---------------------------------------------------------------------------
// Map names, sizes, and action/flag constants
// ---------------------------------------------------------------------------

/// Map names, sizes, limits, and constants shared by the kernel programs and loader.
pub mod consts {
    /// Default ring-buffer capacity. The loader may override it with
    /// `--ringbuf-size`; 2 MiB is the §24.1 default.
    pub const EVENTS_BUFFER_BYTES: u32 = 2 * 1024 * 1024;

    /// `SYSCALL_FILTER: Array<u8>[512]`, indexed by the native syscall nr.
    /// 32-bit ABI numbers are never indexed: the compat guard is not a table.
    pub const SYSCALL_FILTER_LEN: u32 = 512;

    /// `ENFORCE: Array<u64>[512]`, packed action/scope per native syscall nr.
    pub const ENFORCE_LEN: u32 = 512;

    /// `LSM_ENFORCE: Array<u32>[4]`, packed action/scope per `lsm_class`.
    pub const LSM_ENFORCE_LEN: u32 = 4;

    /// `SYSCALL_ARG_MATCH` / `ENFORCE_ARG_MATCH` length (one per syscall nr).
    pub const ARG_MATCH_LEN: u32 = 512;

    /// Bounded user string slots carried by `SyscallEvent`.
    pub const SYSCALL_STR_BYTES: usize = 128;
    /// String slots per syscall event record.
    pub const SYSCALL_STR_SLOTS: usize = 3;

    /// `CONTAINER_PATH_RULES: Array<PathRule>[64]`.
    pub const CONTAINER_PATH_RULES_MAX: u32 = 12;

    /// Dentry-walk bound: components per path and bytes per component
    /// (DESIGN §5.4). Deeper/longer paths are reported, never blocked.
    pub const MAX_PATH_COMPONENTS: usize = 8;
    /// Maximum bytes per dentry-walk path component.
    pub const MAX_COMPONENT_BYTES: usize = 64;

    /// Bytes in a task `comm` name (`TASK_COMM_LEN`), NUL padding included.
    pub const COMM_LEN: usize = 16;
    /// Bytes in a captured executable filename.
    pub const FILENAME_BYTES: usize = 256;
    /// Bytes in a captured filesystem path.
    pub const PATH_BYTES: usize = 256;
    /// Per-CPU container path scratch. Larger than `PATH_BYTES` so the
    /// verifier can bound a dynamic write at `pos + 63` without a second
    /// bounds proof on the reloaded offset.
    pub const SCRATCH_PATH_BYTES: usize = 512;
    /// Hash slots in `PathScratch`: one per prefix length (0..=PREFIX_BYTES).
    pub const HASH_SLOTS: usize = PREFIX_BYTES + 1;
    /// Bytes in a container path-rule prefix.
    pub const PREFIX_BYTES: usize = 128;

    /// Name of the `CONFIG` map holding the fixed configuration.
    pub const MAP_CONFIG: &str = "CONFIG";
    /// Name of the `SYSCALL_FILTER` per-syscall action map.
    pub const MAP_SYSCALL_FILTER: &str = "SYSCALL_FILTER";
    /// Name of the `CGROUP_SCOPE` map of scoped cgroups.
    pub const MAP_CGROUP_SCOPE: &str = "CGROUP_SCOPE";
    /// Name of the `WATCH_INODES` file rule map.
    pub const MAP_WATCH_INODES: &str = "WATCH_INODES";
    /// Name of the `EXE_ALLOW` executable filter map.
    pub const MAP_EXE_ALLOW: &str = "EXE_ALLOW";
    /// Name of the `CONTAINER_PATH_RULES` prefix rule map.
    pub const MAP_CONTAINER_PATH_RULES: &str = "CONTAINER_PATH_RULES";
    /// Name of the `PAM_INFLIGHT` map of in-flight PAM calls.
    pub const MAP_PAM_INFLIGHT: &str = "PAM_INFLIGHT";
    /// Name of the per-tgid syscall rate-limit map.
    pub const MAP_RATE: &str = "RATE";
    /// Name of the ring buffer or perf-event map carrying events.
    pub const MAP_EVENTS: &str = "EVENTS";
    /// Name of the `PerfEventArray` backing `EVENTS` when used.
    pub const MAP_PERF_EVENTS: &str = "PERF_EVENTS";
    /// Name of the per-CPU `STATS` counters map.
    pub const MAP_STATS: &str = "STATS";
    /// Name of the syscall enforcement map.
    pub const MAP_ENFORCE: &str = "ENFORCE";
    /// Name of the LSM-hook enforcement map.
    pub const MAP_LSM_ENFORCE: &str = "LSM_ENFORCE";
    /// Runtime policy-enforce bitmask (`Array<u64>[1]`, DESIGN §16.1).
    pub const MAP_POLICY_MASK: &str = "POLICY_MASK";
    /// Per-syscall integer argument conditions from Tetragon `matchArgs`.
    pub const MAP_SYSCALL_ARG_MATCH: &str = "SYSCALL_ARG_MATCH";
    /// Argument conditions for syscall rules enforced by `bpf_override_return`.
    pub const MAP_ENFORCE_ARG_MATCH: &str = "ENFORCE_ARG_MATCH";
    /// Maximum number of file rules (each gets a bit in `EXE_ALLOW`).
    pub const MAX_FILE_RULES: usize = 32;
    /// Name of the `TP_OFFSETS` tracepoint field-offset map.
    pub const MAP_TP_OFFSETS: &str = "TP_OFFSETS";
    /// `EGRESS_RULES: Array<EgressRule>[64]` (DESIGN §24.3).
    pub const EGRESS_RULES_MAX: u32 = 64;
    /// Name of the `EGRESS_RULES` cgroup egress map.
    pub const MAP_EGRESS_RULES: &str = "EGRESS_RULES";
    /// `DEVICE_RULES: Array<DeviceRule>[32]` (DESIGN §24.3).
    pub const DEVICE_RULES_MAX: u32 = 32;
    /// Name of the `DEVICE_RULES` cgroup device-access map.
    pub const MAP_DEVICE_RULES: &str = "DEVICE_RULES";
    /// Packed `(action, scope, policy bits)` for the built-in 32-bit guard
    /// (`Array<u64>[1]`, DESIGN §23.2).
    pub const MAP_COMPAT_ENFORCE: &str = "COMPAT_ENFORCE";
    /// tgid → `JailedTask` for recognised jailed VMMs (DESIGN §27.1).
    pub const MAP_JAILED: &str = "JAILED";

    /// `STATS` counters (`PerCpuArray<u64>[16]`).
    pub const STATS_LEN: u32 = 16;

    /// Per-tgid syscall token bucket: sustained events per second.
    pub const SYSCALL_RATE_PER_SEC: u64 = 100;
    /// Per-tgid syscall token bucket: burst size.
    pub const SYSCALL_RATE_BURST: u64 = 100;
}

/// `STATS` counter indices.
pub mod stats {
    /// One record reserved on the `EVENTS` ring buffer.
    pub const EVENTS: u32 = 0;
    /// One record that could not be reserved (ring buffer full).
    pub const EVENTS_DROPPED: u32 = 1;
    /// One watched-inode lookup hit in an LSM hook.
    pub const FILE_MATCH: u32 = 2;
    /// One invocation of an LSM file hook (before any watch match).
    pub const FILE_HOOK: u32 = 3;
    /// One exec record emitted from an enforcement hook.
    pub const EXEC: u32 = 4;
    /// One syscall record dropped by the per-tgid token bucket.
    pub const SYSCALL_RATE_LIMITED: u32 = 5;
    /// One operation denied by an enforcement hook.
    pub const BLOCKED: u32 = 6;
    /// One task killed by a `kill` syscall rule.
    pub const KILLED: u32 = 7;
    /// One cgroup egress connect/sendmsg decision.
    pub const CGROUP_EGRESS: u32 = 8;
    /// One cgroup device-access decision.
    pub const CGROUP_DEVICE: u32 = 9;
    /// One cgroup decision that denied the operation.
    pub const CGROUP_DENIED: u32 = 10;
    /// One in-container path that the dentry walk could not complete.
    pub const PATH_TRUNCATED: u32 = 11;
    /// One syscall forced into observation because the task is a jailed VMM.
    pub const FIRECRACKER_FORCED: u32 = 12;
    /// One F3 file walk that could not prove inside/outside (fail open).
    pub const FIRECRACKER_WALK_UNKNOWN: u32 = 13;
}

/// `SYSCALL_FILTER` values: ignore / observe / enforce-candidate.
pub mod syscall_action {
    /// Do not emit or enforce this syscall.
    pub const IGNORE: u8 = 0;
    /// Emit records for this syscall but never enforce.
    pub const OBSERVE: u8 = 1;
    /// Candidate for enforcement, subject to the rule action.
    pub const ENFORCE: u8 = 2;
}

/// `WatchRule.flags` bits outside the operation mask.
pub mod watch_flags {
    /// Bits 8..15 hold the errno magnitude for `Override` rules.
    pub const ERRNO_SHIFT: u32 = 8;
    /// Bits of `WatchRule.flags` holding the errno magnitude.
    pub const ERRNO_MASK: u32 = 0xff << ERRNO_SHIFT;
    /// The rule only matches when the current executable is in `EXE_ALLOW`
    /// (Tetragon `matchBinaries In/Prefix`).
    pub const REQUIRE_EXE: u32 = 1 << 31;
}

/// File operation bitmask (`WatchRule.flags`, `PathRule.ops_mask`).
pub mod file_op {
    /// Read access.
    pub const READ: u32 = 1 << 0;
    /// Write access.
    pub const WRITE: u32 = 1 << 1;
    /// Rename of the path.
    pub const RENAME: u32 = 1 << 2;
    /// Deletion (unlink).
    pub const UNLINK: u32 = 1 << 3;
    /// Mode (permission) change.
    pub const CHMOD: u32 = 1 << 4;
    /// Owner or group change.
    pub const CHOWN: u32 = 1 << 5;
    /// Creation.
    pub const CREATE: u32 = 1 << 6;
    /// Truncation.
    pub const TRUNCATE: u32 = 1 << 7;
}

/// `FileEvent.op` values (one hook invocation per event).
pub mod file_event_op {
    /// Event op value for a read.
    pub const READ: u32 = 1;
    /// Event op value for a write.
    pub const WRITE: u32 = 2;
    /// Event op value for an unlink.
    pub const UNLINK: u32 = 3;
    /// Event op value for a rename.
    pub const RENAME: u32 = 4;
    /// Event op value for a chmod.
    pub const CHMOD: u32 = 5;
    /// Event op value for a chown.
    pub const CHOWN: u32 = 6;
    /// Event op value for a create.
    pub const CREATE: u32 = 7;
    /// Event op value for a truncate.
    pub const TRUNCATE: u32 = 8;
    /// Diagnostic: the dentry walk hit its component/length bound, so an
    /// in-container prefix rule could not be evaluated (DESIGN §5.4).
    pub const PATH_TRUNCATED: u32 = 9;
}

/// `struct iattr.ia_valid` bits (`include/linux/fs.h`), used by the
/// `inode_setattr` hook to classify a setattr into one policy operation.
pub mod setattr {
    /// `iattr` carries a mode change.
    pub const ATTR_MODE: u32 = 1 << 0;
    /// `iattr` carries an owner change.
    pub const ATTR_UID: u32 = 1 << 1;
    /// `iattr` carries a group change.
    pub const ATTR_GID: u32 = 1 << 2;
    /// `iattr` carries a size change.
    pub const ATTR_SIZE: u32 = 1 << 3;
    /// `iattr` carries an access-time change.
    pub const ATTR_ATIME: u32 = 1 << 4;
    /// `iattr` carries a modification-time change.
    pub const ATTR_MTIME: u32 = 1 << 5;
    /// `iattr` carries an inode-change-time change.
    pub const ATTR_CTIME: u32 = 1 << 6;
    /// `iattr` carries an explicit access time.
    pub const ATTR_ATIME_SET: u32 = 1 << 7;
    /// `iattr` carries an explicit modification time.
    pub const ATTR_MTIME_SET: u32 = 1 << 8;
}

/// Classify an `inode_setattr` invocation into a `file_event_op`, or `None`
/// when it must not produce an event (mode change already reported by
/// `path_chmod`, or a timestamp-only update).
#[must_use]
pub const fn setattr_op(ia_valid: u32, path_chmod_attached: bool) -> Option<u32> {
    let changed = ia_valid
        & (setattr::ATTR_UID | setattr::ATTR_GID | setattr::ATTR_SIZE | setattr::ATTR_MODE);
    if changed & (setattr::ATTR_UID | setattr::ATTR_GID) != 0 {
        Some(file_event_op::CHOWN)
    } else if changed & setattr::ATTR_SIZE != 0 {
        Some(file_event_op::TRUNCATE)
    } else if changed & setattr::ATTR_MODE != 0 {
        if path_chmod_attached {
            None
        } else {
            Some(file_event_op::CHMOD)
        }
    } else {
        None
    }
}

/// `file.f_mode` bits used to distinguish reads from writes.
pub mod fmode {
    /// `FMODE_WRITE`: the file is open for writing.
    pub const WRITE: u32 = 0x2;
}

/// `ExecEvent.flags` bits.
pub mod exec_flags {
    /// Set by the kernel when `child_pidns != host_pidns && parent_pidns !=
    /// child_pidns` (G6: container exec from outside the container).
    pub const FROM_OUTSIDE: u32 = 1 << 0;
}

/// Policy action stored in `WatchRule.action` and packed into the enforcement
/// maps (DESIGN §5.3).
pub mod rule_action {
    /// Observe only.
    pub const OBSERVE: u32 = 0;
    /// Deny the operation.
    pub const BLOCK: u32 = 1;
    /// Kill the task.
    pub const KILL: u32 = 2;
}

/// Index of an enforcement class in `LSM_ENFORCE`.
pub mod lsm_class {
    /// Index of the ptrace enforcement class.
    pub const PTRACE: u32 = 0;
    /// Index of the BPF enforcement class.
    pub const BPF: u32 = 1;
    /// Index of the mount enforcement class.
    pub const MOUNT: u32 = 2;
}

/// Pack a `(rule_action, Scope, policy bits)` tuple into an
/// `ENFORCE`/`LSM_ENFORCE` value: bits 0-1 action, bits 2-3 scope, bits 4-67
/// the policy bitmask (DESIGN §16.1).
#[must_use]
pub const fn pack_enforcement(action: u32, scope: u8, policy_bits: u64) -> u64 {
    ((action & 0x3) as u64) | (((scope as u64) & 0x3) << 2) | (policy_bits << 4)
}

/// Inverse of [`pack_enforcement`].
#[must_use]
pub const fn unpack_enforcement(value: u64) -> (u32, u8, u64) {
    ((value & 0x3) as u32, ((value >> 2) & 0x3) as u8, value >> 4)
}

/// Whether a rule owned by `policy_bits` enforces under the runtime mask.
#[must_use]
pub const fn rule_enforces(policy_mask: u64, policy_bits: u64) -> bool {
    policy_bits != 0 && policy_bits & policy_mask != 0
}

/// Whether a rule with `scope` applies to a task in `mnt_ns`.
#[must_use]
pub const fn scope_matches(scope: u8, mnt_ns: u32, host_mnt_ns: u32) -> bool {
    if scope == crate::Scope::Containers as u8 {
        host_mnt_ns != 0 && mnt_ns != 0 && mnt_ns != host_mnt_ns
    } else if scope == crate::Scope::Host as u8 {
        host_mnt_ns != 0 && mnt_ns == host_mnt_ns
    } else {
        true
    }
}

/// `task_struct.flags` bit for kernel threads (`include/linux/sched.h`).
pub const PF_KTHREAD: u32 = 0x0020_0000;

/// `SIGKILL`, used by the `kill` rule action.
pub const SIGKILL: u32 = 9;

/// Mandatory enforcement safety rails (DESIGN §5.3): enforce only in
/// `mode: enforce`, never while break-glass is set, for the agent itself,
/// host pid 1, or a kernel thread.
#[must_use]
pub const fn may_enforce(
    mode: u8,
    break_glass: u8,
    agent_tgid: u32,
    tgid: u32,
    task_flags: u32,
) -> bool {
    mode == crate::Mode::Enforce as u8
        && break_glass == 0
        && !is_agent(agent_tgid, tgid)
        && tgid != 1
        && task_flags & PF_KTHREAD == 0
}

/// Bounded user-string capture for selected syscalls: each entry is
/// `(slot, argument index)`. Slots index `SyscallEvent.strs`.
pub mod syscall_strings {
    /// Slot/argument pair.
    pub type Slot = (u8, u8);

    const NONE: &[Slot] = &[];
    const MOUNT: &[Slot] = &[(0, 0), (1, 1), (2, 2)];
    const UMOUNT2: &[Slot] = &[(0, 0)];
    const OPENAT: &[Slot] = &[(0, 1)];
    const UNLINKAT: &[Slot] = &[(0, 1)];
    const RENAMEAT2: &[Slot] = &[(0, 1), (1, 3)];
    const RENAME: &[Slot] = &[(0, 0), (1, 1)];
    const UNLINK: &[Slot] = &[(0, 0)];
    const EXECVE: &[Slot] = &[(0, 0)];

    /// Capture plan for `(arch, nr)`. `arch` is an [`crate::arch_kind`] value.
    #[must_use]
    pub const fn plan(arch: u8, nr: u32) -> &'static [Slot] {
        match arch {
            crate::arch_kind::X86_64 => match nr {
                165 => MOUNT,
                166 => UMOUNT2,
                257 => OPENAT,
                263 => UNLINKAT,
                316 => RENAMEAT2,
                82 => RENAME,
                87 => UNLINK,
                59 => EXECVE,
                _ => NONE,
            },
            crate::arch_kind::AARCH64 => match nr {
                40 => MOUNT,
                39 => UMOUNT2,
                56 => OPENAT,
                35 => UNLINKAT,
                276 => RENAMEAT2,
                221 => EXECVE,
                _ => NONE,
            },
            _ => NONE,
        }
    }
}

/// `EventHeader.source`: which attach method produced the record (DESIGN §14.3).
pub mod event_source {
    /// Event came from an LSM hook program.
    pub const LSM: u8 = 1;
    /// Event came from an fentry program.
    pub const FENTRY: u8 = 2;
    /// Event came from a kprobe program.
    pub const KPROBE: u8 = 3;
    /// Event came from a tracepoint program.
    pub const TRACEPOINT: u8 = 4;
    /// Event came from a raw tracepoint program.
    pub const RAW_TP: u8 = 5;
    /// Event came from a uprobe program.
    pub const UPROBE: u8 = 6;
    /// `BPF_MODIFY_RETURN` (fmod_ret) program.
    pub const FMOD_RET: u8 = 7;
    /// `cgroup/connect*`, `cgroup/sendmsg*` or `cgroup/dev` program.
    pub const CGROUP: u8 = 8;
}

/// `SshAuthEvent.func` values: which libpam function returned.
pub mod ssh_func {
    /// `pam_authenticate` returned.
    pub const AUTHENTICATE: u32 = 1;
    /// `pam_acct_mgmt` returned.
    pub const ACCT_MGMT: u32 = 2;
}

/// `EventHeader.flags` bits.
pub mod header_flags {
    /// Enforcement was disabled by break-glass (SIGUSR1) when this record was
    /// emitted, so a `block` rule was observed instead of denied.
    pub const BREAK_GLASS: u32 = 1;
    /// The rule resolved to `enforce` at decision time (DESIGN §16.1). User
    /// space uses this bit instead of the *current* mode, which a runtime
    /// switch can change between the kernel verdict and the ring-buffer read.
    pub const ENFORCED_RULE: u32 = 2;
}

/// Stable JSON name for an [`event_source`] value.
#[must_use]
pub const fn source_name(source: u8) -> Option<&'static str> {
    match source {
        event_source::LSM => Some("lsm"),
        event_source::FENTRY => Some("fentry"),
        event_source::KPROBE => Some("kprobe"),
        event_source::TRACEPOINT => Some("tracepoint"),
        event_source::RAW_TP => Some("raw_tp"),
        event_source::UPROBE => Some("uprobe"),
        event_source::FMOD_RET => Some("fmod_ret"),
        event_source::CGROUP => Some("cgroup"),
        _ => None,
    }
}

/// `Config.transport`: how `emit()` delivers records.
pub mod transport {
    /// Deliver records through the `EVENTS` ring buffer.
    pub const RINGBUF: u8 = 0;
    /// Deliver records through a `PerfEventArray`.
    pub const PERF_EVENT_ARRAY: u8 = 1;
}

/// `EPERM` errno value; hooks negate it to deny an operation.
pub const EPERM: i32 = 1;

/// Architecture selector stored in `Config.arch`.
pub mod arch_kind {
    /// x86_64 target architecture.
    pub const X86_64: u8 = 0;
    /// aarch64 target architecture.
    pub const AARCH64: u8 = 1;
}

/// 32-bit compat markers (DESIGN §23.2).
pub mod compat {
    /// x86_64 `TS_COMPAT` in `task_struct.thread_info.status`
    /// (`arch/x86/include/asm/thread_info.h`). x86 removed `TIF_IA32` in
    /// Linux 5.11; bit 17 of `thread_info.flags` is `TIF_NOTIFY_SIGNAL` there
    /// and must never be used as a compat marker.
    pub const X86_TS_COMPAT: u32 = 0x0002;
    /// aarch64 `TIF_32BIT` in `task_struct.thread_info.flags`
    /// (`arch/arm64/include/asm/thread_info.h`).
    pub const AARCH64_TIF_32BIT: u32 = 1 << 22;
}

/// Whether `tgid` is the agent's own thread group. `0` means "not configured"
/// and matches nothing, so a missing CONFIG can never mute every event.
#[must_use]
pub const fn is_agent(agent_tgid: u32, tgid: u32) -> bool {
    agent_tgid != 0 && agent_tgid == tgid
}

// ---------------------------------------------------------------------------
// Enums (fixed-width, usable on both sides)
// ---------------------------------------------------------------------------

/// Event payload discriminator carried in `EventHeader.kind`.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Syscall = 1,
    File = 2,
    Exec = 3,
    ContainerExec = 4,
    SshAuth = 5,
    SshSession = 6,
    Agent = 7,
    /// `sched_process_fork`: process/thread creation, used for session tracking.
    Fork = 8,
    /// `sched_process_exit`: process/thread exit, used for cache eviction.
    Exit = 9,
    /// Cgroup egress decision (DESIGN §24.3); sampled, not one per connection.
    Egress = 10,
    /// Cgroup device-access decision (DESIGN §24.3); sampled.
    Device = 11,
    /// A task issued a 32-bit compat syscall (DESIGN §23.2). One record per
    /// rate-limited compat syscall; the number is raw and unnamed.
    CompatSyscall = 12,
    /// A Firecracker jail signal produced inside the kernel (DESIGN §27).
    Firecracker = 13,
}

impl EventKind {
    /// Decode the `EventHeader.kind` discriminator. Unknown values are rejected
    /// rather than silently mapped to a real event kind.
    #[must_use]
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::Syscall),
            2 => Some(Self::File),
            3 => Some(Self::Exec),
            4 => Some(Self::ContainerExec),
            5 => Some(Self::SshAuth),
            6 => Some(Self::SshSession),
            7 => Some(Self::Agent),
            8 => Some(Self::Fork),
            9 => Some(Self::Exit),
            10 => Some(Self::Egress),
            11 => Some(Self::Device),
            12 => Some(Self::CompatSyscall),
            13 => Some(Self::Firecracker),
            _ => None,
        }
    }
}

/// Verdict attached to a single event (`EventHeader.action`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Observed = 0,
    Blocked = 1,
    /// The operation was allowed through but the task was sent `SIGKILL`
    /// (the built-in 32-bit guard, DESIGN §23.2).
    Killed = 2,
}

/// Enforcement mode stored in `Config.mode`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Audit = 0,
    Enforce = 1,
}

/// Scope stored in `Config.scope`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All = 0,
    Containers = 1,
    Host = 2,
}

// ---------------------------------------------------------------------------
// Event header and event payloads
// ---------------------------------------------------------------------------

/// Shared header on every event written to `EVENTS`.
///
/// Field order keeps the struct padding-free: the two `u64` fields are aligned
/// with an explicit `u32` pad after the compact tail of small fields.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EventHeader {
    pub kind: u16,
    pub action: u8,
    /// `event_source` value: the attach method that produced this record.
    pub source: u8,
    /// `header_flags` bits describing the kernel state at emission time.
    pub flags: u32,
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub _pad1: u32,
    pub cgroup_id: u64,
    pub mnt_ns: u32,
    pub pid_ns: u32,
    pub comm: [u8; consts::COMM_LEN],
}

/// G1: raw syscall observation. `strs` carries bounded user strings for the
/// syscalls in [`syscall_strings`] (`mount` source/target/fstype, pathnames);
/// unrelated slots stay zero.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SyscallEvent {
    pub hdr: EventHeader,
    pub nr: u32,
    pub _pad: u32,
    pub args: [u64; 6],
    pub strs: [[u8; consts::SYSCALL_STR_BYTES]; consts::SYSCALL_STR_SLOTS],
}

/// A 32-bit compat syscall (DESIGN §23.2). Oxmoat supports 64-bit workloads
/// only; the record carries the raw 32-bit number and never a name.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CompatSyscallEvent {
    pub hdr: EventHeader,
    /// Raw syscall number as issued through the compat ABI.
    pub nr: u32,
    pub _pad: u32,
}

/// G6: `sched_process_exec` payload. `flags` carries `exec_flags::FROM_OUTSIDE`;
/// `vpid` is the pid inside the (possibly container) pid namespace.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExecEvent {
    pub hdr: EventHeader,
    pub flags: u32,
    pub vpid: u32,
    pub parent_comm: [u8; consts::COMM_LEN],
    pub filename: [u8; consts::FILENAME_BYTES],
    /// `bprm->interp` (binfmt_misc/qemu-user interpreter), empty when it equals
    /// `filename` or the hook has no `linux_binprm` (DESIGN §23.7).
    pub interp: [u8; consts::FILENAME_BYTES],
}

/// G3/G4: file operation observation.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileEvent {
    pub hdr: EventHeader,
    pub op: u32,
    /// `WATCH_INODES` rule id that matched (0 if unknown).
    pub rule_id: u32,
    pub dev: u64,
    pub ino: u64,
    pub path: [u8; consts::PATH_BYTES],
}

/// Firecracker signal codes carried by `FirecrackerEvent.signal` (DESIGN §27).
pub mod firecracker_signal {
    /// F1: a jailed task executed a program.
    pub const EXEC: u32 = 1;
    /// F2: a jailed task created a process.
    pub const FORK: u32 = 2;
    /// F3: a file operation outside the jail root.
    pub const FILE_ESCAPE: u32 = 3;
    /// F4: a credential change or capability gain.
    pub const CREDENTIAL: u32 = 4;
    /// F5: a namespace, mount, or root change.
    pub const NAMESPACE: u32 = 5;
    /// F6: a syscall a VMM never needs.
    pub const DANGEROUS_SYSCALL: u32 = 6;
    /// F7: missing seccomp or `--no-seccomp`.
    pub const SECCOMP: u32 = 7;
    /// F8: socket use inside the jail.
    pub const NETWORK: u32 = 8;
    /// F9: cgroup or namespace drift.
    pub const DRIFT: u32 = 9;
    /// F10: a host task tampered with a jail.
    pub const HOST_TAMPER: u32 = 10;
}

/// `JAILED: HashMap<tgid, JailedTask>` value (DESIGN §27.1). The exec hook
/// fills the jail root's `(dev, ino)` from `task->fs->root`; the file hook
/// walks the opened dentry's parents against it. Threads inherit the tgid key.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct JailedTask {
    pub root_dev: u64,
    pub root_ino: u64,
    /// Group leader `start_boottime` in ns. Verified on every kernel lookup;
    /// a mismatch means pid reuse and deletes the entry.
    pub start_boottime: u64,
    /// `jail_flags` bits.
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub _pad: u32,
}

/// `jail_flags` bits.
pub mod jail_flags {
    /// The record was created by the kernel at the firecracker exec.
    pub const REGISTERED: u32 = 1 << 0;
    /// uid/gid were dropped to a non-root user.
    pub const UID_DROPPED: u32 = 1 << 1;
}

/// Kernel-produced Firecracker signal (DESIGN §27.2). `detail1`/`detail2`
/// carry `(dev, ino)` for F3; `path` is the resolved path when the hook can
/// read one safely.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FirecrackerEvent {
    pub hdr: EventHeader,
    pub signal: u32,
    pub _pad: u32,
    pub detail1: u64,
    pub detail2: u64,
    pub path: [u8; consts::PATH_BYTES],
}

/// G5: PAM authentication result.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SshAuthEvent {
    pub hdr: EventHeader,
    pub func: u32,
    pub retval: i32,
}

/// G5: sshd-launched session start (placeholder until M6 fills it in).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SshSessionEvent {
    pub hdr: EventHeader,
}

/// `sched_process_fork`: `hdr` describes the parent task, `child_pid` the new
/// task (pid, which for `clone(CLONE_THREAD)` is a tid).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ForkEvent {
    pub hdr: EventHeader,
    pub child_pid: u32,
    pub _pad: u32,
    pub child_comm: [u8; consts::COMM_LEN],
}

/// `sched_process_exit`: only the task identity in the header is needed.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExitEvent {
    pub hdr: EventHeader,
}

/// One cgroup egress rule (DESIGN §24.3). `addr`/`prefix` form a CIDR; `port`
/// is an inclusive range and `proto` is 0 (any), 6 (tcp) or 17 (udp).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressRule {
    pub addr: [u8; 16],
    pub port_min: u16,
    pub port_max: u16,
    pub prefix: u8,
    /// 4 or 6.
    pub family: u8,
    /// 0 observe (counter + sampled event only), 1 deny, 2 kill? (reserved).
    pub action: u8,
    pub proto: u8,
    pub _pad: [u8; 8],
}

/// One cgroup device rule (DESIGN §24.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRule {
    /// 0 = any, 1 = char, 2 = block.
    pub kind: u8,
    /// 0 observe, 1 deny.
    pub action: u8,
    pub _pad: u16,
    pub major: u32,
    /// `u32::MAX` matches any minor.
    pub minor: u32,
    /// Mask of `bpf_cgroup_dev_ctx.access_type` bits to match
    /// (`BPF_DEVCG_ACC_READ|WRITE|MKNOD`); 0 matches any access.
    pub access: u32,
    pub _pad2: [u8; 4],
}

/// Sampled cgroup egress decision (DESIGN §24.3).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EgressEvent {
    pub hdr: EventHeader,
    pub family: u8,
    pub proto: u8,
    pub action: u8,
    pub _pad: u8,
    pub port: u16,
    /// Matching rule index (`u16::MAX` for the default action).
    pub rule: u16,
    pub addr: [u8; 16],
    pub _pad2: [u8; 4],
    /// Explicit tail padding (zero) to the struct's 8-byte alignment.
    pub _pad3: [u8; 4],
}

/// Sampled cgroup device decision (DESIGN §24.3).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DeviceEvent {
    pub hdr: EventHeader,
    pub access: u32,
    pub major: u32,
    pub minor: u32,
    pub action: u8,
    pub rule: u8,
    pub _pad: u16,
}

/// `DeviceRule.kind` values.
pub mod device_kind {
    /// Match any device kind.
    pub const ANY: u8 = 0;
    /// Match character devices.
    pub const CHAR: u8 = 1;
    /// Match block devices.
    pub const BLOCK: u8 = 2;
}

/// `EgressRule.proto` values.
pub mod egress_proto {
    /// Match any protocol.
    pub const ANY: u8 = 0;
    /// TCP (protocol number 6).
    pub const TCP: u8 = 6;
    /// UDP (protocol number 17).
    pub const UDP: u8 = 17;
}

/// Read a `#[repr(C)]` shared struct from the start of `bytes`.
///
/// Ring buffer records are byte-aligned only, so the read is unaligned. The
/// length check makes this safe for any `T: Copy`; shared structs are plain
/// integer/array aggregates, so every bit pattern is valid.
#[inline]
#[must_use]
pub fn read_struct<T: Plain>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: the length is checked above, `read_unaligned` does not require
    // alignment, and `T: Plain` guarantees every bit pattern is a valid `T`.
    Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

/// View a shared struct as bytes (native endian, matching the kernel).
#[inline]
#[must_use]
pub fn as_bytes<T: Plain>(value: &T) -> &[u8] {
    // SAFETY: the slice covers exactly one live `T`, borrowed for the slice's
    // lifetime, and `T: Plain` has no padding, so every byte is initialised.
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref(value).cast::<u8>(), size_of::<T>()) }
}

/// Plain-old-data shared between the kernel and user space: any bytes of the
/// right length are a valid value, and the value has no padding bytes.
///
/// # Safety
///
/// Implementors must be `#[repr(C)]` and built only from integers, integer
/// arrays and other `Plain` types, with explicit `_pad` fields instead of
/// implicit padding (enforced by the size asserts and `tests/abi.rs`). Enums,
/// `bool`, `char`, references and pointers must never implement it. It is
/// implemented only by the `impl_plain!` list below.
pub unsafe trait Plain: Copy {}

// ---------------------------------------------------------------------------
// Map key/value structs
// ---------------------------------------------------------------------------

/// `CONFIG: Array[1]`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    pub host_mnt_ns: u32,
    pub host_pid_ns: u32,
    pub agent_tgid: u32,
    pub mode: u8,
    pub scope: u8,
    pub break_glass: u8,
    pub capture_exit: u8,
    /// Emit aya-log records from the kernel programs (`--ebpf-debug`).
    pub debug: u8,
    /// `transport` value: ring buffer (`0`) or PerfEventArray (`1`).
    pub transport: u8,
    /// The `path_chmod` hook is attached, so `inode_setattr` must not also
    /// report a mode change (one `chmod` produces exactly one event).
    pub dedupe_chmod: u8,
    /// `CGROUP_SCOPE` filtering is active (the map has entries).
    pub cgroup_scope: u8,
    /// `arch_kind` of the target node; selects the `pt_regs` syscall-argument
    /// layout for raw tracepoints (the BPF target cannot know its host arch).
    pub arch: u8,
    /// Index of the `dentry` argument of the BPF LSM hook
    /// `bpf_lsm_inode_setattr` (0 unless the hook signature gained a leading
    /// `struct mnt_idmap *`).
    pub setattr_lsm_base: u8,
    /// Index of the `dentry` argument of `security_inode_setattr`, the target
    /// of the fentry/kprobe variants (1 when it takes `struct mnt_idmap *`).
    pub setattr_probe_base: u8,
    /// `containerExec.action` (`rule_action` value).
    pub container_exec_action: u8,
    /// How syscall `block` rules are enforced: 0 none, 1 LSM, 2 kprobe
    /// override. Written by the loader after the programs are attached.
    pub syscall_enforce_method: u8,
    /// `1` when a syscall enforcement hook (LSM/fmod_ret) is attached and can
    /// deny a compat task; `0` makes the compat event an alert only.
    pub compat_enforce_path: u8,
    /// The policy has at least one in-container path rule. `0` skips the
    /// per-open path walk in the container hooks (DESIGN §11 hot path).
    pub has_container_rules: u8,
    /// Explicit padding (zero); mirrors `_pad` in `oxmoat_abi.h`.
    pub _pad: u8,
    /// Compat bit for this arch: x86_64 `TS_COMPAT` (`thread_info.status`),
    /// aarch64 `TIF_32BIT` (`thread_info.flags`); `0` disables compat
    /// detection (DESIGN §23.2). Set whenever the relevant BTF offset is
    /// resolved, independent of the policy.
    pub compat_flag: u32,
    /// Byte offset of `struct pt_regs.syscallno` (aarch64 kprobe context).
    /// `0` when unresolved; the kernel helper then uses the ABI constant.
    pub syscall_nr_offset: u32,
    /// Byte offsets resolved from `/sys/kernel/btf/vmlinux`.
    pub offsets: KernelOffsets,
    /// Policies that require `containerExec` to enforce; `0` never enforces.
    pub container_exec_policy_bits: u64,
    /// Firecracker jail detection is enabled (DESIGN §27).
    pub firecracker_enabled: u8,
    /// `lsm/bprm_check_security` may deny an exec from a jailed tgid.
    pub firecracker_block_exec: u8,
    /// `lsm/file_open` may deny an open outside the jail root.
    pub firecracker_block_file: u8,
    /// `sys_enter` may SIGKILL a jailed task on a namespace syscall.
    pub firecracker_kill_syscall: u8,
    /// Explicit padding (zero); mirrors `_pad_fc` in `oxmoat_abi.h`.
    pub _pad_fc: [u8; 4],
    /// Policy bits for the built-in firecracker exec rule.
    pub firecracker_exec_bits: u64,
    /// Policy bits for the built-in firecracker file rule.
    pub firecracker_file_bits: u64,
    /// Policy bits for the built-in firecracker namespace rule.
    pub firecracker_syscall_bits: u64,
    /// Host `/` `(dev, ino)`; a jailed VMM's fs root differs from it.
    pub host_root_dev: u64,
    pub host_root_ino: u64,
}

/// Byte offsets of the kernel fields the programs dereference, resolved from
/// BTF at startup. A zero offset means "not available"; user space then falls
/// back to `/proc` for the affected attribution.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelOffsets {
    // task_struct
    pub task_tgid: u32,
    pub task_pid: u32,
    pub task_real_parent: u32,
    pub task_nsproxy: u32,
    pub task_thread_pid: u32,
    pub task_mm: u32,
    pub task_comm: u32,
    pub task_flags: u32,
    /// `task_struct.thread_info.flags` (aarch64 `TIF_32BIT`, DESIGN §23.2).
    pub task_thread_info_flags: u32,
    /// `task_struct.thread_info.status` (x86_64 `TS_COMPAT`, DESIGN §23.2).
    /// Absent on aarch64; the loader disables the guard there if its own
    /// field is missing, never guessing.
    pub task_thread_info_status: u32,
    /// `linux_binprm.interp` (binfmt_misc interpreter path, DESIGN §23.7).
    pub bprm_interp: u32,
    // nsproxy
    pub nsproxy_mnt_ns: u32,
    pub nsproxy_pid_ns_for_children: u32,
    // mnt_namespace.ns(.inum) resolved to one absolute offset
    pub mnt_namespace_ns_inum: u32,
    // pid / upid / pid_namespace
    pub pid_level: u32,
    pub pid_numbers: u32,
    pub upid_ns: u32,
    pub upid_nr: u32,
    pub upid_size: u32,
    pub pid_namespace_ns_inum: u32,
    pub ns_common_inum: u32,
    // mm_struct
    pub mm_struct_exe_file: u32,
    // file / inode / super_block
    pub file_f_inode: u32,
    pub file_f_path: u32,
    pub file_f_mode: u32,
    pub inode_i_ino: u32,
    pub inode_i_sb: u32,
    pub super_block_s_dev: u32,
    // dentry / path / qstr
    pub dentry_d_inode: u32,
    pub dentry_d_parent: u32,
    pub dentry_d_name: u32,
    pub qstr_len: u32,
    pub qstr_name: u32,
    pub path_dentry: u32,
    // struct iattr
    pub iattr_ia_valid: u32,
}

impl KernelOffsets {
    /// Sentinel stored for a field that could not be resolved from BTF.
    pub const MISSING: u32 = u32::MAX;

    /// All offsets unresolved (the `/proc` fallback path).
    #[must_use]
    pub const fn unresolved() -> Self {
        Self {
            task_tgid: Self::MISSING,
            task_pid: Self::MISSING,
            task_real_parent: Self::MISSING,
            task_nsproxy: Self::MISSING,
            task_thread_pid: Self::MISSING,
            task_mm: Self::MISSING,
            task_comm: Self::MISSING,
            task_flags: Self::MISSING,
            task_thread_info_flags: Self::MISSING,
            task_thread_info_status: Self::MISSING,
            bprm_interp: Self::MISSING,
            nsproxy_mnt_ns: Self::MISSING,
            nsproxy_pid_ns_for_children: Self::MISSING,
            mnt_namespace_ns_inum: Self::MISSING,
            pid_level: Self::MISSING,
            pid_numbers: Self::MISSING,
            upid_ns: Self::MISSING,
            upid_nr: Self::MISSING,
            upid_size: Self::MISSING,
            pid_namespace_ns_inum: Self::MISSING,
            ns_common_inum: Self::MISSING,
            mm_struct_exe_file: Self::MISSING,
            file_f_inode: Self::MISSING,
            file_f_path: Self::MISSING,
            file_f_mode: Self::MISSING,
            inode_i_ino: Self::MISSING,
            inode_i_sb: Self::MISSING,
            super_block_s_dev: Self::MISSING,
            dentry_d_inode: Self::MISSING,
            dentry_d_parent: Self::MISSING,
            dentry_d_name: Self::MISSING,
            qstr_len: Self::MISSING,
            qstr_name: Self::MISSING,
            path_dentry: Self::MISSING,
            iattr_ia_valid: Self::MISSING,
        }
    }

    /// Whether `value` was resolved.
    #[must_use]
    pub const fn is_present(value: u32) -> bool {
        value != Self::MISSING
    }
}

impl Default for KernelOffsets {
    fn default() -> Self {
        Self::unresolved()
    }
}

/// Tracepoint record offsets for the hooks the programs read. Written by user
/// space from the tracefs `format` files; zero means "field not present".
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TpOffsets {
    /// `sched_process_fork`: static `char parent_comm[16]` (0 for data_loc).
    pub fork_parent_comm: u32,
    pub fork_parent_pid: u32,
    /// `sched_process_fork`: static `char child_comm[16]` (0 for data_loc).
    pub fork_child_comm: u32,
    /// `sched_process_fork`: `__data_loc char child_comm[]` (newer kernels).
    pub fork_child_comm_loc: u32,
    pub fork_child_pid: u32,
}

/// `FileEvent.rule_id` high bit: the low bits are an index into
/// `CONTAINER_PATH_RULES` rather than a `WATCH_INODES` rule id.
pub const CONTAINER_RULE_ID_BASE: u32 = 0x8000_0000;

/// Per-CPU scratch used by the container path walk (a 256-byte path cannot
/// live on the 512-byte BPF stack next to the dentry component arrays).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PathScratch {
    pub bytes: [u8; consts::SCRATCH_PATH_BYTES],
    /// Prefix hash of `bytes[..len]` for `len` in `0..=PREFIX_BYTES`.
    pub hash1: [u64; consts::HASH_SLOTS],
    pub hash2: [u64; consts::HASH_SLOTS],
    /// Padding so the verifier can prove `hash2[PREFIX_BYTES]` is in bounds.
    pub _pad: [u8; 16],
    /// Key of the inode most recently resolved by `inode_key_scratch`.
    pub key: InodeKey,
    /// Event key: the dentry inode, or the parent directory for a negative
    /// dentry. Kept separately because the parent lookup overwrites `key`.
    pub event: InodeKey,
    /// Never written: a kernel-memory source of zeroes. Zeroing an event buffer
    /// with one `bpf_probe_read_kernel` call avoids a byte loop (and LLVM's
    /// global `memset`, which kernels before 6.8 reject) at every call site.
    pub zero: [u8; consts::SCRATCH_PATH_BYTES],
}

/// `WATCH_INODES` / `EXE_ALLOW` key.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InodeKey {
    pub dev: u64,
    pub ino: u64,
}

/// `WATCH_INODES` value.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchRule {
    pub rule_id: u32,
    pub flags: u32,
    /// `rule_action` value; `BLOCK`/`KILL` make the LSM hooks deny a match.
    pub action: u32,
    /// Explicit padding (zero); mirrors `_pad` in `oxmoat_abi.h`.
    pub _pad: u32,
    /// Policies that require this rule to enforce; `0` never enforces.
    pub policy_bits: u64,
}

/// Prefix hash parameters shared by the compiler and the kernel matcher.
/// Two independent 64-bit FNV-1a streams make an accidental prefix collision
/// (which could block the wrong path) effectively impossible, and let the
/// kernel compare a rule in O(1) instead of a byte loop the verifier must
/// explore once per (rule, length) pair.
pub const FNV_PRIME: u64 = 1_099_511_628_211;
/// Start value of the first FNV-1a prefix-hash stream.
pub const FNV_OFFSET1: u64 = 0xcbf2_9ce4_8422_2325;
/// Start value of the second, independent FNV-1a prefix-hash stream.
pub const FNV_OFFSET2: u64 = 0x9e37_79b9_7f4a_7c15;

/// FNV-1a of `bytes` (first prefix stream).
#[must_use]
pub fn prefix_hash1(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET1;
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ u64::from(bytes[i])).wrapping_mul(FNV_PRIME);
        i += 1;
    }
    hash
}

/// Second, independent FNV-1a stream (byte rotated before mixing).
#[must_use]
pub fn prefix_hash2(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET2;
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ u64::from(bytes[i]).rotate_left(1)).wrapping_mul(FNV_PRIME);
        i += 1;
    }
    hash
}

/// `CONTAINER_PATH_RULES` value.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PathRule {
    pub prefix: [u8; consts::PREFIX_BYTES],
    pub ops_mask: u32,
    pub len: u16,
    pub action: u8,
    pub _pad: u8,
    /// `prefix_hash1(&prefix[..len])`.
    pub hash1: u64,
    /// `prefix_hash2(&prefix[..len])`.
    pub hash2: u64,
    /// Policies that require this rule to enforce; `0` never enforces.
    pub policy_bits: u64,
}

/// Integer argument condition for a syscall rule (Tetragon `matchArgs`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArgMatch {
    /// 0 = no condition; 1 = enabled.
    pub enabled: u8,
    /// Operator value (`arg_match_op`).
    pub op: u8,
    /// Syscall argument index 0..5.
    pub index: u8,
    pub _pad: [u8; 5],
    pub value: u64,
}

/// `ArgMatch.op` values.
pub mod arg_match_op {
    /// Argument equals `value`.
    pub const EQUAL: u8 = 1;
    /// Argument differs from `value`.
    pub const NOT_EQUAL: u8 = 2;
    /// `(arg & value) != 0`.
    pub const MASK: u8 = 3;
}

/// Whether `args` satisfies an `ArgMatch` (`None`/disabled always matches).
#[must_use]
pub const fn arg_match_allows(match_: ArgMatch, args: &[u64; 6]) -> bool {
    if match_.enabled == 0 {
        return true;
    }
    let index = match_.index as usize;
    if index >= 6 {
        return false;
    }
    let value = args[index];
    match match_.op {
        arg_match_op::EQUAL => value == match_.value,
        arg_match_op::NOT_EQUAL => value != match_.value,
        arg_match_op::MASK => value & match_.value != 0,
        _ => false,
    }
}

/// `RATE: LruHashMap<tgid, TokenBucket>` value.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    pub tokens: u64,
    pub last_ts_ns: u64,
    pub rate_per_sec: u64,
    pub burst: u64,
}

// ---------------------------------------------------------------------------
// `aya::Pod` (user space only; aya is Linux-only)
//
// SAFETY: `Pod` promises that every bit pattern is a valid value, because aya
// copies raw map bytes into these types. Every type below is `#[repr(C)]` and
// made only of integers and integer arrays (no bool, char, enum, reference or
// niche), each with a compile-time size assert and a C-layout test
// (`tests/abi.rs`), so any bytes the kernel writes are a valid value. Enums
// (`EventKind`, `Action`, `Mode`, `Scope`) are deliberately NOT `Pod`: an
// undefined discriminant read from a map would be undefined behaviour, so the
// shared structs carry them as raw `u8`/`u16`.
// ---------------------------------------------------------------------------

/// Implements [`Plain`] (and, with the `user` feature, `aya::Pod`) for shared
/// plain-old-data structs.
macro_rules! impl_plain {
    ($($ty:ty),* $(,)?) => {
        $(
            // SAFETY: see the section comment above. Each listed type is
            // `#[repr(C)]`, built only from integers, integer arrays and other
            // listed types, with explicit `_pad` fields and a size assert, so
            // every bit pattern is a valid value and there is no padding.
            unsafe impl Plain for $ty {}
            // SAFETY: as above; `aya::Pod` requires the same property.
            #[cfg(feature = "user")]
            unsafe impl aya::Pod for $ty {}
        )*
    };
}

impl_plain!(
    EventHeader,
    SyscallEvent,
    CompatSyscallEvent,
    ExecEvent,
    FileEvent,
    JailedTask,
    FirecrackerEvent,
    SshAuthEvent,
    SshSessionEvent,
    ForkEvent,
    ExitEvent,
    Config,
    KernelOffsets,
    TpOffsets,
    InodeKey,
    WatchRule,
    ArgMatch,
    EgressRule,
    DeviceRule,
    EgressEvent,
    DeviceEvent,
    PathRule,
    PathScratch,
    TokenBucket,
);

// ---------------------------------------------------------------------------
// Layout asserts: every shared struct must stay stable on both sides.
// ---------------------------------------------------------------------------

const _: () = {
    assert!(size_of::<EventHeader>() == 72);
    assert!(size_of::<SyscallEvent>() == 512);
    assert!(size_of::<CompatSyscallEvent>() == 80);
    assert!(size_of::<ExecEvent>() == 608);
    assert!(size_of::<FileEvent>() == 352);
    assert!(size_of::<SshAuthEvent>() == 80);
    assert!(size_of::<SshSessionEvent>() == 72);
    assert!(size_of::<ForkEvent>() == 96);
    assert!(size_of::<ExitEvent>() == 72);
    assert!(size_of::<JailedTask>() == 40);
    assert!(size_of::<FirecrackerEvent>() == 352);
    assert!(size_of::<Config>() == 232);
    assert!(size_of::<KernelOffsets>() == 140);
    assert!(size_of::<TpOffsets>() == 20);
    assert!(size_of::<InodeKey>() == 16);
    assert!(size_of::<WatchRule>() == 24);
    assert!(size_of::<ArgMatch>() == 16);
    assert!(size_of::<EgressRule>() == 32);
    assert!(size_of::<DeviceRule>() == 20);
    assert!(size_of::<EgressEvent>() == 104);
    assert!(size_of::<DeviceEvent>() == 88);
    assert!(size_of::<PathRule>() == 160);
    assert!(size_of::<PathScratch>() == 2624 + consts::SCRATCH_PATH_BYTES);
    assert!(size_of::<TokenBucket>() == 32);
    assert!(size_of::<EventKind>() == 2);
    assert!(size_of::<Action>() == 1);
    assert!(size_of::<Mode>() == 1);
    assert!(size_of::<Scope>() == 1);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_names_round_trip() {
        assert_eq!(source_name(event_source::LSM), Some("lsm"));
        assert_eq!(source_name(event_source::FENTRY), Some("fentry"));
        assert_eq!(source_name(event_source::KPROBE), Some("kprobe"));
        assert_eq!(source_name(event_source::TRACEPOINT), Some("tracepoint"));
        assert_eq!(source_name(event_source::FMOD_RET), Some("fmod_ret"));
        assert_eq!(source_name(0), None);
        assert_eq!(source_name(0xff), None);
    }

    #[test]
    fn arg_match_operators() {
        let args = [7u64, 16, 0, 0, 0, 0];
        let equal = ArgMatch {
            enabled: 1,
            op: arg_match_op::EQUAL,
            index: 1,
            _pad: [0; 5],
            value: 16,
        };
        assert!(arg_match_allows(equal, &args));
        assert!(!arg_match_allows(ArgMatch { value: 17, ..equal }, &args));
        let not_equal = ArgMatch {
            op: arg_match_op::NOT_EQUAL,
            ..equal
        };
        assert!(!arg_match_allows(not_equal, &args));
        let mask = ArgMatch {
            op: arg_match_op::MASK,
            value: 0x10,
            ..equal
        };
        assert!(arg_match_allows(mask, &args));
        assert!(arg_match_allows(ArgMatch::default(), &args));
    }

    #[test]
    fn config_layout_is_stable() {
        assert_eq!(size_of::<Config>(), 232);
        assert_eq!(size_of::<EventHeader>(), 72);
    }

    #[test]
    fn enforcement_packing_round_trips() {
        for action in [rule_action::OBSERVE, rule_action::BLOCK, rule_action::KILL] {
            for scope in [0u8, 1, 2] {
                for bits in [0u64, 1, 0b1010] {
                    let packed = pack_enforcement(action, scope, bits);
                    assert_eq!(unpack_enforcement(packed), (action, scope, bits));
                }
            }
        }
        assert_eq!(pack_enforcement(rule_action::BLOCK, 0, 0), 1);
        assert_eq!(pack_enforcement(rule_action::BLOCK, 1, 0), 0b0101);
        assert_eq!(pack_enforcement(rule_action::BLOCK, 1, 0b10) >> 4, 0b10);
        assert!(rule_enforces(0b10, 0b10));
        assert!(rule_enforces(0b11, 0b10));
        assert!(!rule_enforces(0b01, 0b10));
        assert!(!rule_enforces(0b11, 0));
    }

    #[test]
    fn prefix_hashes_are_stable_and_distinct() {
        assert_eq!(prefix_hash1(b"/usr/bin"), prefix_hash1(b"/usr/bin"));
        assert_ne!(prefix_hash1(b"/usr/bin"), prefix_hash1(b"/usr/bins"));
        assert_ne!(prefix_hash1(b"/usr/bin"), prefix_hash2(b"/usr/bin"));
        assert_eq!(prefix_hash1(b""), FNV_OFFSET1);
        assert_eq!(prefix_hash2(b""), FNV_OFFSET2);
    }

    #[test]
    fn scope_matching_uses_mount_namespaces() {
        assert!(scope_matches(0, 0, 0));
        assert!(scope_matches(1, 7, 3));
        assert!(!scope_matches(1, 3, 3));
        assert!(!scope_matches(1, 3, 0));
        assert!(scope_matches(2, 3, 3));
        assert!(!scope_matches(2, 7, 3));
    }

    #[test]
    fn safety_rails_never_block_pid1_agent_or_kthreads() {
        let enforce = Mode::Enforce as u8;
        assert!(may_enforce(enforce, 0, 1000, 2000, 0));
        assert!(!may_enforce(Mode::Audit as u8, 0, 1000, 2000, 0));
        assert!(!may_enforce(enforce, 1, 1000, 2000, 0), "break glass");
        assert!(!may_enforce(enforce, 0, 1000, 1000, 0), "agent tgid");
        assert!(!may_enforce(enforce, 0, 1000, 1, 0), "host pid 1");
        assert!(!may_enforce(enforce, 0, 1000, 2000, PF_KTHREAD));
    }

    #[test]
    fn syscall_string_plans_cover_mount_and_pathnames() {
        use arch_kind::{AARCH64, X86_64};
        assert_eq!(
            syscall_strings::plan(X86_64, 165),
            &[(0, 0), (1, 1), (2, 2)]
        );
        assert_eq!(
            syscall_strings::plan(AARCH64, 40),
            &[(0, 0), (1, 1), (2, 2)]
        );
        assert_eq!(syscall_strings::plan(AARCH64, 39), &[(0, 0)]);
        assert_eq!(syscall_strings::plan(X86_64, 257), &[(0, 1)]);
        assert_eq!(syscall_strings::plan(X86_64, 316), &[(0, 1), (1, 3)]);
        assert!(syscall_strings::plan(X86_64, 0).is_empty());
        assert!(syscall_strings::plan(0xff, 165).is_empty());
    }

    #[test]
    fn agent_identity_is_tgid_only() {
        assert!(is_agent(1000, 1000));
        assert!(!is_agent(1000, 1001));
        assert!(!is_agent(0, 0), "an unset agent tgid matches nothing");
        assert!(!is_agent(1000, 0));
    }
}
