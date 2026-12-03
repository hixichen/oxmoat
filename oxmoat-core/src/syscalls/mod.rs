//! Syscall name <-> number tables for the architectures oxmoat supports.
//!
//! Policies name syscalls; the kernel filter is indexed by number. The tables
//! are static (no libc, no procfs) so policy validation and compilation work on
//! every host OS.

use std::fmt;

use serde::{Deserialize, Serialize};

pub mod aarch64;
pub mod x86_64;

/// A Linux target architecture. This is intentionally not `target_arch`: a
/// policy is compiled for the node it will run on, which may differ from the
/// machine running `policy check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    #[serde(rename = "x86_64")]
    X86_64,
    Aarch64,
}

/// x86_64 `TS_COMPAT` (`arch/x86/include/asm/thread_info.h`).
///
/// Set on every compat entry path (`int 0x80` from 32- and 64-bit code,
/// `IA32_EMULATION`), cleared on native 64-bit entry. This is the only
/// correct compat marker on current x86 kernels.
pub const TS_COMPAT: u32 = oxmoat_common::compat::X86_TS_COMPAT;

/// aarch64 `TIF_32BIT` (`arch/arm64/include/asm/thread_info.h`).
pub const TIF_32BIT: u32 = oxmoat_common::compat::AARCH64_TIF_32BIT;

/// `task_struct.thread_info` member that carries the compat marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatField {
    /// aarch64: `thread_info.flags`.
    Flags,
    /// x86_64: `thread_info.status`.
    Status,
}

/// Whether a task is a compat task, given both `thread_info` fields.
///
/// Pure and testable: the arch selects exactly one field, so an unrelated
/// bit in the other field (x86 `flags` bit 17 = `TIF_NOTIFY_SIGNAL`) can
/// never be mistaken for compat.
#[must_use]
pub const fn is_compat_thread_info(arch: Arch, flags: u32, status: u32) -> bool {
    let value = match arch.compat_field() {
        CompatField::Flags => flags,
        CompatField::Status => status,
    };
    value & arch.compat_bit() != 0
}

impl Arch {
    /// Both architectures the syscall tables cover.
    pub const ALL: [Arch; 2] = [Arch::X86_64, Arch::Aarch64];

    /// Architecture of the machine running this build. Used as the default for
    /// `policy compile`; not necessarily the node that will run the agent.
    #[must_use]
    pub const fn host() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Self::X86_64
        }
    }

    /// Name and native number table for this architecture.
    #[must_use]
    pub const fn table(self) -> &'static [(&'static str, u16)] {
        match self {
            Self::X86_64 => x86_64::TABLE,
            Self::Aarch64 => aarch64::TABLE,
        }
    }

    /// Syscall number for `name`, if the syscall exists on this architecture.
    #[must_use]
    pub fn nr(self, name: &str) -> Option<u16> {
        self.table()
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, nr)| *nr)
    }

    /// Which `task_struct.thread_info` field carries the compat marker.
    ///
    /// x86 removed `TIF_IA32` in Linux 5.11; bit 17 of `thread_info.flags`
    /// there is `TIF_NOTIFY_SIGNAL`, set by io_uring and other task work on
    /// ordinary 64-bit tasks. A syscall is 32-bit iff `thread_info.status`
    /// has `TS_COMPAT`, which every compat entry path sets (including
    /// `int 0x80` from 64-bit code). aarch64 keeps `TIF_32BIT` in
    /// `thread_info.flags` on every supported kernel.
    #[must_use]
    pub const fn compat_field(self) -> CompatField {
        match self {
            // arch/x86/include/asm/thread_info.h (struct thread_info.status).
            Self::X86_64 => CompatField::Status,
            // arch/arm64/include/asm/thread_info.h (struct thread_info.flags).
            Self::Aarch64 => CompatField::Flags,
        }
    }

    /// The compat bit in [`Arch::compat_field`].
    #[must_use]
    pub const fn compat_bit(self) -> u32 {
        match self {
            // arch/x86/include/asm/thread_info.h: TS_COMPAT = 0x0002.
            Self::X86_64 => TS_COMPAT,
            // arch/arm64/include/asm/thread_info.h: TIF_32BIT = 22.
            Self::Aarch64 => TIF_32BIT,
        }
    }

    /// Name for `nr`. Aliased numbers (e.g. aarch64 `sync_file_range` and
    /// `sync_file_range2`) return the first name in the table.
    #[must_use]
    pub fn name(self, nr: u16) -> Option<&'static str> {
        self.table()
            .iter()
            .find(|(_, candidate)| *candidate == nr)
            .map(|(name, _)| *name)
    }

    /// True when `name` is a syscall on this architecture.
    #[must_use]
    pub fn contains(self, name: &str) -> bool {
        self.nr(name).is_some()
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        })
    }
}

/// Whether `name` is a syscall on at least one supported architecture. Policy
/// validation uses this so a policy can be authoring-portable even when a
/// syscall (e.g. `open`) only exists on one of the two architectures.
#[must_use]
pub fn is_known(name: &str) -> bool {
    Arch::ALL.iter().any(|arch| arch.contains(name))
}

// ---------------------------------------------------------------------------
// Human-readable syscall arguments
// ---------------------------------------------------------------------------

/// `ptrace(2)` request names (`include/uapi/linux/ptrace.h`).
const PTRACE_REQUESTS: &[(u64, &str)] = &[
    (0, "PTRACE_TRACEME"),
    (1, "PTRACE_PEEKTEXT"),
    (2, "PTRACE_PEEKDATA"),
    (3, "PTRACE_PEEKUSER"),
    (4, "PTRACE_POKETEXT"),
    (5, "PTRACE_POKEDATA"),
    (6, "PTRACE_POKEUSER"),
    (7, "PTRACE_CONT"),
    (8, "PTRACE_KILL"),
    (9, "PTRACE_SINGLESTEP"),
    (12, "PTRACE_GETREGS"),
    (13, "PTRACE_SETREGS"),
    (16, "PTRACE_ATTACH"),
    (17, "PTRACE_DETACH"),
    (24, "PTRACE_SYSCALL"),
    (0x4200, "PTRACE_SETOPTIONS"),
    (0x4201, "PTRACE_GETEVENTMSG"),
    (0x4202, "PTRACE_GETSIGINFO"),
    (0x4203, "PTRACE_SETSIGINFO"),
    (0x4204, "PTRACE_GETREGSET"),
    (0x4205, "PTRACE_SETREGSET"),
    (0x4206, "PTRACE_SEIZE"),
    (0x4207, "PTRACE_INTERRUPT"),
    (0x4208, "PTRACE_LISTEN"),
    (0x420a, "PTRACE_GETSIGMASK"),
    (0x420b, "PTRACE_SETSIGMASK"),
    (0x420e, "PTRACE_GET_SYSCALL_INFO"),
];

/// `mount(2)` flags (`include/uapi/linux/mount.h`).
const MOUNT_FLAGS: &[(u64, &str)] = &[
    (1, "MS_RDONLY"),
    (2, "MS_NOSUID"),
    (4, "MS_NODEV"),
    (8, "MS_NOEXEC"),
    (16, "MS_SYNCHRONOUS"),
    (32, "MS_REMOUNT"),
    (64, "MS_MANDLOCK"),
    (128, "MS_DIRSYNC"),
    (256, "MS_NOSYMFOLLOW"),
    (1024, "MS_NOATIME"),
    (2048, "MS_NODIRATIME"),
    (4096, "MS_BIND"),
    (8192, "MS_MOVE"),
    (16384, "MS_REC"),
    (32768, "MS_SILENT"),
    (1 << 16, "MS_POSIXACL"),
    (1 << 17, "MS_UNBINDABLE"),
    (1 << 18, "MS_PRIVATE"),
    (1 << 19, "MS_SLAVE"),
    (1 << 20, "MS_SHARED"),
    (1 << 21, "MS_RELATIME"),
    (1 << 22, "MS_KERNMOUNT"),
    (1 << 23, "MS_I_VERSION"),
    (1 << 24, "MS_STRICTATIME"),
    (1 << 25, "MS_LAZYTIME"),
];

/// `clone(2)`/`unshare(2)`/`setns(2)` namespace flags (subset that matters in
/// practice; unknown bits are rendered in hex).
const CLONE_FLAGS: &[(u64, &str)] = &[
    (0x100, "CLONE_VM"),
    (0x200, "CLONE_FS"),
    (0x400, "CLONE_FILES"),
    (0x800, "CLONE_SIGHAND"),
    (0x1000, "CLONE_PIDFD"),
    (0x2000, "CLONE_PTRACE"),
    (0x4000, "CLONE_VFORK"),
    (0x8000, "CLONE_PARENT"),
    (0x10000, "CLONE_THREAD"),
    (0x20000, "CLONE_NEWNS"),
    (0x40000, "CLONE_SYSVSEM"),
    (0x80000, "CLONE_SETTLS"),
    (0x100000, "CLONE_PARENT_SETTID"),
    (0x200000, "CLONE_CHILD_CLEARTID"),
    (0x400000, "CLONE_DETACHED"),
    (0x800000, "CLONE_UNTRACED"),
    (0x1000000, "CLONE_CHILD_SETTID"),
    (0x2000000, "CLONE_NEWCGROUP"),
    (0x4000000, "CLONE_NEWUTS"),
    (0x8000000, "CLONE_NEWIPC"),
    (0x10000000, "CLONE_NEWUSER"),
    (0x20000000, "CLONE_NEWPID"),
    (0x40000000, "CLONE_NEWNET"),
    (0x80000000, "CLONE_IO"),
    (0x80, "CLONE_NEWTIME"),
];

/// `umount2(2)` flags (`include/uapi/linux/mount.h`).
const UMOUNT_FLAGS: &[(u64, &str)] = &[
    (1, "MNT_FORCE"),
    (2, "MNT_DETACH"),
    (4, "MNT_EXPIRE"),
    (8, "UMOUNT_NOFOLLOW"),
];

/// A kernel-captured user string, falling back to the raw argument value when
/// the capture was empty.
fn user_str(bytes: &[u8], raw: u64) -> String {
    let text = crate::event::bytes_to_string(bytes);
    if text.is_empty() {
        format!("0x{raw:x}")
    } else {
        text
    }
}

/// Comma-join the known names of `value`'s bits; `0` renders as `"0"` and
/// unknown bits as `"0x<hex>"`.
#[must_use]
pub fn flag_names(value: u64, table: &[(u64, &str)]) -> String {
    let mut remaining = value;
    let mut out = String::new();
    for (bit, name) in table {
        if remaining & bit != 0 {
            if !out.is_empty() {
                out.push('|');
            }
            out.push_str(name);
            remaining &= !bit;
        }
    }
    if remaining != 0 {
        if !out.is_empty() {
            out.push('|');
        }
        out.push_str(&format!("0x{remaining:x}"));
    }
    if out.is_empty() {
        "0".to_owned()
    } else {
        out
    }
}

/// `ptrace(2)` request name with its numeric value, e.g. `PTRACE_ATTACH (16)`.
#[must_use]
pub fn ptrace_request(value: u64) -> String {
    match PTRACE_REQUESTS
        .iter()
        .find(|(request, _)| *request == value)
        .map(|(_, name)| *name)
    {
        Some(name) => format!("{name} ({value})"),
        None => format!("0x{value:x}"),
    }
}

/// Pretty-print the arguments of a syscall oxmoat understands. `strs` holds
/// the bounded user strings captured by the kernel (see
/// `oxmoat_common::syscall_strings`). Returns `None` for syscalls without a
/// decoder (raw `args` stay in the event).
#[must_use]
pub fn describe_args(
    arch: Arch,
    nr: u16,
    args: &[u64; 6],
    strs: &[[u8; oxmoat_common::consts::SYSCALL_STR_BYTES];
         oxmoat_common::consts::SYSCALL_STR_SLOTS],
) -> Option<Vec<String>> {
    let name = arch.name(nr)?;
    Some(match name {
        "ptrace" => vec![
            format!("request={}", ptrace_request(args[0])),
            format!("pid={}", args[1] as i64),
            format!("addr=0x{:x}", args[2]),
            format!("data=0x{:x}", args[3]),
        ],
        "mount" => vec![
            format!("source={}", user_str(&strs[0], args[0])),
            format!("target={}", user_str(&strs[1], args[1])),
            format!("fstype={}", user_str(&strs[2], args[2])),
            format!("flags={}", flag_names(args[3], MOUNT_FLAGS)),
            format!("data=0x{:x}", args[4]),
        ],
        "umount2" => vec![
            format!("target={}", user_str(&strs[0], args[0])),
            format!("flags={}", flag_names(args[1], UMOUNT_FLAGS)),
        ],
        "openat" => vec![format!("path={}", user_str(&strs[0], args[1]))],
        "unlink" => vec![format!("path={}", user_str(&strs[0], args[0]))],
        "unlinkat" => vec![format!("path={}", user_str(&strs[0], args[1]))],
        "rename" => vec![
            format!("old={}", user_str(&strs[0], args[0])),
            format!("new={}", user_str(&strs[1], args[1])),
        ],
        "renameat2" => vec![
            format!("old={}", user_str(&strs[0], args[1])),
            format!("new={}", user_str(&strs[1], args[3])),
        ],
        "execve" => vec![format!("filename={}", user_str(&strs[0], args[0]))],
        "setns" => vec![
            format!("fd={}", args[0] as i64),
            format!("nstype={}", flag_names(args[1], CLONE_FLAGS)),
        ],
        "unshare" => vec![format!("flags={}", flag_names(args[0], CLONE_FLAGS))],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_numbers_x86_64() {
        let arch = Arch::X86_64;
        assert_eq!(arch.nr("read"), Some(0));
        assert_eq!(arch.nr("write"), Some(1));
        assert_eq!(arch.nr("execve"), Some(59));
        assert_eq!(arch.nr("ptrace"), Some(101));
        assert_eq!(arch.nr("bpf"), Some(321));
        assert_eq!(arch.nr("execveat"), Some(322));
    }

    #[test]
    fn known_numbers_aarch64() {
        let arch = Arch::Aarch64;
        assert_eq!(arch.nr("read"), Some(63));
        assert_eq!(arch.nr("write"), Some(64));
        assert_eq!(arch.nr("execve"), Some(221));
        assert_eq!(arch.nr("ptrace"), Some(117));
        assert_eq!(arch.nr("bpf"), Some(280));
        assert_eq!(arch.nr("execveat"), Some(281));
    }

    #[test]
    fn names_round_trip() {
        for arch in Arch::ALL {
            for (name, nr) in arch.table() {
                assert_eq!(arch.nr(name), Some(*nr), "{arch} {name}");
                // Aliased numbers (aarch64 `sync_file_range`/`sync_file_range2`)
                // resolve name -> nr for both names, but nr -> name returns the
                // first table entry.
                let aliases = arch.table().iter().filter(|(_, other)| other == nr).count();
                if aliases == 1 {
                    assert_eq!(arch.name(*nr), Some(*name), "{arch} {nr}");
                }
            }
        }
    }

    #[test]
    fn no_duplicate_names() {
        for arch in Arch::ALL {
            let mut seen = std::collections::BTreeSet::new();
            for (name, _) in arch.table() {
                assert!(seen.insert(*name), "{arch}: duplicate syscall name {name}");
            }
        }
    }

    #[test]
    fn arch_specific_syscalls() {
        assert!(Arch::X86_64.contains("open"));
        assert!(!Arch::Aarch64.contains("open"));
        assert!(is_known("open"));
        assert!(!is_known("definitely_not_a_syscall"));
    }

    fn empty_strs(
    ) -> [[u8; oxmoat_common::consts::SYSCALL_STR_BYTES]; oxmoat_common::consts::SYSCALL_STR_SLOTS]
    {
        [[0; oxmoat_common::consts::SYSCALL_STR_BYTES]; oxmoat_common::consts::SYSCALL_STR_SLOTS]
    }

    fn with_str(
        mut strs: [[u8; oxmoat_common::consts::SYSCALL_STR_BYTES];
            oxmoat_common::consts::SYSCALL_STR_SLOTS],
        slot: usize,
        text: &str,
    ) -> [[u8; oxmoat_common::consts::SYSCALL_STR_BYTES]; oxmoat_common::consts::SYSCALL_STR_SLOTS]
    {
        strs[slot][..text.len()].copy_from_slice(text.as_bytes());
        strs
    }

    #[test]
    fn formats_known_syscall_arguments() {
        let mut args = [0u64; 6];
        args[0] = 16;
        args[1] = 42;
        let ptrace = describe_args(Arch::X86_64, 101, &args, &empty_strs()).unwrap();
        assert_eq!(ptrace[0], "request=PTRACE_ATTACH (16)");
        assert_eq!(ptrace[1], "pid=42");

        args[0] = 0;
        args[1] = 0;
        args[2] = 0;
        args[3] = 1 | 2 | 4096;
        let mut strs = with_str(empty_strs(), 0, "tmpfs");
        strs = with_str(strs, 1, "/tmp/oxmoat-mnt");
        strs = with_str(strs, 2, "tmpfs");
        let mount = describe_args(Arch::Aarch64, 40, &args, &strs).unwrap();
        assert_eq!(mount[0], "source=tmpfs");
        assert_eq!(mount[1], "target=/tmp/oxmoat-mnt");
        assert_eq!(mount[2], "fstype=tmpfs");
        assert_eq!(mount[3], "flags=MS_RDONLY|MS_NOSUID|MS_BIND");

        args[0] = 0x20000000 | 0x20000;
        let unshare = describe_args(Arch::Aarch64, 97, &args, &empty_strs()).unwrap();
        assert_eq!(unshare[0], "flags=CLONE_NEWNS|CLONE_NEWPID");

        args[0] = 5;
        args[1] = 0x20000;
        let setns = describe_args(Arch::X86_64, 308, &args, &empty_strs()).unwrap();
        assert_eq!(setns, vec!["fd=5", "nstype=CLONE_NEWNS"]);

        args[0] = 0;
        args[1] = 1;
        let strs = with_str(empty_strs(), 0, "/etc/passwd");
        let openat = describe_args(Arch::X86_64, 257, &args, &strs).unwrap();
        assert_eq!(openat[0], "path=/etc/passwd");
    }

    #[test]
    fn unknown_syscalls_and_flags_stay_readable() {
        let args = [0u64; 6];
        assert!(
            describe_args(Arch::X86_64, 0, &args, &empty_strs()).is_none(),
            "read has no decoder"
        );
        assert_eq!(flag_names(0, CLONE_FLAGS), "0");
        assert_eq!(flag_names(1 << 50, CLONE_FLAGS), "0x4000000000000");
        assert_eq!(ptrace_request(0x999), "0x999");
    }

    #[test]
    fn compat_uses_status_on_x86_and_flags_on_aarch64() {
        assert_eq!(Arch::X86_64.compat_field(), CompatField::Status);
        assert_eq!(Arch::X86_64.compat_bit(), TS_COMPAT);
        assert_eq!(Arch::Aarch64.compat_field(), CompatField::Flags);
        assert_eq!(Arch::Aarch64.compat_bit(), TIF_32BIT);
        assert_eq!(TS_COMPAT, 0x0002);
        assert_eq!(TIF_32BIT, 1 << 22);
    }

    #[test]
    fn x86_flags_bit_17_is_not_compat() {
        // TIF_NOTIFY_SIGNAL (bit 17) on a 64-bit x86 task. The old guard
        // mistook this for TIF_IA32 and killed ordinary processes.
        assert!(!is_compat_thread_info(Arch::X86_64, 1 << 17, 0));
        assert!(!is_compat_thread_info(Arch::X86_64, !TS_COMPAT, 0));
        // TS_COMPAT is read from thread_info.status, not flags.
        assert!(is_compat_thread_info(Arch::X86_64, 0, TS_COMPAT));
        assert!(is_compat_thread_info(Arch::X86_64, 1 << 17, TS_COMPAT));
        // aarch64 uses flags; bit 17 there is unrelated.
        assert!(is_compat_thread_info(Arch::Aarch64, TIF_32BIT, 0));
        assert!(!is_compat_thread_info(Arch::Aarch64, 1 << 17, TS_COMPAT));
    }

    #[test]
    fn arch_numbering_differs() {
        // Sanity check that the tables are not accidentally identical.
        assert_ne!(Arch::X86_64.nr("execve"), Arch::Aarch64.nr("execve"));
    }
}
