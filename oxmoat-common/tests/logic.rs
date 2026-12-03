//! Ground-truth tests for the decision helpers shared with the kernel.
//!
//! Every expected value comes from outside this crate: syscall numbers from
//! the kernel's `arch/x86/entry/syscalls/syscall_64.tbl` and the generic
//! `include/uapi/asm-generic/unistd.h` (aarch64), argument positions from the
//! syscalls' C signatures, and setattr precedence from what the agent must
//! report (an owner change is a chown even when the mode changes too).

use oxmoat_common::{
    arch_kind, as_bytes, file_event_op, read_struct, setattr, setattr_op, syscall_strings,
    EventKind, InodeKey, KernelOffsets,
};

#[test]
fn every_event_kind_round_trips_through_its_wire_value() {
    let kinds = [
        (1, EventKind::Syscall),
        (2, EventKind::File),
        (3, EventKind::Exec),
        (4, EventKind::ContainerExec),
        (5, EventKind::SshAuth),
        (6, EventKind::SshSession),
        (7, EventKind::Agent),
        (8, EventKind::Fork),
        (9, EventKind::Exit),
        (10, EventKind::Egress),
        (11, EventKind::Device),
        (12, EventKind::CompatSyscall),
        (13, EventKind::Firecracker),
    ];
    for (wire, kind) in kinds {
        assert_eq!(EventKind::from_u16(wire), Some(kind), "wire value {wire}");
        assert_eq!(kind as u16, wire, "{kind:?}");
    }
}

#[test]
fn unknown_event_kinds_are_rejected_not_mapped() {
    // A record from a newer kernel object (or garbage) must not decode as a
    // real kind: user space drops it and counts a decode error.
    for wire in [0, 14, 255, 0x8000, u16::MAX] {
        assert_eq!(EventKind::from_u16(wire), None, "wire value {wire}");
    }
}

#[test]
fn setattr_op_reports_the_most_significant_change() {
    use setattr::{ATTR_GID, ATTR_MODE, ATTR_SIZE, ATTR_UID};
    let cases = [
        // (ia_valid, path_chmod attached, expected op)
        (ATTR_UID, false, Some(file_event_op::CHOWN)),
        (ATTR_GID, false, Some(file_event_op::CHOWN)),
        (ATTR_UID | ATTR_MODE, false, Some(file_event_op::CHOWN)),
        (ATTR_GID | ATTR_SIZE, false, Some(file_event_op::CHOWN)),
        (ATTR_SIZE, false, Some(file_event_op::TRUNCATE)),
        (ATTR_SIZE | ATTR_MODE, false, Some(file_event_op::TRUNCATE)),
        (ATTR_MODE, false, Some(file_event_op::CHMOD)),
        // path_chmod already reports mode changes: no duplicate event.
        (ATTR_MODE, true, None),
        // ...but an owner or size change is still reported.
        (ATTR_UID | ATTR_MODE, true, Some(file_event_op::CHOWN)),
        (ATTR_SIZE | ATTR_MODE, true, Some(file_event_op::TRUNCATE)),
        // Timestamp-only updates (ATTR_ATIME = 1 << 4, ATTR_MTIME = 1 << 5).
        (1 << 4, false, None),
        (1 << 5, false, None),
        (0, false, None),
    ];
    for (ia_valid, path_chmod, expected) in cases {
        assert_eq!(
            setattr_op(ia_valid, path_chmod),
            expected,
            "ia_valid={ia_valid:#x} path_chmod={path_chmod}"
        );
    }
}

/// (x86_64 syscall number, aarch64 syscall number, expected (slot, argument) pairs).
type PlanCase<'a> = (u32, u32, &'a [(u8, u8)]);

#[test]
fn string_capture_plans_match_the_kernel_syscall_tables() {
    use syscall_strings::plan;
    // (x86_64 nr, aarch64 nr, expected (slot, argument) pairs)
    let mount = [(0, 0), (1, 1), (2, 2)]; // mount(source, target, fstype, ...)
    let openat = [(0, 1)]; // openat(dirfd, pathname, ...)
    let unlinkat = [(0, 1)]; // unlinkat(dirfd, pathname, flags)
    let renameat2 = [(0, 1), (1, 3)]; // renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
    let execve = [(0, 0)]; // execve(pathname, argv, envp)
    let umount2 = [(0, 0)]; // umount2(target, flags)
    let shared: [PlanCase; 6] = [
        (165, 40, &mount),
        (166, 39, &umount2),
        (257, 56, &openat),
        (263, 35, &unlinkat),
        (316, 276, &renameat2),
        (59, 221, &execve),
    ];
    for (x86, arm, slots) in shared {
        assert_eq!(plan(arch_kind::X86_64, x86), slots, "x86_64 nr {x86}");
        assert_eq!(plan(arch_kind::AARCH64, arm), slots, "aarch64 nr {arm}");
    }
    // rename(2) and unlink(2) exist only on x86_64; aarch64 has only the *at forms.
    assert_eq!(plan(arch_kind::X86_64, 82), &[(0, 0), (1, 1)]);
    assert_eq!(plan(arch_kind::X86_64, 87), &[(0, 0)]);
    // The same numbers mean different syscalls on the other arch: no capture.
    assert!(plan(arch_kind::AARCH64, 165).is_empty()); // aarch64 165 = getrusage
    assert!(plan(arch_kind::X86_64, 40).is_empty()); // x86_64 40 = sendfile

    // Unknown syscalls and an unknown arch capture nothing.
    assert!(plan(arch_kind::X86_64, 0).is_empty());
    assert!(plan(7, 257).is_empty());
}

#[test]
fn read_struct_refuses_short_buffers_and_round_trips() {
    let key = InodeKey {
        dev: 0x0010_0003,
        ino: 0xdead_beef_cafe,
    };
    let bytes = as_bytes(&key);
    assert_eq!(bytes.len(), core::mem::size_of::<InodeKey>());
    assert_eq!(read_struct::<InodeKey>(bytes), Some(key));
    // A truncated ring-buffer record must never be read past its end.
    for len in 0..bytes.len() {
        assert_eq!(read_struct::<InodeKey>(&bytes[..len]), None, "len {len}");
    }
    // Unaligned input (a record at an odd offset) still decodes.
    let mut shifted = vec![0u8; bytes.len() + 1];
    shifted[1..].copy_from_slice(bytes);
    assert_eq!(read_struct::<InodeKey>(&shifted[1..]), Some(key));
}

#[test]
fn unresolved_offsets_are_never_present() {
    let offsets = KernelOffsets::unresolved();
    // The /proc fallback path must not see any offset as usable.
    for value in [
        offsets.task_tgid,
        offsets.task_pid,
        offsets.task_real_parent,
        offsets.task_thread_info_flags,
        offsets.task_thread_info_status,
        offsets.bprm_interp,
        offsets.file_f_inode,
        offsets.file_f_mode,
    ] {
        assert!(!KernelOffsets::is_present(value));
    }
    assert!(KernelOffsets::is_present(0));
    assert!(KernelOffsets::is_present(4096));
    assert!(!KernelOffsets::is_present(KernelOffsets::MISSING));
}
