//! Every `Plain` shared struct is padding-free: each field starts exactly
//! where the previous one ends and the struct ends at its last field.
//!
//! Implicit padding bytes are never initialised by a Rust struct literal, so
//! they would be copied into BPF maps uninitialised (Valgrind reported exactly
//! this for `Config`), and `Plain`/`aya::Pod` promise there is none. The fix
//! is always an explicit `_pad` field, mirrored in `oxmoat_abi.h`.
//!
//! Generated from the `impl_plain!` list; a new field missing here shows up as
//! tail padding.

use core::mem::{offset_of, size_of, size_of_val};
use oxmoat_common::*;

macro_rules! assert_padding_free {
    ($ty:ty { $($field:ident),* $(,)? }) => {{
        let value: $ty = read_struct(&[0u8; size_of::<$ty>()]).unwrap();
        let mut fields = vec![$( (offset_of!($ty, $field), size_of_val(&value.$field), stringify!($field)) ),*];
        fields.sort();
        let mut end = 0;
        for (offset, size, name) in fields {
            assert_eq!(
                offset, end,
                "{}: {} bytes of implicit padding before `{}`",
                stringify!($ty), offset.saturating_sub(end), name
            );
            end = offset + size;
        }
        assert_eq!(
            end, size_of::<$ty>(),
            "{}: {} bytes of tail padding (or a field missing from this test)",
            stringify!($ty), size_of::<$ty>().saturating_sub(end)
        );
    }};
}

#[test]
fn event_header_is_padding_free() {
    assert_padding_free!(EventHeader {
        kind,
        action,
        source,
        flags,
        ts_ns,
        pid,
        tid,
        ppid,
        uid,
        gid,
        _pad1,
        cgroup_id,
        mnt_ns,
        pid_ns,
        comm
    });
}

#[test]
fn syscall_event_is_padding_free() {
    assert_padding_free!(SyscallEvent {
        hdr,
        nr,
        _pad,
        args,
        strs
    });
}

#[test]
fn compat_syscall_event_is_padding_free() {
    assert_padding_free!(CompatSyscallEvent { hdr, nr, _pad });
}

#[test]
fn exec_event_is_padding_free() {
    assert_padding_free!(ExecEvent {
        hdr,
        flags,
        vpid,
        parent_comm,
        filename,
        interp
    });
}

#[test]
fn file_event_is_padding_free() {
    assert_padding_free!(FileEvent {
        hdr,
        op,
        rule_id,
        dev,
        ino,
        path
    });
}

#[test]
fn jailed_task_is_padding_free() {
    assert_padding_free!(JailedTask {
        root_dev,
        root_ino,
        start_boottime,
        flags,
        uid,
        gid,
        _pad
    });
}

#[test]
fn firecracker_event_is_padding_free() {
    assert_padding_free!(FirecrackerEvent {
        hdr,
        signal,
        _pad,
        detail1,
        detail2,
        path
    });
}

#[test]
fn ssh_auth_event_is_padding_free() {
    assert_padding_free!(SshAuthEvent { hdr, func, retval });
}

#[test]
fn ssh_session_event_is_padding_free() {
    assert_padding_free!(SshSessionEvent { hdr });
}

#[test]
fn fork_event_is_padding_free() {
    assert_padding_free!(ForkEvent {
        hdr,
        child_pid,
        _pad,
        child_comm
    });
}

#[test]
fn exit_event_is_padding_free() {
    assert_padding_free!(ExitEvent { hdr });
}

#[test]
fn config_is_padding_free() {
    assert_padding_free!(Config {
        host_mnt_ns,
        host_pid_ns,
        agent_tgid,
        mode,
        scope,
        break_glass,
        capture_exit,
        debug,
        transport,
        dedupe_chmod,
        cgroup_scope,
        arch,
        setattr_lsm_base,
        setattr_probe_base,
        container_exec_action,
        syscall_enforce_method,
        compat_enforce_path,
        has_container_rules,
        _pad,
        compat_flag,
        syscall_nr_offset,
        offsets,
        container_exec_policy_bits,
        firecracker_enabled,
        firecracker_block_exec,
        firecracker_block_file,
        firecracker_kill_syscall,
        _pad_fc,
        firecracker_exec_bits,
        firecracker_file_bits,
        firecracker_syscall_bits,
        host_root_dev,
        host_root_ino
    });
}

#[test]
fn kernel_offsets_is_padding_free() {
    assert_padding_free!(KernelOffsets {
        task_tgid,
        task_pid,
        task_real_parent,
        task_nsproxy,
        task_thread_pid,
        task_mm,
        task_comm,
        task_flags,
        task_thread_info_flags,
        task_thread_info_status,
        bprm_interp,
        nsproxy_mnt_ns,
        nsproxy_pid_ns_for_children,
        mnt_namespace_ns_inum,
        pid_level,
        pid_numbers,
        upid_ns,
        upid_nr,
        upid_size,
        pid_namespace_ns_inum,
        ns_common_inum,
        mm_struct_exe_file,
        file_f_inode,
        file_f_path,
        file_f_mode,
        inode_i_ino,
        inode_i_sb,
        super_block_s_dev,
        dentry_d_inode,
        dentry_d_parent,
        dentry_d_name,
        qstr_len,
        qstr_name,
        path_dentry,
        iattr_ia_valid
    });
}

#[test]
fn tp_offsets_is_padding_free() {
    assert_padding_free!(TpOffsets {
        fork_parent_comm,
        fork_parent_pid,
        fork_child_comm,
        fork_child_comm_loc,
        fork_child_pid
    });
}

#[test]
fn inode_key_is_padding_free() {
    assert_padding_free!(InodeKey { dev, ino });
}

#[test]
fn watch_rule_is_padding_free() {
    assert_padding_free!(WatchRule {
        rule_id,
        flags,
        action,
        _pad,
        policy_bits
    });
}

#[test]
fn arg_match_is_padding_free() {
    assert_padding_free!(ArgMatch {
        enabled,
        op,
        index,
        _pad,
        value
    });
}

#[test]
fn egress_rule_is_padding_free() {
    assert_padding_free!(EgressRule {
        addr,
        port_min,
        port_max,
        prefix,
        family,
        action,
        proto,
        _pad
    });
}

#[test]
fn device_rule_is_padding_free() {
    assert_padding_free!(DeviceRule {
        kind,
        action,
        _pad,
        major,
        minor,
        access,
        _pad2
    });
}

#[test]
fn egress_event_is_padding_free() {
    assert_padding_free!(EgressEvent {
        hdr,
        family,
        proto,
        action,
        _pad,
        port,
        rule,
        addr,
        _pad2,
        _pad3
    });
}

#[test]
fn device_event_is_padding_free() {
    assert_padding_free!(DeviceEvent {
        hdr,
        access,
        major,
        minor,
        action,
        rule,
        _pad
    });
}

#[test]
fn path_rule_is_padding_free() {
    assert_padding_free!(PathRule {
        prefix,
        ops_mask,
        len,
        action,
        _pad,
        hash1,
        hash2,
        policy_bits
    });
}

#[test]
fn path_scratch_is_padding_free() {
    assert_padding_free!(PathScratch {
        bytes,
        hash1,
        hash2,
        _pad,
        key,
        event,
        zero
    });
}

#[test]
fn token_bucket_is_padding_free() {
    assert_padding_free!(TokenBucket {
        tokens,
        last_ts_ns,
        rate_per_sec,
        burst
    });
}
