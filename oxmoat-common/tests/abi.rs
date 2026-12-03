//! Cross-language ABI check for the CO-RE C object.
//!
//! `oxmoat-ebpf-c/include/oxmoat_abi.h` must describe the shared structs
//! byte-for-byte. This test embeds that header, generates a C file whose
//! `_Static_assert`s are derived from the Rust layouts (`size_of` /
//! `offset_of!`), and compiles it with the host C compiler. A change to either
//! side that is not mirrored in the other fails the build.
//!
//! The header is embedded (`include_str!`) because blaze runs tests in a
//! sandbox without workspace access; the generated C file lives in a unique
//! temp directory and is removed afterwards.

#![cfg(unix)]

use std::fmt::Write as _;
use std::process::Command;

const ABI_HEADER: &str = include_str!("../../oxmoat-ebpf-c/include/oxmoat_abi.h");

fn temp_dir() -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("oxmoat-abi-{}-{nanos}", std::process::id()))
}

macro_rules! size_assert {
    ($out:expr, $cstruct:literal, $rust:ty) => {{
        writeln!(
            $out,
            "_Static_assert(sizeof(struct {}) == {}, \"size of {}\");",
            $cstruct,
            core::mem::size_of::<$rust>(),
            $cstruct
        )
        .unwrap();
    }};
}

macro_rules! constant_assert {
    ($out:expr, $cname:literal, $value:expr) => {{
        writeln!(
            $out,
            "_Static_assert({} == {}, \"{} drifted\");",
            $cname, $value, $cname
        )
        .unwrap();
    }};
}

macro_rules! offset_assert {
    ($out:expr, $cstruct:literal, $rust:ty, $($field:ident),+ $(,)?) => {{
        $(
            writeln!(
                $out,
                "_Static_assert(__builtin_offsetof(struct {}, {}) == {}, \"offset of {}.{}\");",
                $cstruct,
                stringify!($field),
                core::mem::offset_of!($rust, $field),
                $cstruct,
                stringify!($field)
            )
            .unwrap();
        )+
    }};
}

/// The pid-reuse guard needs the group leader's start time in the map value.
#[test]
fn jailed_task_carries_the_group_start_time() {
    assert_eq!(core::mem::size_of::<oxmoat_common::JailedTask>(), 40);
    assert_eq!(
        core::mem::offset_of!(oxmoat_common::JailedTask, start_boottime),
        16
    );
    assert!(ABI_HEADER.contains("__u64 start_boottime;"));
}

#[test]
fn c_header_matches_rust_layouts() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no host C compiler (cc)");
        return;
    }

    let dir = temp_dir();
    std::fs::create_dir_all(&dir).expect("create ABI temp dir");
    let header_path = dir.join("oxmoat_abi.h");
    let source_path = dir.join("abi_check.c");
    std::fs::write(&header_path, ABI_HEADER).expect("write embedded ABI header");

    let mut source = String::from("#include \"oxmoat_abi.h\"\n");
    size_assert!(source, "oxmoat_event_header", oxmoat_common::EventHeader);
    offset_assert!(
        source,
        "oxmoat_event_header",
        oxmoat_common::EventHeader,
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
    );
    size_assert!(source, "oxmoat_exec_event", oxmoat_common::ExecEvent);
    offset_assert!(
        source,
        "oxmoat_exec_event",
        oxmoat_common::ExecEvent,
        hdr,
        flags,
        vpid,
        parent_comm,
        filename,
        interp
    );
    size_assert!(source, "oxmoat_config", oxmoat_common::Config);
    offset_assert!(
        source,
        "oxmoat_config",
        oxmoat_common::Config,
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
        compat_flag,
        syscall_nr_offset,
        offsets,
        container_exec_policy_bits,
        firecracker_enabled,
        firecracker_block_exec,
        firecracker_block_file,
        firecracker_kill_syscall,
        firecracker_exec_bits,
        firecracker_file_bits,
        firecracker_syscall_bits,
        host_root_dev,
        host_root_ino
    );
    size_assert!(source, "oxmoat_jailed_task", oxmoat_common::JailedTask);
    offset_assert!(
        source,
        "oxmoat_jailed_task",
        oxmoat_common::JailedTask,
        root_dev,
        root_ino,
        start_boottime,
        flags,
        uid,
        gid
    );
    size_assert!(
        source,
        "oxmoat_firecracker_event",
        oxmoat_common::FirecrackerEvent
    );
    offset_assert!(
        source,
        "oxmoat_firecracker_event",
        oxmoat_common::FirecrackerEvent,
        hdr,
        signal,
        detail1,
        detail2,
        path
    );
    size_assert!(source, "oxmoat_syscall_event", oxmoat_common::SyscallEvent);
    offset_assert!(
        source,
        "oxmoat_syscall_event",
        oxmoat_common::SyscallEvent,
        hdr,
        nr,
        _pad,
        args,
        strs
    );
    size_assert!(source, "oxmoat_file_event", oxmoat_common::FileEvent);
    offset_assert!(
        source,
        "oxmoat_file_event",
        oxmoat_common::FileEvent,
        hdr,
        op,
        rule_id,
        dev,
        ino,
        path
    );
    size_assert!(source, "oxmoat_arg_match", oxmoat_common::ArgMatch);
    offset_assert!(
        source,
        "oxmoat_arg_match",
        oxmoat_common::ArgMatch,
        enabled,
        op,
        index,
        _pad,
        value
    );
    size_assert!(source, "oxmoat_token_bucket", oxmoat_common::TokenBucket);
    offset_assert!(
        source,
        "oxmoat_token_bucket",
        oxmoat_common::TokenBucket,
        tokens,
        last_ts_ns,
        rate_per_sec,
        burst
    );
    size_assert!(source, "oxmoat_inode_key", oxmoat_common::InodeKey);
    size_assert!(source, "oxmoat_watch_rule", oxmoat_common::WatchRule);
    offset_assert!(
        source,
        "oxmoat_watch_rule",
        oxmoat_common::WatchRule,
        rule_id,
        flags,
        action,
        policy_bits
    );
    size_assert!(source, "oxmoat_path_rule", oxmoat_common::PathRule);
    offset_assert!(
        source,
        "oxmoat_path_rule",
        oxmoat_common::PathRule,
        prefix,
        ops_mask,
        len,
        action,
        _pad,
        hash1,
        hash2,
        policy_bits
    );
    size_assert!(source, "oxmoat_path_scratch", oxmoat_common::PathScratch);
    offset_assert!(
        source,
        "oxmoat_path_scratch",
        oxmoat_common::PathScratch,
        bytes,
        hash1,
        hash2,
        _pad,
        key,
        event,
        zero
    );

    // Constants the C programs compare against. Keep every value used by
    // `oxmoat-ebpf-c/src/*.bpf.c` in this list.
    constant_assert!(source, "OXMOAT_COMM_LEN", oxmoat_common::consts::COMM_LEN);
    constant_assert!(
        source,
        "OXMOAT_FILENAME_BYTES",
        oxmoat_common::consts::FILENAME_BYTES
    );
    constant_assert!(
        source,
        "OXMOAT_PATH_BYTES",
        oxmoat_common::consts::PATH_BYTES
    );
    constant_assert!(
        source,
        "OXMOAT_SCRATCH_PATH_BYTES",
        oxmoat_common::consts::SCRATCH_PATH_BYTES
    );
    constant_assert!(
        source,
        "OXMOAT_PREFIX_BYTES",
        oxmoat_common::consts::PREFIX_BYTES
    );
    constant_assert!(
        source,
        "OXMOAT_HASH_SLOTS",
        oxmoat_common::consts::HASH_SLOTS
    );
    constant_assert!(
        source,
        "OXMOAT_CONTAINER_PATH_RULES_MAX",
        oxmoat_common::consts::CONTAINER_PATH_RULES_MAX
    );
    constant_assert!(
        source,
        "OXMOAT_MAX_PATH_COMPONENTS",
        oxmoat_common::consts::MAX_PATH_COMPONENTS
    );
    constant_assert!(
        source,
        "OXMOAT_MAX_COMPONENT_BYTES",
        oxmoat_common::consts::MAX_COMPONENT_BYTES
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_RULE_BITS",
        oxmoat_common::consts::MAX_FILE_RULES
    );
    constant_assert!(source, "OXMOAT_STATS_LEN", oxmoat_common::consts::STATS_LEN);
    constant_assert!(
        source,
        "OXMOAT_RINGBUF_BYTES",
        oxmoat_common::consts::EVENTS_BUFFER_BYTES
    );
    constant_assert!(
        source,
        "OXMOAT_SYSCALL_RATE_PER_SEC",
        oxmoat_common::consts::SYSCALL_RATE_PER_SEC
    );
    constant_assert!(
        source,
        "OXMOAT_SYSCALL_RATE_BURST",
        oxmoat_common::consts::SYSCALL_RATE_BURST
    );
    constant_assert!(
        source,
        "OXMOAT_EVENT_KIND_SYSCALL",
        oxmoat_common::EventKind::Syscall as u16
    );
    constant_assert!(
        source,
        "OXMOAT_EVENT_KIND_FILE",
        oxmoat_common::EventKind::File as u16
    );
    constant_assert!(
        source,
        "OXMOAT_EVENT_KIND_EXEC",
        oxmoat_common::EventKind::Exec as u16
    );
    constant_assert!(
        source,
        "OXMOAT_EVENT_KIND_COMPAT",
        oxmoat_common::EventKind::CompatSyscall as u16
    );
    constant_assert!(
        source,
        "OXMOAT_ACTION_OBSERVED",
        oxmoat_common::Action::Observed as u8
    );
    constant_assert!(
        source,
        "OXMOAT_ACTION_BLOCKED",
        oxmoat_common::Action::Blocked as u8
    );
    constant_assert!(
        source,
        "OXMOAT_MODE_AUDIT",
        oxmoat_common::Mode::Audit as u8
    );
    constant_assert!(
        source,
        "OXMOAT_MODE_ENFORCE",
        oxmoat_common::Mode::Enforce as u8
    );
    constant_assert!(
        source,
        "OXMOAT_SOURCE_LSM",
        oxmoat_common::event_source::LSM
    );
    constant_assert!(
        source,
        "OXMOAT_SOURCE_FENTRY",
        oxmoat_common::event_source::FENTRY
    );
    constant_assert!(
        source,
        "OXMOAT_SOURCE_KPROBE",
        oxmoat_common::event_source::KPROBE
    );
    constant_assert!(
        source,
        "OXMOAT_SOURCE_TRACEPOINT",
        oxmoat_common::event_source::TRACEPOINT
    );
    constant_assert!(
        source,
        "OXMOAT_EXEC_FROM_OUTSIDE",
        oxmoat_common::exec_flags::FROM_OUTSIDE
    );
    constant_assert!(
        source,
        "OXMOAT_HEADER_FLAG_BREAK_GLASS",
        oxmoat_common::header_flags::BREAK_GLASS
    );
    constant_assert!(
        source,
        "OXMOAT_HEADER_FLAG_ENFORCED_RULE",
        oxmoat_common::header_flags::ENFORCED_RULE
    );
    constant_assert!(
        source,
        "OXMOAT_RULE_ACTION_OBSERVE",
        oxmoat_common::rule_action::OBSERVE
    );
    constant_assert!(
        source,
        "OXMOAT_RULE_ACTION_BLOCK",
        oxmoat_common::rule_action::BLOCK
    );
    constant_assert!(
        source,
        "OXMOAT_RULE_ACTION_KILL",
        oxmoat_common::rule_action::KILL
    );
    constant_assert!(source, "OXMOAT_PF_KTHREAD", oxmoat_common::PF_KTHREAD);
    constant_assert!(
        source,
        "OXMOAT_WATCH_REQUIRE_EXE",
        oxmoat_common::watch_flags::REQUIRE_EXE
    );
    constant_assert!(source, "OXMOAT_FILE_OP_READ", oxmoat_common::file_op::READ);
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_WRITE",
        oxmoat_common::file_op::WRITE
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_RENAME",
        oxmoat_common::file_op::RENAME
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_UNLINK",
        oxmoat_common::file_op::UNLINK
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_CHMOD",
        oxmoat_common::file_op::CHMOD
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_CHOWN",
        oxmoat_common::file_op::CHOWN
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_CREATE",
        oxmoat_common::file_op::CREATE
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_OP_TRUNCATE",
        oxmoat_common::file_op::TRUNCATE
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_READ",
        oxmoat_common::file_event_op::READ
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_WRITE",
        oxmoat_common::file_event_op::WRITE
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_UNLINK",
        oxmoat_common::file_event_op::UNLINK
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_RENAME",
        oxmoat_common::file_event_op::RENAME
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_CHMOD",
        oxmoat_common::file_event_op::CHMOD
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_CHOWN",
        oxmoat_common::file_event_op::CHOWN
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_CREATE",
        oxmoat_common::file_event_op::CREATE
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_TRUNCATE",
        oxmoat_common::file_event_op::TRUNCATE
    );
    constant_assert!(
        source,
        "OXMOAT_FILE_PATH_TRUNCATED",
        oxmoat_common::file_event_op::PATH_TRUNCATED
    );
    constant_assert!(
        source,
        "OXMOAT_ATTR_MODE",
        oxmoat_common::setattr::ATTR_MODE
    );
    constant_assert!(source, "OXMOAT_ATTR_UID", oxmoat_common::setattr::ATTR_UID);
    constant_assert!(source, "OXMOAT_ATTR_GID", oxmoat_common::setattr::ATTR_GID);
    constant_assert!(
        source,
        "OXMOAT_ATTR_SIZE",
        oxmoat_common::setattr::ATTR_SIZE
    );
    constant_assert!(source, "OXMOAT_FMODE_WRITE", oxmoat_common::fmode::WRITE);
    constant_assert!(
        source,
        "OXMOAT_CONTAINER_RULE_ID_BASE",
        oxmoat_common::CONTAINER_RULE_ID_BASE
    );
    constant_assert!(
        source,
        "OXMOAT_SYSCALL_ACTION_IGNORE",
        oxmoat_common::syscall_action::IGNORE
    );
    constant_assert!(
        source,
        "OXMOAT_SYSCALL_ACTION_OBSERVE",
        oxmoat_common::syscall_action::OBSERVE
    );
    constant_assert!(
        source,
        "OXMOAT_SYSCALL_ACTION_ENFORCE",
        oxmoat_common::syscall_action::ENFORCE
    );
    constant_assert!(
        source,
        "OXMOAT_ARG_OP_EQUAL",
        oxmoat_common::arg_match_op::EQUAL as u32
    );
    constant_assert!(
        source,
        "OXMOAT_ARG_OP_NOT_EQUAL",
        oxmoat_common::arg_match_op::NOT_EQUAL as u32
    );
    constant_assert!(
        source,
        "OXMOAT_ARG_OP_MASK",
        oxmoat_common::arg_match_op::MASK as u32
    );
    constant_assert!(
        source,
        "OXMOAT_SCOPE_CONTAINERS",
        oxmoat_common::Scope::Containers as u8
    );
    constant_assert!(
        source,
        "OXMOAT_SCOPE_HOST",
        oxmoat_common::Scope::Host as u8
    );
    constant_assert!(source, "OXMOAT_EPERM", 1u32);
    constant_assert!(source, "OXMOAT_STAT_EVENTS", oxmoat_common::stats::EVENTS);
    constant_assert!(
        source,
        "OXMOAT_STAT_EVENTS_DROPPED",
        oxmoat_common::stats::EVENTS_DROPPED
    );
    constant_assert!(
        source,
        "OXMOAT_STAT_FILE_MATCH",
        oxmoat_common::stats::FILE_MATCH
    );
    constant_assert!(
        source,
        "OXMOAT_STAT_FILE_HOOK",
        oxmoat_common::stats::FILE_HOOK
    );
    constant_assert!(source, "OXMOAT_STAT_EXEC", oxmoat_common::stats::EXEC);
    constant_assert!(
        source,
        "OXMOAT_STAT_SYSCALL_RATE_LIMITED",
        oxmoat_common::stats::SYSCALL_RATE_LIMITED
    );
    constant_assert!(source, "OXMOAT_STAT_BLOCKED", oxmoat_common::stats::BLOCKED);
    constant_assert!(source, "OXMOAT_STAT_KILLED", oxmoat_common::stats::KILLED);
    constant_assert!(
        source,
        "OXMOAT_STAT_PATH_TRUNCATED",
        oxmoat_common::stats::PATH_TRUNCATED
    );

    writeln!(source, "int main(void) {{ return 0; }}").unwrap();
    std::fs::write(&source_path, source).expect("write generated ABI check");

    let compile = Command::new("cc")
        .arg("-std=c11")
        .arg("-fsyntax-only")
        .arg("-I")
        .arg(&dir)
        .arg(&source_path)
        .output()
        .expect("run the host C compiler");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        compile.status.success(),
        "C ABI header drifted from the Rust layout:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
}
