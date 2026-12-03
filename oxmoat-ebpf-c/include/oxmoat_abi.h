/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/*
 * Kernel/user ABI shared with the Rust crates.
 *
 * Every definition here mirrors `oxmoat-common/src/lib.rs` byte for byte.
 * `oxmoat/tests/abi.rs` compiles a generated C file against this header with
 * `offsetof`/`sizeof` assertions derived from the Rust structs, so a layout
 * change on either side fails the build instead of corrupting ring records.
 *
 * Keep this header free of kernel types: it is included by the BPF programs
 * after `vmlinux.h`, and by the host ABI test with a plain C compiler.
 */
#ifndef __OXMOAT_ABI_H
#define __OXMOAT_ABI_H

#ifndef __VMLINUX_H__
#include <stdint.h>
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t __s32;
typedef int64_t __s64;
#endif

#define OXMOAT_COMM_LEN 16
#define OXMOAT_FILENAME_BYTES 256
#define OXMOAT_PATH_BYTES 256
#define OXMOAT_SCRATCH_PATH_BYTES 512
#define OXMOAT_PREFIX_BYTES 128
#define OXMOAT_HASH_SLOTS (OXMOAT_PREFIX_BYTES + 1)
#define OXMOAT_CONTAINER_PATH_RULES_MAX 12
#define OXMOAT_MAX_PATH_COMPONENTS 8
#define OXMOAT_MAX_COMPONENT_BYTES 64
#define OXMOAT_FILE_RULE_BITS 32

#define OXMOAT_STATS_LEN 16
#define OXMOAT_RINGBUF_BYTES (2 * 1024 * 1024)
#define OXMOAT_EVENT_KIND_EXEC 3
#define OXMOAT_EVENT_KIND_FORK 8
#define OXMOAT_EVENT_KIND_EXIT 9
#define OXMOAT_ACTION_OBSERVED 0
#define OXMOAT_ACTION_BLOCKED 1
#define OXMOAT_MODE_AUDIT 0
#define OXMOAT_MODE_ENFORCE 1
#define OXMOAT_SOURCE_LSM 1
#define OXMOAT_SOURCE_FENTRY 2
#define OXMOAT_SOURCE_KPROBE 3
#define OXMOAT_SOURCE_TRACEPOINT 4
#define OXMOAT_EXEC_FROM_OUTSIDE 1
#define OXMOAT_HEADER_FLAG_BREAK_GLASS 1
#define OXMOAT_HEADER_FLAG_ENFORCED_RULE 2
#define OXMOAT_RULE_ACTION_OBSERVE 0
#define OXMOAT_RULE_ACTION_BLOCK 1
#define OXMOAT_RULE_ACTION_KILL 2
#define OXMOAT_PF_KTHREAD 0x00200000
#define OXMOAT_EPERM 1
#define OXMOAT_JAIL_REGISTERED (1u << 0)
#define OXMOAT_JAIL_UID_DROPPED (1u << 1)
#define OXMOAT_FIRECRACKER_EXEC 1
#define OXMOAT_FIRECRACKER_FORK 2
#define OXMOAT_FIRECRACKER_FILE_ESCAPE 3
#define OXMOAT_FIRECRACKER_CREDENTIAL 4
#define OXMOAT_FIRECRACKER_NAMESPACE 5
#define OXMOAT_FIRECRACKER_DANGEROUS_SYSCALL 6
#define OXMOAT_FIRECRACKER_SECCOMP 7
#define OXMOAT_FIRECRACKER_NETWORK 8
#define OXMOAT_FIRECRACKER_DRIFT 9
#define OXMOAT_FIRECRACKER_HOST_TAMPER 10
#define OXMOAT_S_IFMT 0170000
#define OXMOAT_S_IFCHR 0020000

#define OXMOAT_STAT_EVENTS 0
#define OXMOAT_STAT_EVENTS_DROPPED 1
#define OXMOAT_STAT_FILE_MATCH 2
#define OXMOAT_STAT_FILE_HOOK 3
#define OXMOAT_STAT_EXEC 4
#define OXMOAT_STAT_BLOCKED 6
#define OXMOAT_STAT_KILLED 7
#define OXMOAT_STAT_PATH_TRUNCATED 11
#define OXMOAT_STAT_FIRECRACKER_FORCED 12
#define OXMOAT_STAT_FIRECRACKER_WALK_UNKNOWN 13

/* `WatchRule.flags` bits and file operations (DESIGN §5.4). */
#define OXMOAT_WATCH_REQUIRE_EXE (1u << 31)
#define OXMOAT_FILE_OP_READ (1u << 0)
#define OXMOAT_FILE_OP_WRITE (1u << 1)
#define OXMOAT_FILE_OP_RENAME (1u << 2)
#define OXMOAT_FILE_OP_UNLINK (1u << 3)
#define OXMOAT_FILE_OP_CHMOD (1u << 4)
#define OXMOAT_FILE_OP_CHOWN (1u << 5)
#define OXMOAT_FILE_OP_CREATE (1u << 6)
#define OXMOAT_FILE_OP_TRUNCATE (1u << 7)

/* `FileEvent.op` values. */
#define OXMOAT_FILE_READ 1
#define OXMOAT_FILE_WRITE 2
#define OXMOAT_FILE_UNLINK 3
#define OXMOAT_FILE_RENAME 4
#define OXMOAT_FILE_CHMOD 5
#define OXMOAT_FILE_CHOWN 6
#define OXMOAT_FILE_CREATE 7
#define OXMOAT_FILE_TRUNCATE 8
/* Diagnostic: the dentry walk could not complete (deep or long path), so an
 * in-container prefix rule could not be evaluated (DESIGN §5.4). */
#define OXMOAT_FILE_PATH_TRUNCATED 9

/* `inode_setattr` classification (include/linux/fs.h). */
#define OXMOAT_ATTR_MODE (1u << 0)
#define OXMOAT_ATTR_UID (1u << 1)
#define OXMOAT_ATTR_GID (1u << 2)
#define OXMOAT_ATTR_SIZE (1u << 3)

#define OXMOAT_FMODE_WRITE 0x2

#define OXMOAT_CONTAINER_RULE_ID_BASE 0x80000000u

#define OXMOAT_EVENT_KIND_SYSCALL 1
#define OXMOAT_EVENT_KIND_FILE 2
#define OXMOAT_EVENT_KIND_COMPAT 12
#define OXMOAT_EVENT_KIND_FIRECRACKER 13
#define OXMOAT_SYSCALL_ACTION_IGNORE 0
#define OXMOAT_SYSCALL_ACTION_OBSERVE 1
#define OXMOAT_SYSCALL_ACTION_ENFORCE 2
#define OXMOAT_ARG_OP_EQUAL 1
#define OXMOAT_ARG_OP_NOT_EQUAL 2
#define OXMOAT_ARG_OP_MASK 3
#define OXMOAT_SYSCALL_RATE_PER_SEC 100ULL
#define OXMOAT_SYSCALL_RATE_BURST 100ULL
#define OXMOAT_SYS_ENTER_ENFORCE_METHOD_LSM 1
#define OXMOAT_SYS_ENTER_ENFORCE_METHOD_KPROBE 2
#define OXMOAT_STAT_SYSCALL_RATE_LIMITED 5
#define OXMOAT_SCOPE_CONTAINERS 1
#define OXMOAT_SCOPE_HOST 2

struct oxmoat_event_header {
	__u16 kind;
	__u8 action;
	__u8 source;
	__u32 flags;
	__u64 ts_ns;
	__u32 pid;
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 _pad1;
	__u64 cgroup_id;
	__u32 mnt_ns;
	__u32 pid_ns;
	__u8 comm[OXMOAT_COMM_LEN];
};

struct oxmoat_syscall_event {
	struct oxmoat_event_header hdr;
	__u32 nr;
	__u32 _pad;
	__u64 args[6];
	__u8 strs[3][128];
};

struct oxmoat_arg_match {
	__u8 enabled;
	__u8 op;
	__u8 index;
	__u8 _pad[5];
	__u64 value;
};

struct oxmoat_token_bucket {
	__u64 tokens;
	__u64 last_ts_ns;
	__u64 rate_per_sec;
	__u64 burst;
};

struct oxmoat_file_event {
	struct oxmoat_event_header hdr;
	__u32 op;
	__u32 rule_id;
	__u64 dev;
	__u64 ino;
	__u8 path[OXMOAT_PATH_BYTES];
};

struct oxmoat_inode_key {
	__u64 dev;
	__u64 ino;
};

struct oxmoat_watch_rule {
	__u32 rule_id;
	__u32 flags;
	__u32 action;
	__u32 _pad;
	__u64 policy_bits;
};

struct oxmoat_path_rule {
	__u8 prefix[OXMOAT_PREFIX_BYTES];
	__u32 ops_mask;
	__u16 len;
	__u8 action;
	__u8 _pad;
	__u64 hash1;
	__u64 hash2;
	__u64 policy_bits;
};

struct oxmoat_path_scratch {
	__u8 bytes[OXMOAT_SCRATCH_PATH_BYTES];
	__u64 hash1[OXMOAT_HASH_SLOTS];
	__u64 hash2[OXMOAT_HASH_SLOTS];
	__u8 _pad[16];
	struct oxmoat_inode_key key;
	struct oxmoat_inode_key event;
	__u8 zero[OXMOAT_SCRATCH_PATH_BYTES];
};

struct oxmoat_exec_event {
	struct oxmoat_event_header hdr;
	__u32 flags;
	__u32 vpid;
	__u8 parent_comm[OXMOAT_COMM_LEN];
	__u8 filename[OXMOAT_FILENAME_BYTES];
	__u8 interp[OXMOAT_FILENAME_BYTES];
};

/* `KernelOffsets` is solver-owned and opaque to the C programs: real CO-RE
 * relocations replace every field access, so it is carried only to keep the
 * map value size equal to the Rust `Config`. */
struct oxmoat_kernel_offsets {
	__u8 opaque[140];
};

struct oxmoat_jailed_task {
	__u64 root_dev;
	__u64 root_ino;
	/* Group leader `start_boottime` in ns; verified on every lookup. */
	__u64 start_boottime;
	__u32 flags;
	__u32 uid;
	__u32 gid;
	__u32 _pad;
};

struct oxmoat_firecracker_event {
	struct oxmoat_event_header hdr;
	__u32 signal;
	__u32 _pad;
	__u64 detail1;
	__u64 detail2;
	__u8 path[OXMOAT_PATH_BYTES];
};

struct oxmoat_config {
	__u32 host_mnt_ns;
	__u32 host_pid_ns;
	__u32 agent_tgid;
	__u8 mode;
	__u8 scope;
	__u8 break_glass;
	__u8 capture_exit;
	__u8 debug;
	__u8 transport;
	__u8 dedupe_chmod;
	__u8 cgroup_scope;
	__u8 arch;
	__u8 setattr_lsm_base;
	__u8 setattr_probe_base;
	__u8 container_exec_action;
	__u8 syscall_enforce_method;
	__u8 compat_enforce_path;
	__u8 has_container_rules;
	__u8 _pad;
	__u32 compat_flag;
	__u32 syscall_nr_offset;
	struct oxmoat_kernel_offsets offsets;
	__u64 container_exec_policy_bits;
	__u8 firecracker_enabled;
	__u8 firecracker_block_exec;
	__u8 firecracker_block_file;
	__u8 firecracker_kill_syscall;
	__u8 _pad_fc[4];
	__u64 firecracker_exec_bits;
	__u64 firecracker_file_bits;
	__u64 firecracker_syscall_bits;
	__u64 host_root_dev;
	__u64 host_root_ino;
};

/* Layout asserts for the C side alone. The cross-language asserts are in
 * oxmoat/tests/abi.rs; these catch accidental edits before that test runs. */
#define OXMOAT_ASSERT_SIZE(type, size) \
	_Static_assert(sizeof(type) == (size), "size of " #type)
#define OXMOAT_ASSERT_OFFSET(type, field, offset) \
	_Static_assert(__builtin_offsetof(type, field) == (offset), \
		       "offset of " #type "." #field)

OXMOAT_ASSERT_SIZE(struct oxmoat_event_header, 72);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, flags, 4);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, ts_ns, 8);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, pid, 16);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, tid, 20);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, ppid, 24);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, uid, 28);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, gid, 32);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, cgroup_id, 40);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, mnt_ns, 48);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, pid_ns, 52);
OXMOAT_ASSERT_OFFSET(struct oxmoat_event_header, comm, 56);

OXMOAT_ASSERT_SIZE(struct oxmoat_exec_event, 608);
OXMOAT_ASSERT_OFFSET(struct oxmoat_exec_event, flags, 72);
OXMOAT_ASSERT_OFFSET(struct oxmoat_exec_event, vpid, 76);
OXMOAT_ASSERT_OFFSET(struct oxmoat_exec_event, parent_comm, 80);
OXMOAT_ASSERT_OFFSET(struct oxmoat_exec_event, filename, 96);
OXMOAT_ASSERT_OFFSET(struct oxmoat_exec_event, interp, 352);

OXMOAT_ASSERT_SIZE(struct oxmoat_syscall_event, 512);
OXMOAT_ASSERT_OFFSET(struct oxmoat_syscall_event, nr, 72);
OXMOAT_ASSERT_OFFSET(struct oxmoat_syscall_event, args, 80);
OXMOAT_ASSERT_OFFSET(struct oxmoat_syscall_event, strs, 128);
OXMOAT_ASSERT_SIZE(struct oxmoat_arg_match, 16);
OXMOAT_ASSERT_SIZE(struct oxmoat_token_bucket, 32);
OXMOAT_ASSERT_SIZE(struct oxmoat_file_event, 352);
OXMOAT_ASSERT_OFFSET(struct oxmoat_file_event, op, 72);
OXMOAT_ASSERT_OFFSET(struct oxmoat_file_event, rule_id, 76);
OXMOAT_ASSERT_OFFSET(struct oxmoat_file_event, dev, 80);
OXMOAT_ASSERT_OFFSET(struct oxmoat_file_event, ino, 88);
OXMOAT_ASSERT_OFFSET(struct oxmoat_file_event, path, 96);
OXMOAT_ASSERT_SIZE(struct oxmoat_inode_key, 16);
OXMOAT_ASSERT_SIZE(struct oxmoat_watch_rule, 24);
OXMOAT_ASSERT_OFFSET(struct oxmoat_watch_rule, policy_bits, 16);
OXMOAT_ASSERT_SIZE(struct oxmoat_path_rule, 160);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_rule, ops_mask, 128);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_rule, hash1, 136);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_rule, policy_bits, 152);
OXMOAT_ASSERT_SIZE(struct oxmoat_path_scratch, 3136);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_scratch, hash1, 512);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_scratch, key, 2592);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_scratch, event, 2608);
OXMOAT_ASSERT_OFFSET(struct oxmoat_path_scratch, zero, 2624);

OXMOAT_ASSERT_SIZE(struct oxmoat_config, 232);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, host_mnt_ns, 0);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, host_pid_ns, 4);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, agent_tgid, 8);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, mode, 12);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, break_glass, 14);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, transport, 17);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, container_exec_action, 23);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, compat_flag, 28);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, syscall_nr_offset, 32);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, offsets, 36);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, container_exec_policy_bits, 176);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, firecracker_enabled, 184);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, firecracker_exec_bits, 192);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, host_root_dev, 216);
OXMOAT_ASSERT_OFFSET(struct oxmoat_config, host_root_ino, 224);
OXMOAT_ASSERT_SIZE(struct oxmoat_jailed_task, 40);
OXMOAT_ASSERT_OFFSET(struct oxmoat_jailed_task, start_boottime, 16);
OXMOAT_ASSERT_OFFSET(struct oxmoat_jailed_task, flags, 24);
OXMOAT_ASSERT_SIZE(struct oxmoat_firecracker_event, 352);

#endif /* __OXMOAT_ABI_H */
