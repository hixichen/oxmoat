/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
 *
 * Jail membership lookup shared by the exec, file and syscall hooks
 * (DESIGN §27.1). Included after vmlinux/BTF helpers and oxmoat_abi.h.
 *
 * A `JAILED` entry is only valid for the process incarnation that created it.
 * Removal relies on `sched_process_exit`; if that hook is not attached (agent
 * WARN, enforcement disabled) or its event was lost, pid reuse would let an
 * unrelated process inherit the entry — a false F1/F3 and, in enforce mode, a
 * block or kill of an innocent task. Every lookup therefore compares the
 * stored group-leader start time and deletes a mismatched entry.
 *
 * The stored value is the group leader's `task_struct.start_boottime` in
 * nanoseconds. The kernel registers the exact value on the firecracker exec;
 * user space (startup registration of pre-existing VMMs) can only read
 * `/proc/<pid>/stat` field 22, which is `nsec_to_clock_t(start_boottime)` —
 * an exact floor division by `NSEC_PER_SEC / USER_HZ` (100 on every supported
 * architecture). Both sides therefore compare floor-divided values, which is
 * exact for kernel-registered entries and loses at most 10 ms for user ones.
 */

#ifndef __OXMOAT_JAIL_H
#define __OXMOAT_JAIL_H

/* USER_HZ is the fixed Linux user-space clock tick (include/asm-generic/param.h). */
#define OXJ_USER_HZ 100ULL
#define OXJ_START_TICKS_NS (1000000000ULL / OXJ_USER_HZ)

/* The devices the pinned jailer and the VMM legitimately need across the jail
 * root (DESIGN §27.2 F3). They are allowed by `rdev`, not by "any character
 * device": the jailer mknods them inside the jail, and a bind-mounted host
 * node must keep working. Anything else (a host tty, /dev/mem, /dev/null) is
 * outside the jail and is reported.
 *
 * MKDEV(major, minor) = (major << 20) | minor for the supported devices.
 */
#define OXJ_RDEV_KVM ((10ULL << 20) | 232)
#define OXJ_RDEV_TUN ((10ULL << 20) | 200)
#define OXJ_RDEV_NITRO_ENCLAVES ((10ULL << 20) | 122)
#define OXJ_RDEV_USERFAULTFD ((10ULL << 20) | 126)

static __always_inline __u64 oxj_group_start(const struct task_struct *task)
{
	struct task_struct *leader;

	if (!task)
		return 0;
	if (!bpf_core_field_exists(struct task_struct, group_leader) ||
	    !bpf_core_field_exists(struct task_struct, start_boottime))
		return 0;
	leader = BPF_CORE_READ(task, group_leader);
	if (!leader)
		return 0;
	return BPF_CORE_READ(leader, start_boottime);
}

/* Unknown on either side fails open: a missing start time never un-jails a
 * task, it only skips the pid-reuse check (which the exit hook still covers). */
static __always_inline int oxj_start_matches(__u64 stored, __u64 current)
{
	if (!stored || !current)
		return 1;
	return (stored / OXJ_START_TICKS_NS) == (current / OXJ_START_TICKS_NS);
}

static __always_inline struct oxmoat_jailed_task *
oxj_jail_lookup(__u32 tgid, const struct task_struct *task)
{
	struct oxmoat_jailed_task *jail = bpf_map_lookup_elem(&JAILED, &tgid);

	if (!jail)
		return 0;
	if (!oxj_start_matches(jail->start_boottime, oxj_group_start(task))) {
		/* Pid reuse: the entry belongs to a dead process. */
		bpf_map_delete_elem(&JAILED, &tgid);
		return 0;
	}
	return jail;
}

static __always_inline int oxj_is_char_device(const struct inode *inode, __u64 *rdev)
{
	__u32 mode, dev;

	if (!inode)
		return 0;
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & OXMOAT_S_IFMT) != OXMOAT_S_IFCHR)
		return 0;
	dev = BPF_CORE_READ(inode, i_rdev);
	*rdev = dev;
	return 1;
}

/* A legitimate cross-root device open (DESIGN §27.2 F3). */
static __always_inline int oxj_allowed_rdev(const struct inode *inode)
{
	__u64 rdev = 0;

	if (!oxj_is_char_device(inode, &rdev))
		return 0;
	return rdev == OXJ_RDEV_KVM || rdev == OXJ_RDEV_TUN ||
	       rdev == OXJ_RDEV_NITRO_ENCLAVES || rdev == OXJ_RDEV_USERFAULTFD;
}

#endif /* __OXMOAT_JAIL_H */
