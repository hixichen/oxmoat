// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
//
// Real CO-RE exec programs (DESIGN §25).
//
// These replace the Rust `bprm_check_*` and `sched_process_exec` programs.
// Every kernel field access below is a BTF relocation resolved by the loader
// against the running kernel; the object carries no hand-resolved offsets.
// Maps are shared with the Rust object by name (the loader pins them for the
// duration of the C object load and unpins immediately afterwards).

#if defined(__TARGET_ARCH_x86)
#include "vmlinux_x86_64.h"
#elif defined(__TARGET_ARCH_arm64)
#include "vmlinux_aarch64.h"
#else
#error "define __TARGET_ARCH_x86 or __TARGET_ARCH_arm64"
#endif
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "oxmoat_abi.h"
#include "aya_shared_maps.h"

/* Weak, shape-identical definitions: `bpftool gen object` merges them with
 * the Rust object's strong map definitions (see aya_shared_maps.h). The C
 * programs then reference the same kernel maps as the Rust programs without
 * pinning anything in bpffs. */
const char LICENSE[] SEC("license") = "Dual MIT/GPL";

static __always_inline struct oxmoat_config *get_config(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&CONFIG, &key);
}

static __always_inline void bump(__u32 key)
{
	__u64 *value = bpf_map_lookup_elem(&STATS, &key);

	if (value)
		__sync_fetch_and_add(value, 1);
}

static __always_inline int policy_enforces(__u64 bits)
{
	__u32 key = 0;
	__u64 *mask = bpf_map_lookup_elem(&POLICY_MASK, &key);

	if (!bits || !mask)
		return 0;
	return (bits & *mask) != 0;
}

/* task->thread_pid->numbers[level] is the task's pid in its active pid
 * namespace. `level` is runtime, but the array-element size is part of the
 * relocated access, so a layout change is still handled by CO-RE. */
static __always_inline struct upid *task_upid(const struct task_struct *task)
{
	struct pid *pid = BPF_CORE_READ(task, thread_pid);
	__u32 level;

	if (!pid)
		return 0;
	level = BPF_CORE_READ(pid, level);
	if (level > 31)
		return 0;
	return &pid->numbers[level];
}

static __always_inline __u32 task_vpid(const struct task_struct *task)
{
	struct upid *upid = task_upid(task);

	return upid ? BPF_CORE_READ(upid, nr) : 0;
}

static __always_inline __u32 task_pid_ns(const struct task_struct *task)
{
	struct upid *upid = task_upid(task);
	struct pid_namespace *ns;

	if (!upid)
		return 0;
	ns = BPF_CORE_READ(upid, ns);
	return ns ? BPF_CORE_READ(ns, ns.inum) : 0;
}

static __always_inline __u32 task_mnt_ns(const struct task_struct *task)
{
	return BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
}

static __always_inline int exec_from_outside(const struct oxmoat_config *cfg,
					     const struct task_struct *task)
{
	struct task_struct *parent;
	__u32 child, parent_ns;

	if (!cfg->host_pid_ns)
		return 0;
	child = task_pid_ns(task);
	parent = BPF_CORE_READ(task, real_parent);
	if (!child || !parent)
		return 0;
	parent_ns = task_pid_ns(parent);
	if (!parent_ns)
		return 0;
	return child != cfg->host_pid_ns && parent_ns != child;
}

/* DESIGN §5.3 safety rails: enforce only in enforce mode, without
 * break-glass, never for the agent, host pid 1 or a kernel thread. */
static __always_inline int enforcement_active(const struct oxmoat_config *cfg,
					      const struct task_struct *task,
					      __u32 tgid)
{
	__u32 flags;

	if (cfg->mode != OXMOAT_MODE_ENFORCE || cfg->break_glass)
		return 0;
	if (cfg->agent_tgid && cfg->agent_tgid == tgid)
		return 0;
	if (tgid == 1)
		return 0;
	flags = BPF_CORE_READ(task, flags);
	return (flags & OXMOAT_PF_KTHREAD) == 0;
}

static __always_inline void fill_header(struct oxmoat_event_header *hdr,
					__u16 kind, __u8 source,
					const struct oxmoat_config *cfg,
					const struct task_struct *task)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();

	hdr->kind = kind;
	hdr->action = OXMOAT_ACTION_OBSERVED;
	hdr->source = source;
	hdr->flags = cfg->break_glass ? OXMOAT_HEADER_FLAG_BREAK_GLASS : 0;
	hdr->ts_ns = bpf_ktime_get_boot_ns();
	hdr->pid = pid_tgid >> 32;
	hdr->tid = (__u32)pid_tgid;
	hdr->ppid = BPF_CORE_READ(task, real_parent, tgid);
	hdr->uid = (__u32)uid_gid;
	hdr->gid = uid_gid >> 32;
	hdr->_pad1 = 0;
	hdr->cgroup_id = bpf_get_current_cgroup_id();
	hdr->mnt_ns = task_mnt_ns(task);
	hdr->pid_ns = task_pid_ns(task);
	bpf_core_read_str(hdr->comm, OXMOAT_COMM_LEN, &task->comm);
}

static __always_inline void copy_parent_comm(__u8 *dst,
					     const struct task_struct *task)
{
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);

	if (parent)
		bpf_core_read_str(dst, OXMOAT_COMM_LEN, &parent->comm);
}

/* Shared body. `trace_ctx` is non-NULL only for the tracepoint variant, which
 * carries the filename from the tracepoint record instead of linux_binprm. */
static __always_inline int emit_exec(struct linux_binprm *bprm, __u8 source,
				     int can_block, void *trace_ctx)
{
	struct trace_event_raw_sched_process_exec *tp = trace_ctx;
	struct oxmoat_exec_event *event;
	struct oxmoat_config *cfg;
	struct task_struct *task;
	__u64 pid_tgid;
	__u32 tgid, loc, vpid;
	int from_outside, blocked = 0;

	task = bpf_get_current_task_btf();
	if (!task)
		return 0;
	pid_tgid = bpf_get_current_pid_tgid();
	tgid = pid_tgid >> 32;
	cfg = get_config();
	if (!cfg)
		return 0;
	if (cfg->agent_tgid && cfg->agent_tgid == tgid)
		return 0;

	vpid = task_vpid(task);
	from_outside = exec_from_outside(cfg, task);
	/* A container start (vpid == 1) is not an out-of-band exec (§5.7), and
	 * the verdict never depends on the ring buffer or event emission. */
	if (can_block && from_outside && vpid > 1 &&
	    cfg->container_exec_action != OXMOAT_RULE_ACTION_OBSERVE &&
	    policy_enforces(cfg->container_exec_policy_bits) &&
	    enforcement_active(cfg, task, tgid))
		blocked = 1;
	bump(OXMOAT_STAT_EXEC);
	if (blocked)
		bump(OXMOAT_STAT_BLOCKED);

	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		bump(OXMOAT_STAT_EVENTS_DROPPED);
		return blocked ? -OXMOAT_EPERM : 0;
	}
	__builtin_memset(event, 0, sizeof(*event));
	fill_header(&event->hdr, OXMOAT_EVENT_KIND_EXEC, source, cfg, task);
	event->vpid = vpid;
	copy_parent_comm(event->parent_comm, task);
	if (blocked) {
		event->hdr.action = OXMOAT_ACTION_BLOCKED;
		event->hdr.flags |= OXMOAT_HEADER_FLAG_ENFORCED_RULE;
	}

	if (tp) {
		loc = BPF_CORE_READ(tp, __data_loc_filename);
		if ((loc & 0xffff) && (loc >> 16) > 1)
			bpf_probe_read_kernel_str(event->filename,
						  sizeof(event->filename),
						  (char *)tp + (loc & 0xffff));
	} else if (bprm) {
		const char *filename = BPF_CORE_READ(bprm, filename);

		if (filename)
			bpf_probe_read_kernel_str(event->filename,
						  sizeof(event->filename),
						  filename);
		/* binfmt_misc/qemu-user: the interpreter is a separate field and
		 * is absent on some kernels, so guard it with a relocation. */
		if (bpf_core_field_exists(struct linux_binprm, interp)) {
			const char *interp = BPF_CORE_READ(bprm, interp);

			if (interp)
				bpf_probe_read_kernel_str(event->interp,
							  sizeof(event->interp),
							  interp);
		}
	}
	if (from_outside)
		event->flags |= OXMOAT_EXEC_FROM_OUTSIDE;

	bpf_ringbuf_submit(event, 0);
	bump(OXMOAT_STAT_EVENTS);
	return blocked ? -OXMOAT_EPERM : 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(oxmoat_exec_lsm, struct linux_binprm *bprm)
{
	(void)ctx;
	return emit_exec(bprm, OXMOAT_SOURCE_LSM, 1, 0);
}

SEC("fentry/security_bprm_check")
int BPF_PROG(oxmoat_exec_fentry, struct linux_binprm *bprm)
{
	(void)ctx;
	return emit_exec(bprm, OXMOAT_SOURCE_FENTRY, 0, 0);
}

SEC("kprobe/security_bprm_check")
int BPF_KPROBE(oxmoat_exec_kprobe, struct linux_binprm *bprm)
{
	(void)ctx;
	return emit_exec(bprm, OXMOAT_SOURCE_KPROBE, 0, 0);
}

SEC("tp/sched/sched_process_exec")
int oxmoat_exec_tp(void *ctx)
{
	emit_exec(0, OXMOAT_SOURCE_TRACEPOINT, 0, ctx);
	return 0;
}
