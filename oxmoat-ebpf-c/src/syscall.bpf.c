// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
//
// Real CO-RE syscall monitoring (DESIGN §5.2, §25.5).
//
// Both transports (raw_tp/sys_enter and the raw_syscalls/sys_enter
// tracepoint) read the task, its namespace and its compat marker with
// BPF_CORE_READ. There is no `KernelOffsets`/`TpOffsets` lookup on this path:
// x86 compat is `thread_info.status & TS_COMPAT`; aarch64 is
// `thread_info.flags & TIF_32BIT`.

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
#include "oxmoat_jail.h"

const char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define OXM_SOURCE_TRACEPOINT 4
#define OXM_SOURCE_RAW_TP 5
#define OXM_ACTION_KILLED 2

static __always_inline struct oxmoat_config *oxs_config(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&CONFIG, &key);
}

static __always_inline void oxs_bump(__u32 key)
{
	__u64 *value = bpf_map_lookup_elem(&STATS, &key);

	if (value)
		__sync_fetch_and_add(value, 1);
}

static __always_inline void oxs_bump_if(__u32 key, int cond)
{
	__u64 *value = bpf_map_lookup_elem(&STATS, &key);

	if (value && cond)
		__sync_fetch_and_add(value, 1);
}

static __always_inline int oxs_policy_enforces(__u64 bits)
{
	__u32 key = 0;
	__u64 *mask = bpf_map_lookup_elem(&POLICY_MASK, &key);

	if (!bits || !mask)
		return 0;
	return (bits & *mask) != 0;
}

static __always_inline int oxs_unpack(__u64 packed, __u32 *action, __u8 *scope, __u64 *bits)
{
	*action = (__u32)(packed & 0x3);
	*scope = (__u8)((packed >> 2) & 0x3);
	*bits = packed >> 4;
	return 1;
}

static __always_inline __u32 oxs_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

/* x86_64 `TS_COMPAT` / aarch64 `TIF_32BIT`, read with CO-RE.
 *
 * The marker field is optional: a kernel whose BTF lacks it must load this
 * program with detection disabled (DESIGN §23.2), never fail the load. The
 * `bpf_core_field_exists` check relocates to a constant, so the verifier's
 * dead-code elimination drops the guarded read on such a kernel (aya poisons
 * a relocation that cannot be resolved). */
static __always_inline int oxs_is_compat(const struct oxmoat_config *cfg,
					 const struct task_struct *task)
{
	__u32 value;

	if (!cfg->compat_flag)
		return 0;
#if defined(__TARGET_ARCH_x86)
	if (!bpf_core_field_exists(struct task_struct, thread_info.status))
		return 0;
	value = BPF_CORE_READ(task, thread_info.status);
#else
	if (!bpf_core_field_exists(struct task_struct, thread_info.flags))
		return 0;
	value = BPF_CORE_READ(task, thread_info.flags);
#endif
	return (value & cfg->compat_flag) != 0;
}

static __always_inline int oxs_task_mnt_ns(const struct task_struct *task, __u32 *out)
{
	struct nsproxy *nsproxy = BPF_CORE_READ(task, nsproxy);
	struct mnt_namespace *mnt_ns;

	if (!nsproxy)
		return 0;
	mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
	if (!mnt_ns)
		return 0;
	*out = BPF_CORE_READ(mnt_ns, ns.inum);
	return 1;
}

static __always_inline int oxs_task_pid_ns(const struct task_struct *task, __u32 *out)
{
	struct pid *pid = BPF_CORE_READ(task, thread_pid);
	struct upid *upid;
	struct pid_namespace *ns;
	__u32 level;

	if (!pid)
		return 0;
	level = BPF_CORE_READ(pid, level);
	if (level > 31)
		return 0;
	upid = &pid->numbers[level];
	ns = BPF_CORE_READ(upid, ns);
	if (!ns)
		return 0;
	*out = BPF_CORE_READ(ns, ns.inum);
	return 1;
}

static __always_inline int oxs_in_scope(const struct oxmoat_config *cfg,
					const struct task_struct *task)
{
	__u32 mnt_ns = 0;

	if (cfg->scope == 0) /* Scope::All */
		return 1;
	if (!oxs_task_mnt_ns(task, &mnt_ns))
		return 0;
	if (!cfg->host_mnt_ns)
		return 1;
	if (cfg->scope == OXMOAT_SCOPE_CONTAINERS)
		return mnt_ns != cfg->host_mnt_ns;
	return mnt_ns == cfg->host_mnt_ns;
}

static __always_inline int oxs_rule_scope(const struct oxmoat_config *cfg,
					  const struct task_struct *task, __u8 scope)
{
	__u32 mnt_ns = 0;

	if (scope == 0)
		return 1;
	if (!oxs_task_mnt_ns(task, &mnt_ns))
		return 0;
	if (!cfg->host_mnt_ns)
		return 0;
	if (scope == OXMOAT_SCOPE_CONTAINERS)
		return mnt_ns && mnt_ns != cfg->host_mnt_ns;
	return mnt_ns == cfg->host_mnt_ns;
}

static __always_inline int oxs_rails(const struct oxmoat_config *cfg,
				     const struct task_struct *task)
{
	__u32 tgid, flags;

	if (cfg->mode != OXMOAT_MODE_ENFORCE || cfg->break_glass)
		return 0;
	tgid = oxs_tgid();
	if (cfg->agent_tgid && cfg->agent_tgid == tgid)
		return 0;
	if (tgid == 1)
		return 0;
	flags = BPF_CORE_READ(task, flags);
	return (flags & OXMOAT_PF_KTHREAD) == 0;
}

static __always_inline int oxs_cgroup_allowed(const struct oxmoat_config *cfg)
{
	__u64 cgroup_id;
	__u8 *value;

	if (!cfg->cgroup_scope)
		return 1;
	cgroup_id = bpf_get_current_cgroup_id();
	value = bpf_map_lookup_elem(&CGROUP_SCOPE, &cgroup_id);
	return value && *value;
}

static __noinline int oxs_rate_allow(__u32 tgid)
{
	struct oxmoat_token_bucket *bucket;
	__u64 now = bpf_ktime_get_boot_ns();
	struct oxmoat_token_bucket fresh = {
		.tokens = OXMOAT_SYSCALL_RATE_BURST - 1,
		.last_ts_ns = now,
		.rate_per_sec = OXMOAT_SYSCALL_RATE_PER_SEC,
		.burst = OXMOAT_SYSCALL_RATE_BURST,
	};

	bucket = bpf_map_lookup_elem(&RATE, &tgid);
	if (!bucket) {
		bpf_map_update_elem(&RATE, &tgid, &fresh, BPF_ANY);
		return 1;
	}
	{
		__u64 elapsed = now - bucket->last_ts_ns;
		__u64 divisor = 1000000000ULL / (bucket->rate_per_sec ? bucket->rate_per_sec : 1);
		__u64 refill = divisor ? elapsed / divisor : 0;

		/* Advance the clock only by whole tokens: resetting it to `now`
		 * on every call would discard the fractional interval, and a
		 * task calling faster than one token per interval would never
		 * refill after its burst (a permanent, attacker-chosen blind
		 * spot instead of the documented rate). */
		if (refill) {
			bucket->tokens += refill;
			if (bucket->tokens >= bucket->burst) {
				bucket->tokens = bucket->burst;
				bucket->last_ts_ns = now;
			} else {
				bucket->last_ts_ns += refill * divisor;
			}
		}
		if (!bucket->tokens)
			return 0;
		bucket->tokens--;
		return 1;
	}
}

static __always_inline void oxs_fill_header(struct oxmoat_event_header *hdr, __u16 kind,
					    __u8 source, const struct oxmoat_config *cfg,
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
	hdr->mnt_ns = 0;
	oxs_task_mnt_ns(task, &hdr->mnt_ns);
	hdr->pid_ns = 0;
	oxs_task_pid_ns(task, &hdr->pid_ns);
	bpf_core_read_str(hdr->comm, OXMOAT_COMM_LEN, &task->comm);
}

/* Bounded user-string capture for the syscalls user space decodes. */
static __always_inline int oxs_string_plan(__u8 arch, __u32 nr, __u8 *index, __u8 *argno)
{
	index[0] = index[1] = index[2] = 0;
	argno[0] = argno[1] = argno[2] = 0;
	if (arch == 0) { /* x86_64 */
		switch (nr) {
		case 165: /* mount */
			argno[0] = 0; argno[1] = 1; argno[2] = 2; return 3;
		case 166: /* umount2 */
			argno[0] = 0; return 1;
		case 257: /* openat */
			argno[0] = 1; return 1;
		case 263: /* unlinkat */
			argno[0] = 1; return 1;
		case 316: /* renameat2 */
			argno[0] = 1; argno[1] = 3; return 2;
		case 82: /* rename */
			argno[0] = 0; argno[1] = 1; return 2;
		case 87: /* unlink */
			argno[0] = 0; return 1;
		case 59: /* execve */
			argno[0] = 0; return 1;
		default:
			return 0;
		}
	}
	switch (nr) { /* aarch64 */
	case 40: /* mount */
		argno[0] = 0; argno[1] = 1; argno[2] = 2; return 3;
	case 39: /* umount2 */
		argno[0] = 0; return 1;
	case 56: /* openat */
		argno[0] = 1; return 1;
	case 35: /* unlinkat */
		argno[0] = 1; return 1;
	case 276: /* renameat2 */
		argno[0] = 1; argno[1] = 3; return 2;
	case 221: /* execve */
		argno[0] = 0; return 1;
	default:
		return 0;
	}
}

static __always_inline void oxs_fill_strings(const struct oxmoat_config *cfg, __u32 nr,
					     const __u64 *args, struct oxmoat_syscall_event *event)
{
	__u8 index[3], argno[3];
	int count = oxs_string_plan(cfg->arch, nr, index, argno);

#pragma unroll
	for (int i = 0; i < 3; i++) {
		if (i < count)
			bpf_probe_read_user_str(event->strs[i], 128,
						(void *)(unsigned long)args[argno[i]]);
	}
}

static __always_inline int oxs_arg_allows(__u32 nr, const __u64 *args, int enforce)
{
	struct oxmoat_arg_match *match;
	__u32 key = nr;
	__u64 value;

	if (enforce)
		match = bpf_map_lookup_elem(&ENFORCE_ARG_MATCH, &key);
	else
		match = bpf_map_lookup_elem(&SYSCALL_ARG_MATCH, &key);
	if (!match || !match->enabled)
		return 1;
	if (match->index >= 6)
		return 0;
	value = args[match->index];
	if (match->op == OXMOAT_ARG_OP_EQUAL)
		return value == match->value;
	if (match->op == OXMOAT_ARG_OP_NOT_EQUAL)
		return value != match->value;
	if (match->op == OXMOAT_ARG_OP_MASK)
		return (value & match->value) != 0;
	return 1;
}

/* Enforcement verdict for a 32-bit syscall.
 *
 * This runs before — and independently of — the event rate limiter and the
 * ring buffer. A full bucket or a full ring must never turn a kill into a
 * silent allow (a process can drain its bucket with native syscalls and then
 * enter with `int 0x80`; DESIGN §23.2). */
static __noinline void oxs_compat_enforce(const struct oxmoat_config *cfg,
					  const struct task_struct *task,
					  int *killed, int *blocked)
{
	__u32 key = 0;
	__u64 *value = bpf_map_lookup_elem(&COMPAT_ENFORCE, &key);
	__u32 action = 0;
	__u8 scope = 0;
	__u64 bits = 0;

	*killed = 0;
	*blocked = 0;
	if (!value)
		return;
	oxs_unpack(*value, &action, &scope, &bits);
	if (action != OXMOAT_RULE_ACTION_BLOCK)
		return;
	if (!oxs_rails(cfg, task) || !oxs_rule_scope(cfg, task, scope) ||
	    !oxs_policy_enforces(bits))
		return;
	bpf_send_signal(9 /* SIGKILL */);
	oxs_bump(OXMOAT_STAT_KILLED);
	*killed = 1;
	*blocked = cfg->compat_enforce_path;
}

/* `verdict`: bit 0 = the task was killed, bit 1 = the current syscall is
 * denied by the compat LSM/fmod shell. Packed into one argument because a
 * BPF-to-BPF call takes at most five. */
#define OXS_VERDICT_KILLED 1
#define OXS_VERDICT_BLOCKED 2

static __noinline void oxs_emit_compat(__u32 nr, __u8 source,
				       const struct oxmoat_config *cfg,
				       const struct task_struct *task, int verdict)
{
	struct oxmoat_syscall_event *event;
	int killed = verdict & OXS_VERDICT_KILLED;
	int blocked = verdict & OXS_VERDICT_BLOCKED;

	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxs_bump(OXMOAT_STAT_EVENTS_DROPPED);
		return;
	}
	*event = (struct oxmoat_syscall_event){};
	oxs_fill_header(&event->hdr, OXMOAT_EVENT_KIND_COMPAT, source, cfg, task);
	if (killed || blocked)
		event->hdr.flags |= OXMOAT_HEADER_FLAG_ENFORCED_RULE;
	event->hdr.action = killed ? OXM_ACTION_KILLED :
			    (blocked ? OXMOAT_ACTION_BLOCKED : OXMOAT_ACTION_OBSERVED);
	event->nr = nr;
	oxs_bump_if(OXMOAT_STAT_BLOCKED, blocked && !killed);
	bpf_ringbuf_submit(event, 0);
	oxs_bump(OXMOAT_STAT_EVENTS);
}

/* Firecracker-jail syscalls (DESIGN §27.2 F2/F4/F5/F6/F8). The set is
 * intentionally explicit: a VMM issues thousands of normal syscalls, and the
 * agent must only see the anomalous ones from a jailed tgid. */
static __always_inline __u32 oxs_jail_syscall(__u8 arch, __u32 nr)
{
	if (arch == 0) { /* x86_64 */
		switch (nr) {
		case 56: case 57: case 58: case 435: /* clone/fork/vfork/clone3 */
			return OXMOAT_FIRECRACKER_FORK;
		case 308: case 272: case 165: case 166: case 155: case 161:
		case 428: case 429: case 430: case 431: case 432:
		case 433: case 442:
			return OXMOAT_FIRECRACKER_NAMESPACE;
		case 105: case 106: case 113: case 114: case 117: case 119:
		case 122: case 123: case 126:
			return OXMOAT_FIRECRACKER_CREDENTIAL;
		case 101: case 310: case 311: case 321: case 298: case 175:
		case 313: case 176: case 246: case 320: case 250: case 248:
		case 249: case 425: case 323:
			return OXMOAT_FIRECRACKER_DANGEROUS_SYSCALL;
		case 41: case 42: case 53: /* socket/connect/socketpair */
			return OXMOAT_FIRECRACKER_NETWORK;
		default:
			return 0;
		}
	}
	switch (nr) { /* aarch64 */
	case 220: case 435: /* clone/clone3 */
		return OXMOAT_FIRECRACKER_FORK;
	case 268: case 97: case 40: case 39: case 41: case 51:
	case 428: case 429: case 430: case 431: case 432:
	case 433: case 442:
		return OXMOAT_FIRECRACKER_NAMESPACE;
	case 146: case 144: case 145: case 143: case 147: case 149:
	case 151: case 152: case 91:
		return OXMOAT_FIRECRACKER_CREDENTIAL;
	case 117: case 270: case 271: case 280: case 241: case 105:
	case 273: case 106: case 104: case 294: case 219: case 217:
	case 218: case 425: case 282:
		return OXMOAT_FIRECRACKER_DANGEROUS_SYSCALL;
	case 198: case 203: case 199:
		return OXMOAT_FIRECRACKER_NETWORK;
	default:
		return 0;
	}
}

/* Classification only: no rate limiting, no event. */
#define OXS_CLASS_IGNORE 0u
#define OXS_CLASS_NATIVE 1u
#define OXS_CLASS_COMPAT 2u

static __noinline __u32 oxs_classify(__u32 nr, const struct oxmoat_config *cfg,
				     const struct task_struct *task, int *is_compat)
{
	__u32 level;
	__u32 tgid = oxs_tgid();

	*is_compat = 0;
	if (cfg->agent_tgid && cfg->agent_tgid == tgid)
		return OXS_CLASS_IGNORE;
	if (oxs_is_compat(cfg, task)) {
		*is_compat = 1;
		if (!oxs_in_scope(cfg, task) || !oxs_cgroup_allowed(cfg))
			return OXS_CLASS_IGNORE;
		return OXS_CLASS_COMPAT;
	}
	if (cfg->firecracker_enabled && oxj_jail_lookup(tgid, task)) {
		if (oxs_jail_syscall(cfg->arch, nr)) {
			oxs_bump(OXMOAT_STAT_FIRECRACKER_FORCED);
			goto jail_forced;
		}
	}
	{
		__u32 key = nr;
		__u8 *slot = bpf_map_lookup_elem(&SYSCALL_FILTER, &key);

		level = slot ? *slot : OXMOAT_SYSCALL_ACTION_IGNORE;
		if (level == OXMOAT_SYSCALL_ACTION_IGNORE) {
			/* An ENFORCE entry is authoritative even if the observe
			 * filter disagrees: a monitoring filter must never drop
			 * an enforcement verdict. */
			__u64 *rule = bpf_map_lookup_elem(&ENFORCE, &key);

			if (!rule || !*rule)
				return OXS_CLASS_IGNORE;
		}
	}
jail_forced:
	if (!oxs_in_scope(cfg, task) || !oxs_cgroup_allowed(cfg))
		return OXS_CLASS_IGNORE;
	return OXS_CLASS_NATIVE;
}

/* Rate-limit only the event record, per tgid. */
static __always_inline int oxs_rate_event(__u32 tgid)
{
	if (oxs_rate_allow(tgid))
		return 1;
	oxs_bump(OXMOAT_STAT_SYSCALL_RATE_LIMITED);
	return 0;
}

/* `(blocked, killed)` for a syscall rule, after rails and scope. */
static __always_inline int oxs_verdict(__u32 nr, const struct oxmoat_config *cfg,
				       const struct task_struct *task, int *blocked, int *killed)
{
	__u32 key = nr;
	__u64 *packed;
	__u32 action;
	__u8 scope;
	__u64 bits;

	*blocked = 0;
	*killed = 0;
	packed = bpf_map_lookup_elem(&ENFORCE, &key);
	if (!packed)
		return 0;
	oxs_unpack(*packed, &action, &scope, &bits);
	if (!oxs_rule_scope(cfg, task, scope) || !oxs_policy_enforces(bits) ||
	    !oxs_rails(cfg, task))
		return 0;
	if (action == OXMOAT_RULE_ACTION_KILL) {
		bpf_send_signal(9 /* SIGKILL */);
		oxs_bump(OXMOAT_STAT_KILLED);
		*blocked = 1;
		*killed = 1;
		return 1;
	}
	*blocked = action == OXMOAT_RULE_ACTION_BLOCK &&
		   cfg->syscall_enforce_method == OXMOAT_SYS_ENTER_ENFORCE_METHOD_LSM;
	return 1;
}

/* Does the kprobe override own this syscall (it emits its own blocked record)? */
static __always_inline int oxs_override_owns(__u32 nr, const __u64 *args,
					     const struct oxmoat_config *cfg,
					     const struct task_struct *task)
{
	__u32 key = nr;
	__u64 *packed;
	__u32 action;
	__u8 scope;
	__u64 bits;

	if (cfg->syscall_enforce_method != OXMOAT_SYS_ENTER_ENFORCE_METHOD_KPROBE)
		return 0;
	packed = bpf_map_lookup_elem(&ENFORCE, &key);
	if (!packed)
		return 0;
	oxs_unpack(*packed, &action, &scope, &bits);
	return action == OXMOAT_RULE_ACTION_BLOCK && oxs_rule_scope(cfg, task, scope) &&
	       oxs_policy_enforces(bits) && oxs_rails(cfg, task) &&
	       oxs_arg_allows(nr, args, 1);
}

static __always_inline void oxs_emit_syscall(__u32 nr, const __u64 *args, __u8 source,
					     const struct oxmoat_config *cfg,
					     const struct task_struct *task, int blocked,
					     int jail_killed)
{
	struct oxmoat_syscall_event *event;

	if (!oxs_arg_allows(nr, args, 0))
		return;
	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxs_bump(OXMOAT_STAT_EVENTS_DROPPED);
		return;
	}
	*event = (struct oxmoat_syscall_event){};
	oxs_fill_header(&event->hdr, OXMOAT_EVENT_KIND_SYSCALL, source, cfg, task);
	if (blocked || jail_killed)
		event->hdr.flags |= OXMOAT_HEADER_FLAG_ENFORCED_RULE;
	event->hdr.action = jail_killed ? OXM_ACTION_KILLED :
			    (blocked ? OXMOAT_ACTION_BLOCKED : OXMOAT_ACTION_OBSERVED);
	event->nr = nr;
#pragma unroll
	for (int i = 0; i < 6; i++)
		event->args[i] = args[i];
	oxs_fill_strings(cfg, nr, args, event);
	bpf_ringbuf_submit(event, 0);
	oxs_bump(OXMOAT_STAT_EVENTS);
}

static __always_inline void oxs_args_from_regs(const void *regs, __u8 arch, __u64 *args)
{
	const __u32 x86_offsets[6] = {112, 104, 96, 56, 72, 64};
	const __u32 arm_offsets[6] = {0, 8, 16, 24, 32, 40};

	if (!regs)
		return;
#pragma unroll
	for (int i = 0; i < 6; i++) {
		__u32 offset = arch == 0 ? x86_offsets[i] : arm_offsets[i];

		bpf_probe_read_kernel(&args[i], sizeof(args[i]),
				      (const char *)regs + offset);
	}
}

/* One decision body for every transport, entered only after `oxs_classify`
 * accepted the syscall. Classification comes first and the six arguments are
 * extracted only for an accepted native syscall: `sys_enter` fires for every
 * syscall on the host, and almost all of them are ignored, so the hot path
 * must not pay six probe reads for nothing (CLAUDE.md: return early on the
 * hot path). The extractor stays in each entry point so `sys_enter_raw` never
 * touches context slots the kernel does not pass: `bpf_raw_tracepoint_open`
 * rejects a program whose maximum context offset exceeds the tracepoint's
 * argument count. */
static __always_inline int oxs_enter_classified(__u32 class, __u32 nr, const __u64 *args,
						__u8 source, const struct oxmoat_config *cfg,
						const struct task_struct *task)
{
	int blocked = 0, killed = 0, jail_killed = 0;

	if (class == OXS_CLASS_COMPAT) {
		oxs_compat_enforce(cfg, task, &killed, &blocked);
		if (oxs_rate_event(oxs_tgid()))
			oxs_emit_compat(nr, source, cfg, task,
					(killed ? OXS_VERDICT_KILLED : 0) |
						(blocked ? OXS_VERDICT_BLOCKED : 0));
		return 0;
	}
	if (oxs_override_owns(nr, args, cfg, task))
		return 0;
	if (cfg->firecracker_enabled && oxj_jail_lookup(oxs_tgid(), task) &&
	    oxs_jail_syscall(cfg->arch, nr) == OXMOAT_FIRECRACKER_NAMESPACE &&
	    cfg->firecracker_kill_syscall &&
	    oxs_policy_enforces(cfg->firecracker_syscall_bits) && oxs_rails(cfg, task)) {
		bpf_send_signal(9 /* SIGKILL */);
		oxs_bump(OXMOAT_STAT_KILLED);
		killed = 1;
		jail_killed = 1;
	}
	oxs_verdict(nr, cfg, task, &blocked, &killed);
	oxs_bump_if(OXMOAT_STAT_BLOCKED, blocked);
	if (!oxs_rate_event(oxs_tgid()))
		return 0;
	oxs_emit_syscall(nr, args, source, cfg, task, blocked, jail_killed);
	return 0;
}

/* F7: a SIGSYS delivered to a jailed thread means its seccomp filter blocked a
 * syscall. A VMM never needs a syscall its own filter rejects, so this is the
 * strongest evidence of an escape attempt (DESIGN §27.2). */
SEC("raw_tp/signal_generate")
int firecracker_signal(struct bpf_raw_tracepoint_args *ctx)
{
	struct oxmoat_config *cfg = oxs_config();
	struct oxmoat_firecracker_event *event;
	struct task_struct *target;
	__s32 sig = (__s32)ctx->args[0];
	__u32 target_tgid;

	if (!cfg || !cfg->firecracker_enabled || sig != 31 /* SIGSYS */)
		return 0;
	target = (struct task_struct *)ctx->args[2];
	if (!target)
		return 0;
	target_tgid = BPF_CORE_READ(target, tgid);
	/* Verify the target's own start time: the sender is a different task. */
	if (!oxj_jail_lookup(target_tgid, target))
		return 0;
	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxs_bump(OXMOAT_STAT_EVENTS_DROPPED);
		return 0;
	}
	*event = (struct oxmoat_firecracker_event){};
	oxs_fill_header(&event->hdr, OXMOAT_EVENT_KIND_FIRECRACKER, OXM_SOURCE_RAW_TP, cfg,
			(struct task_struct *)bpf_get_current_task_btf());
	/* The finding belongs to the jailed target, not the signal sender. */
	event->hdr.pid = target_tgid;
	event->hdr.tid = target_tgid;
	event->signal = OXMOAT_FIRECRACKER_SECCOMP;
	event->detail1 = (__u64)(__s64)sig;
	bpf_ringbuf_submit(event, 0);
	oxs_bump(OXMOAT_STAT_EVENTS);
	return 0;
}

SEC("raw_tp/sys_enter")
int sys_enter_raw(struct bpf_raw_tracepoint_args *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct oxmoat_config *cfg;
	__u64 args[6] = {};
	__u32 nr = (__u32)ctx->args[1];
	__u32 class;
	int is_compat = 0;

	if (!task || !ctx->args[0])
		return 0;
	cfg = oxs_config();
	if (!cfg)
		return 0;
	class = oxs_classify(nr, cfg, task, &is_compat);
	if (class == OXS_CLASS_IGNORE)
		return 0;
	if (class == OXS_CLASS_NATIVE)
		oxs_args_from_regs((const void *)ctx->args[0], cfg->arch, args);
	return oxs_enter_classified(class, nr, args, OXM_SOURCE_RAW_TP, cfg, task);
}

/* BPF_PROG_TEST_RUN harness entry. A raw tracepoint's test-run context has no
 * `pt_regs`, so the six arguments arrive inline in slots 2..7. This program is
 * loaded by `oxmoat selftest bpf` and is never attached. */
SEC("raw_tp/sys_enter_selftest")
int sys_enter_selftest(struct bpf_raw_tracepoint_args *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct oxmoat_config *cfg = oxs_config();
	__u64 args[6] = {};
	__u32 nr = (__u32)ctx->args[1];
	__u32 class;
	int is_compat = 0;

	if (!task || !cfg)
		return 0;
	class = oxs_classify(nr, cfg, task, &is_compat);
	if (class == OXS_CLASS_IGNORE)
		return 0;
#pragma unroll
	for (int i = 0; i < 6; i++)
		args[i] = ctx->args[2 + i];
	return oxs_enter_classified(class, nr, args, OXM_SOURCE_RAW_TP, cfg, task);
}

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter_tp(struct trace_event_raw_sys_enter *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct oxmoat_config *cfg = oxs_config();
	__u64 args[6] = {};
	__u32 nr, class;
	int is_compat = 0;

	if (!task || !cfg)
		return 0;
	nr = (__u32)BPF_CORE_READ(ctx, id);
	class = oxs_classify(nr, cfg, task, &is_compat);
	if (class == OXS_CLASS_IGNORE)
		return 0;
	if (class == OXS_CLASS_NATIVE) {
#pragma unroll
		for (int i = 0; i < 6; i++)
			args[i] = BPF_CORE_READ(ctx, args[i]);
	}
	return oxs_enter_classified(class, nr, args, OXM_SOURCE_TRACEPOINT, cfg, task);
}
