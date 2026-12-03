// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
//
// Real CO-RE file hooks (DESIGN §25.5).
//
// The file ladder (LSM, fentry, kprobe) reads every kernel field with
// BPF_CORE_READ, so there are no hand-resolved offsets in the main object.
// Paths are matched as (dev, ino) in WATCH_INODES, with the parent directory
// as the fallback for a file created/replaced after the last inode rescan.
// The shared maps are declared weak and merged with the Rust definitions by
// the static linker (aya_shared_maps.h).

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

/* Present in newer reference BTF; declared here so the 5.11 x86 header still
 * compiles the idmap variant that older kernels never attach. */
struct mnt_idmap;

#define OXM_FNV_PRIME 1099511628211ULL
#define OXM_FNV_OFFSET1 0xcbf29ce484222325ULL
#define OXM_FNV_OFFSET2 0x9e3779b97f4a7c15ULL

static __always_inline struct oxmoat_config *oxf_config(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&CONFIG, &key);
}

static __always_inline void oxf_bump(__u32 key)
{
	__u64 *value = bpf_map_lookup_elem(&STATS, &key);

	if (value)
		__sync_fetch_and_add(value, 1);
}

static __always_inline void oxf_bump_if(__u32 key, int cond)
{
	__u64 *value = bpf_map_lookup_elem(&STATS, &key);

	if (value && cond)
		__sync_fetch_and_add(value, 1);
}

static __always_inline int oxf_verdict(int blocked)
{
	if (blocked)
		return -OXMOAT_EPERM;
	barrier();
	return 0;
}

static __always_inline int oxf_policy_enforces(__u64 bits)
{
	__u32 key = 0;
	__u64 *mask = bpf_map_lookup_elem(&POLICY_MASK, &key);

	if (!bits || !mask)
		return 0;
	return (bits & *mask) != 0;
}

static __always_inline __u32 oxf_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline int oxf_is_agent(const struct oxmoat_config *cfg)
{
	__u32 tgid = oxf_tgid();

	return cfg->agent_tgid && cfg->agent_tgid == tgid;
}

/* Token bucket for diagnostic events only (identical to the syscall bucket).
 * Key 0x80000000|tgid keeps `path_truncated` from consuming the syscall
 * event budget of the same task. Returns 1 when this event may be emitted. */
static __noinline int oxf_rate_event(__u32 key)
{
	struct oxmoat_token_bucket *bucket;
	__u64 now = bpf_ktime_get_boot_ns();
	struct oxmoat_token_bucket fresh = {
		.tokens = OXMOAT_SYSCALL_RATE_BURST - 1,
		.last_ts_ns = now,
		.rate_per_sec = OXMOAT_SYSCALL_RATE_PER_SEC,
		.burst = OXMOAT_SYSCALL_RATE_BURST,
	};

	bucket = bpf_map_lookup_elem(&RATE, &key);
	if (!bucket) {
		bpf_map_update_elem(&RATE, &key, &fresh, BPF_ANY);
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

/* DESIGN §5.3 rails + global mode. `false` in audit mode. */
static __always_inline int oxf_enforcement_possible(const struct oxmoat_config *cfg,
						    const struct task_struct *task)
{
	__u32 flags, tgid;

	if (cfg->mode != OXMOAT_MODE_ENFORCE || cfg->break_glass)
		return 0;
	tgid = oxf_tgid();
	if (cfg->agent_tgid && cfg->agent_tgid == tgid)
		return 0;
	if (tgid == 1)
		return 0;
	flags = BPF_CORE_READ(task, flags);
	return (flags & OXMOAT_PF_KTHREAD) == 0;
}

/* `task_active_pid_ns(task)->ns.inum`. */
static __always_inline int oxf_task_pid_ns(const struct task_struct *task, __u32 *out)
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

static __always_inline int oxf_task_mnt_ns(const struct task_struct *task, __u32 *out)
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

static __always_inline void oxf_fill_header(struct oxmoat_event_header *hdr, __u16 kind,
					    __u8 source, const struct oxmoat_config *cfg,
					    const struct task_struct *task)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();
	__u32 value = 0;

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
	hdr->mnt_ns = oxf_task_mnt_ns(task, &value) ? value : 0;
	value = 0;
	hdr->pid_ns = oxf_task_pid_ns(task, &value) ? value : 0;
	bpf_core_read_str(hdr->comm, OXMOAT_COMM_LEN, &task->comm);
}

static __always_inline int oxf_in_container(const struct oxmoat_config *cfg,
					    const struct task_struct *task)
{
	__u32 mnt_ns = 0;

	if (!cfg->host_mnt_ns)
		return 0;
	if (!oxf_task_mnt_ns(task, &mnt_ns))
		return 0;
	return mnt_ns && mnt_ns != cfg->host_mnt_ns;
}

/* ------------------------------------------------------------------------- */
/* Path walk (DESIGN §5.4).
 *
 * Bounded to 8 components of at most 64 bytes. The walk follows `d_parent`
 * up to the root of the *filesystem*, not the mount: a file under a bind
 * mount reports its fs-relative path (e.g. `/file`, not `/mnt/file`), so an
 * in-container prefix rule does not match across a bind mount.
 *
 * A path that exceeds either bound is NOT silently dropped: `*truncated` is
 * set, the caller emits a rate-limited `path_truncated` observed event and
 * counts it in STATS. Prefix matching keeps its documented semantics — an
 * incomplete path matches no rule and therefore blocks nothing. */

static __noinline int oxf_dentry_path(const struct dentry *dentry, __u8 *out,
				      const __u8 *zero_src, int *truncated)
{
	const char *names[OXMOAT_MAX_PATH_COMPONENTS] = {};
	__u32 lens[OXMOAT_MAX_PATH_COMPONENTS] = {};
	const struct dentry *current = dentry;
	int depth = 0, root_reached = 0, pos = 1;

	*truncated = 0;
#pragma unroll
	for (int i = 0; i < OXMOAT_MAX_PATH_COMPONENTS; i++) {
		const struct dentry *parent;

		parent = BPF_CORE_READ(current, d_parent);
		if (!parent)
			return 0;
		if (parent == current) {
			root_reached = 1;
			break;
		}
		{
			__u32 len = BPF_CORE_READ(current, d_name.len);
			const char *name = (const char *)BPF_CORE_READ(current, d_name.name);

			if (!name || len == 0 || len >= OXMOAT_MAX_COMPONENT_BYTES) {
				*truncated = 1;
				return 0;
			}
			names[depth] = name;
			lens[depth] = len;
			depth++;
		}
		current = parent;
	}
	if (!root_reached) {
		/* Still descending after OXMOAT_MAX_PATH_COMPONENTS dentries. */
		*truncated = 1;
		return 0;
	}
	if (depth <= 0)
		return 0;
	if (bpf_probe_read_kernel(out, OXMOAT_PATH_BYTES, zero_src) < 0)
		return 0;
	out[0] = '/';

#pragma unroll
	for (int i = 0; i < OXMOAT_MAX_PATH_COMPONENTS; i++) {
		int index;
		__u32 len;

		if (i >= depth)
			break;
		index = depth - 1 - i;
		if (index < 0 || index >= OXMOAT_MAX_PATH_COMPONENTS)
			return 0;
		len = lens[index] & (OXMOAT_MAX_COMPONENT_BYTES - 1);
		if (pos > OXMOAT_PATH_BYTES - OXMOAT_MAX_COMPONENT_BYTES - 1) {
			*truncated = 1;
			return 0;
		}
		if (i != 0)
			out[pos++] = '/';
		if (bpf_probe_read_kernel(out + pos, len, names[index]) < 0) {
			*truncated = 1;
			return 0;
		}
		pos += len;
	}
	return pos;
}

/* ------------------------------------------------------------------------- */
/* In-container prefix rules. Two FNV streams are compared per rule so the
 * verifier sees no nested byte loop. */

static __always_inline __u32 oxf_op_mask(__u32 op)
{
	switch (op) {
	case OXMOAT_FILE_READ:
		return OXMOAT_FILE_OP_READ;
	case OXMOAT_FILE_WRITE:
		return OXMOAT_FILE_OP_WRITE;
	case OXMOAT_FILE_UNLINK:
		return OXMOAT_FILE_OP_UNLINK;
	case OXMOAT_FILE_RENAME:
		return OXMOAT_FILE_OP_RENAME;
	case OXMOAT_FILE_CHMOD:
		return OXMOAT_FILE_OP_CHMOD;
	case OXMOAT_FILE_CHOWN:
		return OXMOAT_FILE_OP_CHOWN;
	case OXMOAT_FILE_CREATE:
		return OXMOAT_FILE_OP_CREATE;
	case OXMOAT_FILE_TRUNCATE:
		return OXMOAT_FILE_OP_TRUNCATE;
	default:
		return 0;
	}
}

static __noinline void oxf_fill_hashes(struct oxmoat_path_scratch *scratch)
{
	__u64 first = OXM_FNV_OFFSET1;
	__u64 second = OXM_FNV_OFFSET2;

	scratch->hash1[0] = first;
	scratch->hash2[0] = second;
#pragma unroll
	for (int i = 0; i < OXMOAT_PREFIX_BYTES; i++) {
		__u64 byte = scratch->bytes[i];

		first = (first ^ byte) * OXM_FNV_PRIME;
		second = (second ^ ((byte << 1) | (byte >> 63))) * OXM_FNV_PRIME;
		scratch->hash1[i + 1] = first;
		scratch->hash2[i + 1] = second;
	}
}

static __noinline int oxf_container_rule(struct oxmoat_path_scratch *scratch, __u32 op,
					 __u32 path_len, __u32 *out_index, __u8 *out_action)
{
	__u32 mask = oxf_op_mask(op);

	if (!mask || path_len == 0)
		return 0;
#define OXM_MATCH_RULE(i)                                                    \
	do {                                                                  \
		__u32 key = (i);                                               \
		struct oxmoat_path_rule *rule =                                \
			bpf_map_lookup_elem(&CONTAINER_PATH_RULES, &key);      \
		if (rule) {                                                    \
			__u32 stored = rule->len;                              \
			__u32 len = stored & 0xff;                             \
			__u32 slot = len > OXMOAT_PREFIX_BYTES ?               \
					   OXMOAT_PREFIX_BYTES : len;      \
			if (stored > 0 && stored == len && len > 0 &&           \
			    len <= OXMOAT_PREFIX_BYTES && len <= path_len &&    \
			    (rule->ops_mask & mask) != 0 &&                    \
			    (path_len == len || scratch->bytes[len] == '/') && \
			    scratch->hash1[slot] == rule->hash1 &&             \
			    scratch->hash2[slot] == rule->hash2) {             \
				*out_index = (i);                              \
				*out_action = rule->action;                    \
				return 1;                                      \
			}                                                      \
		}                                                              \
	} while (0)

	OXM_MATCH_RULE(0);
	OXM_MATCH_RULE(1);
	OXM_MATCH_RULE(2);
	OXM_MATCH_RULE(3);
	OXM_MATCH_RULE(4);
	OXM_MATCH_RULE(5);
	OXM_MATCH_RULE(6);
	OXM_MATCH_RULE(7);
	OXM_MATCH_RULE(8);
	OXM_MATCH_RULE(9);
	OXM_MATCH_RULE(10);
	OXM_MATCH_RULE(11);
	return 0;
}

static __always_inline int oxf_emit_container(__u32 op, __u32 index, __u8 action,
					      __u64 policy_bits, __u8 source, void *ctx,
					      int deny)
{
	struct oxmoat_path_scratch *scratch;
	struct oxmoat_file_event *event;
	struct oxmoat_config *cfg = oxf_config();
	int blocked = deny && action != OXMOAT_RULE_ACTION_OBSERVE && oxf_policy_enforces(policy_bits);

	(void)ctx;
	if (!cfg)
		return 0;
	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxf_bump(OXMOAT_STAT_EVENTS_DROPPED);
		/* The block verdict never depends on event emission. */
		if (blocked)
			oxf_bump(OXMOAT_STAT_BLOCKED);
		return blocked;
	}
	*event = (struct oxmoat_file_event){};
	oxf_fill_header(&event->hdr, OXMOAT_EVENT_KIND_FILE, source, cfg,
			(struct task_struct *)bpf_get_current_task_btf());
	event->hdr.action = blocked ? OXMOAT_ACTION_BLOCKED : OXMOAT_ACTION_OBSERVED;
	if (blocked)
		event->hdr.flags |= OXMOAT_HEADER_FLAG_ENFORCED_RULE;
	event->op = op;
	event->rule_id = OXMOAT_CONTAINER_RULE_ID_BASE | index;
	event->dev = 0;
	event->ino = 0;
	{
		__u32 key = 0;

		scratch = bpf_map_lookup_elem(&PATH_SCRATCH, &key);
	}
	if (!scratch || bpf_probe_read_kernel(event->path, OXMOAT_PATH_BYTES, scratch->bytes) < 0)
		__builtin_memset(event->path, 0, OXMOAT_PATH_BYTES);
	oxf_bump(OXMOAT_STAT_FILE_MATCH);
	oxf_bump_if(OXMOAT_STAT_BLOCKED, blocked);
	bpf_ringbuf_submit(event, 0);
	oxf_bump(OXMOAT_STAT_EVENTS);
	return blocked;
}

/* Diagnostic record for a path the walk could not complete (DESIGN §5.4):
 * in-container prefix rules cannot evaluate it, which used to be a silent
 * miss. The event is rate-limited per tgid; STATS counts every occurrence. */
static __noinline void oxf_emit_path_truncated(__u8 source)
{
	struct oxmoat_file_event *event;
	struct oxmoat_config *cfg = oxf_config();

	if (!cfg)
		return;
	oxf_bump(OXMOAT_STAT_PATH_TRUNCATED);
	if (!oxf_rate_event(0x80000000u | oxf_tgid()))
		return;
	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxf_bump(OXMOAT_STAT_EVENTS_DROPPED);
		return;
	}
	*event = (struct oxmoat_file_event){};
	oxf_fill_header(&event->hdr, OXMOAT_EVENT_KIND_FILE, source, cfg,
			(struct task_struct *)bpf_get_current_task_btf());
	event->op = OXMOAT_FILE_PATH_TRUNCATED;
	bpf_ringbuf_submit(event, 0);
	oxf_bump(OXMOAT_STAT_EVENTS);
}

static __noinline int oxf_check_container(const struct dentry *dentry, __u32 op, __u8 source,
					  void *ctx, int deny)
{
	struct oxmoat_path_scratch *scratch;
	struct oxmoat_config *cfg = oxf_config();
	__u32 index = 0;
	__u8 action = 0;
	int len, truncated = 0;

	if (!cfg || !cfg->has_container_rules || !dentry ||
	    !oxf_in_container(cfg, (struct task_struct *)bpf_get_current_task_btf()))
		return 0;
	{
		__u32 key = 0;

		scratch = bpf_map_lookup_elem(&PATH_SCRATCH, &key);
	}
	if (!scratch)
		return 0;
	len = oxf_dentry_path(dentry, scratch->bytes, scratch->zero, &truncated);
	if (len <= 0) {
		if (truncated)
			oxf_emit_path_truncated(source);
		return 0;
	}
	oxf_fill_hashes(scratch);
	if (!oxf_container_rule(scratch, op, len, &index, &action))
		return 0;
	{
		__u32 key = index;
		struct oxmoat_path_rule *rule = bpf_map_lookup_elem(&CONTAINER_PATH_RULES, &key);

		return oxf_emit_container(op, index, action, rule ? rule->policy_bits : 0,
					  source, ctx, deny);
	}
}

/* ------------------------------------------------------------------------- */
/* Watch rules. The per-CPU scratch holds the key and the event key, exactly
 * as the Rust implementation did. */

static __always_inline int oxf_inode_key(const struct inode *inode, struct oxmoat_inode_key *key)
{
	struct super_block *sb;
	__u32 dev;

	if (!inode)
		return 0;
	sb = BPF_CORE_READ(inode, i_sb);
	if (!sb)
		return 0;
	dev = BPF_CORE_READ(sb, s_dev);
	key->ino = BPF_CORE_READ(inode, i_ino);
	key->dev = dev;
	return 1;
}

static __always_inline struct oxmoat_watch_rule *oxf_watch_lookup(struct oxmoat_inode_key *key)
{
	return bpf_map_lookup_elem(&WATCH_INODES, key);
}

/* Rule for the dentry's inode, then for its parent directory (negative
 * dentries on create do not have an inode yet). */
static __noinline int oxf_watch_dentry(const struct dentry *dentry, struct oxmoat_watch_rule *out,
				       struct oxmoat_inode_key *event_key)
{
	struct oxmoat_path_scratch *scratch;
	struct inode *inode;
	struct dentry *parent;
	int have_event = 0;

	if (!dentry)
		return 0;
	{
		__u32 key = 0;

		scratch = bpf_map_lookup_elem(&PATH_SCRATCH, &key);
	}
	if (!scratch)
		return 0;
	inode = BPF_CORE_READ(dentry, d_inode);
	if (inode && oxf_inode_key(inode, &scratch->key)) {
		struct oxmoat_watch_rule *rule;

		scratch->event = scratch->key;
		have_event = 1;
		rule = oxf_watch_lookup(&scratch->key);
		if (rule) {
			*out = *rule;
			*event_key = scratch->event;
			return 1;
		}
	}
	parent = BPF_CORE_READ(dentry, d_parent);
	if (!parent)
		return 0;
	inode = BPF_CORE_READ(parent, d_inode);
	if (!inode || !oxf_inode_key(inode, &scratch->key))
		return 0;
	if (!have_event)
		scratch->event = scratch->key;
	{
		struct oxmoat_watch_rule *rule = oxf_watch_lookup(&scratch->key);

		if (!rule)
			return 0;
		*out = *rule;
		*event_key = scratch->event;
		return 1;
	}
}

/* `file->f_path.dentry`'s inode, then parent. */
static __noinline int oxf_watch_file(const struct file *file, struct oxmoat_watch_rule *out,
				     struct oxmoat_inode_key *event_key)
{
	struct oxmoat_path_scratch *scratch;
	struct inode *inode;

	if (!file)
		return 0;
	{
		__u32 key = 0;

		scratch = bpf_map_lookup_elem(&PATH_SCRATCH, &key);
	}
	if (!scratch)
		return 0;
	inode = BPF_CORE_READ(file, f_inode);
	if (inode && oxf_inode_key(inode, &scratch->key)) {
		struct oxmoat_watch_rule *rule;

		scratch->event = scratch->key;
		rule = oxf_watch_lookup(&scratch->key);
		if (rule) {
			*out = *rule;
			*event_key = scratch->event;
			return 1;
		}
	}
	{
		struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);

		if (!dentry)
			return 0;
		return oxf_watch_dentry(dentry, out, event_key);
	}
}

static __always_inline __u32 oxf_rule_bit(__u32 rule_id)
{
	if (rule_id == 0 || rule_id > OXMOAT_FILE_RULE_BITS)
		return 0;
	return 1u << (rule_id - 1);
}

static __always_inline int oxf_exe_allowed(__u32 rule_id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm;
	struct file *file;
	struct oxmoat_inode_key key;
	__u32 bit = oxf_rule_bit(rule_id);
	__u32 *mask;

	if (!bit || !task)
		return 0;
	mm = BPF_CORE_READ(task, mm);
	if (!mm)
		return 0;
	file = BPF_CORE_READ(mm, exe_file);
	if (!file)
		return 0;
	if (!oxf_inode_key(BPF_CORE_READ(file, f_inode), &key))
		return 0;
	mask = bpf_map_lookup_elem(&EXE_ALLOW, &key);
	return mask && (*mask & bit) != 0;
}

static __always_inline int oxf_emit_matched(__u32 op, const struct oxmoat_inode_key *event_key,
				       const struct oxmoat_watch_rule *rule,
				       const struct dentry *name_dentry, __u8 source, void *ctx,
				       int deny)
{
	struct oxmoat_file_event *event;
	struct oxmoat_config *cfg = oxf_config();
	int blocked, exe_match;

	(void)ctx;
	if (!cfg || (rule->flags & oxf_op_mask(op)) == 0)
		return 0;
	exe_match = oxf_exe_allowed(rule->rule_id);
	if ((rule->flags & OXMOAT_WATCH_REQUIRE_EXE) && !exe_match)
		return 0;
	if (!(rule->flags & OXMOAT_WATCH_REQUIRE_EXE) && exe_match)
		return 0;
	blocked = deny && rule->action != OXMOAT_RULE_ACTION_OBSERVE &&
		  oxf_policy_enforces(rule->policy_bits);
	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxf_bump(OXMOAT_STAT_EVENTS_DROPPED);
		/* The block verdict never depends on event emission. */
		oxf_bump_if(OXMOAT_STAT_BLOCKED, blocked);
		return blocked;
	}
	*event = (struct oxmoat_file_event){};
	oxf_fill_header(&event->hdr, OXMOAT_EVENT_KIND_FILE, source, cfg,
			(struct task_struct *)bpf_get_current_task_btf());
	event->hdr.action = blocked ? OXMOAT_ACTION_BLOCKED : OXMOAT_ACTION_OBSERVED;
	if (blocked)
		event->hdr.flags |= OXMOAT_HEADER_FLAG_ENFORCED_RULE;
	event->op = op;
	event->rule_id = rule->rule_id;
	event->dev = event_key->dev;
	event->ino = event_key->ino;
	__builtin_memset(event->path, 0, OXMOAT_PATH_BYTES);
	if (name_dentry) {
		__u32 len = BPF_CORE_READ(name_dentry, d_name.len);
		const char *name = (const char *)BPF_CORE_READ(name_dentry, d_name.name);

		if (len && len < OXMOAT_PATH_BYTES && name)
			bpf_probe_read_kernel_str(event->path, OXMOAT_PATH_BYTES, name);
	}
	oxf_bump(OXMOAT_STAT_FILE_MATCH);
	oxf_bump_if(OXMOAT_STAT_BLOCKED, blocked);
	bpf_ringbuf_submit(event, 0);
	oxf_bump(OXMOAT_STAT_EVENTS);
	return blocked;
}

/* Common dentry body. `dir` is the first argument of unlink/create LSM hooks,
 * used when the object itself has no rule yet. */
static __noinline int oxf_handle_dentry(const struct dentry *dentry, const struct inode *dir,
					__u32 op, __u32 flags, void *ctx)
{
	struct oxmoat_config *cfg = oxf_config();
	struct oxmoat_watch_rule rule;
	struct oxmoat_inode_key event_key = {};
	__u8 source = flags & 0xff;
	int can_block = flags >> 8;
	int deny, blocked = 0, named;

	if (!cfg || oxf_is_agent(cfg))
		return 0;
	deny = can_block && oxf_enforcement_possible(cfg,
						     (struct task_struct *)bpf_get_current_task_btf());
	if (dentry)
		blocked = oxf_check_container(dentry, op, source, ctx, deny);
	if (dentry && oxf_watch_dentry(dentry, &rule, &event_key)) {
		/* matched on the object itself */
	} else if (dir) {
		struct oxmoat_path_scratch *scratch;
		struct oxmoat_watch_rule *found;
		__u32 key = 0;

		scratch = bpf_map_lookup_elem(&PATH_SCRATCH, &key);
		if (!scratch || !oxf_inode_key(dir, &scratch->key))
			return blocked;
		scratch->event = scratch->key;
		found = oxf_watch_lookup(&scratch->key);
		if (!found)
			return blocked;
		rule = *found;
		event_key = scratch->event;
	} else {
		return blocked;
	}
	named = op == OXMOAT_FILE_CREATE || op == OXMOAT_FILE_UNLINK || op == OXMOAT_FILE_RENAME;
	if (named && dentry) {
		struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
		struct inode *inode = parent ? BPF_CORE_READ(parent, d_inode) : 0;

		if (inode) {
			struct oxmoat_inode_key key;

			if (oxf_inode_key(inode, &key)) {
				event_key = key;
			}
		}
	}
	blocked |= oxf_emit_matched(op, &event_key, &rule, named ? dentry : 0, source, ctx,
				    deny);
	return blocked;
}

static __always_inline void oxf_emit_firecracker(__u32 signal, __u64 detail1, __u64 detail2,
						 __u8 source,
						 const struct oxmoat_config *cfg,
						 struct task_struct *task, int blocked)
{
	struct oxmoat_firecracker_event *event;

	event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	if (!event) {
		oxf_bump(OXMOAT_STAT_EVENTS_DROPPED);
		return;
	}
	*event = (struct oxmoat_firecracker_event){};
	oxf_fill_header(&event->hdr, OXMOAT_EVENT_KIND_FIRECRACKER, source, cfg, task);
	if (blocked) {
		event->hdr.action = OXMOAT_ACTION_BLOCKED;
		event->hdr.flags |= OXMOAT_HEADER_FLAG_ENFORCED_RULE;
	}
	event->signal = signal;
	event->detail1 = detail1;
	event->detail2 = detail2;
	bpf_ringbuf_submit(event, 0);
	oxf_bump(OXMOAT_STAT_EVENTS);
}

/* F3 walk result. Only OUTSIDE is a finding: UNKNOWN (a failed read, an
 * unsupported layout, or the step bound) must fail open, or a deep path or a
 * transient read error would block a legitimate VMM. */
#define OXF_JAIL_INSIDE 0
#define OXF_JAIL_OUTSIDE 1
#define OXF_JAIL_UNKNOWN 2

/* Enough for a path far deeper than any real jail tree, and for a few mount
 * hops. Exhaustion is reported as UNKNOWN, never as an escape. */
#define OXF_JAIL_WALK_STEPS 64

static __always_inline struct mount *oxf_mount_of(struct vfsmount *vfs)
{
	/* container_of(vfs, struct mount, mnt), CO-RE relocated per kernel. */
	return (struct mount *)((char *)vfs - bpf_core_field_offset(struct mount, mnt));
}

/* Follow the (mount, dentry) pair upwards exactly like d_path: walk d_parent
 * inside one mount, then jump to the parent mount at mnt_mountpoint. The task's
 * own fs root is the jail root (the jailer pivot_root'ed there), so a file is
 * inside the jail iff the walk meets that (mnt, dentry) pair. A file bind-
 * mounted into the jail from elsewhere therefore resolves through the mount
 * point to the jail root instead of escaping to the host root. */
static __noinline int oxf_jail_walk(const struct file *file,
				    const struct task_struct *task,
				    __u64 *dev, __u64 *ino)
{
	struct vfsmount *mnt, *root_mnt;
	struct dentry *dentry, *root_dentry, *mnt_root;
	struct fs_struct *fs;

	*dev = 0;
	*ino = 0;
	{
		struct inode *inode = BPF_CORE_READ(file, f_path.dentry, d_inode);
		struct oxmoat_inode_key key;

		if (inode && oxf_inode_key(inode, &key)) {
			*dev = key.dev;
			*ino = key.ino;
			/* A bind-mounted KVM/tun node is a legitimate jail
			 * dependency, not an escape (DESIGN §27.2 F3). */
			if (oxj_allowed_rdev(inode))
				return OXF_JAIL_INSIDE;
		}
	}
	fs = BPF_CORE_READ(task, fs);
	if (!fs)
		return OXF_JAIL_UNKNOWN;
	if (bpf_core_read(&root_mnt, sizeof(root_mnt), &fs->root.mnt) < 0 ||
	    bpf_core_read(&root_dentry, sizeof(root_dentry), &fs->root.dentry) < 0)
		return OXF_JAIL_UNKNOWN;
	if (!root_mnt || !root_dentry)
		return OXF_JAIL_UNKNOWN;
	if (bpf_core_read(&mnt, sizeof(mnt), &file->f_path.mnt) < 0 ||
	    bpf_core_read(&dentry, sizeof(dentry), &file->f_path.dentry) < 0)
		return OXF_JAIL_UNKNOWN;
	if (!mnt || !dentry)
		return OXF_JAIL_UNKNOWN;
	for (int step = 0; step < OXF_JAIL_WALK_STEPS; step++) {
		if (mnt == root_mnt && dentry == root_dentry)
			return OXF_JAIL_INSIDE;
		if (bpf_core_read(&mnt_root, sizeof(mnt_root), &mnt->mnt_root) < 0 ||
		    !mnt_root)
			return OXF_JAIL_UNKNOWN;
		if (dentry == mnt_root) {
			struct mount *mount = oxf_mount_of(mnt);
			struct mount *parent;
			struct dentry *mountpoint;

			if (bpf_core_read(&parent, sizeof(parent), &mount->mnt_parent) < 0 ||
			    !parent)
				return OXF_JAIL_UNKNOWN;
			if (parent == mount) {
				/* Root of the mount namespace and the jail root
				 * was not on the way: the file is outside. */
				return OXF_JAIL_OUTSIDE;
			}
			if (bpf_core_read(&mountpoint, sizeof(mountpoint),
					  &mount->mnt_mountpoint) < 0 ||
			    !mountpoint)
				return OXF_JAIL_UNKNOWN;
			dentry = mountpoint;
			mnt = &parent->mnt;
		} else {
			struct dentry *parent;

			if (bpf_core_read(&parent, sizeof(parent), &dentry->d_parent) < 0 ||
			    !parent)
				return OXF_JAIL_UNKNOWN;
			if (parent == dentry)
				/* Filesystem root that is not the mount root:
				 * a layout this walk does not understand. */
				return OXF_JAIL_UNKNOWN;
			dentry = parent;
		}
	}
	return OXF_JAIL_UNKNOWN;
}

/* F3 (DESIGN §27.2): a jailed VMM opened a file whose mount/dentry walk never
 * reaches the task's jail root. Only a completed walk to the top of the mount
 * namespace may report (and block); an unknown walk is counted and allowed. */
static __noinline int oxf_jail_file(const struct file *file, __u8 source, void *ctx,
				    int can_block)
{
	struct oxmoat_config *cfg = oxf_config();
	struct oxmoat_jailed_task *jail;
	struct task_struct *task;
	__u64 dev = 0, ino = 0;
	int rc, blocked = 0;

	(void)ctx;
	if (!cfg || !cfg->firecracker_enabled || !file)
		return 0;
	task = (struct task_struct *)bpf_get_current_task_btf();
	jail = oxj_jail_lookup(oxf_tgid(), task);
	if (!jail || !jail->root_dev || !jail->root_ino)
		return 0;
	rc = oxf_jail_walk(file, task, &dev, &ino);
	if (rc == OXF_JAIL_UNKNOWN) {
		/* Fail open, but leave a counter so a systematically
		 * unresolvable jail is visible through /metrics and /readyz. */
		oxf_bump(OXMOAT_STAT_FIRECRACKER_WALK_UNKNOWN);
		return 0;
	}
	if (rc == OXF_JAIL_INSIDE)
		return 0;
	/* The verdict never depends on ring-buffer space: decide first, then
	 * record it (the event carries the same decision for user space). */
	if (can_block && cfg->firecracker_block_file &&
	    oxf_policy_enforces(cfg->firecracker_file_bits) &&
	    oxf_enforcement_possible(cfg, task))
		blocked = 1;
	oxf_emit_firecracker(OXMOAT_FIRECRACKER_FILE_ESCAPE, dev, ino, source, cfg, task,
			     blocked);
	oxf_bump_if(OXMOAT_STAT_BLOCKED, blocked);
	return blocked;
}

static __noinline int oxf_file_open(const struct file *file, __u8 source, void *ctx,
				    int can_block)
{
	struct oxmoat_config *cfg = oxf_config();
	struct oxmoat_watch_rule rule;
	struct oxmoat_inode_key event_key = {};
	__u32 mode, op;
	int deny, blocked = 0;

	if (!cfg || !file || oxf_is_agent(cfg))
		return 0;
	mode = BPF_CORE_READ(file, f_mode);
	op = (mode & OXMOAT_FMODE_WRITE) ? OXMOAT_FILE_WRITE : OXMOAT_FILE_READ;
	deny = can_block && oxf_enforcement_possible(cfg,
						     (struct task_struct *)bpf_get_current_task_btf());
	if (oxf_watch_file(file, &rule, &event_key))
		blocked = oxf_emit_matched(op, &event_key, &rule, 0, source, ctx, deny);
	if (cfg->has_container_rules) {
		struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);

		if (dentry)
			blocked |= oxf_check_container(dentry, op, source, ctx, deny);
	}
	blocked |= oxf_jail_file(file, source, ctx, can_block);
	return blocked;
}

static __noinline int oxf_inode_rename(const struct dentry *old_dentry,
				       const struct dentry *new_dentry, __u8 source,
				       void *ctx, int can_block)
{
	struct oxmoat_config *cfg = oxf_config();
	int blocked;

	if (!cfg || oxf_is_agent(cfg))
		return 0;
	blocked = oxf_handle_dentry(old_dentry, 0, OXMOAT_FILE_RENAME, (can_block ? 0x100u : 0) | source, ctx);
	if (new_dentry)
		blocked |= oxf_handle_dentry(new_dentry, 0, OXMOAT_FILE_RENAME, (can_block ? 0x100u : 0) | source, ctx);
	return blocked;
}

static __noinline int oxf_path_chmod(const struct path *path, __u8 source, void *ctx,
				     int can_block)
{
	struct oxmoat_config *cfg = oxf_config();
	struct oxmoat_watch_rule rule;
	struct oxmoat_inode_key event_key = {};
	struct dentry *dentry;
	int deny, blocked = 0;

	if (!cfg || !path || oxf_is_agent(cfg))
		return 0;
	dentry = BPF_CORE_READ(path, dentry);
	if (!dentry)
		return 0;
	deny = can_block && oxf_enforcement_possible(cfg,
						     (struct task_struct *)bpf_get_current_task_btf());
	blocked = oxf_check_container(dentry, OXMOAT_FILE_CHMOD, source, ctx, deny);
	if (oxf_watch_dentry(dentry, &rule, &event_key))
		blocked |= oxf_emit_matched(OXMOAT_FILE_CHMOD, &event_key, &rule, 0, source, ctx,
					    deny);
	return blocked;
}

static __noinline int oxf_inode_setattr(const struct dentry *dentry, const struct iattr *attr,
					__u8 source, void *ctx, int can_block)
{
	struct oxmoat_config *cfg = oxf_config();
	__u32 ia_valid, changed, op;

	if (!cfg || !dentry || !attr || oxf_is_agent(cfg))
		return 0;
	ia_valid = BPF_CORE_READ(attr, ia_valid);
	changed = ia_valid & (OXMOAT_ATTR_UID | OXMOAT_ATTR_GID | OXMOAT_ATTR_SIZE |
			      OXMOAT_ATTR_MODE);
	if (changed & (OXMOAT_ATTR_UID | OXMOAT_ATTR_GID))
		op = OXMOAT_FILE_CHOWN;
	else if (changed & OXMOAT_ATTR_SIZE)
		op = OXMOAT_FILE_TRUNCATE;
	else if (changed & OXMOAT_ATTR_MODE) {
		/* `path_chmod` already reports this mode change. Returning here
		 * keeps op 0 out of the dentry handler entirely. */
		if (cfg->dedupe_chmod)
			return 0;
		op = OXMOAT_FILE_CHMOD;
	} else {
		return 0;
	}
	return oxf_handle_dentry(dentry, 0, op, (can_block ? 0x100u : 0) | source, ctx);
}

/* ------------------------------------------------------------------------- */
/* Entry points. */

/* LSM file_open. */
SEC("lsm/file_open")
int BPF_PROG(file_open_lsm, struct file *file)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_file_open(file, OXMOAT_SOURCE_LSM, ctx, 1));
}

SEC("fentry/security_file_open")
int BPF_PROG(file_open_fentry, struct file *file)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_file_open(file, OXMOAT_SOURCE_FENTRY, ctx, 0);
	return 0;
}

SEC("kprobe/security_file_open")
int BPF_KPROBE(file_open_kprobe, struct file *file)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_file_open(file, OXMOAT_SOURCE_KPROBE, ctx, 0);
	return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(inode_unlink_lsm, struct inode *dir, struct dentry *dentry)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_handle_dentry(dentry, dir, OXMOAT_FILE_UNLINK,
					    0x100u | OXMOAT_SOURCE_LSM, ctx));
}

SEC("fentry/security_inode_unlink")
int BPF_PROG(inode_unlink_fentry, struct inode *dir, struct dentry *dentry)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_handle_dentry(dentry, dir, OXMOAT_FILE_UNLINK, OXMOAT_SOURCE_FENTRY, ctx);
	return 0;
}

SEC("kprobe/security_inode_unlink")
int BPF_KPROBE(inode_unlink_kprobe, struct inode *dir, struct dentry *dentry)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_handle_dentry(dentry, dir, OXMOAT_FILE_UNLINK, OXMOAT_SOURCE_KPROBE, ctx);
	return 0;
}

SEC("lsm/inode_create")
int BPF_PROG(inode_create_lsm, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	(void)mode;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_handle_dentry(dentry, dir, OXMOAT_FILE_CREATE,
					    0x100u | OXMOAT_SOURCE_LSM, ctx));
}

SEC("fentry/security_inode_create")
int BPF_PROG(inode_create_fentry, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	(void)mode;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_handle_dentry(dentry, dir, OXMOAT_FILE_CREATE, OXMOAT_SOURCE_FENTRY, ctx);
	return 0;
}

SEC("kprobe/security_inode_create")
int BPF_KPROBE(inode_create_kprobe, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	(void)mode;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_handle_dentry(dentry, dir, OXMOAT_FILE_CREATE, OXMOAT_SOURCE_KPROBE, ctx);
	return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(inode_rename_lsm, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	(void)old_dir;
	(void)new_dir;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_inode_rename(old_dentry, new_dentry, OXMOAT_SOURCE_LSM, ctx, 1));
}

SEC("fentry/security_inode_rename")
int BPF_PROG(inode_rename_fentry, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	(void)old_dir;
	(void)new_dir;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_inode_rename(old_dentry, new_dentry, OXMOAT_SOURCE_FENTRY, ctx, 0);
	return 0;
}

SEC("kprobe/security_inode_rename")
int BPF_KPROBE(inode_rename_kprobe, struct inode *old_dir, struct dentry *old_dentry,
	       struct inode *new_dir, struct dentry *new_dentry)
{
	(void)old_dir;
	(void)new_dir;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_inode_rename(old_dentry, new_dentry, OXMOAT_SOURCE_KPROBE, ctx, 0);
	return 0;
}

SEC("lsm/path_chmod")
int BPF_PROG(path_chmod_lsm, const struct path *path)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_path_chmod(path, OXMOAT_SOURCE_LSM, ctx, 1));
}

SEC("fentry/security_path_chmod")
int BPF_PROG(path_chmod_fentry, const struct path *path)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_path_chmod(path, OXMOAT_SOURCE_FENTRY, ctx, 0);
	return 0;
}

SEC("kprobe/security_path_chmod")
int BPF_KPROBE(path_chmod_kprobe, const struct path *path)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_path_chmod(path, OXMOAT_SOURCE_KPROBE, ctx, 0);
	return 0;
}

SEC("lsm/inode_setattr")
int BPF_PROG(inode_setattr_lsm, struct dentry *dentry, struct iattr *attr)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_inode_setattr(dentry, attr, OXMOAT_SOURCE_LSM, ctx, 1));
}

SEC("lsm/inode_setattr")
int BPF_PROG(inode_setattr_lsm_idmap, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr)
{
	(void)idmap;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	return oxf_verdict(oxf_inode_setattr(dentry, attr, OXMOAT_SOURCE_LSM, ctx, 1));
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(inode_setattr_fentry, struct dentry *dentry, struct iattr *attr)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_inode_setattr(dentry, attr, OXMOAT_SOURCE_FENTRY, ctx, 0);
	return 0;
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(inode_setattr_fentry_idmap, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr)
{
	(void)idmap;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_inode_setattr(dentry, attr, OXMOAT_SOURCE_FENTRY, ctx, 0);
	return 0;
}

SEC("kprobe/security_inode_setattr")
int BPF_KPROBE(inode_setattr_kprobe, struct dentry *dentry, struct iattr *attr)
{
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_inode_setattr(dentry, attr, OXMOAT_SOURCE_KPROBE, ctx, 0);
	return 0;
}

SEC("kprobe/security_inode_setattr")
int BPF_KPROBE(inode_setattr_kprobe_idmap, struct mnt_idmap *idmap, struct dentry *dentry,
	       struct iattr *attr)
{
	(void)idmap;
	oxf_bump(OXMOAT_STAT_FILE_HOOK);
	oxf_inode_setattr(dentry, attr, OXMOAT_SOURCE_KPROBE, ctx, 0);
	return 0;
}
