/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/*
 * Shared map definitions for the static link (DESIGN §25.3).
 *
 * aya 0.16 emits a Rust map definition as a `MapDef` struct whose BTF type
 * name is derived from the Rust type (`Array<...>`, `RingBuf`, ...). libbpf's
 * static linker merges two definitions of the same map only when their BTF
 * map structs are identical — including the mangled type name. The Rust object
 * is the strong definition; the C object contributes a weak definition of the
 * same shape so `bpftool gen object` merges them into one `.maps` entry and
 * both programs are relocated against the same map.
 *
 * If aya changes the generated type names, `bpftool gen object` fails the
 * build with "incompatible struct names"; it cannot silently split a map.
 */
#ifndef __OXMOAT_AYA_SHARED_MAPS_H
#define __OXMOAT_AYA_SHARED_MAPS_H

#include <bpf/bpf_helpers.h>

#include "oxmoat_abi.h"

/* aya-ebpf's `bpf_map_def` and its wrapper types, byte for byte. */
struct bpf_map_def {
	__u32 type_;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
	__u32 id;
	__u32 pinning;
};

struct UnsafeCell_3C_aya_ebpf_bindings_3A__3A_bindings_3A__3A_bpf_map_def_3E_ {
	struct bpf_map_def value;
};

struct MapDef {
	struct UnsafeCell_3C_aya_ebpf_bindings_3A__3A_bindings_3A__3A_bpf_map_def_3E_ __0;
};

struct PhantomData_3C_u64_3E_ {};

/* Names emitted by aya 0.16 for the map aliases used by oxmoat. */
struct RingBuf {
	struct MapDef def;
};

struct Array_3C_u64_3E_ {
	struct MapDef def;
	struct PhantomData_3C_u64_3E_ _t;
};

struct PerCpuArray_3C_u64_3E_ {
	struct MapDef def;
	struct PhantomData_3C_u64_3E_ _t;
};

struct PhantomData_3C_oxmoat_common_3A__3A_Config_3E_ {};

struct Array_3C_oxmoat_common_3A__3A_Config_3E_ {
	struct MapDef def;
	struct PhantomData_3C_oxmoat_common_3A__3A_Config_3E_ _t;
};

struct PhantomData_3C_u8_3E_ {};
struct Array_3C_u8_3E_ {
	struct MapDef def;
	struct PhantomData_3C_u8_3E_ _t;
};

struct PhantomData_3C__28_u64_2C__20_u8_29__3E_ {};
struct HashMap_3C_u64_2C__20_u8_3E_ {
	struct MapDef def;
	struct PhantomData_3C__28_u64_2C__20_u8_29__3E_ _kv;
};

struct PhantomData_3C__28_u32_2C__20_oxmoat_common_3A__3A_JailedTask_29__3E_ {};
struct HashMap_3C_u32_2C__20_oxmoat_common_3A__3A_JailedTask_3E_ {
	struct MapDef def;
	struct PhantomData_3C__28_u32_2C__20_oxmoat_common_3A__3A_JailedTask_29__3E_ _kv;
};

struct PhantomData_3C_oxmoat_common_3A__3A_ArgMatch_3E_ {};
struct Array_3C_oxmoat_common_3A__3A_ArgMatch_3E_ {
	struct MapDef def;
	struct PhantomData_3C_oxmoat_common_3A__3A_ArgMatch_3E_ _t;
};

struct PhantomData_3C__28_u32_2C__20_oxmoat_common_3A__3A_TokenBucket_29__3E_ {};
struct LruHashMap_3C_u32_2C__20_oxmoat_common_3A__3A_TokenBucket_3E_ {
	struct MapDef def;
	struct PhantomData_3C__28_u32_2C__20_oxmoat_common_3A__3A_TokenBucket_29__3E_ _kv;
};

struct PhantomData_3C__28_oxmoat_common_3A__3A_InodeKey_2C__20_u32_29__3E_ {};
struct HashMap_3C_oxmoat_common_3A__3A_InodeKey_2C__20_u32_3E_ {
	struct MapDef def;
	struct PhantomData_3C__28_oxmoat_common_3A__3A_InodeKey_2C__20_u32_29__3E_ _kv;
};

struct PhantomData_3C__28_oxmoat_common_3A__3A_InodeKey_2C__20_oxmoat_common_3A__3A_WatchRule_29__3E_ {};
struct HashMap_3C_oxmoat_common_3A__3A_InodeKey_2C__20_oxmoat_common_3A__3A_WatchRule_3E_ {
	struct MapDef def;
	struct PhantomData_3C__28_oxmoat_common_3A__3A_InodeKey_2C__20_oxmoat_common_3A__3A_WatchRule_29__3E_ _kv;
};

struct PhantomData_3C_oxmoat_common_3A__3A_PathRule_3E_ {};
struct Array_3C_oxmoat_common_3A__3A_PathRule_3E_ {
	struct MapDef def;
	struct PhantomData_3C_oxmoat_common_3A__3A_PathRule_3E_ _t;
};

struct PhantomData_3C_oxmoat_common_3A__3A_PathScratch_3E_ {};
struct PerCpuArray_3C_oxmoat_common_3A__3A_PathScratch_3E_ {
	struct MapDef def;
	struct PhantomData_3C_oxmoat_common_3A__3A_PathScratch_3E_ _t;
};

#define OXMOAT_AYA_MAP_INIT(mtype, ksize, vsize, entries, mflags) \
	{                                                                   \
		.def = { .__0 = { .value = {                                \
			.type_ = (mtype),                                    \
			.key_size = (ksize),                             \
			.value_size = (vsize),                         \
			.max_entries = (entries),                       \
			.map_flags = (mflags),                               \
			.id = 0,                                            \
			.pinning = 0,                                       \
		} } }                                                       \
	}


__attribute__((weak)) struct RingBuf EVENTS SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_RINGBUF, 0, 0, OXMOAT_RINGBUF_BYTES, 0);

__attribute__((weak)) struct Array_3C_oxmoat_common_3A__3A_Config_3E_ CONFIG SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(struct oxmoat_config), 1, 0);

__attribute__((weak)) struct PerCpuArray_3C_u64_3E_ STATS SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(__u64), OXMOAT_STATS_LEN, 0);

__attribute__((weak)) struct Array_3C_u64_3E_ POLICY_MASK SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(__u64), 1, 0);

__attribute__((weak)) struct Array_3C_u8_3E_ SYSCALL_FILTER SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(__u8), 512, 0);

__attribute__((weak)) struct HashMap_3C_u64_2C__20_u8_3E_ CGROUP_SCOPE SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_HASH, sizeof(__u64), sizeof(__u8), 512, BPF_F_NO_PREALLOC);

__attribute__((weak)) struct LruHashMap_3C_u32_2C__20_oxmoat_common_3A__3A_TokenBucket_3E_ RATE SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_LRU_HASH, sizeof(__u32), sizeof(struct oxmoat_token_bucket), 4096, 0);

__attribute__((weak)) struct Array_3C_oxmoat_common_3A__3A_ArgMatch_3E_ SYSCALL_ARG_MATCH SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(struct oxmoat_arg_match), 512, 0);

__attribute__((weak)) struct Array_3C_oxmoat_common_3A__3A_ArgMatch_3E_ ENFORCE_ARG_MATCH SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(struct oxmoat_arg_match), 512, 0);

__attribute__((weak)) struct Array_3C_u64_3E_ ENFORCE SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(__u64), 512, 0);

__attribute__((weak)) struct Array_3C_u64_3E_ COMPAT_ENFORCE SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(__u64), 1, 0);

__attribute__((weak)) struct HashMap_3C_u32_2C__20_oxmoat_common_3A__3A_JailedTask_3E_ JAILED SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_HASH, sizeof(__u32), sizeof(struct oxmoat_jailed_task), 1024, 0);

__attribute__((weak)) struct HashMap_3C_oxmoat_common_3A__3A_InodeKey_2C__20_u32_3E_
	EXE_ALLOW SEC("maps") =
		OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_HASH, sizeof(struct oxmoat_inode_key), 4, 1024, BPF_F_NO_PREALLOC);

__attribute__((weak)) struct HashMap_3C_oxmoat_common_3A__3A_InodeKey_2C__20_oxmoat_common_3A__3A_WatchRule_3E_
	WATCH_INODES SEC("maps") =
		OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_HASH, sizeof(struct oxmoat_inode_key), sizeof(struct oxmoat_watch_rule), 8192, BPF_F_NO_PREALLOC);

__attribute__((weak)) struct Array_3C_oxmoat_common_3A__3A_PathRule_3E_ CONTAINER_PATH_RULES SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_ARRAY, 4, sizeof(struct oxmoat_path_rule), OXMOAT_CONTAINER_PATH_RULES_MAX, 0);

__attribute__((weak)) struct PerCpuArray_3C_oxmoat_common_3A__3A_PathScratch_3E_ PATH_SCRATCH SEC("maps") =
	OXMOAT_AYA_MAP_INIT(BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct oxmoat_path_scratch), 1, 0);

#endif /* __OXMOAT_AYA_SHARED_MAPS_H */
