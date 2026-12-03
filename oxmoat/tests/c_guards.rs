//! Structural guards for optional/unsafe edges in the C programs.
//!
//! A kernel whose BTF lacks `thread_info.status` (x86) or `thread_info.flags`
//! (aarch64) must load the syscall program with compat detection disabled,
//! never fail the load (DESIGN §23.2). `bpf_core_field_exists` relocates to a
//! constant, so the verifier dead-code-eliminates the guarded load; without the
//! guard the relocation is poisoned and the program is rejected at load time.
//! The runtime proof needs a kernel without the field, which is not in the
//! matrix, so the guard itself is pinned here.
//!
//! The same applies to two paths the kernel test bed cannot isolate: skipping
//! the agent's own tgid on the dentry entry points, and the `dedupe_chmod`
//! early return. Both are single-line properties of the C source.

const SYSCALL_C: &str = include_str!("../../oxmoat-ebpf-c/src/syscall.bpf.c");
const FILE_C: &str = include_str!("../../oxmoat-ebpf-c/src/file.bpf.c");
const EXEC_C: &str = include_str!("../../oxmoat-ebpf-c/src/exec.bpf.c");
const JAIL_H: &str = include_str!("../../oxmoat-ebpf-c/include/oxmoat_jail.h");

fn guarded(source: &str, type_and_field: &str, read: &str) {
    let check = format!("bpf_core_field_exists(struct task_struct, {type_and_field})");
    let check_at = source
        .find(&check)
        .unwrap_or_else(|| panic!("missing field-exists guard for {type_and_field}"));
    let tail = &source[check_at..];
    let read_at = tail
        .find(read)
        .unwrap_or_else(|| panic!("missing guarded read for {type_and_field}"));
    assert!(
        read_at < 256,
        "the read of {type_and_field} is not guarded by its field-exists check"
    );
}

/// Text from `signature` through the closing brace of that function.
fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing function {signature}"));
    let rest = &source[start..];
    let end = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("unterminated function {signature}"));
    &rest[..end]
}

#[test]
fn compat_marker_reads_are_field_exists_guarded() {
    guarded(
        SYSCALL_C,
        "thread_info.status",
        "BPF_CORE_READ(task, thread_info.status)",
    );
    guarded(
        SYSCALL_C,
        "thread_info.flags",
        "BPF_CORE_READ(task, thread_info.flags)",
    );
}

#[test]
fn compat_verdict_precedes_rate_limiting() {
    let enforce_at = SYSCALL_C
        .find("oxs_compat_enforce(cfg, task, &killed, &blocked)")
        .expect("compat verdict call");
    let rate_at = SYSCALL_C
        .find("oxs_rate_event(oxs_tgid())")
        .expect("compat rate-limit call");
    assert!(
        enforce_at < rate_at,
        "the compat verdict must run before the event rate limiter"
    );
}

#[test]
fn dentry_entry_points_skip_the_agent() {
    // unlink/create reach `oxf_handle_dentry` directly; rename and setattr
    // reach it through their own bodies. Every layer that can emit a file
    // event for the agent's operations must reject its tgid first.
    let body = function_body(FILE_C, "int oxf_handle_dentry(");
    assert!(
        body.contains("oxf_is_agent(cfg)"),
        "oxf_handle_dentry does not skip the agent tgid"
    );
    let body = function_body(FILE_C, "int oxf_inode_setattr(");
    assert!(
        body.contains("oxf_is_agent(cfg)"),
        "oxf_inode_setattr does not skip the agent tgid"
    );
}

#[test]
fn dedupe_chmod_does_not_run_the_dentry_handler() {
    let body = function_body(FILE_C, "int oxf_inode_setattr(");
    let dedupe = body
        .find("if (cfg->dedupe_chmod)")
        .expect("dedupe_chmod branch");
    let after = &body[dedupe..];
    let ret = after.find("return 0;").expect("dedupe early return");
    let handler = body
        .find("oxf_handle_dentry(dentry, 0, op,")
        .expect("setattr reaches the dentry handler");
    assert!(
        dedupe + ret < handler,
        "dedupe_chmod must return before the dentry handler runs"
    );
}

#[test]
fn token_buckets_advance_by_whole_tokens() {
    // Resetting `last_ts_ns = now` on a call that refills nothing discards the
    // fractional interval: a task calling every <10 ms never refills.
    for (name, source) in [("syscall", SYSCALL_C), ("file", FILE_C)] {
        assert!(
            source.contains("bucket->last_ts_ns += refill * divisor;"),
            "{name}: the token bucket does not advance by whole tokens"
        );
        let refill_block = source
            .find("if (refill) {")
            .unwrap_or_else(|| panic!("{name}: the clock update is not conditional on a refill"));
        let reset = source[refill_block..]
            .find("bucket->last_ts_ns = now;")
            .unwrap_or_else(|| panic!("{name}: missing clamp-to-burst reset"));
        assert!(reset < 400, "{name}: clock reset outside the refill block");
    }
}

#[test]
fn syscall_args_are_read_only_after_classification() {
    // `sys_enter` fires for every syscall on the host; argument extraction
    // (six probe reads) must not run for the ignored majority.
    for sig in ["int sys_enter_raw(", "int sys_enter_tp("] {
        let body = function_body(SYSCALL_C, sig);
        let classify = body.find("oxs_classify(").expect("classification");
        let ignore = body.find("OXS_CLASS_IGNORE").expect("ignore early return");
        let extract = body
            .find("oxs_args_from_regs(")
            .or_else(|| body.find("BPF_CORE_READ(ctx, args[i])"))
            .expect("argument extraction");
        assert!(
            classify < ignore && ignore < extract,
            "{sig}: arguments are read before the ignore early return"
        );
    }
}

#[test]
fn firecracker_registration_requires_the_jailer_layout() {
    // A direct /usr/bin/firecracker run is not a jail. Membership must only be
    // granted for the `<id>/root/firecracker` path shape, otherwise every
    // ordinary firecracker launch would be flagged as F1 on its next exec.
    assert!(
        EXEC_C.contains("value.root_dev == cfg->host_root_dev"),
        "exec.bpf.c does not reject the host root"
    );
    assert!(
        EXEC_C.contains("uid == 0 || !oxe_name_is_firecracker(filename)"),
        "exec.bpf.c registers uid 0 or a non-jail path"
    );
}

#[test]
fn firecracker_exec_verdict_precedes_event_emission() {
    let body = function_body(EXEC_C, "int emit_exec(");
    let verdict = body
        .find("oxe_jail_exec(")
        .expect("firecracker exec verdict");
    let reserve = body
        .find("bpf_ringbuf_reserve")
        .expect("exec event reservation");
    assert!(
        verdict < reserve,
        "the F1 verdict must not depend on ring-buffer space"
    );
}

#[test]
fn firecracker_file_check_is_mount_aware() {
    let walk = function_body(FILE_C, "int oxf_jail_walk(");
    assert!(
        walk.contains("mnt_parent") && walk.contains("mnt_mountpoint"),
        "F3 must follow mnt_parent/mnt_mountpoint like d_path, not d_parent alone"
    );
    let mount_of = function_body(FILE_C, "struct mount *oxf_mount_of(");
    assert!(
        mount_of.contains("bpf_core_field_offset(struct mount, mnt)"),
        "the vfsmount -> mount conversion must be a CO-RE field offset"
    );
    assert!(
        walk.contains("fs->root.mnt") && walk.contains("fs->root.dentry"),
        "F3 must compare against the task's own fs root"
    );
    let open = function_body(FILE_C, "int oxf_file_open(");
    assert!(
        open.contains("oxf_jail_file("),
        "file_open does not run the firecracker check"
    );
}

#[test]
fn firecracker_file_check_fails_open_on_an_unknown_walk() {
    let body = function_body(FILE_C, "int oxf_jail_file(");
    let unknown = body
        .find("rc == OXF_JAIL_UNKNOWN")
        .expect("the unknown-walk branch");
    let emit = body.find("oxf_emit_firecracker").expect("the F3 event");
    assert!(unknown < emit, "an unknown walk must be handled first");
    assert!(
        body[unknown..emit].contains("return 0"),
        "an unknown walk must allow (only a completed walk may report)"
    );
    assert!(
        body.contains("oxf_bump(OXMOAT_STAT_FIRECRACKER_WALK_UNKNOWN)"),
        "an unknown walk must be counted"
    );
    let walk = function_body(FILE_C, "int oxf_jail_walk(");
    assert!(
        walk.contains("OXF_JAIL_WALK_STEPS"),
        "the F3 walk must be bounded"
    );
    assert!(
        walk.trim_end().ends_with("return OXF_JAIL_UNKNOWN;"),
        "exhausting the bound must be unknown, never an escape"
    );
}

#[test]
fn firecracker_has_no_blanket_char_device_exemption() {
    assert!(
        !FILE_C.contains("depth == 0"),
        "the old depth-0 char-device exemption is back"
    );
    assert!(
        !FILE_C.contains("(mode & OXMOAT_S_IFMT) == OXMOAT_S_IFCHR"),
        "F3 must not allow a device by type alone"
    );
    let walk = function_body(FILE_C, "int oxf_jail_walk(");
    assert!(
        walk.contains("oxj_allowed_rdev(inode)"),
        "F3 does not apply the explicit rdev allow-list"
    );
}

#[test]
fn every_jail_lookup_verifies_the_start_time() {
    assert!(
        JAIL_H.contains("start_boottime") && JAIL_H.contains("bpf_map_delete_elem(&JAILED"),
        "the shared lookup does not verify and drop a stale entry"
    );
    for source in [EXEC_C, FILE_C, SYSCALL_C] {
        assert!(
            source.contains("oxj_jail_lookup("),
            "a jail hot path bypasses the verified lookup"
        );
        assert!(
            !source.contains("bpf_map_lookup_elem(&JAILED"),
            "a jail hot path uses the raw map lookup"
        );
    }
}

#[test]
fn namespace_set_includes_fsconfig_and_fsmount() {
    assert_eq!(
        SYSCALL_C.matches("case 431:").count(),
        2,
        "fsconfig (431) must be in both arch tables"
    );
    assert_eq!(
        SYSCALL_C.matches("case 432:").count(),
        2,
        "fsmount (432) must be in both arch tables"
    );
}

#[test]
fn firecracker_namespace_kill_precedes_rate_limiting() {
    let body = function_body(SYSCALL_C, "int oxs_enter_classified(");
    let kill = body
        .find("OXMOAT_FIRECRACKER_NAMESPACE")
        .expect("firecracker namespace kill");
    let rate = body[kill..]
        .find("oxs_rate_event(oxs_tgid())")
        .expect("syscall rate limiter");
    assert!(
        rate > 0,
        "the F5 kill must not depend on the event rate limiter"
    );
}
