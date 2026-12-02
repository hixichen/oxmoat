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
