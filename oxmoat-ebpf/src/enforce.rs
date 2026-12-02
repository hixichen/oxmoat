//! G2 syscall enforcement via BPF LSM hooks and the kprobe override fallback
//! (DESIGN §5.3, §14.2).
//!
//! Every program here fails open: a missing CONFIG entry, an unresolved field,
//! or a denied safety rail returns 0 (allow). Only `rule_action::BLOCK`
//! produces `-EPERM`; `KILL` is handled by `bpf_send_signal` in `sys_enter`.

use aya_ebpf::macros::{kprobe, lsm};
use aya_ebpf::programs::{LsmContext, ProbeContext};
use aya_ebpf::EbpfContext;
use oxmoat_common::{event_source, lsm_class, rule_action, stats, EPERM};

use crate::enforce_core::{compat_verdict, lsm_verdict};
use crate::helpers;

/// `PTRACE_MODE_ATTACH` bit. The same LSM hook also gates `/proc/<pid>/ns/*`
/// reads with `PTRACE_MODE_READ_*`, so denying every invocation would break
/// `nsenter`/container tooling that never calls `ptrace(2)`.
const PTRACE_MODE_ATTACH: u64 = 0x02;

#[lsm(hook = "ptrace_access_check")]
#[inline(always)]
pub fn ptrace_access_check_lsm(ctx: LsmContext) -> i32 {
    if ctx.arg::<u64>(1) & PTRACE_MODE_ATTACH == 0 {
        // Still evaluate the 32-bit guard: a compat task touching another
        // task's namespaces is exactly the anomalous case it covers.
        return compat_verdict();
    }
    lsm_verdict(lsm_class::PTRACE)
}

#[lsm(hook = "bpf")]
#[inline(always)]
pub fn bpf_lsm(_ctx: LsmContext) -> i32 {
    lsm_verdict(lsm_class::BPF)
}

#[lsm(hook = "sb_mount")]
#[inline(always)]
pub fn sb_mount_lsm(_ctx: LsmContext) -> i32 {
    lsm_verdict(lsm_class::MOUNT)
}

/// Weak fallback when BPF LSM is inactive: `bpf_override_return` on the
/// `<prefix>sys_<name>` wrapper selected by the loader. The syscall number is
/// read from `pt_regs` (`orig_ax` on x86_64, `regs[8]` on aarch64).
#[kprobe]
#[inline(always)]
pub fn syscall_block_kprobe(ctx: ProbeContext) -> i32 {
    let Some(config) = helpers::config_ref() else {
        return 0;
    };
    if config.syscall_enforce_method != 2 || helpers::is_agent() {
        return 0;
    }
    let regs = helpers::probe_syscall_regs(&ctx);
    if regs.is_null() {
        return 0;
    }
    let Some(nr) = helpers::syscall_nr_from_regs(regs, config) else {
        return 0;
    };
    aya_log_ebpf::debug!(
        &ctx,
        "override probe nr={} method={}",
        nr,
        config.syscall_enforce_method
    );
    let Some((action, scope, bits)) = helpers::syscall_enforcement(nr) else {
        return 0;
    };
    aya_log_ebpf::debug!(&ctx, "override rule action={} scope={}", action, scope);
    if action != rule_action::BLOCK
        || !helpers::policy_enforces(bits)
        || !helpers::rule_scope_allows(config, scope)
        || !helpers::enforcement_active(config)
    {
        return 0;
    }
    // `sys_enter` skips override-governed syscalls (`override_owns`), so this
    // probe owns the blocked record. Read the arguments before overriding.
    let mut args = helpers::zeroed_args();
    helpers::syscall_args_from_regs(regs, config, &mut args);
    if !helpers::enforce_arg_allows(nr, &args) {
        return 0;
    }
    crate::syscall::emit_record(nr, &args, event_source::KPROBE, true, config, ctx.as_ptr());
    helpers::bump(stats::BLOCKED);
    unsafe {
        aya_ebpf::helpers::bpf_override_return(ctx.as_ptr().cast(), (-(EPERM as i64)) as u64);
    }
    0
}
