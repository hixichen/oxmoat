//! G1: syscall monitoring (DESIGN §5.2).
//!
//! The hot path is: `SYSCALL_FILTER[nr]` (array lookup) -> scope -> cgroup
//! filter -> per-tgid token bucket -> one ring-buffer record. Ignored syscalls
//! return before any pointer is dereferenced. The raw tracepoint variant reads
//! arguments from `pt_regs`; the tracepoint fallback reads the record fields
//! whose offsets user space parsed from tracefs.

use core::ffi::c_void;

use aya_ebpf::macros::{raw_tracepoint, tracepoint};
use aya_ebpf::programs::{RawTracePointContext, TracePointContext};
use aya_ebpf::EbpfContext;
use oxmoat_common::{
    event_source, header_flags, rule_action, stats, syscall_action, syscall_strings, Action,
    CompatSyscallEvent, Config, EventKind, SyscallEvent, SIGKILL,
};

use crate::helpers;

/// Drop records that must not be emitted, counting rate-limit drops. Returns
/// the native map key, or `(1 << 31) | raw nr` for a 32-bit compat syscall, or
/// `u32::MAX`. Kept out of line so the two large tracepoint entry points do
/// not each carry its verifier state (Debian 6.1 counts states differently).
#[inline(never)]
fn claim(nr: u32) -> u32 {
    let Some(config) = helpers::config_ref() else {
        return u32::MAX;
    };
    if helpers::is_agent() {
        return u32::MAX;
    }
    if helpers::is_compat(config) {
        // Oxmoat supports 64-bit workloads only: every compat syscall is one
        // anomalous event, rate-limited per task like other noisy events. The
        // raw number is carried; there is no compat name table.
        if !helpers::in_scope(config) || !helpers::cgroup_allowed(config) {
            return u32::MAX;
        }
        let (tgid, _) = helpers::current_pids();
        if !helpers::rate_allow(tgid) {
            helpers::bump(stats::SYSCALL_RATE_LIMITED);
            return u32::MAX;
        }
        return (1 << 31) | (nr & 0x7fff_ffff);
    }
    let level = crate::SYSCALL_FILTER.get_ptr(nr).map(|ptr| unsafe { *ptr });
    if level.unwrap_or(syscall_action::IGNORE) == syscall_action::IGNORE {
        return u32::MAX;
    }
    if !helpers::in_scope(config) || !helpers::cgroup_allowed(config) {
        return u32::MAX;
    }
    let (tgid, _) = helpers::current_pids();
    if !helpers::rate_allow(tgid) {
        helpers::bump(stats::SYSCALL_RATE_LIMITED);
        return u32::MAX;
    }
    nr
}

#[inline(always)]
fn arg(args: &[u64; 6], index: u8) -> u64 {
    match index {
        0 => args[0],
        1 => args[1],
        2 => args[2],
        3 => args[3],
        4 => args[4],
        5 => args[5],
        _ => 0,
    }
}

/// Copy the bounded user strings for the syscalls in `syscall_strings`.
#[inline(always)]
fn fill_strings(nr: u32, args: &[u64; 6], config: &Config, event: &mut SyscallEvent) {
    helpers::zero_slice(&mut event.strs);
    let plan = syscall_strings::plan(config.arch, nr);
    if let Some(&(_, index)) = plan.first() {
        helpers::read_user_str(arg(args, index), &mut event.strs[0]);
    }
    if let Some(&(_, index)) = plan.get(1) {
        helpers::read_user_str(arg(args, index), &mut event.strs[1]);
    }
    if let Some(&(_, index)) = plan.get(2) {
        helpers::read_user_str(arg(args, index), &mut event.strs[2]);
    }
}

/// Rule action for `nr`: `(blocked, kill)` after the safety rails and the
/// rule scope are applied. A `kill` rule always sends SIGKILL from `sys_enter`
/// (DESIGN §5.3); `block` is only reported here when an enforcement method
/// actually exists, so audit/downgraded events stay observed.
#[inline(never)]
fn sys_enter_verdict(nr: u32, config: &Config) -> (bool, bool) {
    let Some((action, scope, bits)) = helpers::syscall_enforcement(nr) else {
        return (false, false);
    };
    if !helpers::rule_scope_allows(config, scope)
        || !helpers::policy_enforces(bits)
        || !helpers::enforcement_active(config)
    {
        return (false, false);
    }
    if action == rule_action::KILL {
        unsafe { aya_ebpf::helpers::bpf_send_signal(SIGKILL) };
        helpers::bump(stats::KILLED);
        return (true, true);
    }
    // 1 = LSM hooks. The weak kprobe override (2) emits its own blocked
    // record from the wrapper probe, so `sys_enter` must not report it again.
    (
        action == rule_action::BLOCK && config.syscall_enforce_method == 1,
        false,
    )
}

/// Whether a `block` rule for `nr` is enforced by the kprobe override
/// (`CONFIG.syscall_enforce_method == 2`). `sys_enter` then stays silent and
/// the wrapper kprobe emits the blocked record with `source = kprobe`.
#[inline(never)]
pub(crate) fn override_owns(nr: u32, args: &[u64; 6], config: &Config) -> bool {
    if config.syscall_enforce_method != 2 {
        return false;
    }
    match helpers::syscall_enforcement(nr) {
        Some((action, scope, bits)) => {
            action == rule_action::BLOCK
                && helpers::rule_scope_allows(config, scope)
                && helpers::policy_enforces(bits)
                && helpers::enforcement_active(config)
                && helpers::enforce_arg_allows(nr, args)
        }
        None => false,
    }
}

/// Emit one `SyscallEvent` record. Shared by `sys_enter` (observed/blocked)
/// and the kprobe override (always blocked, `source = kprobe`).
#[inline(always)]
pub(crate) fn emit_record(
    nr: u32,
    args: &[u64; 6],
    source: u8,
    blocked: bool,
    config: &Config,
    ctx: *mut c_void,
) {
    let Some(mut entry) = helpers::reserve::<SyscallEvent>() else {
        helpers::dropped();
        return;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::Syscall, source);
    event.hdr.flags |= u32::from(blocked) * header_flags::ENFORCED_RULE;
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    event.nr = nr;
    event._pad = 0;
    event.args = *args;
    fill_strings(nr, args, config, event);
    helpers::commit_with_context(entry, ctx);
}

#[inline(always)]
fn emit_syscall(nr: u32, key: u32, args: [u64; 6], source: u8, config: &Config, ctx: *mut c_void) {
    if !helpers::syscall_arg_allows(key, &args) {
        return;
    }
    if override_owns(key, &args, config) {
        return;
    }
    let (blocked, killed) = sys_enter_verdict(key, config);
    helpers::bump_if(stats::BLOCKED, blocked);
    emit_record(nr, &args, source, blocked || killed, config, ctx);
}

/// Emit the single `compat_syscall` record. The guard is blunt: no name, no
/// table, raw number. `blocked` is set only when a syscall enforcement hook
/// (LSM/fmod_ret) is attached and the built-in rule resolves to enforce.
#[inline(never)]
fn emit_compat(nr: u32, source: u8, config: &Config, ctx: *mut c_void) {
    let blocked = config.compat_enforce_path != 0 && helpers::compat_guard_enforces(config);
    let Some(mut entry) = helpers::reserve::<CompatSyscallEvent>() else {
        helpers::dropped();
        return;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::CompatSyscall, source);
    event.hdr.flags |= u32::from(blocked) * header_flags::ENFORCED_RULE;
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    event.nr = nr;
    event._pad = 0;
    helpers::bump_if(stats::BLOCKED, blocked);
    helpers::commit_with_context(entry, ctx);
}

/// `raw_tp/sys_enter`: args are `(struct pt_regs *regs, long id)`.
#[raw_tracepoint(tracepoint = "sys_enter")]
#[inline(always)]
pub fn sys_enter_raw(ctx: RawTracePointContext) -> u32 {
    let nr = ctx.arg::<u64>(1) as u32;
    let claimed = claim(nr);
    if claimed != u32::MAX {
        let Some(config) = helpers::config_ref() else {
            return 0;
        };
        if claimed >> 31 != 0 {
            emit_compat(nr, event_source::RAW_TP, config, ctx.as_ptr());
            return 0;
        }
        let mut args = helpers::zeroed_args();
        helpers::syscall_args_from_regs(ctx.arg::<u64>(0) as *const u8, config, &mut args);
        emit_syscall(
            nr,
            claimed,
            args,
            event_source::RAW_TP,
            config,
            ctx.as_ptr(),
        );
    }
    0
}

/// `tp/raw_syscalls/sys_enter`: fallback when raw tracepoints are unavailable.
/// Field offsets come from `TP_OFFSETS` (parsed from this kernel's format file).
#[tracepoint(name = "sys_enter", category = "raw_syscalls")]
#[inline(always)]
pub fn sys_enter_tp(ctx: TracePointContext) -> u32 {
    let Some(tracepoint) = crate::TP_OFFSETS.get(0).copied() else {
        return 0;
    };
    if tracepoint.sys_enter_id == 0 || tracepoint.sys_enter_args == 0 {
        return 0;
    }
    let Ok(nr) = (unsafe { ctx.read_at::<i64>(tracepoint.sys_enter_id as usize) }) else {
        return 0;
    };
    let nr = nr as u32;
    let claimed = claim(nr);
    if claimed != u32::MAX {
        let Some(config) = helpers::config_ref() else {
            return 0;
        };
        if claimed >> 31 != 0 {
            emit_compat(nr, event_source::TRACEPOINT, config, ctx.as_ptr());
            return 0;
        }
        let mut args = [0u64; 6];
        for (index, slot) in args.iter_mut().enumerate() {
            let offset = tracepoint.sys_enter_args as usize + index * 8;
            *slot = unsafe { ctx.read_at::<u64>(offset) }.unwrap_or(0);
        }
        emit_syscall(
            nr,
            claimed,
            args,
            event_source::TRACEPOINT,
            config,
            ctx.as_ptr(),
        );
    }
    0
}
