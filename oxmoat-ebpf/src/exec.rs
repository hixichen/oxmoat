//! Process lifecycle tracepoints: exec, fork, exit.
//!
//! Tracepoint record offsets come from the `TP_OFFSETS` map (parsed from the
//! running kernel's tracefs `format` files). Task/namespace attribution comes
//! from BTF offsets in `CONFIG`; no kernel struct layout is hardcoded here.

use core::ffi::c_void;

use aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes;
use aya_ebpf::macros::{fentry, kprobe, lsm, tracepoint};
use aya_ebpf::programs::{FEntryContext, LsmContext, ProbeContext, TracePointContext};
use aya_ebpf::EbpfContext;
use oxmoat_common::{
    event_source, exec_flags, rule_action, stats, Action, EventKind, ExecEvent, ExitEvent,
    ForkEvent,
};

use crate::helpers;

#[tracepoint(name = "sched_process_exec", category = "sched")]
#[inline(always)]
pub fn on_exec(ctx: TracePointContext) -> u32 {
    let _ = try_on_exec(&ctx);
    // Tracepoint programs must always return 0.
    0
}

fn try_on_exec(ctx: &TracePointContext) -> Option<()> {
    if helpers::is_agent() {
        return None;
    }
    let config = helpers::config_ref()?;
    let offsets = &config.offsets;
    let task = helpers::current_task();
    let tracepoint = crate::TP_OFFSETS.get(0).copied()?;

    // `ExecEvent` is 352 bytes; build it inside the ring-buffer reservation so
    // it never lands on the 512-byte BPF stack.
    let Some(mut entry) = helpers::reserve::<ExecEvent>() else {
        helpers::dropped();
        return Some(());
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::Exec, event_source::TRACEPOINT);
    event.flags = 0;
    event.vpid = 0;
    helpers::zero_bytes(&mut event.parent_comm);
    helpers::zero_bytes(&mut event.filename);

    if let Some(vpid) = helpers::task_vpid(task, offsets) {
        event.vpid = vpid;
    }
    if let Some(parent) = helpers::real_parent(task, offsets) {
        let _ = helpers::read_comm(parent, offsets.task_comm, &mut event.parent_comm);
    }
    if helpers::exec_from_outside(task, config) {
        event.flags |= exec_flags::FROM_OUTSIDE;
    }
    read_data_loc(ctx, tracepoint.exec_filename_loc, &mut event.filename);

    if helpers::debug_enabled() {
        aya_log_ebpf::debug!(
            &ctx,
            "oxmoat: exec pid={} vpid={} flags={}",
            event.hdr.pid,
            event.vpid,
            event.flags
        );
    }
    helpers::commit_with_context(entry, ctx.as_ptr());
    Some(())
}

#[tracepoint(name = "sched_process_fork", category = "sched")]
#[inline(always)]
pub fn on_fork(ctx: TracePointContext) -> u32 {
    let _ = try_on_fork(&ctx);
    0
}

fn try_on_fork(ctx: &TracePointContext) -> Option<()> {
    let tracepoint = crate::TP_OFFSETS.get(0).copied()?;
    let mut child_comm = helpers::zeroed_comm();
    if tracepoint.fork_child_comm_loc != 0 {
        read_data_loc(ctx, tracepoint.fork_child_comm_loc, &mut child_comm);
    } else if tracepoint.fork_child_comm != 0 {
        child_comm = unsafe { ctx.read_at(tracepoint.fork_child_comm as usize) }.ok()?;
    }
    let child_pid: i32 = unsafe { ctx.read_at(tracepoint.fork_child_pid as usize) }.ok()?;
    helpers::emit(
        ForkEvent {
            hdr: helpers::header(EventKind::Fork, event_source::TRACEPOINT),
            child_pid: child_pid as u32,
            _pad: 0,
            child_comm,
        },
        ctx.as_ptr(),
    );
    Some(())
}

#[tracepoint(name = "sched_process_exit", category = "sched")]
#[inline(always)]
pub fn on_exit(ctx: TracePointContext) -> u32 {
    let hdr = helpers::header(EventKind::Exit, event_source::TRACEPOINT);
    // Thread exits do not end the process (and add a lot of ring traffic).
    if hdr.tid == hdr.pid {
        helpers::emit(ExitEvent { hdr }, ctx.as_ptr());
    }
    0
}

/// Read a `__data_loc` string field at `field_offset` into `dst`.
///
/// `dst` is a fixed-size array so the helper's size argument is a constant,
/// which the verifier requires. The kernel string helper stops at the NUL.
fn read_data_loc<const N: usize>(ctx: &TracePointContext, field_offset: u32, dst: &mut [u8; N]) {
    if field_offset == 0 {
        return;
    }
    let Ok(location) = (unsafe { ctx.read_at::<u32>(field_offset as usize) }) else {
        return;
    };
    let offset = (location & 0xffff) as usize;
    let length = (location >> 16) as usize;
    if offset == 0 || length <= 1 {
        return;
    }
    let source = (ctx.as_ptr() as *const u8).wrapping_add(offset);
    if unsafe { bpf_probe_read_kernel_str_bytes(source, dst) }.is_err() {
        helpers::zero_bytes(dst);
    }
}

// ---------------------------------------------------------------------------
// Enforcement-capable exec hooks (DESIGN §14.2): `bprm_check_security`.
// The tracepoint stays the preferred observe method because it carries the
// filename; these produce the same `ExecEvent` with an empty filename, which
// user space enriches from `/proc`.
// ---------------------------------------------------------------------------

#[inline(always)]
fn emit_bprm_exec(source: u8, ctx: *mut c_void, can_block: bool) -> bool {
    if helpers::is_agent() {
        return false;
    }
    let Some(config) = helpers::config_ref() else {
        return false;
    };
    let offsets = &config.offsets;
    let task = helpers::current_task();
    let Some(mut entry) = helpers::reserve::<ExecEvent>() else {
        helpers::dropped();
        return false;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::Exec, source);
    event.flags = 0;
    event.vpid = 0;
    helpers::zero_bytes(&mut event.parent_comm);
    helpers::zero_bytes(&mut event.filename);
    if let Some(vpid) = helpers::task_vpid(task, offsets) {
        event.vpid = vpid;
    }
    if let Some(parent) = helpers::real_parent(task, offsets) {
        let _ = helpers::read_comm(parent, offsets.task_comm, &mut event.parent_comm);
    }
    let from_outside = helpers::exec_from_outside(task, config);
    if from_outside {
        event.flags |= exec_flags::FROM_OUTSIDE;
    }
    // Container **start** (vpid == 1) is not an out-of-band exec (DESIGN §5.7).
    let blocked = can_block
        && from_outside
        && event.vpid > 1
        && u32::from(config.container_exec_action) != rule_action::OBSERVE
        && helpers::enforcement_active(config);
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    helpers::bump_if(stats::BLOCKED, blocked);
    helpers::bump(stats::EXEC);
    helpers::commit_with_context(entry, ctx);
    blocked
}

#[lsm(hook = "bprm_check_security")]
#[inline(always)]
pub fn bprm_check_lsm(ctx: LsmContext) -> i32 {
    helpers::verdict(emit_bprm_exec(event_source::LSM, ctx.as_ptr(), true))
}

#[fentry(function = "security_bprm_check")]
#[inline(always)]
pub fn bprm_check_fentry(ctx: FEntryContext) -> i32 {
    emit_bprm_exec(event_source::FENTRY, ctx.as_ptr(), false);
    0
}

#[kprobe(function = "security_bprm_check")]
#[inline(always)]
pub fn bprm_check_kprobe(ctx: ProbeContext) -> i32 {
    emit_bprm_exec(event_source::KPROBE, ctx.as_ptr(), false);
    0
}
