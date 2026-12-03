//! Process lifecycle tracepoints: fork and exit.
//!
//! `sched_process_exec` moved to the CO-RE C object (`oxmoat-ebpf-c`) in M13;
//! fork/exit read tracepoint record fields (parsed into `TP_OFFSETS`) and the
//! small `EventHeader`, so they stay in Rust (DESIGN §25).

use aya_ebpf::macros::tracepoint;
use aya_ebpf::programs::TracePointContext;
use aya_ebpf::EbpfContext;
use oxmoat_common::{event_source, EventKind, ExitEvent, ForkEvent};

use crate::helpers;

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
    if helpers::debug_enabled() {
        aya_log_ebpf::debug!(&ctx, "oxmoat: fork child_pid={}", child_pid);
    }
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
        // A jailed VMM that exits must leave the membership map: the tgid can
        // be reused, and a stale entry would make an unrelated process look
        // jailed (false F1/F3 and a possible block).
        let _ = crate::JAILED.remove(&hdr.pid);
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
    if unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(source, dst) }.is_err() {
        helpers::zero_bytes(dst);
    }
}
