//! G1: syscall monitoring (DESIGN §5.2).
//!
//! The hot path is: `SYSCALL_FILTER[nr]` (array lookup) -> scope -> cgroup
//! filter -> per-tgid token bucket -> one ring-buffer record. Ignored syscalls
//! return before any pointer is dereferenced. The raw tracepoint variant reads
//! arguments from `pt_regs`; the tracepoint fallback reads the record fields
//! whose offsets user space parsed from tracefs.

use core::ffi::c_void;

use oxmoat_common::{header_flags, syscall_strings, Action, Config, EventKind, SyscallEvent};

use crate::helpers;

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
