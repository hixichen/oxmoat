//! Exec-enforcement logic for the fmod_ret shell (DESIGN §16). The main
//! object's exec programs moved to the CO-RE C object (DESIGN §25).

use core::ffi::c_void;

use oxmoat_common::{exec_flags, header_flags, rule_action, stats, Action, EventKind, ExecEvent};

use crate::helpers;

#[inline(always)]
pub(crate) fn emit_bprm_exec(
    bprm: *const u8,
    source: u8,
    ctx: *mut c_void,
    can_block: bool,
) -> bool {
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
    helpers::zero_bytes(&mut event.interp);
    if !bprm.is_null() {
        // `linux_binprm.interp` is the binfmt_misc/qemu-user interpreter; the
        // filename stays the original binary (DESIGN §23.7).
        let _ = helpers::read_kernel_str(bprm, offsets.bprm_interp, &mut event.interp);
    }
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
        && helpers::policy_enforces(config.container_exec_policy_bits)
        && helpers::enforcement_active(config);
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    if blocked {
        event.hdr.flags |= header_flags::ENFORCED_RULE;
    }
    helpers::bump_if(stats::BLOCKED, blocked);
    helpers::bump(stats::EXEC);
    helpers::commit_with_context(entry, ctx);
    blocked
}
