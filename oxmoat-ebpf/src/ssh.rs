//! G5: libpam `pam_authenticate` / `pam_acct_mgmt` uprobes (DESIGN §5.6).
//!
//! A process-wide uprobe fires for every process that calls into libpam, so
//! the kernel filters on the sshd comm prefix. The entry probes record
//! `tid -> func` and the shared return probe emits one `SshAuthEvent` carrying
//! the PAM return value. User space correlates user and remote host.

use aya_ebpf::macros::{uprobe, uretprobe};
use aya_ebpf::programs::{ProbeContext, RetProbeContext};
use aya_ebpf::EbpfContext;
use oxmoat_common::{event_source, ssh_func, EventKind, SshAuthEvent};

use crate::helpers;

#[inline(always)]
fn note_entry(func: u32) {
    if helpers::is_agent() || !helpers::current_comm_is_sshd() {
        return;
    }
    let (_, tid) = helpers::current_pids();
    let _ = crate::PAM_INFLIGHT.insert(&tid, &(u64::from(func)), 0);
}

/// `pam_authenticate(pamh, flags)` entry.
#[uprobe]
#[inline(always)]
pub fn pam_authenticate_entry(_ctx: ProbeContext) -> i32 {
    note_entry(ssh_func::AUTHENTICATE);
    0
}

/// `pam_acct_mgmt(pamh, flags)` entry.
#[uprobe]
#[inline(always)]
pub fn pam_acct_mgmt_entry(_ctx: ProbeContext) -> i32 {
    note_entry(ssh_func::ACCT_MGMT);
    0
}

/// Shared uretprobe: emits the result for whichever entry probe matched this
/// thread, then forgets it.
#[uretprobe]
#[inline(always)]
pub fn pam_return(ctx: RetProbeContext) -> i32 {
    if helpers::is_agent() || !helpers::current_comm_is_sshd() {
        return 0;
    }
    if helpers::config_ref().is_none() {
        return 0;
    }
    let (_, tid) = helpers::current_pids();
    let Some(func) = crate::PAM_INFLIGHT
        .get_ptr(&tid)
        .map(|value| unsafe { *value })
    else {
        return 0;
    };
    let _ = crate::PAM_INFLIGHT.remove(&tid);
    let retval: i32 = ctx.ret();
    let Some(mut entry) = helpers::reserve::<SshAuthEvent>() else {
        helpers::dropped();
        return 0;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::SshAuth, event_source::UPROBE);
    event.func = func as u32;
    event.retval = retval;
    helpers::commit_with_context(entry, ctx.as_ptr());
    0
}
