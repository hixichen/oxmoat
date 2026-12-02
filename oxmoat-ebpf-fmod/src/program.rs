//! fmod_ret entry points. Each is written with the LSM macro so the generated
//! function returns the decision value (the macro, unlike `fentry`, does not
//! force a zero return). The raw loader attaches them with
//! `BPF_MODIFY_RETURN`, so the section names are only aya-obj labels.

use aya_ebpf::macros::lsm;
use aya_ebpf::programs::LsmContext;
use aya_ebpf::EbpfContext;
use oxmoat_common::{event_source, file_event_op, lsm_class};

#[inline(always)]
fn arg(ctx: &LsmContext, index: usize) -> *const u8 {
    ctx.arg::<u64>(index) as *const u8
}

#[lsm(hook = "file_open")]
#[inline(always)]
pub fn file_open_fmod(ctx: LsmContext) -> i32 {
    crate::helpers::verdict(crate::file_core::file_open_impl(
        arg(&ctx, 0),
        event_source::FMOD_RET,
        ctx.as_ptr(),
        true,
    ))
}

#[lsm(hook = "inode_unlink")]
#[inline(always)]
pub fn inode_unlink_fmod(ctx: LsmContext) -> i32 {
    crate::helpers::verdict(
        crate::file_core::handle_dentry(
            arg(&ctx, 1),
            arg(&ctx, 0),
            file_event_op::UNLINK,
            event_source::FMOD_RET,
            ctx.as_ptr(),
            true,
        )
        .unwrap_or(false),
    )
}

#[lsm(hook = "inode_rename")]
#[inline(always)]
pub fn inode_rename_fmod(ctx: LsmContext) -> i32 {
    crate::helpers::verdict(crate::file_core::inode_rename_impl(
        arg(&ctx, 1),
        arg(&ctx, 3),
        event_source::FMOD_RET,
        ctx.as_ptr(),
        true,
    ))
}

#[lsm(hook = "path_chmod")]
#[inline(always)]
pub fn path_chmod_fmod(ctx: LsmContext) -> i32 {
    crate::helpers::verdict(crate::file_core::path_chmod_impl(
        arg(&ctx, 0),
        event_source::FMOD_RET,
        ctx.as_ptr(),
        true,
    ))
}

#[lsm(hook = "inode_create")]
#[inline(always)]
pub fn inode_create_fmod(ctx: LsmContext) -> i32 {
    crate::helpers::verdict(
        crate::file_core::handle_dentry(
            arg(&ctx, 1),
            arg(&ctx, 0),
            file_event_op::CREATE,
            event_source::FMOD_RET,
            ctx.as_ptr(),
            true,
        )
        .unwrap_or(false),
    )
}

#[lsm(hook = "inode_setattr")]
#[inline(always)]
pub fn inode_setattr_fmod(ctx: LsmContext) -> i32 {
    let (_, _, blocked) = crate::file_core::inode_setattr_impl(
        arg(&ctx, 0),
        arg(&ctx, 1),
        event_source::FMOD_RET,
        ctx.as_ptr(),
        true,
    );
    crate::helpers::verdict(blocked)
}

#[lsm(hook = "inode_setattr_idmap")]
#[inline(always)]
pub fn inode_setattr_fmod_idmap(ctx: LsmContext) -> i32 {
    let (_, _, blocked) = crate::file_core::inode_setattr_impl(
        arg(&ctx, 1),
        arg(&ctx, 2),
        event_source::FMOD_RET,
        ctx.as_ptr(),
        true,
    );
    crate::helpers::verdict(blocked)
}

#[lsm(hook = "bprm_check_security")]
#[inline(always)]
pub fn bprm_check_fmod(ctx: LsmContext) -> i32 {
    crate::helpers::verdict(crate::exec_bprm::emit_bprm_exec(
        ctx.arg::<u64>(0) as *const u8,
        event_source::FMOD_RET,
        ctx.as_ptr(),
        true,
    ))
}

#[lsm(hook = "ptrace_access_check")]
#[inline(always)]
pub fn ptrace_access_check_fmod(ctx: LsmContext) -> i32 {
    if ctx.arg::<u64>(1) & 0x02 == 0 {
        // The 32-bit guard is about the ABI, not PTRACE_MODE_ATTACH.
        return crate::enforce_core::compat_verdict();
    }
    crate::enforce_core::lsm_verdict(lsm_class::PTRACE)
}

#[lsm(hook = "bpf")]
#[inline(always)]
pub fn bpf_fmod(_ctx: LsmContext) -> i32 {
    crate::enforce_core::lsm_verdict(lsm_class::BPF)
}

#[lsm(hook = "sb_mount")]
#[inline(always)]
pub fn sb_mount_fmod(_ctx: LsmContext) -> i32 {
    crate::enforce_core::lsm_verdict(lsm_class::MOUNT)
}
