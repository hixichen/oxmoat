//! G3/G4: file hooks in observe mode, for every attach method in DESIGN §14.
//!
//! Each method is a separate program (`*_lsm`, `*_fentry`, `*_kprobe`) so the
//! loader can load only the ones in the `AttachPlan`; an unsupported program
//! type never reaches the verifier. Paths are matched as inodes
//! (`WATCH_INODES`); the parent directory is matched too. Every hook returns 0
//! (allow) on any internal error.

use aya_ebpf::macros::{fentry, kprobe, lsm};
use aya_ebpf::programs::{FEntryContext, LsmContext, ProbeContext};
use aya_ebpf::EbpfContext;
use oxmoat_common::{event_source, file_event_op, stats};

use crate::file_core::*;
use crate::helpers;

// ---------------------------------------------------------------------------

#[inline(always)]
fn lsm_arg(ctx: &LsmContext, index: usize) -> *const u8 {
    ctx.arg::<u64>(index) as *const u8
}

#[inline(always)]
fn probe_arg(ctx: &ProbeContext, index: usize) -> *const u8 {
    match ctx.arg::<u64>(index) {
        Some(value) => value as *const u8,
        None => core::ptr::null(),
    }
}

// ---------------------------------------------------------------------------
// LSM programs (DESIGN §14.3). Sleepable so `bpf_d_path` is allowed.
// ---------------------------------------------------------------------------

#[lsm(hook = "file_open")]
#[inline(always)]
pub fn file_open_lsm(ctx: LsmContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    helpers::verdict(file_open_impl(
        lsm_arg(&ctx, 0),
        event_source::LSM,
        ctx.as_ptr(),
        true,
    ))
}

#[lsm(hook = "inode_rename")]
#[inline(always)]
pub fn inode_rename_lsm(ctx: LsmContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    helpers::verdict(inode_rename_impl(
        lsm_arg(&ctx, 1),
        lsm_arg(&ctx, 3),
        event_source::LSM,
        ctx.as_ptr(),
        true,
    ))
}

#[lsm(hook = "path_chmod")]
#[inline(always)]
pub fn path_chmod_lsm(ctx: LsmContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    helpers::verdict(path_chmod_impl(
        lsm_arg(&ctx, 0),
        event_source::LSM,
        ctx.as_ptr(),
        true,
    ))
}

// ---------------------------------------------------------------------------
// fentry programs (BTF trampolines, no pt_regs translation).
// ---------------------------------------------------------------------------

#[fentry(function = "security_file_open")]
#[inline(always)]
pub fn file_open_fentry(ctx: FEntryContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    file_open_impl(
        ctx.arg::<*const u8>(0),
        event_source::FENTRY,
        ctx.as_ptr(),
        false,
    );
    0
}

#[fentry(function = "security_inode_rename")]
#[inline(always)]
pub fn inode_rename_fentry(ctx: FEntryContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    inode_rename_impl(
        ctx.arg::<*const u8>(1),
        ctx.arg::<*const u8>(3),
        event_source::FENTRY,
        ctx.as_ptr(),
        false,
    );
    0
}

#[fentry(function = "security_path_chmod")]
#[inline(always)]
pub fn path_chmod_fentry(ctx: FEntryContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    path_chmod_impl(
        ctx.arg::<*const u8>(0),
        event_source::FENTRY,
        ctx.as_ptr(),
        false,
    );
    0
}

// ---------------------------------------------------------------------------
// kprobe programs (work without BTF trampolines; pointers come from pt_regs).
// ---------------------------------------------------------------------------

#[kprobe(function = "security_file_open")]
#[inline(always)]
pub fn file_open_kprobe(ctx: ProbeContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    file_open_impl(
        probe_arg(&ctx, 0),
        event_source::KPROBE,
        ctx.as_ptr(),
        false,
    );
    0
}

#[kprobe(function = "security_inode_rename")]
#[inline(always)]
pub fn inode_rename_kprobe(ctx: ProbeContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    inode_rename_impl(
        probe_arg(&ctx, 1),
        probe_arg(&ctx, 3),
        event_source::KPROBE,
        ctx.as_ptr(),
        false,
    );
    0
}

#[kprobe(function = "security_path_chmod")]
#[inline(always)]
pub fn path_chmod_kprobe(ctx: ProbeContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    path_chmod_impl(
        probe_arg(&ctx, 0),
        event_source::KPROBE,
        ctx.as_ptr(),
        false,
    );
    0
}

// ---------------------------------------------------------------------------
// Dentry-only hooks: same argument layout for all three methods.
// ---------------------------------------------------------------------------

macro_rules! dentry_hook {
    (
        $lsm:ident, $fentry:ident, $kprobe:ident,
        $symbol:literal, $dentry:expr, $dir:expr, $op:expr
    ) => {
        #[lsm(hook = $symbol)]
        pub fn $lsm(ctx: LsmContext) -> i32 {
            helpers::bump(stats::FILE_HOOK);
            let dir = match $dir {
                Some(index) => lsm_arg(&ctx, index),
                None => core::ptr::null(),
            };
            helpers::verdict(
                handle_dentry(
                    lsm_arg(&ctx, $dentry),
                    dir,
                    $op,
                    event_source::LSM,
                    ctx.as_ptr(),
                    true,
                )
                .unwrap_or(false),
            )
        }

        #[fentry(function = $symbol)]
        pub fn $fentry(ctx: FEntryContext) -> i32 {
            helpers::bump(stats::FILE_HOOK);
            let dir = match $dir {
                Some(index) => ctx.arg::<*const u8>(index),
                None => core::ptr::null(),
            };
            let _ = handle_dentry(
                ctx.arg::<*const u8>($dentry),
                dir,
                $op,
                event_source::FENTRY,
                ctx.as_ptr(),
                false,
            );
            0
        }

        #[kprobe(function = $symbol)]
        pub fn $kprobe(ctx: ProbeContext) -> i32 {
            helpers::bump(stats::FILE_HOOK);
            let dir = match $dir {
                Some(index) => probe_arg(&ctx, index),
                None => core::ptr::null(),
            };
            let _ = handle_dentry(
                probe_arg(&ctx, $dentry),
                dir,
                $op,
                event_source::KPROBE,
                ctx.as_ptr(),
                false,
            );
            0
        }
    };
}

dentry_hook!(
    inode_unlink_lsm,
    inode_unlink_fentry,
    inode_unlink_kprobe,
    "security_inode_unlink",
    1usize,
    Some(0usize),
    file_event_op::UNLINK
);

dentry_hook!(
    inode_create_lsm,
    inode_create_fentry,
    inode_create_kprobe,
    "security_inode_create",
    1usize,
    Some(0usize),
    file_event_op::CREATE
);

// ---------------------------------------------------------------------------
// `inode_setattr`: `chown`, `truncate`, and (only when `path_chmod` is not
// attached) `chmod`. `iattr.ia_valid` decides; timestamps-only changes emit
// nothing and chmod is deduplicated through `CONFIG.dedupe_chmod`.
// ---------------------------------------------------------------------------

#[lsm(hook = "inode_setattr")]
#[inline(always)]
pub fn inode_setattr_lsm(ctx: LsmContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    let (_, _, blocked) = inode_setattr_impl(
        lsm_arg(&ctx, 0),
        lsm_arg(&ctx, 1),
        event_source::LSM,
        ctx.as_ptr(),
        true,
    );
    helpers::verdict(blocked)
}

/// LSM variant for kernels whose `bpf_lsm_inode_setattr` takes a leading
/// `struct mnt_idmap *`. Only the variant matching the kernel BTF is loaded.
#[lsm(hook = "inode_setattr")]
#[inline(always)]
pub fn inode_setattr_lsm_idmap(ctx: LsmContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    let (_, _, blocked) = inode_setattr_impl(
        lsm_arg(&ctx, 1),
        lsm_arg(&ctx, 2),
        event_source::LSM,
        ctx.as_ptr(),
        true,
    );
    helpers::verdict(blocked)
}

#[fentry(function = "security_inode_setattr")]
#[inline(always)]
pub fn inode_setattr_fentry(ctx: FEntryContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    let _ = inode_setattr_impl(
        ctx.arg::<*const u8>(0),
        ctx.arg::<*const u8>(1),
        event_source::FENTRY,
        ctx.as_ptr(),
        false,
    );
    0
}

/// fentry variant for a `security_inode_setattr(idmap, dentry, attr)` kernel.
#[fentry(function = "security_inode_setattr")]
#[inline(always)]
pub fn inode_setattr_fentry_idmap(ctx: FEntryContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    let _ = inode_setattr_impl(
        ctx.arg::<*const u8>(1),
        ctx.arg::<*const u8>(2),
        event_source::FENTRY,
        ctx.as_ptr(),
        false,
    );
    0
}

#[kprobe(function = "security_inode_setattr")]
#[inline(always)]
pub fn inode_setattr_kprobe(ctx: ProbeContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    let _ = inode_setattr_impl(
        probe_arg(&ctx, 0),
        probe_arg(&ctx, 1),
        event_source::KPROBE,
        ctx.as_ptr(),
        false,
    );
    0
}

/// kprobe variant for a `security_inode_setattr(idmap, dentry, attr)` kernel.
#[kprobe(function = "security_inode_setattr")]
#[inline(always)]
pub fn inode_setattr_kprobe_idmap(ctx: ProbeContext) -> i32 {
    helpers::bump(stats::FILE_HOOK);
    let _ = inode_setattr_impl(
        probe_arg(&ctx, 1),
        probe_arg(&ctx, 2),
        event_source::KPROBE,
        ctx.as_ptr(),
        false,
    );
    0
}
