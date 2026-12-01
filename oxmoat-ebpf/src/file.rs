//! G3/G4: file hooks in observe mode, for every attach method in DESIGN §14.
//!
//! Each method is a separate program (`*_lsm`, `*_fentry`, `*_kprobe`) so the
//! loader can load only the ones in the `AttachPlan`; an unsupported program
//! type never reaches the verifier. Paths are matched as inodes
//! (`WATCH_INODES`); the parent directory is matched too. Every hook returns 0
//! (allow) on any internal error.

use core::ffi::c_void;

use aya_ebpf::macros::{fentry, kprobe, lsm};
use aya_ebpf::programs::{FEntryContext, LsmContext, ProbeContext};
use aya_ebpf::EbpfContext;
use oxmoat_common::{
    consts, event_source, file_event_op, file_op, fmode, rule_action, setattr_op, stats, Action,
    EventKind, FileEvent, KernelOffsets, WatchRule, CONTAINER_RULE_ID_BASE,
};

use crate::helpers;

// ---------------------------------------------------------------------------
// Shared logic. Callers normalize their hook arguments to pointers so all
// methods emit identical records.
// ---------------------------------------------------------------------------

#[inline(always)]
fn file_open_impl(file: *const u8, source: u8, ctx: *mut c_void, can_block: bool) -> bool {
    if helpers::is_agent() || file.is_null() {
        return false;
    }
    let Some(config) = helpers::config_ref() else {
        return false;
    };
    let mode = helpers::read_u32(file, config.offsets.file_f_mode).unwrap_or(0);
    let op = if mode & fmode::WRITE != 0 {
        file_event_op::WRITE
    } else {
        file_event_op::READ
    };
    let deny = can_block && helpers::enforcement_active(config);
    let mut blocked = handle_file(file, op, source, ctx, deny).unwrap_or(false);
    if let Some(dentry) = dentry_from_file(file, &config.offsets) {
        blocked |= check_container(dentry, op, source, ctx, deny);
    }
    blocked
}

#[inline(always)]
fn inode_rename_impl(
    old_dentry: *const u8,
    new_dentry: *const u8,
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
    let deny = can_block && helpers::enforcement_active(config);
    let mut blocked = handle_dentry_with(
        old_dentry,
        core::ptr::null(),
        file_event_op::RENAME,
        source,
        ctx,
        deny,
    )
    .unwrap_or(false);
    if !new_dentry.is_null() {
        blocked |= handle_dentry_with(
            new_dentry,
            core::ptr::null(),
            file_event_op::RENAME,
            source,
            ctx,
            deny,
        )
        .unwrap_or(false);
    }
    blocked
}

#[inline(always)]
fn path_chmod_impl(path: *const u8, source: u8, ctx: *mut c_void, can_block: bool) -> bool {
    if helpers::is_agent() || path.is_null() {
        return false;
    }
    let Some(config) = helpers::config_ref() else {
        return false;
    };
    let offsets = &config.offsets;
    let deny = can_block && helpers::enforcement_active(config);
    let Some(dentry) = dentry_from_path(path, offsets) else {
        return false;
    };
    let mut blocked = check_container(dentry, file_event_op::CHMOD, source, ctx, deny);
    if let Some(rule) = helpers::watch_dentry(dentry, offsets) {
        // No `bpf_d_path`: the helper is rejected outside sleepable hooks on
        // kernels before 6.8, and a sleepable LSM program may not read
        // `PATH_SCRATCH`/`STATS`. User space resolves the path from the
        // watched-inode map (DESIGN §5.4), as it already does for every other
        // file hook.
        let (dev, ino) = helpers::event_key();
        blocked |= emit_matched(
            file_event_op::CHMOD,
            dev,
            ino,
            rule,
            None,
            source,
            ctx,
            deny,
        );
    }
    blocked
}

#[inline(always)]
fn handle_file(file: *const u8, op: u32, source: u8, ctx: *mut c_void, deny: bool) -> Option<bool> {
    let config = helpers::config_ref()?;
    let offsets = &config.offsets;
    if helpers::file_inode_key(file, offsets) {
        helpers::save_event_key();
        if let Some(rule) = helpers::watch_rule_current() {
            let (dev, ino) = helpers::event_key();
            return Some(emit_matched(op, dev, ino, rule, None, source, ctx, deny));
        }
    }
    // Not the file itself: try the containing directory.
    let dentry = dentry_from_file(file, offsets)?;
    let rule = helpers::watch_dentry(dentry, offsets)?;
    let (dev, ino) = helpers::event_key();
    Some(emit_matched(op, dev, ino, rule, None, source, ctx, deny))
}

#[inline(always)]
fn handle_dentry_with(
    dentry: *const u8,
    dir: *const u8,
    op: u32,
    source: u8,
    ctx: *mut c_void,
    deny: bool,
) -> Option<bool> {
    // No `dentry.is_null() && dir.is_null()` here: LLVM lowers a null test on
    // two pointers to `ptr | ptr`, which the verifier rejects. The fallback
    // below checks `dir` only when `dentry` produced no match.
    let config = helpers::config_ref()?;
    let offsets = &config.offsets;
    let mut blocked = if dentry.is_null() {
        false
    } else {
        check_container(dentry, op, source, ctx, deny)
    };
    let matched = if dentry.is_null() {
        None
    } else {
        helpers::watch_dentry(dentry, offsets)
    };
    let rule = match matched {
        Some(rule) => rule,
        None => {
            // Negative dentry or no rule on the object: use the directory.
            if dir.is_null() || !helpers::set_inode_key(dir, offsets) {
                return Some(blocked);
            }
            helpers::save_event_key();
            let Some(rule) = helpers::watch_rule_current() else {
                return Some(blocked);
            };
            rule
        }
    };
    // `create`, `unlink` and `rename` carry the dentry name. The event's
    // `(dev, ino)` is the parent directory, so user space can join the two
    // without the soon-to-be-deleted inode→path entry (DESIGN §5.4).
    let named = matches!(
        op,
        file_event_op::CREATE | file_event_op::UNLINK | file_event_op::RENAME
    );
    let name = if named && !dentry.is_null() {
        Some(dentry)
    } else {
        None
    };
    if name.is_some() && helpers::parent_inode_key(dentry, offsets) {
        helpers::save_event_key();
    }
    let (dev, ino) = helpers::event_key();
    blocked |= emit_matched(op, dev, ino, rule, name, source, ctx, deny);
    Some(blocked)
}

/// Wrapper for hook entries: applies the agent filter and the enforcement
/// decision once, then runs the shared body.
#[inline(always)]
fn handle_dentry(
    dentry: *const u8,
    dir: *const u8,
    op: u32,
    source: u8,
    ctx: *mut c_void,
    can_block: bool,
) -> Option<bool> {
    if helpers::is_agent() {
        return None;
    }
    let config = helpers::config_ref()?;
    let deny = can_block && helpers::enforcement_active(config);
    handle_dentry_with(dentry, dir, op, source, ctx, deny)
}

/// `name_dentry` is set for `inode_create`/`unlink`/`rename` so the new file
/// name travels with the event; user space fills the rest of the path from the
/// watched-inode map (DESIGN §5.4).
#[inline(always)]
fn emit_matched(
    op: u32,
    dev: u64,
    ino: u64,
    rule: WatchRule,
    name_dentry: Option<*const u8>,
    source: u8,
    ctx: *mut c_void,
    deny: bool,
) -> bool {
    if rule.flags & op_mask(op) == 0 {
        return false;
    }
    if helpers::exe_allowed(rule.rule_id) {
        return false;
    }
    // `deny` already includes the mode/break-glass/pid-rail decision; only LSM
    // hooks pass a true-capable value.
    let blocked = deny && rule.action != rule_action::OBSERVE;
    // `FileEvent` is 352 bytes; build it inside the ring-buffer reservation so
    // it never lands on the 512-byte BPF stack.
    let Some(mut entry) = helpers::reserve::<FileEvent>() else {
        helpers::dropped();
        return false;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::File, source);
    // Branchless: a second `if blocked` arm in every emit path multiplies the
    // verifier states of the large LSM hooks (DESIGN §19.1).
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    event.op = op;
    event.rule_id = rule.rule_id;
    event.dev = dev;
    event.ino = ino;
    helpers::zero_bytes(&mut event.path);
    if let Some(dentry) = name_dentry {
        if let Some(config) = helpers::config_ref() {
            let _ = helpers::dentry_name(dentry, &config.offsets, &mut event.path);
        }
    }
    helpers::bump(stats::FILE_MATCH);
    helpers::bump_if(stats::BLOCKED, blocked);
    helpers::commit_with_context(entry, ctx);
    blocked
}

/// Map a single file operation to the rule op bitmask.
#[inline(always)]
fn op_mask(op: u32) -> u32 {
    match op {
        file_event_op::READ => file_op::READ,
        file_event_op::WRITE => file_op::WRITE,
        file_event_op::UNLINK => file_op::UNLINK,
        file_event_op::RENAME => file_op::RENAME,
        file_event_op::CHMOD => file_op::CHMOD,
        file_event_op::CHOWN => file_op::CHOWN,
        file_event_op::CREATE => file_op::CREATE,
        file_event_op::TRUNCATE => file_op::TRUNCATE,
        _ => 0,
    }
}

/// First `CONTAINER_PATH_RULES` entry matching `path` for `op`.
///
/// The prefix is compared through two 64-bit FNV-1a hashes computed for every
/// prefix length in one pass (`fill_prefix_hashes`), so the verifier sees no
/// nested byte loop. A 128-bit match plus the exact component-boundary check
/// makes a false positive effectively impossible.
#[inline(always)]
fn container_rule(
    op: u32,
    path: &[u8],
    path_len: usize,
    hash1: &[u64; consts::HASH_SLOTS],
    hash2: &[u64; consts::HASH_SLOTS],
) -> Option<(u32, u8)> {
    let mask = op_mask(op);
    if mask == 0 {
        return None;
    }
    let mut index = 0u32;
    while index < consts::CONTAINER_PATH_RULES_MAX {
        if let Some(rule) = crate::CONTAINER_PATH_RULES.get_ptr(index) {
            // SAFETY: the array map value is owned by the kernel and valid.
            let rule = unsafe { &*rule };
            let stored = rule.len as usize;
            // Mask first: the verifier sees a constant range for every index
            // derived from map data. Kernels before 6.8 otherwise lose it at
            // `path.get(len)` and reject with off=65535. A prefix may be
            // exactly PREFIX_BYTES long, so the mask is 0xff and `slot` is
            // clamped (0..=PREFIX_BYTES) instead of wrapped.
            let len = stored & 0xff;
            let slot = len.min(consts::PREFIX_BYTES);
            if stored > 0
                && stored == len
                && len > 0
                && len <= consts::PREFIX_BYTES
                && len <= path_len
                && rule.ops_mask & mask != 0
                && (path_len == len || path.get(len) == Some(&b'/'))
                && hash1[slot] == rule.hash1
                && hash2[slot] == rule.hash2
            {
                return Some((index, rule.action));
            }
        }
        index += 1;
    }
    None
}

/// Emit a `file` event for an in-container path rule. The path lives in
/// `PATH_SCRATCH.bytes` (already rooted at the task root, zero-filled past its
/// length) and is copied into the ring-buffer reservation with one helper call:
/// a byte loop here would be inlined once per hook variant and become the
/// dominant verifier cost.
#[inline(always)]
fn emit_container(
    op: u32,
    index: u32,
    action: u8,
    source: u8,
    ctx: *mut c_void,
    deny: bool,
) -> bool {
    // Container path blocking is LSM-only (DESIGN §5.5).
    let blocked = deny && u32::from(action) != rule_action::OBSERVE;
    let Some(mut entry) = helpers::reserve::<FileEvent>() else {
        helpers::dropped();
        return false;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::File, source);
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    event.op = op;
    event.rule_id = CONTAINER_RULE_ID_BASE | index;
    event.dev = 0;
    event.ino = 0;
    let copied = match crate::PATH_SCRATCH.get_ptr(0) {
        Some(scratch) => {
            // SAFETY: per-CPU map value owned by this CPU. The whole 256-byte
            // window is valid; `dentry_path` zero-filled the bytes past the
            // path, so the record stays NUL-terminated.
            let bytes = unsafe { &(*scratch).bytes };
            unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_buf(bytes.as_ptr(), &mut event.path) }
                .is_ok()
        }
        None => false,
    };
    if !copied {
        helpers::zero_bytes(&mut event.path);
    }
    helpers::bump(stats::FILE_MATCH);
    helpers::bump_if(stats::BLOCKED, blocked);
    helpers::commit_with_context(entry, ctx);
    blocked
}

/// Evaluate the in-container path rules for `dentry` (DESIGN §5.5).
///
/// This is a BPF-to-BPF subprogram with **scalar arguments only** (the dentry
/// address and the operation) and a packed scalar result:
/// `(index + 1) << 32 | action << 8`, or 0 for no match. Keeping the path
/// walk and the rule loop in one static subprogram means the verifier checks
/// them once instead of once per inline call site, and kernels before 6.8 —
/// which reject global subprogs with pointer arguments — load it unchanged.
/// The caller emits the event, because ring-buffer submission needs the
/// program context.
#[inline(never)]
fn container_check(dentry: u64, op: u32) -> u64 {
    let dentry = dentry as *const u8;
    if dentry.is_null() || helpers::is_agent() {
        return 0;
    }
    let Some(config) = helpers::config_ref() else {
        return 0;
    };
    if !helpers::in_container(config) {
        return 0;
    }
    let Some(scratch) = crate::PATH_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: per-CPU array entry owned by the current CPU; no other program
    // runs on this CPU concurrently.
    let oxmoat_common::PathScratch {
        bytes,
        hash1,
        hash2,
        ..
    } = unsafe { &mut *scratch };
    let len = helpers::dentry_path_scratch(dentry as u64) as usize;
    if len == 0 {
        return 0;
    }
    helpers::fill_prefix_hashes(bytes, hash1, hash2);
    let Some((index, action)) = container_rule(op, bytes, len, hash1, hash2) else {
        return 0;
    };
    ((u64::from(index) + 1) << 32) | (u64::from(action) << 8)
}

/// Run the container rule check and emit an event when it matched.
#[inline(always)]
fn check_container(dentry: *const u8, op: u32, source: u8, ctx: *mut c_void, deny: bool) -> bool {
    let hit = container_check(dentry as u64, op);
    if hit == 0 {
        return false;
    }
    let index = ((hit >> 32) as u32) - 1;
    let action = ((hit >> 8) & 0xff) as u8;
    emit_container(op, index, action, source, ctx, deny)
}

#[inline(always)]
fn dentry_from_path(path: *const u8, offsets: &KernelOffsets) -> Option<*const u8> {
    if path.is_null() {
        return None;
    }
    helpers::read_ptr(path, offsets.path_dentry)
}

#[inline(always)]
fn dentry_from_file(file: *const u8, offsets: &KernelOffsets) -> Option<*const u8> {
    if file.is_null() {
        return None;
    }
    // `struct file.f_path` is an embedded `struct path`, not a pointer; its
    // first member is the dentry at `path.dentry`.
    if !KernelOffsets::is_present(offsets.file_f_path)
        || !KernelOffsets::is_present(offsets.path_dentry)
    {
        return None;
    }
    let path = file.wrapping_add(offsets.file_f_path as usize);
    helpers::read_ptr(path, offsets.path_dentry)
}

// ---------------------------------------------------------------------------
// Argument access per method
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

#[inline(always)]
fn inode_setattr_impl(
    dentry: *const u8,
    attr: *const u8,
    source: u8,
    ctx: *mut c_void,
    can_block: bool,
) -> (u32, u32, bool) {
    if helpers::is_agent() || dentry.is_null() || attr.is_null() {
        return (0, 0, false);
    }
    let Some(config) = helpers::config_ref() else {
        return (0, 0, false);
    };
    let Some(ia_valid) = helpers::read_u32(attr, config.offsets.iattr_ia_valid) else {
        return (0, 0, false);
    };
    let Some(op) = setattr_op(ia_valid, config.dedupe_chmod != 0) else {
        return (ia_valid, 0, false);
    };
    let deny = can_block && helpers::enforcement_active(config);
    let blocked =
        handle_dentry_with(dentry, core::ptr::null(), op, source, ctx, deny).unwrap_or(false);
    (ia_valid, op, blocked)
}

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
