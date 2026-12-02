//! Shared file-hook decision logic (DESIGN §14.3, §16).
//!
//! Included by the main eBPF object's attach shells and by the fmod_ret
//! object. All functions are `inline(always)` or scalar-argument subprograms
//! so both objects verify on 5.15–7.0.

use core::ffi::c_void;

use oxmoat_common::{
    consts, file_event_op, file_op, fmode, header_flags, rule_action, setattr_op, stats, Action,
    EventKind, FileEvent, KernelOffsets, WatchRule, CONTAINER_RULE_ID_BASE,
};

use crate::helpers;

#[inline(always)]
pub(crate) fn file_open_impl(
    file: *const u8,
    source: u8,
    ctx: *mut c_void,
    can_block: bool,
) -> bool {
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
    // In audit mode (the default) no verdict can fire: skip the task_flags
    // probe read that `enforcement_active` would do on every open.
    let deny = can_block && helpers::enforcement_possible(config);
    let mut blocked = handle_file(file, op, source, ctx, deny).unwrap_or(false);
    // Only read `file->f_path.dentry` when in-container path rules exist: this
    // is the hottest hook and the read was pure overhead on host-only nodes.
    if config.has_container_rules != 0 {
        if let Some(dentry) = dentry_from_file(file, &config.offsets) {
            blocked |= check_container(dentry, op, source, ctx, deny);
        }
    }
    blocked
}

#[inline(always)]
pub(crate) fn inode_rename_impl(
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
    // In audit mode (the default) no verdict can fire: skip the task_flags
    // probe read that `enforcement_active` would do on every open.
    let deny = can_block && helpers::enforcement_possible(config);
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
pub(crate) fn path_chmod_impl(
    path: *const u8,
    source: u8,
    ctx: *mut c_void,
    can_block: bool,
) -> bool {
    if helpers::is_agent() || path.is_null() {
        return false;
    }
    let Some(config) = helpers::config_ref() else {
        return false;
    };
    let offsets = &config.offsets;
    // In audit mode (the default) no verdict can fire: skip the task_flags
    // probe read that `enforcement_active` would do on every open.
    let deny = can_block && helpers::enforcement_possible(config);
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
pub(crate) fn handle_file(
    file: *const u8,
    op: u32,
    source: u8,
    ctx: *mut c_void,
    deny: bool,
) -> Option<bool> {
    let config = helpers::config_ref()?;
    let offsets = &config.offsets;
    if helpers::file_inode_key(file, offsets) {
        helpers::save_event_key();
        if let Some(rule) = helpers::watch_rule_current() {
            let (dev, ino) = helpers::event_key();
            return Some(emit_matched(op, dev, ino, rule, None, source, ctx, deny));
        }
    }
    // The file's inode missed. A file created or replaced after the last
    // rescan (cert rotation) is still covered by its watched parent directory;
    // skip the duplicate inode read in `watch_dentry`.
    let dentry = dentry_from_file(file, offsets)?;
    let rule = helpers::watch_parent(dentry, offsets)?;
    let (dev, ino) = helpers::event_key();
    // Carry the file name: `dev/ino` is the parent directory, so user space
    // joins the resolved parent with this name (a read after cert rotation
    // must still report ca.key, not the directory).
    Some(emit_matched(
        op,
        dev,
        ino,
        rule,
        Some(dentry),
        source,
        ctx,
        deny,
    ))
}

#[inline(always)]
pub(crate) fn handle_dentry_with(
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
pub(crate) fn handle_dentry(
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
    // In audit mode (the default) no verdict can fire: skip the task_flags
    // probe read that `enforcement_active` would do on every open.
    let deny = can_block && helpers::enforcement_possible(config);
    handle_dentry_with(dentry, dir, op, source, ctx, deny)
}

/// `name_dentry` is set for `inode_create`/`unlink`/`rename` so the new file
/// name travels with the event; user space fills the rest of the path from the
/// watched-inode map (DESIGN §5.4).
#[inline(always)]
pub(crate) fn emit_matched(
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
    let exe_match = helpers::exe_allowed(rule.rule_id);
    if rule.flags & oxmoat_common::watch_flags::REQUIRE_EXE != 0 {
        // Tetragon `matchBinaries In/Prefix`: only listed executables match.
        if !exe_match {
            return false;
        }
    } else if exe_match {
        // Native `allow_exe` / Tetragon `NotIn`: listed executables are exempt.
        return false;
    }
    // `deny` already includes the mode/break-glass/pid-rail decision; only LSM
    // hooks pass a true-capable value. The per-rule policy mask keeps an
    // audit policy's rule in audit even when another policy enforces
    // (DESIGN §16.1).
    let blocked =
        deny && rule.action != rule_action::OBSERVE && helpers::policy_enforces(rule.policy_bits);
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
    if blocked {
        // Exact decision-time mode for the user-space race (DESIGN §16.1).
        event.hdr.flags |= header_flags::ENFORCED_RULE;
    }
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
pub(crate) fn op_mask(op: u32) -> u32 {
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
pub(crate) fn container_rule(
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
pub(crate) fn emit_container(
    op: u32,
    index: u32,
    action: u8,
    policy_bits: u64,
    source: u8,
    ctx: *mut c_void,
    deny: bool,
) -> bool {
    // Container path blocking is LSM-only (DESIGN §5.5).
    let blocked =
        deny && u32::from(action) != rule_action::OBSERVE && helpers::policy_enforces(policy_bits);
    let Some(mut entry) = helpers::reserve::<FileEvent>() else {
        helpers::dropped();
        return false;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::File, source);
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    if blocked {
        event.hdr.flags |= header_flags::ENFORCED_RULE;
    }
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
pub(crate) fn container_check(dentry: u64, op: u32) -> u64 {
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
pub(crate) fn check_container(
    dentry: *const u8,
    op: u32,
    source: u8,
    ctx: *mut c_void,
    deny: bool,
) -> bool {
    let hit = container_check(dentry as u64, op);
    if hit == 0 {
        return false;
    }
    let index = ((hit >> 32) as u32) - 1;
    let action = ((hit >> 8) & 0xff) as u8;
    let policy_bits = crate::CONTAINER_PATH_RULES
        .get_ptr(index)
        .map_or(0, |rule| unsafe { (*rule).policy_bits });
    emit_container(op, index, action, policy_bits, source, ctx, deny)
}

#[inline(always)]
pub(crate) fn dentry_from_path(path: *const u8, offsets: &KernelOffsets) -> Option<*const u8> {
    if path.is_null() {
        return None;
    }
    helpers::read_ptr(path, offsets.path_dentry)
}

#[inline(always)]
pub(crate) fn dentry_from_file(file: *const u8, offsets: &KernelOffsets) -> Option<*const u8> {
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

#[inline(always)]
pub(crate) fn inode_setattr_impl(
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
    // In audit mode (the default) no verdict can fire: skip the task_flags
    // probe read that `enforcement_active` would do on every open.
    let deny = can_block && helpers::enforcement_possible(config);
    let blocked =
        handle_dentry_with(dentry, core::ptr::null(), op, source, ctx, deny).unwrap_or(false);
    (ia_valid, op, blocked)
}
