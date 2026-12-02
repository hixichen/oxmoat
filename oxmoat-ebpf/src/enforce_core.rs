//! Shared enforcement verdict code (DESIGN §16). The LSM, fmod_ret and
//! kprobe override shells all call these functions.

use oxmoat_common::{rule_action, stats, Config};

use crate::helpers;

#[inline(always)]
pub(crate) fn deny(config: &Config, value: Option<(u32, u8, u64)>) -> bool {
    let Some((action, scope, bits)) = value else {
        return false;
    };
    action == rule_action::BLOCK
        && helpers::rule_scope_allows(config, scope)
        && helpers::policy_enforces(bits)
        && helpers::enforcement_active(config)
}

/// The built-in `builtin-no-32bit` guard, evaluated with the same rails and
/// policy mask as every rule (DESIGN §23.2). Used by every syscall LSM shell
/// so a compat task is denied before its operation is any more specific.
#[inline(always)]
pub(crate) fn compat_verdict() -> i32 {
    let Some(config) = helpers::config_ref() else {
        return 0;
    };
    if helpers::is_agent() {
        return 0;
    }
    let blocked = config.compat_enforce_path != 0 && helpers::compat_guard_enforces(config);
    if blocked {
        helpers::bump(stats::BLOCKED);
    }
    helpers::verdict(blocked)
}

#[inline(always)]
pub(crate) fn lsm_verdict(class: u32) -> i32 {
    let Some(config) = helpers::config_ref() else {
        return 0;
    };
    if helpers::is_agent() {
        return 0;
    }
    let guard = config.compat_enforce_path != 0 && helpers::compat_guard_enforces(config);
    let blocked = guard || deny(config, helpers::lsm_enforcement(class));
    if blocked {
        helpers::bump(stats::BLOCKED);
    }
    helpers::verdict(blocked)
}
