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

#[inline(always)]
pub(crate) fn lsm_verdict(class: u32) -> i32 {
    let Some(config) = helpers::config_ref() else {
        return 0;
    };
    if helpers::is_agent() {
        return 0;
    }
    let blocked = deny(config, helpers::lsm_enforcement(class));
    if blocked {
        helpers::bump(stats::BLOCKED);
    }
    helpers::verdict(blocked)
}
