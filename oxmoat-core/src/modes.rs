//! Runtime mode resolution (DESIGN §16.1).
//!
//! A rule enforces only when the agent level, its policy level, and its
//! selector level all resolve to `enforce`. The kernel receives one policy
//! bitmask (`POLICY_MASK`); this module recomputes that mask and the effective
//! mode per rule when `oxmoat mode set` changes a level at runtime.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::policy::Mode;

/// One rule's policy ownership and eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSlot {
    pub rule: String,
    pub policy: String,
    /// Policy bits the rule requires; `0` means a selector keeps it in audit.
    pub bits: u64,
}

/// Mutable mode state shared by the event handler, the control socket and the
/// metrics endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeState {
    pub agent: Mode,
    /// Policy name → policy-level mode (annotation or runtime override).
    pub policies: BTreeMap<String, Mode>,
    pub rules: Vec<RuleSlot>,
    /// Effective mode per rule.
    pub rule_modes: BTreeMap<String, Mode>,
    /// Bitmask written to `POLICY_MASK`.
    pub mask: u64,
    /// Policy name → one-based bit index.
    pub policy_bits: BTreeMap<String, u64>,
}

impl ModeState {
    /// Build from the compiled policy's policy list and rule slots.
    #[must_use]
    pub fn new(agent: Mode, policies: &[(String, Mode)], rules: &[RuleSlot]) -> Self {
        let mut state = Self {
            agent,
            policies: policies.iter().cloned().collect(),
            rules: rules.to_vec(),
            rule_modes: BTreeMap::new(),
            mask: 0,
            policy_bits: policies
                .iter()
                .enumerate()
                .map(|(index, (name, _))| (name.clone(), 1u64 << index.min(63)))
                .collect(),
        };
        state.refresh();
        state
    }

    fn refresh(&mut self) {
        let mut mask = 0u64;
        if self.agent == Mode::Enforce {
            for (name, mode) in &self.policies {
                if *mode == Mode::Enforce {
                    if let Some(bit) = self.policy_bits.get(name) {
                        mask |= *bit;
                    }
                }
            }
        }
        self.mask = mask;
        self.rule_modes.clear();
        for slot in &self.rules {
            let mode = if self.agent == Mode::Enforce && slot.bits & mask != 0 {
                Mode::Enforce
            } else {
                Mode::Audit
            };
            self.rule_modes.insert(slot.rule.clone(), mode);
        }
    }

    /// Agent-level switch. Returns the previous mode.
    pub fn set_agent(&mut self, mode: Mode) -> Mode {
        let previous = self.agent;
        self.agent = mode;
        self.refresh();
        previous
    }

    /// Policy-level switch. Returns the previous mode, or `None` when the
    /// policy name is unknown.
    pub fn set_policy(&mut self, policy: &str, mode: Mode) -> Option<Mode> {
        let previous = *self.policies.get(policy)?;
        self.policies.insert(policy.to_owned(), mode);
        self.refresh();
        Some(previous)
    }

    /// Effective mode of one rule.
    #[must_use]
    pub fn rule_mode(&self, rule: &str) -> Mode {
        self.rule_modes.get(rule).copied().unwrap_or(Mode::Audit)
    }

    /// Whether any rule enforces.
    #[must_use]
    pub fn any_enforcing(&self) -> bool {
        self.rule_modes.values().any(|mode| *mode == Mode::Enforce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots() -> Vec<RuleSlot> {
        vec![
            RuleSlot {
                rule: "a".to_owned(),
                policy: "pa".to_owned(),
                bits: 1,
            },
            RuleSlot {
                rule: "b".to_owned(),
                policy: "pb".to_owned(),
                bits: 2,
            },
            RuleSlot {
                rule: "audit-only".to_owned(),
                policy: "pa".to_owned(),
                bits: 0,
            },
        ]
    }

    fn policies() -> Vec<(String, Mode)> {
        vec![
            ("pa".to_owned(), Mode::Audit),
            ("pb".to_owned(), Mode::Enforce),
        ]
    }

    #[test]
    fn mixed_policies_resolve_per_rule() {
        let state = ModeState::new(Mode::Enforce, &policies(), &slots());
        assert_eq!(state.mask, 0b10);
        assert_eq!(state.rule_mode("a"), Mode::Audit);
        assert_eq!(state.rule_mode("b"), Mode::Enforce);
        assert_eq!(state.rule_mode("audit-only"), Mode::Audit);
    }

    #[test]
    fn agent_audit_caps_every_rule() {
        let state = ModeState::new(Mode::Audit, &policies(), &slots());
        assert_eq!(state.mask, 0);
        assert!(!state.any_enforcing());
    }

    #[test]
    fn runtime_policy_switch_recomputes() {
        let mut state = ModeState::new(Mode::Enforce, &policies(), &slots());
        assert_eq!(state.set_policy("pa", Mode::Enforce), Some(Mode::Audit));
        assert_eq!(state.rule_mode("a"), Mode::Enforce);
        assert_eq!(state.rule_mode("audit-only"), Mode::Audit);
        assert_eq!(state.set_policy("missing", Mode::Enforce), None);
        assert_eq!(state.set_agent(Mode::Audit), Mode::Enforce);
        assert!(!state.any_enforcing());
    }
}
