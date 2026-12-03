//! Compile a validated [`Policy`] into plain map entries for the loader.
//!
//! Compilation is pure: no filesystem access and no inode resolution (the
//! loader expands globs to `(dev, ino)` keys at runtime). Syscall numbers are
//! resolved for exactly one target architecture.

use std::collections::BTreeMap;

use oxmoat_common::syscall_action;
use serde::{Deserialize, Serialize};

use super::{
    ssh_file_rule, ArgOperator, ContainerExec, FileOp, FileRule, MinEnforcement, Mode, Output,
    Policy, PolicyError, PolicyInfo, RuleAction, Scope, Severity, SyscallArgMatch,
};
use crate::syscalls::Arch;

impl Policy {
    /// Validate and compile for `arch`.
    #[tracing::instrument(skip_all, fields(arch = %arch))]
    pub fn compile(&self, arch: Arch) -> Result<CompiledPolicy, PolicyError> {
        self.validate()?;
        compile(self, arch)
    }
}

/// `SYSCALL_FILTER` entry. Only non-zero levels are emitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallFilterEntry {
    pub nr: u16,
    pub action: u8,
}

/// One `(rule, syscall)` pair, carrying the effective scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSyscallRule {
    pub rule: String,
    pub syscall: String,
    /// Native syscall number.
    pub nr: u16,
    pub scope: Scope,
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<SyscallArgMatch>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
    /// Policy bits that must all be in the runtime enforce mask.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub policy_bits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_enforcement: Option<MinEnforcement>,
    #[serde(default)]
    pub policy: String,
    /// Effective mode before a runtime switch.
    #[serde(default)]
    pub mode: Mode,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// `SYSCALL_ARG_MATCH` / `ENFORCE_ARG_MATCH` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledArgMatch {
    pub nr: u16,
    pub index: u8,
    pub operator: ArgOperator,
    pub value: u64,
}

/// Built-in rule for 32-bit compat syscalls (DESIGN §23.2). There is no
/// per-number compat model: every compat syscall is one anomalous event and,
/// when a syscall enforcement hook is attached, one denial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledCompatGuard {
    pub rule: String,
    pub action: RuleAction,
    pub scope: Scope,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub policy_bits: u64,
    #[serde(default)]
    pub mode: Mode,
}

/// Built-in rules for the Firecracker jail detectors (DESIGN §27.3). F1/F3
/// deny the operation; F5 is kill-only because the kernel has no LSM hook for
/// every namespace syscall. All three are `block` rules, so the default
/// `audit` mode only reports `would_block`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFirecrackerGuard {
    pub exec: CompiledFirecrackerRule,
    pub file: CompiledFirecrackerRule,
    pub syscall: CompiledFirecrackerRule,
}

/// One built-in firecracker enforcement decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFirecrackerRule {
    pub rule: String,
    pub action: RuleAction,
    pub scope: Scope,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub policy_bits: u64,
    #[serde(default)]
    pub mode: Mode,
}

impl Default for CompiledFirecrackerRule {
    fn default() -> Self {
        Self {
            rule: String::new(),
            action: RuleAction::Observe,
            scope: Scope::All,
            policy_bits: 0,
            mode: Mode::Audit,
        }
    }
}

impl Default for CompiledFirecrackerGuard {
    fn default() -> Self {
        Self {
            exec: CompiledFirecrackerRule {
                rule: "builtin-firecracker-exec".to_owned(),
                action: RuleAction::Block,
                ..CompiledFirecrackerRule::default()
            },
            file: CompiledFirecrackerRule {
                rule: "builtin-firecracker-file".to_owned(),
                action: RuleAction::Block,
                ..CompiledFirecrackerRule::default()
            },
            syscall: CompiledFirecrackerRule {
                rule: "builtin-firecracker-syscall".to_owned(),
                action: RuleAction::Block,
                ..CompiledFirecrackerRule::default()
            },
        }
    }
}

impl CompiledFirecrackerGuard {
    /// `(exec, file, syscall)` policy bits for `CONFIG`.
    #[must_use]
    pub fn bits(&self) -> (u64, u64, u64) {
        (
            self.exec.policy_bits,
            self.file.policy_bits,
            self.syscall.policy_bits,
        )
    }
}

/// `ENFORCE` map entry for a syscall with a `block`/`kill` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSyscallEnforcement {
    pub nr: u16,
    pub action: RuleAction,
    pub scope: Scope,
    /// `oxmoat_common::pack_enforcement` value written to the map.
    pub packed: u64,
    /// OR of the policies whose block rule covers this syscall.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub policy_bits: u64,
}

/// `WATCH_INODES` entries for one file rule. The loader resolves `paths` to
/// inode keys and writes one map entry per inode using `id` as `rule_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFileRule {
    pub id: u32,
    pub name: String,
    pub paths: Vec<String>,
    pub ops: Vec<FileOp>,
    pub ops_mask: u32,
    pub allow_exe: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_exe: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    pub action: RuleAction,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub policy_bits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_enforcement: Option<MinEnforcement>,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub mode: Mode,
}

/// `CONTAINER_PATH_RULES` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledContainerPathRule {
    pub index: u16,
    pub name: String,
    pub prefix: String,
    pub ops_mask: u32,
    pub action: RuleAction,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub policy_bits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_enforcement: Option<MinEnforcement>,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub mode: Mode,
}

impl CompiledContainerPathRule {
    /// Kernel `CONTAINER_PATH_RULES` entry. Trailing slashes are dropped so
    /// `/usr/bin/` and `/usr/bin` behave identically; `/` stays `/`.
    #[must_use]
    pub fn map_entry(&self) -> oxmoat_common::PathRule {
        let mut entry = oxmoat_common::PathRule {
            prefix: [0u8; oxmoat_common::consts::PREFIX_BYTES],
            ops_mask: self.ops_mask,
            len: 0,
            action: self.action.to_common() as u8,
            _pad: 0,
            hash1: 0,
            hash2: 0,
            policy_bits: self.policy_bits,
        };
        let trimmed = self.prefix.trim_end_matches('/');
        let normalized = if trimmed.is_empty() { "/" } else { trimmed };
        let bytes = normalized.as_bytes();
        let len = bytes.len().min(oxmoat_common::consts::PREFIX_BYTES);
        entry.prefix[..len].copy_from_slice(&bytes[..len]);
        entry.len = len as u16;
        entry.hash1 = oxmoat_common::prefix_hash1(&bytes[..len]);
        entry.hash2 = oxmoat_common::prefix_hash2(&bytes[..len]);
        entry
    }
}

/// `ssh` section in compiled form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSsh {
    pub config: bool,
    pub auth: bool,
}

/// The complete output of compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    pub arch: Arch,
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// Effective agent-level mode (most conservative input).
    pub mode: Mode,
    /// The built-in 32-bit compat guard (DESIGN §23.2).
    pub compat_guard: CompiledCompatGuard,
    /// Built-in Firecracker jail enforcement decisions (DESIGN §27.3).
    #[serde(default)]
    pub firecracker_guard: CompiledFirecrackerGuard,
    /// The agent enabled Firecracker detection; `sys_enter` must stay attached
    /// so jailed anomalous syscalls are observable even with no syscall rule.
    #[serde(default)]
    pub firecracker_enabled: bool,
    /// Per-document level and identity (DESIGN §16.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyInfo>,
    /// Effective mode per policy, mutable at runtime.
    #[serde(default)]
    pub policy_modes: BTreeMap<String, Mode>,
    /// Effective mode per rule at load time (updated on a switch).
    #[serde(default)]
    pub rule_modes: BTreeMap<String, Mode>,
    /// Rule name → owning policy name.
    #[serde(default)]
    pub rule_policies: BTreeMap<String, String>,
    /// Rule name → enforcement rung chosen by the attach plan.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub enforce_methods: BTreeMap<String, String>,
    /// Bitmask of policies currently enforcing.
    #[serde(default)]
    pub policy_mask: u64,
    pub scope: Scope,
    pub output: Vec<Output>,
    pub syscall_filter: Vec<SyscallFilterEntry>,
    pub syscall_rules: Vec<CompiledSyscallRule>,
    /// Per-syscall enforcement (`block`/`kill`) entries.
    pub syscall_enforcement: Vec<CompiledSyscallEnforcement>,
    /// `SYSCALL_ARG_MATCH` entries (observation filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syscall_arg_matches: Vec<CompiledArgMatch>,
    /// `ENFORCE_ARG_MATCH` entries (kprobe override filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforce_arg_matches: Vec<CompiledArgMatch>,
    pub file_rules: Vec<CompiledFileRule>,
    pub container_path_rules: Vec<CompiledContainerPathRule>,
    pub ssh: CompiledSsh,
    pub container_exec: ContainerExec,
    /// Mirror of `Policy.requireEnforcement`.
    #[serde(default)]
    pub require_enforcement: bool,
    /// Rules downgraded to `observe` because no strong attach method exists;
    /// their events carry `would_block: true` (DESIGN §14.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub downgraded_rules: Vec<String>,
}

impl CompiledPolicy {
    /// Recompute the kernel mask and the effective mode of every rule.
    pub fn refresh_modes(&mut self) {
        let mut mask = 0u64;
        if self.mode == Mode::Enforce {
            for policy in &self.policies {
                if self.policy_modes.get(&policy.name).copied() == Some(Mode::Enforce) {
                    mask |= 1u64 << (policy.id.saturating_sub(1));
                }
            }
        }
        self.policy_mask = mask;
        self.rule_modes.clear();
        let mut record = |name: &str, bits: u64| {
            let mode = if self.mode == Mode::Enforce && bits & mask != 0 {
                Mode::Enforce
            } else {
                Mode::Audit
            };
            self.rule_modes.insert(name.to_owned(), mode);
        };
        for rule in &self.file_rules {
            record(&rule.name, rule.policy_bits);
        }
        for rule in &self.container_path_rules {
            record(&rule.name, rule.policy_bits);
        }
        for rule in &self.syscall_rules {
            record(&rule.rule, rule.policy_bits);
        }
        record("container-exec", self.container_exec.policy_bits);
        record(
            "ssh-config",
            if self.ssh.config {
                self.policies
                    .iter()
                    .filter(|policy| self.policy_modes.get(&policy.name) == Some(&Mode::Enforce))
                    .fold(0, |bits, policy| {
                        bits | (1u64 << (policy.id.saturating_sub(1)))
                    })
            } else {
                0
            },
        );
        record("builtin-no-32bit", self.compat_guard.policy_bits);
        record(
            &self.firecracker_guard.exec.rule,
            self.firecracker_guard.exec.policy_bits,
        );
        record(
            &self.firecracker_guard.file.rule,
            self.firecracker_guard.file.policy_bits,
        );
        record(
            &self.firecracker_guard.syscall.rule,
            self.firecracker_guard.syscall.policy_bits,
        );
        for rule in &mut self.file_rules {
            rule.mode = self
                .rule_modes
                .get(&rule.name)
                .copied()
                .unwrap_or(Mode::Audit);
        }
        for rule in &mut self.container_path_rules {
            rule.mode = self
                .rule_modes
                .get(&rule.name)
                .copied()
                .unwrap_or(Mode::Audit);
        }
        for rule in &mut self.syscall_rules {
            rule.mode = self
                .rule_modes
                .get(&rule.rule)
                .copied()
                .unwrap_or(Mode::Audit);
        }
        self.compat_guard.mode = self
            .rule_modes
            .get(&self.compat_guard.rule)
            .copied()
            .unwrap_or(Mode::Audit);
        for guard in [
            &mut self.firecracker_guard.exec,
            &mut self.firecracker_guard.file,
            &mut self.firecracker_guard.syscall,
        ] {
            guard.mode = self
                .rule_modes
                .get(&guard.rule)
                .copied()
                .unwrap_or(Mode::Audit);
        }
    }

    /// Agent-level switch (CLI, config, or `oxmoat mode set`).
    pub fn set_agent_mode(&mut self, mode: Mode) {
        self.mode = mode;
        self.refresh_modes();
    }

    /// Per-policy switch. Returns false when the policy name is unknown.
    pub fn set_policy_mode(&mut self, policy: &str, mode: Mode) -> bool {
        if !self.policy_modes.contains_key(policy) {
            return false;
        }
        self.policy_modes.insert(policy.to_owned(), mode);
        self.refresh_modes();
        true
    }

    /// Effective mode of one rule.
    #[must_use]
    pub fn rule_mode(&self, rule: &str) -> Mode {
        self.rule_modes.get(rule).copied().unwrap_or(Mode::Audit)
    }

    /// Apply `oxmoat.dev/min-enforcement`: a rule whose chosen rung is weaker
    /// than its minimum loses its policy bits (audit) and is returned for a
    /// WARN/metric. Never silently enforces less than the policy asked for.
    pub fn apply_min_enforcement(&mut self, methods: &BTreeMap<String, String>) -> Vec<String> {
        let satisfied = |name: &str, min: Option<MinEnforcement>| -> bool {
            let Some(min) = min else {
                return true;
            };
            let Some(method) = methods.get(name) else {
                return true;
            };
            let method = match method.as_str() {
                "lsm" => crate::caps::EnforceMethod::Lsm,
                "fmod_ret" => crate::caps::EnforceMethod::FmodRet,
                "kprobe_override" => crate::caps::EnforceMethod::KprobeOverride,
                "kill" => crate::caps::EnforceMethod::KillOnly,
                _ => crate::caps::EnforceMethod::Audit,
            };
            min.satisfied_by(method)
        };
        let mut downgraded = Vec::new();
        for rule in &mut self.file_rules {
            if !satisfied(&rule.name, rule.min_enforcement) {
                rule.policy_bits = 0;
                downgraded.push(rule.name.clone());
            }
        }
        for rule in &mut self.container_path_rules {
            if !satisfied(&rule.name, rule.min_enforcement) {
                rule.policy_bits = 0;
                downgraded.push(rule.name.clone());
            }
        }
        for rule in &mut self.syscall_rules {
            if !satisfied(&rule.rule, rule.min_enforcement) {
                rule.policy_bits = 0;
                downgraded.push(rule.rule.clone());
            }
        }
        if !satisfied("container-exec", self.container_exec.min_enforcement) {
            self.container_exec.policy_bits = 0;
            downgraded.push("container-exec".to_owned());
        }
        // Recompute the packed ENFORCE values from the surviving bits.
        for entry in &mut self.syscall_enforcement {
            let bits: u64 = self
                .syscall_rules
                .iter()
                .filter(|rule| rule.nr == entry.nr && rule.action != RuleAction::Observe)
                .fold(0u64, |bits, rule| bits | rule.policy_bits);
            entry.policy_bits = bits;
            entry.packed = oxmoat_common::pack_enforcement(
                rule_action(entry.action),
                scope_value(entry.scope),
                bits,
            );
        }
        downgraded.sort();
        downgraded.dedup();
        self.refresh_modes();
        downgraded
    }

    /// Policy bits the kernel requires for one rule.
    #[must_use]
    pub fn rule_bits(&self, rule: &str) -> u64 {
        if rule == "container-exec" {
            return self.container_exec.policy_bits;
        }
        if rule == self.compat_guard.rule {
            return self.compat_guard.policy_bits;
        }
        for guard in [
            &self.firecracker_guard.exec,
            &self.firecracker_guard.file,
            &self.firecracker_guard.syscall,
        ] {
            if rule == guard.rule {
                return guard.policy_bits;
            }
        }
        self.file_rules
            .iter()
            .find(|candidate| candidate.name == rule)
            .map(|candidate| candidate.policy_bits)
            .or_else(|| {
                self.container_path_rules
                    .iter()
                    .find(|candidate| candidate.name == rule)
                    .map(|candidate| candidate.policy_bits)
            })
            .or_else(|| {
                self.syscall_rules
                    .iter()
                    .find(|candidate| candidate.rule == rule)
                    .map(|candidate| candidate.policy_bits)
            })
            .unwrap_or(0)
    }
}

fn compile(policy: &Policy, arch: Arch) -> Result<CompiledPolicy, PolicyError> {
    let mut filter = BTreeMap::<u16, u8>::new();
    let mut rule_policies = BTreeMap::<String, String>::new();
    let mut policy_modes = BTreeMap::<String, Mode>::new();
    let synthetic = policy.policies.is_empty();
    let synthetic_name = policy.name.clone().unwrap_or_else(|| "policy".to_owned());
    let bits_for = |bits: u64, selector: Option<Mode>, action: RuleAction| -> u64 {
        if bits != 0 {
            bits
        } else if synthetic && action != RuleAction::Observe && selector != Some(Mode::Audit) {
            1
        } else {
            bits
        }
    };
    for info in &policy.policies {
        policy_modes.insert(info.name.clone(), info.mode);
        for rule in &info.rules {
            rule_policies.insert(rule.clone(), info.name.clone());
        }
    }
    if synthetic {
        policy_modes.insert(synthetic_name.clone(), policy.mode);
    }
    // Built-in rules are not owned by a policy document; the label is stable
    // for metrics and `/readyz` (OBSERVABILITY.md).
    rule_policies.insert("builtin-no-32bit".to_owned(), "builtin".to_owned());
    for rule in [
        "builtin-firecracker-exec",
        "builtin-firecracker-file",
        "builtin-firecracker-syscall",
    ] {
        rule_policies.insert(rule.to_owned(), "builtin".to_owned());
    }
    let owner = |name: &str| rule_policies.get(name).cloned().unwrap_or_default();
    let initial_mode = |bits: u64| {
        let mask = if synthetic {
            if policy.mode == Mode::Enforce {
                1u64
            } else {
                0
            }
        } else {
            policy
                .policies
                .iter()
                .filter(|info| info.mode == Mode::Enforce)
                .fold(0u64, |mask, info| {
                    mask | (1u64 << (info.id.saturating_sub(1)))
                })
        };
        if policy.mode == Mode::Enforce && bits & mask != 0 {
            Mode::Enforce
        } else {
            Mode::Audit
        }
    };

    for name in &policy.syscalls.observe {
        let Some(nr) = arch.nr(name) else {
            tracing::warn!(
                arch = %arch,
                syscall = %name,
                "syscall does not exist on this architecture; skipped for this target"
            );
            continue;
        };
        raise_level(&mut filter, nr, syscall_action::OBSERVE);
    }

    let mut syscall_rules = Vec::new();
    for rule in &policy.syscalls.rules {
        let scope = rule.scope.unwrap_or(policy.scope);
        let mut emitted = 0usize;
        for name in &rule.syscalls {
            let Some(nr) = arch.nr(name) else {
                tracing::warn!(
                    rule = %rule.name,
                    arch = %arch,
                    syscall = %name,
                    "syscall does not exist on this architecture; rule skipped for this target"
                );
                continue;
            };
            emitted += 1;
            let bits = bits_for(rule.policy_bits, rule.selector_mode, rule.action);
            raise_level(&mut filter, nr, rule.action.syscall_level());
            syscall_rules.push(CompiledSyscallRule {
                rule: rule.name.clone(),
                syscall: name.clone(),
                nr,
                scope,
                action: rule.action,
                arg: rule.arg,
                suppress: rule.suppress,
                policy_bits: bits,
                min_enforcement: rule.min_enforcement,
                policy: if synthetic {
                    synthetic_name.clone()
                } else {
                    owner(&rule.name)
                },
                mode: initial_mode(bits),
            });
        }
        if emitted == 0 {
            tracing::warn!(rule = %rule.name, arch = %arch, "rule has no syscalls on this architecture");
        }
    }

    let mut file_rules = Vec::new();
    let mut next_id = 1u32;
    for rule in &policy.files {
        let mut compiled = compile_file_rule(rule, next_id, false);
        compiled.policy_bits = bits_for(rule.policy_bits, rule.selector_mode, rule.action);
        compiled.min_enforcement = rule.min_enforcement;
        compiled.mode = initial_mode(compiled.policy_bits);
        compiled.policy = if synthetic {
            synthetic_name.clone()
        } else {
            owner(&rule.name)
        };
        file_rules.push(compiled);
        next_id += 1;
    }
    if policy.ssh.config {
        let mut builtin = ssh_file_rule();
        builtin.policy_bits = bits_for(policy.ssh_policy_bits, None, RuleAction::Observe);
        let mut compiled = compile_file_rule(&builtin, next_id, true);
        compiled.policy_bits = builtin.policy_bits;
        compiled.mode = initial_mode(builtin.policy_bits);
        // The ssh-config rule is built in, not owned by a policy document;
        // give the metric a stable, non-empty label (OBSERVABILITY.md).
        let policy = owner(&builtin.name);
        compiled.policy = if policy.is_empty() {
            "builtin".to_owned()
        } else {
            policy
        };
        file_rules.push(compiled);
    }

    let mut container_path_rules = Vec::new();
    for rule in &policy.container_paths {
        for prefix in &rule.prefixes {
            container_path_rules.push(CompiledContainerPathRule {
                index: container_path_rules.len() as u16,
                name: rule.name.clone(),
                prefix: prefix.clone(),
                ops_mask: ops_mask(&rule.ops),
                action: rule.action,
                severity: rule.severity,
                suppress: rule.suppress,
                policy_bits: bits_for(rule.policy_bits, rule.selector_mode, rule.action),
                min_enforcement: rule.min_enforcement,
                policy: if synthetic {
                    synthetic_name.clone()
                } else {
                    owner(&rule.name)
                },
                mode: initial_mode(bits_for(rule.policy_bits, rule.selector_mode, rule.action)),
            });
        }
    }

    let mut enforce = BTreeMap::<u16, (RuleAction, Scope, u64)>::new();
    for rule in &syscall_rules {
        let action = rule.action;
        if !blocks(action) {
            continue;
        }
        let entry = enforce.entry(rule.nr).or_insert((action, rule.scope, 0));
        entry.2 |= rule.policy_bits;
        if action == RuleAction::Kill {
            entry.0 = RuleAction::Kill;
        }
        if entry.1 != rule.scope {
            // Two scopes overlap on this syscall only when they cover every
            // task; a single map value cannot express a partial union.
            entry.1 = Scope::All;
        }
    }

    let mut syscall_arg_matches = BTreeMap::<u16, CompiledArgMatch>::new();
    let mut enforce_arg_matches = BTreeMap::<u16, CompiledArgMatch>::new();
    for rule in &syscall_rules {
        let Some(arg) = rule.arg else {
            continue;
        };
        let entry = CompiledArgMatch {
            nr: rule.nr,
            index: arg.index,
            operator: arg.operator,
            value: arg.value,
        };
        syscall_arg_matches.entry(rule.nr).or_insert(entry);
        if blocks(rule.action) {
            enforce_arg_matches.entry(rule.nr).or_insert(entry);
        }
    }

    let mut compiled = CompiledPolicy {
        arch,
        api_version: policy.api_version.clone(),
        mode: policy.mode,
        compat_guard: CompiledCompatGuard {
            rule: "builtin-no-32bit".to_owned(),
            action: RuleAction::Block,
            scope: Scope::All,
            policy_bits: if synthetic {
                1
            } else {
                policy.policies.iter().fold(0u64, |bits, info| {
                    bits | (1u64 << (info.id.saturating_sub(1)))
                })
            },
            mode: Mode::Audit,
        },
        firecracker_enabled: false,
        firecracker_guard: CompiledFirecrackerGuard {
            exec: CompiledFirecrackerRule {
                rule: "builtin-firecracker-exec".to_owned(),
                action: RuleAction::Block,
                scope: Scope::All,
                policy_bits: if synthetic {
                    1
                } else {
                    policy.policies.iter().fold(0u64, |bits, info| {
                        bits | (1u64 << (info.id.saturating_sub(1)))
                    })
                },
                mode: Mode::Audit,
            },
            file: CompiledFirecrackerRule {
                rule: "builtin-firecracker-file".to_owned(),
                action: RuleAction::Block,
                scope: Scope::All,
                policy_bits: if synthetic {
                    1
                } else {
                    policy.policies.iter().fold(0u64, |bits, info| {
                        bits | (1u64 << (info.id.saturating_sub(1)))
                    })
                },
                mode: Mode::Audit,
            },
            syscall: CompiledFirecrackerRule {
                rule: "builtin-firecracker-syscall".to_owned(),
                action: RuleAction::Block,
                scope: Scope::All,
                policy_bits: if synthetic {
                    1
                } else {
                    policy.policies.iter().fold(0u64, |bits, info| {
                        bits | (1u64 << (info.id.saturating_sub(1)))
                    })
                },
                mode: Mode::Audit,
            },
        },
        policies: if synthetic {
            vec![PolicyInfo {
                id: 1,
                name: synthetic_name,
                source: None,
                format: policy.format.clone(),
                mode: policy.mode,
                require_enforcement: policy.require_enforcement,
                min_enforcement: policy.min_enforcement,
                owner: policy.owner.clone(),
                runbook: policy.runbook.clone(),
                sha256: policy.sha256.clone(),
                rules: Vec::new(),
                rule_counts: BTreeMap::new(),
            }]
        } else {
            policy.policies.clone()
        },
        policy_modes,
        rule_modes: BTreeMap::new(),
        rule_policies,
        enforce_methods: BTreeMap::new(),
        policy_mask: 0,
        scope: policy.scope,
        output: policy.output.clone(),
        syscall_filter: filter
            .into_iter()
            .map(|(nr, action)| SyscallFilterEntry { nr, action })
            .collect(),
        syscall_rules,
        syscall_enforcement: enforce
            .into_iter()
            .map(
                |(nr, (action, scope, policy_bits))| CompiledSyscallEnforcement {
                    nr,
                    action,
                    scope,
                    packed: oxmoat_common::pack_enforcement(
                        rule_action(action),
                        scope_value(scope),
                        policy_bits,
                    ),
                    policy_bits,
                },
            )
            .collect(),
        syscall_arg_matches: syscall_arg_matches.into_values().collect(),
        enforce_arg_matches: enforce_arg_matches.into_values().collect(),
        file_rules,
        container_path_rules,
        ssh: CompiledSsh {
            config: policy.ssh.config,
            auth: policy.ssh.auth,
        },
        container_exec: policy.container_exec.clone(),
        require_enforcement: policy.require_enforcement,
        downgraded_rules: Vec::new(),
    };
    compiled.refresh_modes();
    Ok(compiled)
}

fn blocks(action: RuleAction) -> bool {
    !matches!(action, RuleAction::Observe)
}

const fn rule_action(action: RuleAction) -> u32 {
    use oxmoat_common::rule_action as common;
    match action {
        RuleAction::Observe => common::OBSERVE,
        RuleAction::Block => common::BLOCK,
        RuleAction::Kill => common::KILL,
    }
}

const fn scope_value(scope: Scope) -> u8 {
    scope.to_common() as u8
}

fn raise_level(filter: &mut BTreeMap<u16, u8>, nr: u16, level: u8) {
    filter
        .entry(nr)
        .and_modify(|current| *current = (*current).max(level))
        .or_insert(level);
}

fn compile_file_rule(rule: &FileRule, id: u32, builtin: bool) -> CompiledFileRule {
    CompiledFileRule {
        id,
        name: rule.name.clone(),
        paths: rule.paths.clone(),
        ops: rule.ops.clone(),
        ops_mask: ops_mask(&rule.ops),
        allow_exe: rule.allow_exe.clone(),
        match_exe: rule.match_exe.clone(),
        exclude_paths: rule.exclude_paths.clone(),
        action: rule.action,
        severity: rule.severity,
        builtin,
        suppress: rule.suppress,
        policy_bits: 0,
        min_enforcement: rule.min_enforcement,
        policy: String::new(),
        mode: Mode::Audit,
    }
}

fn ops_mask(ops: &[FileOp]) -> u32 {
    ops.iter().fold(0, |mask, op| mask | op.mask())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
"#;

    fn parse(extra: &str) -> Policy {
        let text = format!("{BASE}{extra}");
        Policy::from_yaml_str(&text).unwrap()
    }

    #[test]
    fn syscall_filter_uses_highest_level() {
        let policy = parse(
            r#"
syscalls:
  observe: [bpf, ptrace]
  rules:
    - name: no-ptrace
      syscalls: [ptrace]
      action: block
"#,
        );
        let compiled = policy.compile(Arch::X86_64).unwrap();
        assert_eq!(
            compiled.syscall_filter,
            vec![
                SyscallFilterEntry { nr: 101, action: 2 },
                SyscallFilterEntry { nr: 321, action: 1 },
            ]
        );
        assert_eq!(compiled.syscall_rules.len(), 1);
        assert_eq!(compiled.syscall_rules[0].scope, Scope::All);
    }

    #[test]
    fn syscall_enforcement_is_packed_per_number() {
        let policy = parse(
            r#"
scope: containers
syscalls:
  observe: [ptrace]
  rules:
    - name: no-ptrace
      syscalls: [ptrace]
      action: block
    - name: no-kexec
      syscalls: [kexec_load]
      action: kill
"#,
        );
        let compiled = policy.compile(Arch::X86_64).unwrap();
        assert_eq!(compiled.syscall_enforcement.len(), 2);
        let ptrace = compiled
            .syscall_enforcement
            .iter()
            .find(|entry| entry.nr == 101)
            .unwrap();
        assert_eq!(ptrace.action, RuleAction::Block);
        assert_eq!(ptrace.scope, Scope::Containers);
        assert_eq!(
            ptrace.packed,
            oxmoat_common::pack_enforcement(oxmoat_common::rule_action::BLOCK, 1, 1)
        );
        let kexec = compiled
            .syscall_enforcement
            .iter()
            .find(|entry| entry.nr == 246)
            .unwrap();
        assert_eq!(kexec.action, RuleAction::Kill);
        assert_eq!(
            kexec.packed,
            oxmoat_common::pack_enforcement(oxmoat_common::rule_action::KILL, 1, 1)
        );
    }

    #[test]
    fn observe_only_rules_do_not_create_enforcement_entries() {
        let policy = parse(
            r#"
syscalls:
  observe: [ptrace, mount]
  rules:
    - name: watch-ptrace
      syscalls: [ptrace]
      action: observe
"#,
        );
        assert!(policy
            .compile(Arch::X86_64)
            .unwrap()
            .syscall_enforcement
            .is_empty());
    }

    #[test]
    fn syscall_rule_scope_defaults_to_policy_scope() {
        let policy = parse(
            r#"
scope: containers
syscalls:
  rules:
    - name: no-ptrace
      syscalls: [ptrace]
      action: block
"#,
        );
        let compiled = policy.compile(Arch::Aarch64).unwrap();
        assert_eq!(compiled.syscall_rules[0].scope, Scope::Containers);
        assert_eq!(compiled.syscall_rules[0].nr, 117);
    }

    #[test]
    fn arch_specific_syscall_is_skipped_not_rejected() {
        // DESIGN §23.1: `open` does not exist on aarch64; the policy stays
        // valid and the syscall is skipped for that target with a WARN.
        let policy = parse(
            r#"
syscalls:
  observe: [open]
"#,
        );
        // x86_64 has native open (2); aarch64 has no compat table any more.
        assert_eq!(
            policy.compile(Arch::X86_64).unwrap().syscall_filter.len(),
            1
        );
        assert!(policy
            .compile(Arch::Aarch64)
            .unwrap()
            .syscall_filter
            .is_empty());
    }

    #[test]
    fn file_rule_ids_and_masks() {
        let policy = parse(
            r#"
files:
  - name: pki
    paths: ["/etc/kubernetes/pki/**"]
    ops: [read, write]
    allow_exe: [/usr/bin/kubelet]
    action: observe
    severity: critical
ssh:
  config: true
"#,
        );
        let compiled = policy.compile(Arch::X86_64).unwrap();
        assert_eq!(compiled.file_rules.len(), 2);
        assert_eq!(compiled.file_rules[0].id, 1);
        assert_eq!(
            compiled.file_rules[0].ops_mask,
            oxmoat_common::file_op::READ | oxmoat_common::file_op::WRITE
        );
        assert_eq!(compiled.file_rules[0].severity, Severity::Critical);
        assert!(!compiled.file_rules[0].builtin);

        let ssh = &compiled.file_rules[1];
        assert_eq!(ssh.id, 2);
        assert_eq!(ssh.name, "ssh-config");
        assert!(ssh.builtin);
        assert_eq!(ssh.severity, Severity::High);
        assert_eq!(
            ssh.ops_mask,
            oxmoat_common::file_op::WRITE
                | oxmoat_common::file_op::RENAME
                | oxmoat_common::file_op::UNLINK
                | oxmoat_common::file_op::CHMOD
                | oxmoat_common::file_op::CHOWN
        );
        assert!(!compiled.ssh.auth);
    }

    #[test]
    fn container_paths_get_unique_indices() {
        let policy = parse(
            r#"
containerPaths:
  - name: bins
    prefixes: [/bin, /sbin]
    ops: [write]
    action: observe
    severity: high
"#,
        );
        let compiled = policy.compile(Arch::X86_64).unwrap();
        assert_eq!(compiled.container_path_rules.len(), 2);
        assert_eq!(compiled.container_path_rules[0].index, 0);
        assert_eq!(compiled.container_path_rules[1].index, 1);
    }

    #[test]
    fn container_path_entries_normalize_slashes() {
        let policy = parse(
            r#"
containerPaths:
  - name: bins
    prefixes: ["/usr/bin/", "/"]
    ops: [write]
    action: observe
"#,
        );
        let compiled = policy.compile(Arch::X86_64).unwrap();
        let entry = compiled.container_path_rules[0].map_entry();
        assert_eq!(entry.len, 8);
        assert_eq!(&entry.prefix[..8], b"/usr/bin");
        assert_eq!(entry.hash1, oxmoat_common::prefix_hash1(b"/usr/bin"));
        assert_eq!(entry.hash2, oxmoat_common::prefix_hash2(b"/usr/bin"));
        assert_eq!(entry.action, oxmoat_common::rule_action::OBSERVE as u8);
        let root = compiled.container_path_rules[1].map_entry();
        assert_eq!(root.len, 1);
        assert_eq!(root.prefix[0], b'/');
    }

    #[test]
    fn compiled_policy_is_serializable() {
        let policy = parse(
            r#"
mode: enforce
ssh:
  config: true
  auth: true
containerExec:
  action: block
  ignore_parent_comm: [ci-runner]
"#,
        );
        let compiled = policy.compile(Arch::X86_64).unwrap();
        let json = serde_json::to_value(&compiled).unwrap();
        assert_eq!(json["arch"], "x86_64");
        assert_eq!(json["mode"], "enforce");
        assert_eq!(json["ssh"]["config"], true);
        assert_eq!(json["ssh"]["auth"], true);
        assert_eq!(json["container_exec"]["action"], "block");
        assert_eq!(
            json["file_rules"][0]["builtin"],
            serde_json::Value::Bool(true)
        );
    }

    #[test]
    fn audit_and_enforce_policies_resolve_per_rule() {
        let text = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: audit-read
    paths: ["/tmp/audit-read"]
    ops: [read]
    action: block
---
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
files:
  - name: enforce-read
    paths: ["/tmp/enforce-read"]
    ops: [read]
    action: block
"#;
        let documents = crate::policy::parse_documents(text).unwrap();
        let loaded = crate::policy::merge_documents(&documents).unwrap();
        let mut compiled = loaded.policy.compile(Arch::X86_64).unwrap();
        assert_eq!(compiled.mode, Mode::Audit, "merged policy check mode");
        compiled.set_agent_mode(Mode::Enforce);
        assert_eq!(compiled.rule_mode("audit-read"), Mode::Audit);
        assert_eq!(compiled.rule_mode("enforce-read"), Mode::Enforce);
        assert_eq!(compiled.policy_mask, 0b10);
    }

    #[test]
    fn runtime_switch_promotes_only_the_selected_policy() {
        let text = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: a
    paths: ["/tmp/a"]
    ops: [read]
    action: block
---
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: b
    paths: ["/tmp/b"]
    ops: [read]
    action: block
"#;
        let documents = crate::policy::parse_documents(text).unwrap();
        let loaded = crate::policy::merge_documents(&documents).unwrap();
        let mut compiled = loaded.policy.compile(Arch::X86_64).unwrap();
        compiled.set_agent_mode(Mode::Enforce);
        assert_eq!(compiled.rule_mode("a"), Mode::Audit);
        assert!(compiled.set_policy_mode("native-0", Mode::Enforce));
        assert_eq!(compiled.rule_mode("a"), Mode::Enforce);
        assert_eq!(compiled.rule_mode("b"), Mode::Audit);
        assert!(!compiled.set_policy_mode("missing", Mode::Enforce));
    }

    #[test]
    fn min_enforcement_downgrades_a_weak_rung() {
        let text = r#"
mode: enforce
files:
  - name: needs-lsm
    paths: ["/tmp/needs-lsm"]
    ops: [read]
    action: block
"#;
        let mut policy = parse(text);
        policy.min_enforcement = Some(MinEnforcement::Lsm);
        policy.files[0].min_enforcement = Some(MinEnforcement::Lsm);
        let mut compiled = policy.compile(Arch::X86_64).unwrap();
        let mut methods = BTreeMap::new();
        methods.insert("needs-lsm".to_owned(), "fmod_ret".to_owned());
        let downgraded = compiled.apply_min_enforcement(&methods);
        assert_eq!(downgraded, vec!["needs-lsm".to_owned()]);
        assert_eq!(compiled.file_rules[0].policy_bits, 0);
        assert_eq!(compiled.rule_mode("needs-lsm"), Mode::Audit);
        methods.insert("needs-lsm".to_owned(), "lsm".to_owned());
        let mut policy = parse(text);
        policy.files[0].min_enforcement = Some(MinEnforcement::Lsm);
        let mut compiled = policy.compile(Arch::X86_64).unwrap();
        assert!(compiled.apply_min_enforcement(&methods).is_empty());
        assert_eq!(compiled.rule_mode("needs-lsm"), Mode::Enforce);
    }
    #[test]
    fn compat_option_is_rejected() {
        let text = format!("{BASE}compat: auto\n");
        let err = Policy::from_yaml_str(&text).unwrap_err();
        assert!(
            err.to_string().contains("32-bit compat is not supported"),
            "{err}"
        );
    }

    #[test]
    fn compat_guard_is_a_builtin_block_rule() {
        let compiled = parse("mode: enforce\n").compile(Arch::X86_64).unwrap();
        assert_eq!(compiled.compat_guard.rule, "builtin-no-32bit");
        assert_eq!(compiled.compat_guard.action, RuleAction::Block);
        assert_eq!(compiled.rule_mode("builtin-no-32bit"), Mode::Enforce);
        assert_eq!(compiled.compat_guard.mode, Mode::Enforce);
        // The default is audit: the guard alerts, it does not block.
        let audit = parse("").compile(Arch::X86_64).unwrap();
        assert_eq!(audit.rule_mode("builtin-no-32bit"), Mode::Audit);
    }

    #[test]
    fn firecracker_guards_are_builtin_and_follow_the_mode() {
        let compiled = parse("mode: enforce\n").compile(Arch::X86_64).unwrap();
        for guard in [
            &compiled.firecracker_guard.exec,
            &compiled.firecracker_guard.file,
            &compiled.firecracker_guard.syscall,
        ] {
            assert_eq!(guard.action, RuleAction::Block);
            assert_eq!(
                compiled.rule_policies.get(&guard.rule).map(String::as_str),
                Some("builtin")
            );
            assert_eq!(compiled.rule_mode(&guard.rule), Mode::Enforce);
            assert_eq!(compiled.rule_bits(&guard.rule), guard.policy_bits);
        }
        let audit = parse("").compile(Arch::X86_64).unwrap();
        for rule in [
            "builtin-firecracker-exec",
            "builtin-firecracker-file",
            "builtin-firecracker-syscall",
        ] {
            assert_eq!(audit.rule_mode(rule), Mode::Audit);
        }
    }

    #[test]
    fn builtin_ssh_rule_has_a_stable_policy_label() {
        let policy = parse("ssh:\n  config: true\n");
        let compiled = policy.compile(Arch::X86_64).unwrap();
        let rule = compiled
            .file_rules
            .iter()
            .find(|rule| rule.name == "ssh-config")
            .expect("ssh-config rule");
        assert_eq!(rule.policy, "builtin");
    }
}
