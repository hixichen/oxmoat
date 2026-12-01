//! Compile a validated [`Policy`] into plain map entries for the loader.
//!
//! Compilation is pure: no filesystem access and no inode resolution (the
//! loader expands globs to `(dev, ino)` keys at runtime). Syscall numbers are
//! resolved for exactly one target architecture.

use std::collections::BTreeMap;

use oxmoat_common::syscall_action;
use serde::{Deserialize, Serialize};

use super::{
    ssh_file_rule, ArgOperator, ContainerExec, FileOp, FileRule, Mode, Output, Policy, PolicyError,
    RuleAction, Scope, Severity, SyscallArgMatch,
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
    pub nr: u16,
    pub scope: Scope,
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<SyscallArgMatch>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
}

/// `SYSCALL_ARG_MATCH` / `ENFORCE_ARG_MATCH` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledArgMatch {
    pub nr: u16,
    pub index: u8,
    pub operator: ArgOperator,
    pub value: u64,
}

/// `ENFORCE` map entry for a syscall with a `block`/`kill` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSyscallEnforcement {
    pub nr: u16,
    pub action: RuleAction,
    pub scope: Scope,
    /// `oxmoat_common::pack_enforcement` value written to the map.
    pub packed: u32,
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
    pub mode: Mode,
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

fn compile(policy: &Policy, arch: Arch) -> Result<CompiledPolicy, PolicyError> {
    let mut filter = BTreeMap::<u16, u8>::new();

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
            raise_level(&mut filter, nr, rule.action.syscall_level());
            syscall_rules.push(CompiledSyscallRule {
                rule: rule.name.clone(),
                syscall: name.clone(),
                nr,
                scope,
                action: rule.action,
                arg: rule.arg,
                suppress: rule.suppress,
            });
        }
        if emitted == 0 {
            tracing::warn!(rule = %rule.name, arch = %arch, "rule has no syscalls on this architecture");
        }
    }

    let mut file_rules = Vec::new();
    let mut next_id = 1u32;
    for rule in &policy.files {
        file_rules.push(compile_file_rule(rule, next_id, false));
        next_id += 1;
    }
    if policy.ssh.config {
        file_rules.push(compile_file_rule(&ssh_file_rule(), next_id, true));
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
            });
        }
    }

    let mut enforce = BTreeMap::<u16, (RuleAction, Scope)>::new();
    for rule in &syscall_rules {
        if !blocks(rule.action) {
            continue;
        }
        let entry = enforce.entry(rule.nr).or_insert((rule.action, rule.scope));
        if rule.action == RuleAction::Kill {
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

    Ok(CompiledPolicy {
        arch,
        api_version: policy.api_version.clone(),
        mode: policy.mode,
        scope: policy.scope,
        output: policy.output.clone(),
        syscall_filter: filter
            .into_iter()
            .map(|(nr, action)| SyscallFilterEntry { nr, action })
            .collect(),
        syscall_rules,
        syscall_enforcement: enforce
            .into_iter()
            .map(|(nr, (action, scope))| CompiledSyscallEnforcement {
                nr,
                action,
                scope,
                packed: oxmoat_common::pack_enforcement(rule_action(action), scope_value(scope)),
            })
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
    })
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
            oxmoat_common::pack_enforcement(oxmoat_common::rule_action::BLOCK, 1)
        );
        let kexec = compiled
            .syscall_enforcement
            .iter()
            .find(|entry| entry.nr == 246)
            .unwrap();
        assert_eq!(kexec.action, RuleAction::Kill);
        assert_eq!(
            kexec.packed,
            oxmoat_common::pack_enforcement(oxmoat_common::rule_action::KILL, 1)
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
        assert!(policy.compile(Arch::X86_64).unwrap().syscall_filter.len() == 1);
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
}
