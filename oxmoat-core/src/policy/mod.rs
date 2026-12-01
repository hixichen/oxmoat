//! Policy schema, parsing, validation, and compilation (DESIGN §7).
//!
//! Everything in this module is pure and platform independent. The compiled
//! form is a set of plain map entries the Linux loader writes into BPF maps.

mod compile;

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use globset::Glob;
use oxmoat_common::consts;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::event::Severity;
use crate::syscalls;

pub use compile::{
    CompiledContainerPathRule, CompiledFileRule, CompiledPolicy, CompiledSsh,
    CompiledSyscallEnforcement, CompiledSyscallRule, SyscallFilterEntry,
};

/// The only accepted `apiVersion`.
pub const API_VERSION: &str = "oxmoat.dev/v1alpha1";
/// The only accepted `kind`.
pub const KIND: &str = "Policy";

/// Errors produced by parsing, validation, and compilation.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid policy YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError::Invalid(message.into())
}

/// Enforcement mode. Defaults to `audit` (DESIGN §5.3).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Audit,
    Enforce,
}

impl Mode {
    #[must_use]
    pub const fn to_common(self) -> oxmoat_common::Mode {
        match self {
            Self::Audit => oxmoat_common::Mode::Audit,
            Self::Enforce => oxmoat_common::Mode::Enforce,
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        })
    }
}

/// Where events are evaluated: host, containers, or everything.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    All,
    Containers,
    Host,
}

impl Scope {
    #[must_use]
    pub const fn to_common(self) -> oxmoat_common::Scope {
        match self {
            Self::All => oxmoat_common::Scope::All,
            Self::Containers => oxmoat_common::Scope::Containers,
            Self::Host => oxmoat_common::Scope::Host,
        }
    }

    /// Whether a process in `mnt_ns` belongs to this scope. `host_mnt_ns == 0`
    /// means the host namespace is unknown, so only `All` matches.
    #[must_use]
    pub const fn matches_mnt_ns(self, mnt_ns: u32, host_mnt_ns: u32) -> bool {
        match self {
            Self::All => true,
            Self::Containers => host_mnt_ns != 0 && mnt_ns != 0 && mnt_ns != host_mnt_ns,
            Self::Host => host_mnt_ns != 0 && mnt_ns == host_mnt_ns,
        }
    }

    /// Two scopes overlap if a process can match both.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::All, _)
                | (_, Self::All)
                | (Self::Containers, Self::Containers)
                | (Self::Host, Self::Host)
        )
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::All => "all",
            Self::Containers => "containers",
            Self::Host => "host",
        })
    }
}

/// What a rule does when it matches.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    #[default]
    Observe,
    Block,
    Kill,
}

impl RuleAction {
    /// `oxmoat_common::rule_action` value (watched-inode maps).
    #[must_use]
    pub const fn to_common(self) -> u32 {
        match self {
            Self::Observe => oxmoat_common::rule_action::OBSERVE,
            Self::Block => oxmoat_common::rule_action::BLOCK,
            Self::Kill => oxmoat_common::rule_action::KILL,
        }
    }

    /// `SYSCALL_FILTER` value (`oxmoat_common::syscall_action`).
    #[must_use]
    pub const fn syscall_level(self) -> u8 {
        match self {
            Self::Observe => oxmoat_common::syscall_action::OBSERVE,
            Self::Block | Self::Kill => oxmoat_common::syscall_action::ENFORCE,
        }
    }
}

impl fmt::Display for RuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Observe => "observe",
            Self::Block => "block",
            Self::Kill => "kill",
        })
    }
}

/// File operation selector used by `files` and `containerPaths` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileOp {
    Read,
    Write,
    Rename,
    Unlink,
    Chmod,
    Chown,
    Create,
    Truncate,
}

impl FileOp {
    #[must_use]
    pub const fn mask(self) -> u32 {
        match self {
            Self::Read => oxmoat_common::file_op::READ,
            Self::Write => oxmoat_common::file_op::WRITE,
            Self::Rename => oxmoat_common::file_op::RENAME,
            Self::Unlink => oxmoat_common::file_op::UNLINK,
            Self::Chmod => oxmoat_common::file_op::CHMOD,
            Self::Chown => oxmoat_common::file_op::CHOWN,
            Self::Create => oxmoat_common::file_op::CREATE,
            Self::Truncate => oxmoat_common::file_op::TRUNCATE,
        }
    }
}

impl fmt::Display for FileOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Rename => "rename",
            Self::Unlink => "unlink",
            Self::Chmod => "chmod",
            Self::Chown => "chown",
            Self::Create => "create",
            Self::Truncate => "truncate",
        })
    }
}

/// One output sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Output {
    Stdout(StdoutSink),
    File(FileSink),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StdoutSink {
    Stdout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSink {
    pub file: PathBuf,
}

fn default_output() -> Vec<Output> {
    vec![Output::Stdout(StdoutSink::Stdout)]
}

/// `syscalls` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Syscalls {
    #[serde(default)]
    pub observe: Vec<String>,
    #[serde(default)]
    pub rules: Vec<SyscallRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyscallRule {
    pub name: String,
    pub syscalls: Vec<String>,
    #[serde(default)]
    pub scope: Option<Scope>,
    pub action: RuleAction,
}

/// A host file watch rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub name: String,
    pub paths: Vec<String>,
    pub ops: Vec<FileOp>,
    #[serde(default)]
    pub allow_exe: Vec<String>,
    pub action: RuleAction,
    #[serde(default)]
    pub severity: Severity,
}

/// A path-prefix rule evaluated inside containers (DESIGN §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerPathRule {
    pub name: String,
    pub prefixes: Vec<String>,
    pub ops: Vec<FileOp>,
    pub action: RuleAction,
    #[serde(default)]
    pub severity: Severity,
}

/// `ssh` section.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    #[serde(default)]
    pub config: bool,
    #[serde(default)]
    pub auth: bool,
}

/// `containerExec` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerExec {
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default)]
    pub ignore_parent_comm: Vec<String>,
}

/// The parsed policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "default_output")]
    pub output: Vec<Output>,
    #[serde(default)]
    pub syscalls: Syscalls,
    #[serde(default)]
    pub files: Vec<FileRule>,
    #[serde(default, rename = "containerPaths")]
    pub container_paths: Vec<ContainerPathRule>,
    #[serde(default)]
    pub ssh: Ssh,
    #[serde(default, rename = "containerExec")]
    pub container_exec: ContainerExec,
    /// Refuse to start if a `block`/`kill` rule cannot be enforced by the
    /// available attach methods (DESIGN §14.2).
    #[serde(default, rename = "requireEnforcement")]
    pub require_enforcement: bool,
}

impl Policy {
    /// Read, parse, and validate a policy file.
    #[tracing::instrument(skip_all, fields(path = %path.display()))]
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let text = fs::read_to_string(path).map_err(|source| PolicyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_yaml_str(&text)
    }

    /// Parse and validate a policy document.
    #[tracing::instrument(skip_all, fields(bytes = text.len()))]
    pub fn from_yaml_str(text: &str) -> Result<Self, PolicyError> {
        let policy: Self = serde_yaml::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validate cross-field invariants. Called by [`Policy::compile`] as well,
    /// so callers that hold a `Policy` directly cannot bypass it.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.api_version != API_VERSION {
            return Err(invalid(format!(
                "unsupported apiVersion {:?} (expected {API_VERSION:?})",
                self.api_version
            )));
        }
        if self.kind != KIND {
            return Err(invalid(format!(
                "unsupported kind {:?} (expected {KIND:?})",
                self.kind
            )));
        }
        if self.output.is_empty() {
            return Err(invalid("output must list at least one sink"));
        }
        for output in &self.output {
            if let Output::File(sink) = output {
                require_absolute("output.file", &sink.file)?;
            }
        }

        let mut names = BTreeSet::new();

        validate_syscall_list("syscalls.observe", &self.syscalls.observe)?;
        for rule in &self.syscalls.rules {
            register_name(&mut names, &rule.name)?;
            if rule.syscalls.is_empty() {
                return Err(invalid(format!(
                    "syscall rule {:?}: syscalls must not be empty",
                    rule.name
                )));
            }
            validate_syscall_list(&rule.name, &rule.syscalls)?;
        }
        check_syscall_conflicts(self)?;

        for rule in &self.files {
            register_name(&mut names, &rule.name)?;
            if rule.paths.is_empty() {
                return Err(invalid(format!(
                    "file rule {:?}: paths must not be empty",
                    rule.name
                )));
            }
            let mut seen_paths = BTreeSet::new();
            for path in &rule.paths {
                if !seen_paths.insert(path.as_str()) {
                    return Err(invalid(format!(
                        "file rule {:?}: duplicate path {path:?}",
                        rule.name
                    )));
                }
                require_glob(&rule.name, path)?;
            }
            require_ops(&rule.name, &rule.ops)?;
            for exe in &rule.allow_exe {
                require_absolute(
                    &format!("file rule {:?}: allow_exe", rule.name),
                    Path::new(exe),
                )?;
            }
        }
        if self.ssh.config {
            register_name(&mut names, &ssh_file_rule().name)?;
        }
        let file_rule_count = self.files.len() + usize::from(self.ssh.config);
        if file_rule_count > oxmoat_common::consts::MAX_FILE_RULES {
            return Err(invalid(format!(
                "files: {file_rule_count} rules exceed the kernel EXE_ALLOW limit of {}",
                oxmoat_common::consts::MAX_FILE_RULES
            )));
        }
        check_file_conflicts(self)?;

        let prefix_count: usize = self
            .container_paths
            .iter()
            .map(|rule| rule.prefixes.len())
            .sum();
        if prefix_count > consts::CONTAINER_PATH_RULES_MAX as usize {
            return Err(invalid(format!(
                "containerPaths: {prefix_count} prefixes exceed the kernel limit of {}",
                consts::CONTAINER_PATH_RULES_MAX
            )));
        }
        for rule in &self.container_paths {
            register_name(&mut names, &rule.name)?;
            if rule.prefixes.is_empty() {
                return Err(invalid(format!(
                    "container path rule {:?}: prefixes must not be empty",
                    rule.name
                )));
            }
            let mut seen_prefixes = BTreeSet::new();
            for prefix in &rule.prefixes {
                if !prefix.starts_with('/') {
                    return Err(invalid(format!(
                        "container path rule {:?}: prefix {prefix:?} must be absolute",
                        rule.name
                    )));
                }
                if prefix.len() > consts::PREFIX_BYTES {
                    return Err(invalid(format!(
                        "container path rule {:?}: prefix is {} bytes, limit is {}",
                        rule.name,
                        prefix.len(),
                        consts::PREFIX_BYTES
                    )));
                }
                if prefix.chars().any(|c| matches!(c, '*' | '?' | '[')) {
                    return Err(invalid(format!(
                        "container path rule {:?}: prefix {prefix:?} is literal; globs are not supported",
                        rule.name
                    )));
                }
                if !seen_prefixes.insert(prefix.as_str()) {
                    return Err(invalid(format!(
                        "container path rule {:?}: duplicate prefix {prefix:?}",
                        rule.name
                    )));
                }
            }
            require_ops(&rule.name, &rule.ops)?;
        }
        check_container_path_conflicts(self)?;

        if self.container_exec.action == RuleAction::Kill {
            return Err(invalid(
                "containerExec.action: kill is not supported (use observe or block)",
            ));
        }
        for comm in &self.container_exec.ignore_parent_comm {
            if comm.is_empty() || comm.len() >= consts::COMM_LEN || comm.contains('\0') {
                return Err(invalid(format!(
                    "containerExec.ignore_parent_comm: {comm:?} must be a non-empty comm of at most {} bytes",
                    consts::COMM_LEN - 1
                )));
            }
        }

        Ok(())
    }
}

/// Built-in sshd config/key watch rules added by `ssh.config: true`
/// (DESIGN §5.6). Writes only: reads of the host keys are normal.
pub(super) fn ssh_file_rule() -> FileRule {
    FileRule {
        name: "ssh-config".to_owned(),
        paths: vec![
            "/etc/ssh/sshd_config".to_owned(),
            "/etc/ssh/sshd_config.d/**".to_owned(),
            "/etc/ssh/ssh_host_*".to_owned(),
            "/root/.ssh/authorized_keys".to_owned(),
            "/home/*/.ssh/authorized_keys".to_owned(),
            "/etc/pam.d/sshd".to_owned(),
            "/etc/pam.d/common-auth".to_owned(),
        ],
        ops: vec![
            FileOp::Write,
            FileOp::Rename,
            FileOp::Unlink,
            FileOp::Chmod,
            FileOp::Chown,
        ],
        allow_exe: Vec::new(),
        action: RuleAction::Observe,
        severity: Severity::High,
    }
}

fn register_name(names: &mut BTreeSet<String>, name: &str) -> Result<(), PolicyError> {
    if name.is_empty() {
        return Err(invalid("rule name must not be empty"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(invalid(format!(
            "rule name {name:?} may only contain ASCII letters, digits, '-', '_', and '.'"
        )));
    }
    if !names.insert(name.to_owned()) {
        return Err(invalid(format!("duplicate rule name {name:?}")));
    }
    Ok(())
}

fn validate_syscall_list(rule: &str, syscalls: &[String]) -> Result<(), PolicyError> {
    let mut seen = BTreeSet::new();
    for name in syscalls {
        if !seen.insert(name.as_str()) {
            return Err(invalid(format!(
                "rule {rule:?}: duplicate syscall {name:?}"
            )));
        }
        if !syscalls::is_known(name) {
            return Err(invalid(format!("rule {rule:?}: unknown syscall {name:?}")));
        }
    }
    Ok(())
}

fn require_absolute(field: &str, path: &Path) -> Result<(), PolicyError> {
    if path.as_os_str().is_empty() || !path.to_string_lossy().starts_with('/') {
        return Err(invalid(format!(
            "{field}: path {:?} must be absolute",
            path.display()
        )));
    }
    Ok(())
}

fn require_glob(rule: &str, pattern: &str) -> Result<(), PolicyError> {
    if !pattern.starts_with('/') {
        return Err(invalid(format!(
            "file rule {rule:?}: path {pattern:?} must be absolute"
        )));
    }
    Glob::new(pattern).map_err(|err| {
        invalid(format!(
            "file rule {rule:?}: invalid glob {pattern:?}: {err}"
        ))
    })?;
    Ok(())
}

fn require_ops(rule: &str, ops: &[FileOp]) -> Result<(), PolicyError> {
    if ops.is_empty() {
        return Err(invalid(format!("rule {rule:?}: ops must not be empty")));
    }
    let mut seen = BTreeSet::new();
    for op in ops {
        if !seen.insert(*op) {
            return Err(invalid(format!("rule {rule:?}: duplicate op {op:?}")));
        }
    }
    Ok(())
}

fn ops_mask(ops: &[FileOp]) -> u32 {
    ops.iter().fold(0, |mask, op| mask | op.mask())
}

fn check_syscall_conflicts(policy: &Policy) -> Result<(), PolicyError> {
    let rules = &policy.syscalls.rules;
    for (index, first) in rules.iter().enumerate() {
        let first_scope = first.scope.unwrap_or(policy.scope);
        for second in &rules[index + 1..] {
            let second_scope = second.scope.unwrap_or(policy.scope);
            if !first_scope.overlaps(second_scope) || first.action == second.action {
                continue;
            }
            for syscall in &first.syscalls {
                if second.syscalls.contains(syscall) {
                    return Err(invalid(format!(
                        "rules {:?} and {:?} conflict on syscall {syscall:?}: {} vs {}",
                        first.name, second.name, first.action, second.action
                    )));
                }
            }
        }
    }
    Ok(())
}

fn check_file_conflicts(policy: &Policy) -> Result<(), PolicyError> {
    let builtin = policy.ssh.config.then(ssh_file_rule);
    let mut rules: Vec<&FileRule> = policy.files.iter().collect();
    rules.extend(builtin.iter());
    for (index, first) in rules.iter().enumerate() {
        for second in &rules[index + 1..] {
            if first.action == second.action || ops_mask(&first.ops) & ops_mask(&second.ops) == 0 {
                continue;
            }
            if let Some(path) = first
                .paths
                .iter()
                .find(|path| second.paths.iter().any(|other| other == *path))
            {
                return Err(invalid(format!(
                    "file rules {:?} and {:?} conflict on path {path:?}: {} vs {}",
                    first.name, second.name, first.action, second.action
                )));
            }
        }
    }
    Ok(())
}

fn check_container_path_conflicts(policy: &Policy) -> Result<(), PolicyError> {
    let rules = &policy.container_paths;
    for (index, first) in rules.iter().enumerate() {
        for second in &rules[index + 1..] {
            if first.action == second.action || ops_mask(&first.ops) & ops_mask(&second.ops) == 0 {
                continue;
            }
            if let Some(prefix) = first
                .prefixes
                .iter()
                .find(|prefix| second.prefixes.iter().any(|other| other == *prefix))
            {
                return Err(invalid(format!(
                    "container path rules {:?} and {:?} conflict on prefix {prefix:?}: {} vs {}",
                    first.name, second.name, first.action, second.action
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
