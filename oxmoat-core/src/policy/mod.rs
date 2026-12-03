//! Policy schema, parsing, validation, and compilation (DESIGN §7).
//!
//! Everything in this module is pure and platform independent. The compiled
//! form is a set of plain map entries the Linux loader writes into BPF maps.

mod compile;
pub mod tetragon;

use std::collections::{BTreeMap, BTreeSet};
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
    CompiledCompatGuard, CompiledContainerPathRule, CompiledFileRule, CompiledPolicy, CompiledSsh,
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
    /// Convert to the shared kernel/user enforcement mode value.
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

/// Weakest acceptable enforcement rung for a policy
/// (`oxmoat.dev/min-enforcement`, DESIGN §15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MinEnforcement {
    /// `lsm` (strong).
    Lsm,
    /// `fmod_ret` (strong).
    FmodRet,
    /// `kprobe` + `bpf_override_return` (weak).
    Override,
    /// kill-only.
    Kill,
}

impl MinEnforcement {
    /// Parse one annotation value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "lsm" => Some(Self::Lsm),
            "fmod_ret" => Some(Self::FmodRet),
            "override" | "kprobe" => Some(Self::Override),
            "kill" => Some(Self::Kill),
            _ => None,
        }
    }

    /// Whether `method` meets this minimum.
    #[must_use]
    pub const fn satisfied_by(self, method: crate::caps::EnforceMethod) -> bool {
        use crate::caps::EnforceMethod;
        match self {
            Self::Lsm => matches!(method, EnforceMethod::Lsm),
            Self::FmodRet => matches!(method, EnforceMethod::Lsm | EnforceMethod::FmodRet),
            Self::Override => matches!(
                method,
                EnforceMethod::Lsm | EnforceMethod::FmodRet | EnforceMethod::KprobeOverride
            ),
            Self::Kill => !matches!(method, EnforceMethod::Audit),
        }
    }
}

impl fmt::Display for MinEnforcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lsm => "lsm",
            Self::FmodRet => "fmod_ret",
            Self::Override => "override",
            Self::Kill => "kill",
        })
    }
}

/// Marker for the removed `compat:` policy option. It accepts any value so
/// validation can return the specific error instead of a serde message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CompatUnsupported;

impl<'de> serde::Deserialize<'de> for CompatUnsupported {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = <serde::de::IgnoredAny as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self)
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
    /// Convert to the shared kernel/user scope value.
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
    /// File operation bit used in `WatchRule.flags` and `PathRule.ops_mask`.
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

/// Output sink that writes events to standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StdoutSink {
    Stdout,
}

/// Output sink that writes events to `file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSink {
    pub file: PathBuf,
}

fn default_output() -> Vec<Output> {
    vec![Output::Stdout(StdoutSink::Stdout)]
}

/// One-based policy bit for a zero-based document index. The kernel mask is a
/// `u64`, so at most 64 policy documents may be loaded at once.
#[must_use]
pub fn policy_bit(index: usize) -> u64 {
    1u64 << index
}

/// Set `policy_bits` on every rule owned by a document and enable enforcement
/// only where the selector/policy mode is `enforce`.
pub fn set_policy_bits(policy: &mut Policy, index: usize) {
    let bit = policy_bit(index);
    // A rule is eligible to enforce unless it observes or its selector is
    // explicitly audit. The policy-level mode is applied by the runtime mask,
    // so `oxmoat mode set --policy enforce` can promote a policy without a
    // restart; selector-audit rules always stay audit (DESIGN §16.1).
    let apply = |selector_mode: Option<Mode>, action: RuleAction| -> u64 {
        if action == RuleAction::Observe || selector_mode == Some(Mode::Audit) {
            0
        } else {
            bit
        }
    };
    for rule in &mut policy.syscalls.rules {
        rule.policy_bits = apply(rule.selector_mode, rule.action);
        rule.min_enforcement = policy.min_enforcement;
    }
    for rule in &mut policy.files {
        rule.policy_bits = apply(rule.selector_mode, rule.action);
        rule.min_enforcement = policy.min_enforcement;
    }
    for rule in &mut policy.container_paths {
        rule.policy_bits = apply(rule.selector_mode, rule.action);
        rule.min_enforcement = policy.min_enforcement;
    }
    policy.container_exec.policy_bits = apply(
        policy.container_exec.selector_mode,
        policy.container_exec.action,
    );
    policy.container_exec.min_enforcement = policy.min_enforcement;
    policy.ssh_policy_bits = if policy.ssh.config { bit } else { 0 };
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

/// Integer argument condition for a syscall rule (Tetragon `matchArgs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgOperator {
    Equal,
    NotEqual,
    Mask,
}

impl ArgOperator {
    /// Shared `arg_match_op` value for this operator.
    #[must_use]
    pub const fn common(self) -> u8 {
        match self {
            Self::Equal => oxmoat_common::arg_match_op::EQUAL,
            Self::NotEqual => oxmoat_common::arg_match_op::NOT_EQUAL,
            Self::Mask => oxmoat_common::arg_match_op::MASK,
        }
    }
}

impl fmt::Display for ArgOperator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Equal => "Equal",
            Self::NotEqual => "NotEqual",
            Self::Mask => "Mask",
        })
    }
}

/// Condition matching one integer syscall argument against `value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyscallArgMatch {
    pub index: u8,
    pub operator: ArgOperator,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// One syscall rule: syscall names, optional argument condition, and action.
#[serde(deny_unknown_fields)]
pub struct SyscallRule {
    pub name: String,
    pub syscalls: Vec<String>,
    #[serde(default)]
    pub scope: Option<Scope>,
    pub action: RuleAction,
    /// Only match when this syscall argument satisfies the condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<SyscallArgMatch>,
    /// Tetragon `NoPost`: evaluate the rule but emit no event.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
    /// Selector/policy mode before the agent level is applied (DESIGN §16.1).
    /// `None` means "use the document's mode".
    #[serde(skip)]
    pub selector_mode: Option<Mode>,
    /// Bitmask of policies that require this rule to enforce; `0` means the
    /// rule can never enforce (audit selector). Written to the kernel maps.
    #[serde(skip)]
    pub policy_bits: u64,
    /// `oxmoat.dev/min-enforcement` for the policy that owns the rule.
    #[serde(skip)]
    pub min_enforcement: Option<MinEnforcement>,
}

/// A host file watch rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub name: String,
    pub paths: Vec<String>,
    pub ops: Vec<FileOp>,
    /// Executables excluded from the rule (native `allow_exe` semantics and
    /// Tetragon `matchBinaries NotIn/NotPrefix`).
    #[serde(default)]
    pub allow_exe: Vec<String>,
    /// Executables the rule is restricted to (Tetragon `matchBinaries
    /// In/Prefix`). Mutually exclusive with `allow_exe`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_exe: Vec<String>,
    /// Paths excluded from `paths` (Tetragon `NotEqual`/`NotPrefix`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    pub action: RuleAction,
    #[serde(default)]
    pub severity: Severity,
    /// Tetragon `NoPost`: evaluate the rule but emit no event.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
    #[serde(skip)]
    pub selector_mode: Option<Mode>,
    #[serde(skip)]
    pub policy_bits: u64,
    #[serde(skip)]
    pub min_enforcement: Option<MinEnforcement>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress: bool,
    #[serde(skip)]
    pub selector_mode: Option<Mode>,
    #[serde(skip)]
    pub policy_bits: u64,
    #[serde(skip)]
    pub min_enforcement: Option<MinEnforcement>,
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
    /// Only these executables are considered (Tetragon `matchBinaries In`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<String>,
    /// These executables are exempt (Tetragon `matchBinaries NotIn`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_binaries: Vec<String>,
    #[serde(skip)]
    pub selector_mode: Option<Mode>,
    #[serde(skip)]
    pub policy_bits: u64,
    #[serde(skip)]
    pub min_enforcement: Option<MinEnforcement>,
}

impl ContainerExec {
    /// Mode declared for `containerExec`, before the agent-level mode is applied.
    #[must_use]
    pub const fn action_mode(&self) -> Option<Mode> {
        self.selector_mode
    }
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
    /// Removed option: Oxmoat supports 64-bit workloads only. Any presence is
    /// rejected by [`Policy::validate`] (DESIGN §23).
    #[serde(default, rename = "compat", skip_serializing)]
    pub compat: Option<CompatUnsupported>,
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
    /// Policy identity assigned when documents are merged (1-based bit).
    #[serde(skip)]
    pub policy_id: u64,
    /// `metadata.name` (Tetragon) or the policy file stem.
    #[serde(skip)]
    pub name: Option<String>,
    /// Source path, for logs and `mode get`.
    #[serde(skip)]
    pub source: Option<PathBuf>,
    /// `oxmoat.dev/owner`, copied into events.
    #[serde(skip)]
    pub owner: Option<String>,
    /// `oxmoat.dev/runbook`, copied into events.
    #[serde(skip)]
    pub runbook: Option<String>,
    /// `oxmoat.dev/min-enforcement`.
    #[serde(skip)]
    pub min_enforcement: Option<MinEnforcement>,
    /// `vnative` or `tetragon`.
    #[serde(skip)]
    pub format: String,
    /// SHA-256 of the source document.
    #[serde(skip)]
    pub sha256: String,
    /// Policy bits for the built-in SSH config rule.
    #[serde(skip)]
    pub ssh_policy_bits: u64,
    /// Per-document identity, populated by [`merge_documents`].
    #[serde(skip)]
    pub policies: Vec<PolicyInfo>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            api_version: API_VERSION.to_owned(),
            kind: KIND.to_owned(),
            mode: Mode::Audit,
            scope: Scope::All,
            compat: None,
            output: default_output(),
            syscalls: Syscalls::default(),
            files: Vec::new(),
            container_paths: Vec::new(),
            ssh: Ssh::default(),
            container_exec: ContainerExec::default(),
            require_enforcement: false,
            policy_id: 0,
            name: None,
            source: None,
            owner: None,
            runbook: None,
            min_enforcement: None,
            format: "native".to_owned(),
            sha256: String::new(),
            ssh_policy_bits: 0,
            policies: Vec::new(),
        }
    }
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
        if self.compat.is_some() {
            return Err(invalid("32-bit compat is not supported; see DESIGN §23"));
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
            if let Some(arg) = rule.arg {
                if arg.index >= 6 {
                    return Err(invalid(format!(
                        "syscall rule {:?}: matchArgs index {} is out of range (0..5)",
                        rule.name, arg.index
                    )));
                }
            }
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
            if !rule.match_exe.is_empty() && !rule.allow_exe.is_empty() {
                return Err(invalid(format!(
                    "file rule {:?}: allow_exe and match_exe cannot be combined",
                    rule.name
                )));
            }
            for exe in &rule.match_exe {
                require_absolute(
                    &format!("file rule {:?}: match_exe", rule.name),
                    Path::new(exe),
                )?;
            }
            for pattern in &rule.exclude_paths {
                require_glob(&rule.name, pattern)?;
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
        for path in self
            .container_exec
            .binaries
            .iter()
            .chain(self.container_exec.exclude_binaries.iter())
        {
            require_absolute("containerExec binary", Path::new(path))?;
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
        match_exe: Vec::new(),
        exclude_paths: Vec::new(),
        action: RuleAction::Observe,
        severity: Severity::High,
        suppress: false,
        selector_mode: None,
        policy_bits: 0,
        min_enforcement: None,
    }
}

fn register_name(names: &mut BTreeSet<String>, name: &str) -> Result<(), PolicyError> {
    if name.is_empty() {
        return Err(invalid("rule name must not be empty"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return Err(invalid(format!(
            "rule name {name:?} may only contain ASCII letters, digits, '-', '_', '.', and '/'"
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

// ---------------------------------------------------------------------------
// Documents, directories, and merging (DESIGN §15.1, §15.3)
// ---------------------------------------------------------------------------

/// One parsed policy document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDocument {
    Native(Policy),
    Tetragon(tetragon::Translation),
}

impl PolicyDocument {
    /// Effective mode of this document before the agent level is applied.
    #[must_use]
    pub fn mode(&self) -> Mode {
        match self {
            Self::Native(policy) => policy.mode,
            Self::Tetragon(translation) => translation.report.mode,
        }
    }

    /// The translated/native policy.
    #[must_use]
    pub fn policy(&self) -> &Policy {
        match self {
            Self::Native(policy) => policy,
            Self::Tetragon(translation) => &translation.policy,
        }
    }

    fn policy_mut(&mut self) -> &mut Policy {
        match self {
            Self::Native(policy) => policy,
            Self::Tetragon(translation) => &mut translation.policy,
        }
    }

    /// `(rule name, selector mode)` for every rule the document contributes.
    #[must_use]
    pub fn rule_modes(&self) -> Vec<(String, Mode)> {
        let policy = self.policy();
        let fallback = policy.mode;
        let mut out = Vec::new();
        for rule in &policy.syscalls.rules {
            out.push((rule.name.clone(), rule.selector_mode.unwrap_or(fallback)));
        }
        for rule in &policy.files {
            out.push((rule.name.clone(), rule.selector_mode.unwrap_or(fallback)));
        }
        for rule in &policy.container_paths {
            out.push((rule.name.clone(), rule.selector_mode.unwrap_or(fallback)));
        }
        if policy.ssh.config {
            out.push((
                ssh_file_rule().name,
                ssh_file_rule().selector_mode.unwrap_or(fallback),
            ));
        }
        if policy.container_exec.action != RuleAction::Observe {
            out.push((
                "container-exec".to_owned(),
                policy.container_exec.action_mode().unwrap_or(fallback),
            ));
        }
        out
    }

    fn name(&self, index: usize) -> String {
        match self {
            Self::Native(policy) => policy
                .name
                .clone()
                .unwrap_or_else(|| format!("native-{index}")),
            Self::Tetragon(translation) => translation.report.policy.clone(),
        }
    }
}

/// One loaded policy document's identity and effective policy-level mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyInfo {
    /// One-based bit index in rule `policy_bits` masks.
    pub id: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    pub format: String,
    pub mode: Mode,
    pub require_enforcement: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_enforcement: Option<MinEnforcement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook: Option<String>,
    pub sha256: String,
    /// Compiled rule names owned by this document.
    pub rules: Vec<String>,
    /// Rule counts by action (`observe`, `block`, `kill`).
    #[serde(default)]
    pub rule_counts: BTreeMap<String, u64>,
}

/// Rule policies loaded from files and directories, merged for the loader.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedPolicies {
    pub policy: Policy,
    /// Mode of every document, combined with the agent level by the caller.
    pub document_modes: Vec<Mode>,
    pub reports: Vec<tetragon::TranslationReport>,
    /// Identity, format, source hash, and rule ownership per document.
    pub policies: Vec<PolicyInfo>,
    /// Rule name → owning policy name.
    pub rule_policies: BTreeMap<String, String>,
}

/// Parse every document in a multi-document YAML string.
///
/// # Errors
/// Unknown `kind`/`apiVersion`, or validation failure in any document.
pub fn parse_documents(text: &str) -> Result<Vec<PolicyDocument>, PolicyError> {
    let mut documents = Vec::new();
    for document in serde_yaml::Deserializer::from_str(text) {
        let value = serde_yaml::Value::deserialize(document)?;
        if value.is_null() {
            continue;
        }
        let kind = value
            .get("kind")
            .and_then(serde_yaml::Value::as_str)
            .ok_or_else(|| invalid("document has no kind"))?;
        match kind {
            KIND => {
                let mut policy: Policy = serde_yaml::from_value(value)?;
                policy.format = "native".to_owned();
                policy.validate()?;
                documents.push(PolicyDocument::Native(policy));
            }
            "TracingPolicy" | "TracingPolicyNamespaced" => {
                let parsed = tetragon::TracingPolicy::from_value(value)?;
                documents.push(PolicyDocument::Tetragon(parsed.translate()?));
            }
            other => {
                return Err(invalid(format!(
                    "unsupported kind {other:?} (expected {KIND}, TracingPolicy, or TracingPolicyNamespaced)"
                )))
            }
        }
    }
    if documents.is_empty() {
        return Err(invalid("no policy documents found"));
    }
    Ok(documents)
}

/// Load a policy file or every `*.yaml`/`*.yml` file in a directory.
///
/// # Errors
/// A read error, a parse/validation error (with the file name), or an empty
/// directory.
pub fn load_path(path: &Path) -> Result<Vec<PolicyDocument>, PolicyError> {
    let mut files = Vec::new();
    if path.is_dir() {
        let entries = fs::read_dir(path).map_err(|source| PolicyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| PolicyError::Read {
                path: path.to_path_buf(),
                source,
            })?;
            let entry_path = entry.path();
            if !entry_path.is_file() {
                continue;
            }
            let extension = entry_path
                .extension()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or_default();
            if extension == "yaml" || extension == "yml" {
                files.push(entry_path);
            }
        }
        files.sort();
    } else {
        files.push(path.to_path_buf());
    }
    if files.is_empty() {
        return Err(invalid(format!(
            "policy directory {} contains no *.yaml or *.yml files",
            path.display()
        )));
    }
    let mut documents = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).map_err(|source| PolicyError::Read {
            path: file.clone(),
            source,
        })?;
        let mut parsed = parse_documents(&text).map_err(|err| match err {
            PolicyError::Invalid(message) => {
                PolicyError::Invalid(format!("{}: {message}", file.display()))
            }
            other => other,
        })?;
        let digest = crate::sha256::hex_digest(text.as_bytes());
        let stem = file
            .file_stem()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("policy")
            .to_owned();
        for document in &mut parsed {
            let policy = document.policy_mut();
            policy.source = Some(file.clone());
            policy.sha256.clone_from(&digest);
            if policy.name.is_none() {
                policy.name = Some(stem.clone());
            }
        }
        documents.append(&mut parsed);
    }
    Ok(documents)
}

/// Merge documents into one rule policy. Agent settings come from
/// `AgentConfig`; only the detectors that Tetragon cannot express and the
/// conservative mode are carried here.
///
/// # Errors
/// Duplicate rule names after merging, or an invalid merged document.
pub fn merge_documents(documents: &[PolicyDocument]) -> Result<LoadedPolicies, PolicyError> {
    if documents.len() > 64 {
        return Err(invalid(format!(
            "{} policy documents exceed the limit of 64 (policy bitmask)",
            documents.len()
        )));
    }
    let mut merged = Policy::default();
    let mut modes = Vec::new();
    let mut reports = Vec::new();
    let mut policies = Vec::new();
    let mut rule_policies = BTreeMap::new();
    let mut output_seen = false;
    for (index, document) in documents.iter().enumerate() {
        let mut name = document.name(index);
        if policies.iter().any(|info: &PolicyInfo| info.name == name) {
            name = format!("{name}-{index}");
        }
        let mut policy = document.policy().clone();
        policy.policy_id = index as u64 + 1;
        policy.name = Some(name.clone());
        set_policy_bits(&mut policy, index);
        let rules: Vec<String> = document
            .rule_modes()
            .into_iter()
            .map(|(rule, _)| rule)
            .collect();
        let mut rule_counts = BTreeMap::<String, u64>::new();
        let mut add = |action: RuleAction| {
            if action != RuleAction::Observe {
                *rule_counts.entry(action.to_string()).or_insert(0) += 1;
            }
        };
        for rule in &policy.syscalls.rules {
            add(rule.action);
        }
        for rule in &policy.files {
            add(rule.action);
        }
        for rule in &policy.container_paths {
            add(rule.action);
        }
        add(policy.container_exec.action);
        for rule in &rules {
            rule_policies.insert(rule.clone(), name.clone());
        }
        policies.push(PolicyInfo {
            id: index as u64 + 1,
            name,
            source: policy.source.clone(),
            format: policy.format.clone(),
            mode: document.mode(),
            require_enforcement: policy.require_enforcement,
            min_enforcement: policy.min_enforcement,
            owner: policy.owner.clone(),
            runbook: policy.runbook.clone(),
            sha256: policy.sha256.clone(),
            rules,
            rule_counts,
        });
        modes.push(document.mode());
        if !output_seen && policy.output != default_output() {
            merged.output = policy.output.clone();
            output_seen = true;
        }
        if let PolicyDocument::Tetragon(translation) = document {
            reports.push(translation.report.clone());
        }
        merged.merge_from(&policy)?;
    }
    // DESIGN §16.1: the agent level is applied later; the merged document keeps
    // the most conservative policy level for `policy check` and logs.
    merged.mode = modes.iter().copied().min().unwrap_or(Mode::Audit);
    merged.policies.clone_from(&policies);
    merged.validate()?;
    Ok(LoadedPolicies {
        policy: merged,
        document_modes: modes,
        reports,
        policies,
        rule_policies,
    })
}

impl Policy {
    /// Append the rule sections of `other` to this document.
    ///
    /// # Errors
    /// Duplicate rule names or conflicting detector actions.
    pub fn merge_from(&mut self, other: &Policy) -> Result<(), PolicyError> {
        self.syscalls
            .observe
            .extend(other.syscalls.observe.iter().cloned());
        self.syscalls
            .rules
            .extend(other.syscalls.rules.iter().cloned());
        self.files.extend(other.files.iter().cloned());
        self.container_paths
            .extend(other.container_paths.iter().cloned());
        self.ssh.config |= other.ssh.config;
        self.ssh.auth |= other.ssh.auth;
        self.ssh_policy_bits |= other.ssh_policy_bits;
        self.require_enforcement |= other.require_enforcement;
        // Preserve the removed option so `validate` rejects the merged input.
        if other.compat.is_some() {
            self.compat = other.compat;
        }
        // Strongest action wins; lists are unioned.
        if other.container_exec.action > self.container_exec.action {
            self.container_exec.action = other.container_exec.action;
        }
        self.container_exec.policy_bits |= other.container_exec.policy_bits;
        if self.container_exec.selector_mode.is_none() {
            self.container_exec.selector_mode = other.container_exec.selector_mode;
        }
        if let Some(min) = other.container_exec.min_enforcement {
            self.container_exec.min_enforcement = Some(
                self.container_exec
                    .min_enforcement
                    .map_or(min, |current| current.max(min)),
            );
        }
        self.container_exec
            .ignore_parent_comm
            .extend(other.container_exec.ignore_parent_comm.iter().cloned());
        self.container_exec
            .binaries
            .extend(other.container_exec.binaries.iter().cloned());
        self.container_exec
            .exclude_binaries
            .extend(other.container_exec.exclude_binaries.iter().cloned());
        self.container_exec.ignore_parent_comm.sort();
        self.container_exec.ignore_parent_comm.dedup();
        self.container_exec.binaries.sort();
        self.container_exec.binaries.dedup();
        self.container_exec.exclude_binaries.sort();
        self.container_exec.exclude_binaries.dedup();
        Ok(())
    }
}
