//! Tetragon `TracingPolicy` subset: parse, validate, translate (DESIGN §15).
//!
//! The policy is parsed with `deny_unknown_fields` on every struct and a
//! pre-pass that reports the YAML path of the first unsupported field. The
//! translation lowers the semantic intent (hook name, arguments, selectors,
//! actions) onto the native [`Policy`] IR; the attach method is chosen later
//! from the probed kernel capabilities (DESIGN §14/§16).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use super::{
    ArgOperator, ContainerPathRule, FileOp, FileRule, MinEnforcement, Mode, Policy, PolicyError,
    RuleAction, Scope, Severity, SyscallArgMatch, SyscallRule, API_VERSION, KIND,
};

/// Cilium Tetragon's `apiVersion` for TracingPolicy.
pub const API_VERSION_TETRAGON: &str = "cilium.io/v1alpha1";

/// The same TracingPolicy schema under Oxmoat's own API group: a Tetragon
/// policy runs unchanged after replacing only its `apiVersion` with this.
pub const API_VERSION_OXMOAT: &str = API_VERSION;

/// Every `apiVersion` a TracingPolicy document may declare. Both select the
/// identical schema and translation.
pub const TRACING_POLICY_API_VERSIONS: [&str; 2] = [API_VERSION_OXMOAT, API_VERSION_TETRAGON];

/// One translation problem, with the YAML path where it was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TranslationError {
    pub path: String,
    pub message: String,
}

impl TranslationError {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for TranslationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

impl std::error::Error for TranslationError {}

impl From<TranslationError> for PolicyError {
    fn from(value: TranslationError) -> Self {
        PolicyError::Invalid(value.to_string())
    }
}

// ---------------------------------------------------------------------------
// Parsed CRD subset
// ---------------------------------------------------------------------------

/// A Tetragon `TracingPolicy` document as parsed from YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TracingPolicy {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default)]
    pub spec: Spec,
}

/// Kubernetes-style metadata; translation reads the name and annotations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// The `spec` section listing the hooks to translate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    #[serde(default)]
    pub kprobes: Vec<Kprobe>,
    #[serde(default)]
    pub tracepoints: Vec<Tracepoint>,
    #[serde(default)]
    pub lsmhooks: Vec<Lsmhook>,
    #[serde(default)]
    pub uprobes: Vec<Uprobe>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A `kprobes` entry: call target, arguments, and selectors.
pub struct Kprobe {
    pub call: String,
    #[serde(default)]
    pub syscall: bool,
    #[serde(default)]
    pub args: Vec<Arg>,
    #[serde(default)]
    pub selectors: Vec<Selector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A `tracepoints` entry: subsystem/event name with arguments and selectors.
pub struct Tracepoint {
    pub subsystem: String,
    pub event: String,
    #[serde(default)]
    pub args: Vec<Arg>,
    #[serde(default)]
    pub selectors: Vec<Selector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// An `lsmhooks` entry: LSM hook name with arguments and selectors.
pub struct Lsmhook {
    pub hook: String,
    #[serde(default)]
    pub args: Vec<Arg>,
    #[serde(default)]
    pub selectors: Vec<Selector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A `uprobes` entry: binary path, symbols, and selectors.
pub struct Uprobe {
    pub path: String,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub selectors: Vec<Selector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One hook argument: its index and Tetragon type name.
pub struct Arg {
    pub index: u32,
    #[serde(rename = "type")]
    pub kind: String,
}

/// Filters applied to one hook's events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Selector {
    #[serde(default)]
    pub match_args: Vec<MatchArg>,
    #[serde(default)]
    pub match_binaries: Vec<MatchBinary>,
    #[serde(default)]
    pub match_namespaces: Vec<MatchNamespace>,
    #[serde(default)]
    pub match_actions: Vec<MatchAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Argument filter: index, operator, and accepted values.
pub struct MatchArg {
    pub index: u32,
    pub operator: String,
    #[serde(default)]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
/// Executable filter: operator, compared values, and child inheritance.
pub struct MatchBinary {
    pub operator: String,
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default)]
    pub follow_children: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Namespace filter: namespace name, operator, and values.
pub struct MatchNamespace {
    pub namespace: String,
    pub operator: String,
    #[serde(default)]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
/// Action filter, optionally matching a syscall error or URL argument.
pub struct MatchAction {
    pub action: String,
    #[serde(default)]
    pub arg_error: Option<i32>,
    #[serde(default)]
    pub arg_url: Option<String>,
}

// ---------------------------------------------------------------------------
// Translation report (DESIGN §15.3)
// ---------------------------------------------------------------------------

/// One selector's translation, printed by `policy check`/`policy translate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelectorReport {
    pub hook_kind: String,
    pub hook: String,
    pub selector: usize,
    pub rule: String,
    /// What the selector became, in Oxmoat terms.
    pub target: String,
    pub action: RuleAction,
    pub scope: Scope,
    /// Attach ladder for this rule class, before the running kernel is probed.
    pub ladder: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Translation summary printed by `policy check` and `policy translate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TranslationReport {
    pub policy: String,
    pub mode: Mode,
    pub selectors: Vec<SelectorReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Result of translating one document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translation {
    pub policy: Policy,
    pub report: TranslationReport,
}

impl Translation {
    /// Serialize the report for `--json`.
    #[must_use]
    pub fn report_json(&self) -> String {
        serde_json::to_string_pretty(&self.report)
            .unwrap_or_else(|err| format!("{{\"error\":\"{err}\"}}"))
    }
}

// ---------------------------------------------------------------------------
// Parsing and shape validation
// ---------------------------------------------------------------------------

impl TracingPolicy {
    /// Parse and validate a Tetragon policy document.
    pub fn from_yaml_str(text: &str) -> Result<Self, TranslationError> {
        let value: Value = serde_yaml::from_str(text)
            .map_err(|err| TranslationError::new("", format!("invalid YAML: {err}")))?;
        Self::from_value(value)
    }

    /// Parse and validate an already-decoded YAML document.
    pub fn from_value(value: Value) -> Result<Self, TranslationError> {
        check_shape(&value)?;
        let policy: Self = serde_yaml::from_value(value)
            .map_err(|err| TranslationError::new("", format!("invalid TracingPolicy: {err}")))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validate the subset and its limits.
    pub fn validate(&self) -> Result<(), TranslationError> {
        if !TRACING_POLICY_API_VERSIONS.contains(&self.api_version.as_str()) {
            return Err(TranslationError::new(
                "apiVersion",
                format!(
                    "unsupported apiVersion {:?} (expected {API_VERSION_OXMOAT:?} or {API_VERSION_TETRAGON:?})",
                    self.api_version
                ),
            ));
        }
        if self.kind != "TracingPolicy" && self.kind != "TracingPolicyNamespaced" {
            return Err(TranslationError::new(
                "kind",
                format!(
                    "unsupported kind {:?} (expected TracingPolicy or TracingPolicyNamespaced)",
                    self.kind
                ),
            ));
        }
        if self.metadata.name.trim().is_empty() {
            return Err(TranslationError::new("metadata.name", "must not be empty"));
        }
        for (key, value) in &self.metadata.annotations {
            let Some(suffix) = key.strip_prefix("oxmoat.dev/") else {
                continue;
            };
            let path = format!("metadata.annotations.{key}");
            match suffix {
                "mode" => {
                    if value != "audit" && value != "enforce" {
                        return Err(TranslationError::new(path, "must be audit or enforce"));
                    }
                }
                "selector-modes" => {
                    parse_selector_modes(value)
                        .map_err(|message| TranslationError::new(path, message))?;
                }
                "severity" => {
                    if parse_severity(value).is_none() {
                        return Err(TranslationError::new(
                            path,
                            "must be info, low, medium, high, or critical",
                        ));
                    }
                }
                "min-enforcement" => {
                    if MinEnforcement::parse(value).is_none() {
                        return Err(TranslationError::new(
                            path,
                            "must be lsm, fmod_ret, override, or kill",
                        ));
                    }
                }
                "require-enforcement" => {
                    if !matches!(value.as_str(), "true" | "false") {
                        return Err(TranslationError::new(path, "must be \"true\" or \"false\""));
                    }
                }
                "owner" | "runbook" => {
                    if value.is_empty() || value.len() > 256 {
                        return Err(TranslationError::new(path, "must be 1..=256 bytes"));
                    }
                }
                other => {
                    return Err(TranslationError::new(
                        path,
                        format!("unknown Oxmoat annotation key oxmoat.dev/{other}"),
                    ));
                }
            }
        }
        let total = self.spec.kprobes.len()
            + self.spec.tracepoints.len()
            + self.spec.lsmhooks.len()
            + self.spec.uprobes.len();
        if total == 0 {
            return Err(TranslationError::new("spec", "no hooks defined"));
        }
        for (index, hook) in self.spec.kprobes.iter().enumerate() {
            let path = format!("spec.kprobes[{index}]");
            check_hook(&path, &hook.call, "kprobe", &hook.args, &hook.selectors)?;
        }
        for (index, hook) in self.spec.tracepoints.iter().enumerate() {
            let path = format!("spec.tracepoints[{index}]");
            if !((hook.subsystem == "raw_syscalls" && hook.event == "sys_enter")
                || (hook.subsystem == "syscalls" && hook.event.starts_with("sys_enter_")))
            {
                return Err(TranslationError::new(
                    format!("{path}.subsystem"),
                    format!(
                        "tracepoint {}/{} is not supported (raw_syscalls/sys_enter or syscalls/sys_enter_<name>)",
                        hook.subsystem, hook.event
                    ),
                ));
            }
            check_selectors(&path, &hook.selectors)?;
        }
        for (index, hook) in self.spec.lsmhooks.iter().enumerate() {
            let path = format!("spec.lsmhooks[{index}]");
            check_hook(&path, &hook.hook, "lsmhook", &hook.args, &hook.selectors)?;
        }
        for (index, hook) in self.spec.uprobes.iter().enumerate() {
            let path = format!("spec.uprobes[{index}]");
            if hook.symbols.is_empty() {
                return Err(TranslationError::new(
                    format!("{path}.symbols"),
                    "must list at least one libpam symbol",
                ));
            }
            for symbol in &hook.symbols {
                if symbol != "pam_authenticate" && symbol != "pam_acct_mgmt" {
                    return Err(TranslationError::new(
                        format!("{path}.symbols"),
                        format!(
                            "symbol {symbol:?} is not supported (pam_authenticate, pam_acct_mgmt)"
                        ),
                    ));
                }
            }
            check_selectors(&path, &hook.selectors)?;
        }
        Ok(())
    }
}

/// Parse `oxmoat.dev/selector-modes`: `"0=enforce,2=audit"` (indices counted
/// across the policy's hooks in translation order).
pub fn parse_selector_modes(value: &str) -> Result<Vec<Option<Mode>>, String> {
    let mut modes = Vec::new();
    if value.trim().is_empty() {
        return Ok(modes);
    }
    for entry in value.split(',') {
        let entry = entry.trim();
        let (index, mode) = entry
            .split_once('=')
            .ok_or_else(|| format!("entry {entry:?} must be <index>=<audit|enforce>"))?;
        let index: usize = index
            .trim()
            .parse()
            .map_err(|_| format!("selector index {index:?} is not a number"))?;
        if index > 63 {
            return Err(format!("selector index {index} exceeds the limit of 63"));
        }
        let mode = match mode.trim() {
            "audit" => Mode::Audit,
            "enforce" => Mode::Enforce,
            other => return Err(format!("mode {other:?} must be audit or enforce")),
        };
        if modes.len() <= index {
            modes.resize(index + 1, None);
        }
        if modes[index].is_some() {
            return Err(format!("selector index {index} appears more than once"));
        }
        modes[index] = Some(mode);
    }
    Ok(modes)
}

/// Parse `oxmoat.dev/severity`.
#[must_use]
pub fn parse_severity(value: &str) -> Option<Severity> {
    match value {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn check_hook(
    path: &str,
    name: &str,
    kind: &str,
    args: &[Arg],
    selectors: &[Selector],
) -> Result<(), TranslationError> {
    if !hook_supported(name, kind) {
        return Err(TranslationError::new(
            format!("{path}.{}", if kind == "kprobe" { "call" } else { "hook" }),
            format!("{kind} {name:?} is not in the supported subset"),
        ));
    }
    for (index, arg) in args.iter().enumerate() {
        let kind_name = arg.kind.as_str();
        if !matches!(
            kind_name,
            "file"
                | "path"
                | "int"
                | "int32"
                | "uint32"
                | "uint64"
                | "size_t"
                | "syscall"
                | "string"
        ) {
            return Err(TranslationError::new(
                format!("{path}.args[{index}].type"),
                format!("argument type {kind_name:?} is not supported"),
            ));
        }
    }
    check_selectors(path, selectors)
}

fn check_selectors(path: &str, selectors: &[Selector]) -> Result<(), TranslationError> {
    if selectors.len() > 5 {
        return Err(TranslationError::new(
            format!("{path}.selectors"),
            format!("{} selectors exceed the limit of 5", selectors.len()),
        ));
    }
    for (index, selector) in selectors.iter().enumerate() {
        let spath = format!("{path}.selectors[{index}]");
        if selector.match_args.len() > 5 {
            return Err(TranslationError::new(
                format!("{spath}.matchArgs"),
                format!(
                    "{} matchArgs exceed the limit of 5",
                    selector.match_args.len()
                ),
            ));
        }
        for (arg_index, arg) in selector.match_args.iter().enumerate() {
            let apath = format!("{spath}.matchArgs[{arg_index}]");
            if !matches!(
                arg.operator.as_str(),
                "Equal" | "NotEqual" | "Prefix" | "NotPrefix" | "Postfix" | "NotPostfix" | "Mask"
            ) {
                return Err(TranslationError::new(
                    format!("{apath}.operator"),
                    format!("operator {:?} is not supported", arg.operator),
                ));
            }
            if arg.values.len() > 8 {
                return Err(TranslationError::new(
                    format!("{apath}.values"),
                    format!("{} values exceed the limit of 8", arg.values.len()),
                ));
            }
            for value in &arg.values {
                if value.len() > 256 {
                    return Err(TranslationError::new(
                        format!("{apath}.values"),
                        "value exceeds 256 bytes",
                    ));
                }
            }
        }
        for (binary_index, binary) in selector.match_binaries.iter().enumerate() {
            let bpath = format!("{spath}.matchBinaries[{binary_index}]");
            if !matches!(
                binary.operator.as_str(),
                "In" | "NotIn" | "Prefix" | "NotPrefix"
            ) {
                return Err(TranslationError::new(
                    format!("{bpath}.operator"),
                    format!("binary operator {:?} is not supported", binary.operator),
                ));
            }
            if binary.values.is_empty() {
                return Err(TranslationError::new(
                    format!("{bpath}.values"),
                    "must list at least one binary",
                ));
            }
            for value in &binary.values {
                if !value.starts_with('/') {
                    return Err(TranslationError::new(
                        format!("{bpath}.values"),
                        format!("binary {value:?} must be an absolute path"),
                    ));
                }
            }
        }
        for (ns_index, namespace) in selector.match_namespaces.iter().enumerate() {
            let npath = format!("{spath}.matchNamespaces[{ns_index}]");
            if namespace.namespace != "Mnt" && namespace.namespace != "Pid" {
                return Err(TranslationError::new(
                    format!("{npath}.namespace"),
                    format!(
                        "namespace {:?} is not supported (Mnt, Pid)",
                        namespace.namespace
                    ),
                ));
            }
            if !matches!(namespace.operator.as_str(), "In" | "NotIn") {
                return Err(TranslationError::new(
                    format!("{npath}.operator"),
                    format!(
                        "namespace operator {:?} is not supported",
                        namespace.operator
                    ),
                ));
            }
            if namespace.values.is_empty() {
                return Err(TranslationError::new(
                    format!("{npath}.values"),
                    "must list at least one namespace inode",
                ));
            }
        }
        for (action_index, action) in selector.match_actions.iter().enumerate() {
            let apath = format!("{spath}.matchActions[{action_index}]");
            if !matches!(
                action.action.as_str(),
                "Post" | "NoPost" | "Sigkill" | "Override" | "NotifyEnforcer"
            ) {
                return Err(TranslationError::new(
                    format!("{apath}.action"),
                    format!(
                        "action {:?} is not supported (Post, NoPost, Sigkill, Override, NotifyEnforcer)",
                        action.action
                    ),
                ));
            }
            if action.arg_url.is_some() {
                return Err(TranslationError::new(
                    format!("{apath}.argUrl"),
                    "argUrl is not supported",
                ));
            }
            if let Some(error) = action.arg_error {
                if error >= 0 {
                    return Err(TranslationError::new(
                        format!("{apath}.argError"),
                        "argError must be a negative errno",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Allowed keys per object, for precise YAML paths before serde runs.
fn check_shape(value: &Value) -> Result<(), TranslationError> {
    check_object(value, "", &["apiVersion", "kind", "metadata", "spec"])?;
    if let Some(metadata) = value.get("metadata") {
        check_object(
            metadata,
            "metadata",
            &["name", "namespace", "labels", "annotations"],
        )?;
    }
    let Some(spec) = value.get("spec") else {
        return Ok(());
    };
    check_object(
        spec,
        "spec",
        &["kprobes", "tracepoints", "lsmhooks", "uprobes"],
    )?;
    for (section, allowed) in [
        ("kprobes", &["call", "syscall", "args", "selectors"][..]),
        (
            "tracepoints",
            &["subsystem", "event", "args", "selectors"][..],
        ),
        ("lsmhooks", &["hook", "args", "selectors"][..]),
        ("uprobes", &["path", "symbols", "selectors"][..]),
    ] {
        let Some(items) = spec.get(section).and_then(Value::as_sequence) else {
            continue;
        };
        for (index, item) in items.iter().enumerate() {
            let path = format!("spec.{section}[{index}]");
            check_object(item, &path, allowed)?;
            check_args(item, &path)?;
            check_selectors_shape(item, &path)?;
        }
    }
    Ok(())
}

fn check_args(item: &Value, path: &str) -> Result<(), TranslationError> {
    if let Some(items) = item.get("args").and_then(Value::as_sequence) {
        for (index, arg) in items.iter().enumerate() {
            check_object(arg, &format!("{path}.args[{index}]"), &["index", "type"])?;
        }
    }
    Ok(())
}

fn check_selectors_shape(item: &Value, path: &str) -> Result<(), TranslationError> {
    let Some(selectors) = item.get("selectors").and_then(Value::as_sequence) else {
        return Ok(());
    };
    for (index, selector) in selectors.iter().enumerate() {
        let spath = format!("{path}.selectors[{index}]");
        check_object(
            selector,
            &spath,
            &[
                "matchArgs",
                "matchBinaries",
                "matchNamespaces",
                "matchActions",
            ],
        )?;
        if let Some(args) = selector.get("matchArgs").and_then(Value::as_sequence) {
            for (arg_index, arg) in args.iter().enumerate() {
                check_object(
                    arg,
                    &format!("{spath}.matchArgs[{arg_index}]"),
                    &["index", "operator", "values"],
                )?;
            }
        }
        if let Some(binaries) = selector.get("matchBinaries").and_then(Value::as_sequence) {
            for (binary_index, binary) in binaries.iter().enumerate() {
                check_object(
                    binary,
                    &format!("{spath}.matchBinaries[{binary_index}]"),
                    &["operator", "values", "followChildren"],
                )?;
            }
        }
        if let Some(namespaces) = selector.get("matchNamespaces").and_then(Value::as_sequence) {
            for (ns_index, namespace) in namespaces.iter().enumerate() {
                check_object(
                    namespace,
                    &format!("{spath}.matchNamespaces[{ns_index}]"),
                    &["namespace", "operator", "values"],
                )?;
            }
        }
        if let Some(actions) = selector.get("matchActions").and_then(Value::as_sequence) {
            for (action_index, action) in actions.iter().enumerate() {
                check_object(
                    action,
                    &format!("{spath}.matchActions[{action_index}]"),
                    &["action", "argError", "argUrl"],
                )?;
            }
        }
    }
    Ok(())
}

fn check_object(value: &Value, path: &str, allowed: &[&str]) -> Result<(), TranslationError> {
    let Some(mapping) = value.as_mapping() else {
        return Err(TranslationError::new(path, "expected a mapping"));
    };
    for key in mapping.keys() {
        let Some(key) = key.as_str() else {
            return Err(TranslationError::new(path, "object keys must be strings"));
        };
        if !allowed.contains(&key) {
            let at = if path.is_empty() {
                key.to_owned()
            } else {
                format!("{path}.{key}")
            };
            return Err(TranslationError::new(
                at,
                format!("field {key:?} is not supported"),
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Semantic mapping
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    File,
    Exec,
    Syscall,
    SshAuth,
}

fn hook_supported(name: &str, kind: &str) -> bool {
    if kind == "kprobe" {
        if let Some(rest) = name.strip_prefix("sys_") {
            return !rest.is_empty();
        }
        if let Some(rest) = name
            .strip_prefix("__x64_sys_")
            .or_else(|| name.strip_prefix("__arm64_sys_"))
        {
            return !rest.is_empty();
        }
    }
    matches!(
        name,
        "security_file_open"
            | "file_open"
            | "security_file_permission"
            | "file_permission"
            | "fd_install"
            | "security_mmap_file"
            | "security_inode_unlink"
            | "security_path_unlink"
            | "inode_unlink"
            | "path_unlink"
            | "security_inode_rename"
            | "security_path_rename"
            | "inode_rename"
            | "path_rename"
            | "security_path_chmod"
            | "path_chmod"
            | "security_inode_setattr"
            | "inode_setattr"
            | "security_path_truncate"
            | "path_truncate"
            | "security_inode_create"
            | "security_path_mknod"
            | "inode_create"
            | "path_mknod"
            | "security_bprm_check"
            | "bprm_check_security"
            | "ptrace_access_check"
            | "bpf"
            | "sb_mount"
    )
}

fn target_for(name: &str, kind: &str, syscall: bool) -> Target {
    if kind == "kprobe" && (syscall || name.starts_with("sys_") || name.contains("_sys_")) {
        return Target::Syscall;
    }
    match name {
        "security_bprm_check" | "bprm_check_security" => Target::Exec,
        "ptrace_access_check" | "bpf" | "sb_mount" => Target::Syscall,
        _ => Target::File,
    }
}

fn file_ops(name: &str) -> &'static [FileOp] {
    match name {
        "security_inode_unlink" | "security_path_unlink" | "inode_unlink" | "path_unlink" => {
            &[FileOp::Unlink]
        }
        "security_inode_rename" | "security_path_rename" | "inode_rename" | "path_rename" => {
            &[FileOp::Rename]
        }
        "security_path_chmod" | "path_chmod" => &[FileOp::Chmod],
        "security_inode_setattr" | "inode_setattr" => &[FileOp::Chown, FileOp::Truncate],
        "security_path_truncate" | "path_truncate" => &[FileOp::Truncate],
        "security_inode_create" | "security_path_mknod" | "inode_create" | "path_mknod" => {
            &[FileOp::Create]
        }
        _ => &[FileOp::Read, FileOp::Write],
    }
}

fn syscall_name(name: &str) -> Option<&str> {
    name.strip_prefix("__x64_sys_")
        .or_else(|| name.strip_prefix("__arm64_sys_"))
        .or_else(|| name.strip_prefix("sys_"))
}

fn scope_for(selector: &Selector) -> Result<Scope, TranslationError> {
    let mut scope = Scope::All;
    for namespace in &selector.match_namespaces {
        let candidate = if namespace.operator == "NotIn" {
            Scope::Containers
        } else {
            Scope::Host
        };
        if scope != Scope::All && scope != candidate {
            return Err(TranslationError::new(
                "selector.matchNamespaces",
                "mixing host and container namespace selectors is not supported",
            ));
        }
        scope = candidate;
    }
    Ok(scope)
}

fn actions_for(selector: &Selector) -> (RuleAction, bool, Vec<String>) {
    let mut action = RuleAction::Observe;
    let mut suppress = false;
    let mut notes = Vec::new();
    for entry in &selector.match_actions {
        match entry.action.as_str() {
            "Sigkill" => action = RuleAction::Kill,
            "Override" | "NotifyEnforcer" => {
                if action != RuleAction::Kill {
                    action = RuleAction::Block;
                }
                if let Some(error) = entry.arg_error {
                    if error != -1 {
                        notes.push(format!(
                            "argError {error} is translated to EPERM (-1): the kernel verdict path returns EPERM"
                        ));
                    }
                }
            }
            "NoPost" => suppress = true,
            // Post is the default and adds nothing.
            _ => {}
        }
    }
    (action, suppress, notes)
}

fn ladder(target: Target, action: RuleAction) -> String {
    if action == RuleAction::Observe {
        match target {
            Target::File => "lsm -> fentry -> kprobe (observe)".to_owned(),
            Target::Exec => "tracepoint -> fentry/lsm -> kprobe (observe)".to_owned(),
            Target::Syscall => "raw_tp -> tracepoint (observe)".to_owned(),
            Target::SshAuth => "uprobe/uretprobe".to_owned(),
        }
    } else {
        match target {
            Target::File | Target::Exec => {
                "lsm -> fmod_ret -> kill-only -> audit (per rule)".to_owned()
            }
            Target::Syscall => {
                "lsm -> fmod_ret -> kprobe override -> kill-only -> audit (per rule)".to_owned()
            }
            Target::SshAuth => "observe only".to_owned(),
        }
    }
}

fn translate_values(selector: &Selector, path_index: u32) -> Vec<(String, String)> {
    selector
        .match_args
        .iter()
        .filter(|arg| arg.index == path_index)
        .flat_map(|arg| {
            arg.values
                .iter()
                .map(move |value| (arg.operator.clone(), value.clone()))
        })
        .collect()
}

fn push_path(
    paths: &mut Vec<String>,
    excludes: &mut Vec<String>,
    operator: &str,
    value: &str,
    path: &str,
) -> Result<(), TranslationError> {
    match operator {
        "Equal" => paths.push(escape_glob(value)),
        "Prefix" => {
            let prefix = value.trim_end_matches('/');
            if prefix.is_empty() {
                paths.push("/**".to_owned());
            } else {
                paths.push(format!("{prefix}/**"));
                paths.push(prefix.to_owned());
            }
        }
        "Postfix" => paths.push(format!("**/*{}", value.trim_start_matches('/'))),
        "NotEqual" => excludes.push(escape_glob(value)),
        "NotPrefix" => {
            let prefix = value.trim_end_matches('/');
            excludes.push(format!("{prefix}/**"));
            excludes.push(prefix.to_owned());
        }
        "NotPostfix" => excludes.push(format!("**/*{}", value.trim_start_matches('/'))),
        other => {
            return Err(TranslationError::new(
                path,
                format!("path operator {other:?} is not supported"),
            ))
        }
    }
    Ok(())
}

fn escape_glob(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

impl TracingPolicy {
    /// Lower this policy onto the native `Policy` IR.
    pub fn translate(&self) -> Result<Translation, TranslationError> {
        self.validate()?;
        // DESIGN §16.1: every level defaults to audit.
        let mode = match self.metadata.annotations.get("oxmoat.dev/mode") {
            Some(value) if value == "enforce" => Mode::Enforce,
            _ => Mode::Audit,
        };
        let selector_modes = self
            .metadata
            .annotations
            .get("oxmoat.dev/selector-modes")
            .map(|value| parse_selector_modes(value))
            .transpose()
            .map_err(|message| {
                TranslationError::new("metadata.annotations.oxmoat.dev/selector-modes", message)
            })?
            .unwrap_or_default();
        let default_severity = self
            .metadata
            .annotations
            .get("oxmoat.dev/severity")
            .and_then(|value| parse_severity(value))
            .unwrap_or_default();
        let min_enforcement = self
            .metadata
            .annotations
            .get("oxmoat.dev/min-enforcement")
            .and_then(|value| MinEnforcement::parse(value));
        let require_enforcement = self
            .metadata
            .annotations
            .get("oxmoat.dev/require-enforcement")
            .is_some_and(|value| value == "true");
        let mut policy = Policy {
            api_version: API_VERSION.to_owned(),
            kind: KIND.to_owned(),
            mode,
            scope: Scope::All,
            output: vec![super::Output::Stdout(super::StdoutSink::Stdout)],
            ..Policy::default()
        };
        policy.name = Some(self.metadata.name.clone());
        policy.owner = self.metadata.annotations.get("oxmoat.dev/owner").cloned();
        policy.runbook = self.metadata.annotations.get("oxmoat.dev/runbook").cloned();
        policy.min_enforcement = min_enforcement;
        policy.require_enforcement = require_enforcement;
        policy.format = "tetragon".to_owned();
        let mut report = TranslationReport {
            policy: self.metadata.name.clone(),
            mode,
            ..TranslationReport::default()
        };
        let mut name_counter = 0usize;
        let mut next_name = |_prefix: &str| -> String {
            let name = format!("{}/{}", self.metadata.name, name_counter);
            name_counter += 1;
            name
        };

        for (hook_index, hook) in self.spec.kprobes.iter().enumerate() {
            self.translate_hook(
                &mut policy,
                &mut report,
                &mut next_name,
                "kprobe",
                &hook.call,
                hook.syscall || hook.call.contains("sys_"),
                &hook.args,
                &hook.selectors,
                hook_index,
            )?;
        }
        for (hook_index, hook) in self.spec.lsmhooks.iter().enumerate() {
            self.translate_hook(
                &mut policy,
                &mut report,
                &mut next_name,
                "lsmhook",
                &hook.hook,
                false,
                &hook.args,
                &hook.selectors,
                hook_index,
            )?;
        }
        for (hook_index, hook) in self.spec.tracepoints.iter().enumerate() {
            self.translate_tracepoint(&mut policy, &mut report, &mut next_name, hook, hook_index)?;
        }
        for (hook_index, hook) in self.spec.uprobes.iter().enumerate() {
            self.translate_uprobe(&mut policy, &mut report, hook, hook_index)?;
        }

        // Selector indices are counted in translation order across kprobes,
        // lsmhooks, tracepoints, then uprobes; generated rule names end in the
        // same index (`<policy>/<n>`). Apply the per-selector override and the
        // policy default severity here so every rule type is covered.
        let apply = |name: &str, severity: &mut Severity, selector_mode: &mut Option<Mode>| {
            if let Some(index) = name
                .rsplit('/')
                .next()
                .and_then(|suffix| suffix.parse::<usize>().ok())
            {
                if let Some(Some(mode)) = selector_modes.get(index) {
                    *selector_mode = Some(*mode);
                }
            }
            if self
                .metadata
                .annotations
                .contains_key("oxmoat.dev/severity")
            {
                *severity = default_severity;
            }
        };
        for rule in &mut policy.syscalls.rules {
            if let Some(index) = rule
                .name
                .rsplit('/')
                .next()
                .and_then(|suffix| suffix.parse::<usize>().ok())
            {
                if let Some(Some(mode)) = selector_modes.get(index) {
                    rule.selector_mode = Some(*mode);
                }
            }
        }
        for rule in &mut policy.files {
            apply(&rule.name, &mut rule.severity, &mut rule.selector_mode);
        }
        for rule in &mut policy.container_paths {
            apply(&rule.name, &mut rule.severity, &mut rule.selector_mode);
        }

        policy
            .validate()
            .map_err(|err| TranslationError::new("", err.to_string()))?;
        Ok(Translation { policy, report })
    }

    #[allow(clippy::too_many_arguments)]
    fn translate_hook(
        &self,
        policy: &mut Policy,
        report: &mut TranslationReport,
        next_name: &mut impl FnMut(&str) -> String,
        hook_kind: &str,
        hook: &str,
        is_syscall: bool,
        args: &[Arg],
        selectors: &[Selector],
        hook_index: usize,
    ) -> Result<(), TranslationError> {
        let target = target_for(hook, hook_kind, is_syscall);
        let path_arg = args
            .iter()
            .find(|arg| matches!(arg.kind.as_str(), "file" | "path" | "string"))
            .map_or(0, |arg| arg.index);
        let selectors: Vec<Selector> = if selectors.is_empty() {
            vec![Selector::default()]
        } else {
            selectors.to_vec()
        };
        for (selector_index, selector) in selectors.iter().enumerate() {
            let report_path =
                format!("spec.{hook_kind}s[{hook_index}].selectors[{selector_index}]");
            let (action, suppress, mut notes) = actions_for(selector);
            let scope = scope_for(selector).map_err(|mut err| {
                err.path = format!("{report_path}.matchNamespaces");
                err
            })?;
            let rule = next_name(&format!("{hook_kind}{hook_index}"));
            let (target_text, rule_ladder) = match target {
                Target::File => {
                    let mut paths = Vec::new();
                    let mut excludes = Vec::new();
                    let values = translate_values(selector, path_arg);
                    let path_values: Vec<_> = values
                        .into_iter()
                        .filter(|(op, _)| {
                            matches!(
                                op.as_str(),
                                "Equal"
                                    | "Prefix"
                                    | "Postfix"
                                    | "NotEqual"
                                    | "NotPrefix"
                                    | "NotPostfix"
                            )
                        })
                        .collect();
                    for (operator, value) in &path_values {
                        if value.starts_with('/') || operator.contains("Postfix") {
                            if scope == Scope::Containers
                                && (operator.starts_with("Not")
                                    || operator == "Postfix"
                                    || operator == "NotPostfix")
                            {
                                return Err(TranslationError::new(
                                    format!("{report_path}.matchArgs"),
                                    "in-container path rules only support Equal/Prefix",
                                ));
                            }
                            push_path(
                                &mut paths,
                                &mut excludes,
                                operator,
                                value,
                                &format!("{report_path}.matchArgs"),
                            )?;
                        }
                    }
                    if paths.is_empty() {
                        // No path condition: the selector matches every open.
                        paths.push("/**".to_owned());
                        notes.push(
                            "selector has no path matchArgs; translated to /** (all paths)"
                                .to_owned(),
                        );
                    }
                    let allow_exe = binary_values(selector, false, &mut notes);
                    let match_exe = binary_values(selector, true, &mut notes);
                    if scope == Scope::Containers {
                        let prefixes: Vec<String> = paths
                            .iter()
                            .filter(|path| !path.contains('*'))
                            .cloned()
                            .collect();
                        if prefixes.is_empty() {
                            return Err(TranslationError::new(
                                format!("{report_path}.matchArgs"),
                                "in-container path rules require a literal Equal/Prefix value",
                            ));
                        }
                        policy.container_paths.push(ContainerPathRule {
                            name: rule.clone(),
                            prefixes,
                            ops: file_ops(hook).to_vec(),
                            action,
                            severity: Severity::High,
                            suppress,
                            selector_mode: None,
                            policy_bits: 0,
                            min_enforcement: None,
                        });
                    } else {
                        policy.files.push(FileRule {
                            name: rule.clone(),
                            paths,
                            ops: file_ops(hook).to_vec(),
                            allow_exe,
                            match_exe,
                            exclude_paths: excludes,
                            action,
                            severity: Severity::High,
                            suppress,
                            selector_mode: None,
                            policy_bits: 0,
                            min_enforcement: None,
                        });
                    }
                    (
                        format!(
                            "file rule {:?} on {:?}",
                            file_ops(hook)
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>(),
                            hook
                        ),
                        ladder(Target::File, action),
                    )
                }
                Target::Exec => {
                    if !selector.match_args.is_empty() {
                        return Err(TranslationError::new(
                            format!("{report_path}.matchArgs"),
                            "matchArgs are not supported on exec hooks",
                        ));
                    }
                    if policy.container_exec.action == RuleAction::Observe
                        || action == RuleAction::Kill
                    {
                        policy.container_exec.action = action;
                    } else if action == RuleAction::Block {
                        policy.container_exec.action = RuleAction::Block;
                    }
                    let allow_exe = binary_values(selector, false, &mut notes);
                    let match_exe = binary_values(selector, true, &mut notes);
                    if !allow_exe.is_empty() || !match_exe.is_empty() {
                        notes.push(
                            "matchBinaries on exec is applied by the container-exec detector"
                                .to_owned(),
                        );
                        policy.container_exec.binaries = match_exe;
                        policy.container_exec.exclude_binaries = allow_exe;
                    }
                    (
                        "container-exec detector".to_owned(),
                        ladder(Target::Exec, action),
                    )
                }
                Target::Syscall => {
                    let syscalls = syscall_list(hook, selector, &report_path, is_syscall)?;
                    let arg = integer_match(selector, &report_path, target)?;
                    for name in syscalls {
                        policy.syscalls.rules.push(SyscallRule {
                            name: rule.clone(),
                            syscalls: vec![name],
                            scope: Some(scope),
                            action,
                            arg,
                            suppress,
                            selector_mode: None,
                            policy_bits: 0,
                            min_enforcement: None,
                        });
                    }
                    ("syscall rule".to_owned(), ladder(Target::Syscall, action))
                }
                Target::SshAuth => unreachable!("uprobes handled separately"),
            };
            report.selectors.push(SelectorReport {
                hook_kind: hook_kind.to_owned(),
                hook: hook.to_owned(),
                selector: selector_index,
                rule,
                target: target_text,
                action,
                scope,
                ladder: rule_ladder,
                notes,
            });
        }
        Ok(())
    }

    fn translate_tracepoint(
        &self,
        policy: &mut Policy,
        report: &mut TranslationReport,
        next_name: &mut impl FnMut(&str) -> String,
        hook: &Tracepoint,
        hook_index: usize,
    ) -> Result<(), TranslationError> {
        let selectors: Vec<Selector> = if hook.selectors.is_empty() {
            vec![Selector::default()]
        } else {
            hook.selectors.clone()
        };
        for (selector_index, selector) in selectors.iter().enumerate() {
            let report_path = format!("spec.tracepoints[{hook_index}].selectors[{selector_index}]");
            let (action, suppress, notes) = actions_for(selector);
            let scope = scope_for(selector).map_err(|mut err| {
                err.path = format!("{report_path}.matchNamespaces");
                err
            })?;
            let rule = next_name(&format!("tracepoint{hook_index}"));
            let mut syscalls = Vec::new();
            if hook.event.starts_with("sys_enter_") {
                syscalls.push(hook.event.trim_start_matches("sys_enter_").to_owned());
            } else {
                let id_values = translate_values(selector, 4);
                if id_values.is_empty() {
                    return Err(TranslationError::new(
                        format!("{report_path}.matchArgs"),
                        "raw_syscalls/sys_enter requires matchArgs index 4 (syscall id) with Equal",
                    ));
                }
                for (operator, value) in id_values {
                    if operator != "Equal" {
                        return Err(TranslationError::new(
                            format!("{report_path}.matchArgs"),
                            "raw_syscalls/sys_enter selects a syscall with operator Equal",
                        ));
                    }
                    let id: u32 = value.parse().map_err(|_| {
                        TranslationError::new(
                            format!("{report_path}.matchArgs"),
                            format!("syscall id {value:?} is not a number"),
                        )
                    })?;
                    let name = crate::syscalls::Arch::ALL
                        .iter()
                        .find_map(|arch| arch.name(id as u16))
                        .ok_or_else(|| {
                            TranslationError::new(
                                format!("{report_path}.matchArgs"),
                                format!(
                                    "syscall id {id} is unknown on both supported architectures"
                                ),
                            )
                        })?;
                    syscalls.push(name.to_owned());
                }
            }
            // Remaining integer matchArgs (other than the id selector) are
            // argument conditions.
            let arg = integer_match_excluding(selector, 4, &report_path)?;
            for name in syscalls {
                policy.syscalls.rules.push(SyscallRule {
                    name: rule.clone(),
                    syscalls: vec![name],
                    scope: Some(scope),
                    action,
                    arg,
                    suppress,
                    selector_mode: None,
                    policy_bits: 0,
                    min_enforcement: None,
                });
            }
            report.selectors.push(SelectorReport {
                hook_kind: "tracepoint".to_owned(),
                hook: format!("{}/{}", hook.subsystem, hook.event),
                selector: selector_index,
                rule,
                target: "syscall rule".to_owned(),
                action,
                scope,
                ladder: ladder(Target::Syscall, action),
                notes,
            });
        }
        Ok(())
    }

    fn translate_uprobe(
        &self,
        policy: &mut Policy,
        report: &mut TranslationReport,
        hook: &Uprobe,
        hook_index: usize,
    ) -> Result<(), TranslationError> {
        if !hook.path.contains("libpam") {
            return Err(TranslationError::new(
                format!("spec.uprobes[{hook_index}].path"),
                "only the libpam authentication hooks are supported",
            ));
        }
        for (selector_index, selector) in hook.selectors.iter().enumerate() {
            let (action, _, notes) = actions_for(selector);
            if action != RuleAction::Observe {
                return Err(TranslationError::new(
                    format!("spec.uprobes[{hook_index}].selectors[{selector_index}].matchActions"),
                    "libpam uprobes are observe-only",
                ));
            }
            if !selector.match_args.is_empty()
                || !selector.match_binaries.is_empty()
                || !selector.match_namespaces.is_empty()
            {
                return Err(TranslationError::new(
                    format!("spec.uprobes[{hook_index}].selectors[{selector_index}]"),
                    "selectors on libpam uprobes are not supported",
                ));
            }
            report.selectors.push(SelectorReport {
                hook_kind: "uprobe".to_owned(),
                hook: hook.path.clone(),
                selector: selector_index,
                rule: format!("{}/ssh-auth", self.metadata.name),
                target: "ssh auth detector".to_owned(),
                action,
                scope: Scope::All,
                ladder: ladder(Target::SshAuth, action),
                notes,
            });
        }
        policy.ssh.auth = true;
        Ok(())
    }
}

fn binary_values(selector: &Selector, include: bool, notes: &mut Vec<String>) -> Vec<String> {
    let mut values = Vec::new();
    for binary in &selector.match_binaries {
        let is_include = matches!(binary.operator.as_str(), "In" | "Prefix");
        if is_include != include {
            continue;
        }
        if binary.follow_children {
            notes.push(
                "followChildren is accepted: each process is matched by its own executable; descendants are separate processes"
                    .to_owned(),
            );
        }
        for value in &binary.values {
            if binary.operator.ends_with("Prefix") {
                values.push(format!("{}/**", value.trim_end_matches('/')));
            } else {
                values.push(value.clone());
            }
        }
    }
    values
}

fn syscall_list(
    hook: &str,
    selector: &Selector,
    path: &str,
    is_syscall: bool,
) -> Result<Vec<String>, TranslationError> {
    if is_syscall {
        if let Some(name) = syscall_name(hook) {
            return Ok(vec![name.to_owned()]);
        }
        if !hook.starts_with("sys_") {
            return Err(TranslationError::new(
                path,
                format!("cannot derive a syscall name from {hook:?}"),
            ));
        }
    }
    // LSM hooks map to their syscall equivalent.
    let name = match hook {
        "ptrace_access_check" => "ptrace",
        "bpf" => "bpf",
        "sb_mount" => "mount",
        other => {
            return Err(TranslationError::new(
                path,
                format!("hook {other:?} does not map to a syscall"),
            ))
        }
    };
    let _ = selector;
    Ok(vec![name.to_owned()])
}

fn integer_match(
    selector: &Selector,
    path: &str,
    target: Target,
) -> Result<Option<SyscallArgMatch>, TranslationError> {
    integer_match_excluding(selector, u32::MAX, path).map(|arg| {
        if arg.is_some() && target != Target::Syscall {
            None
        } else {
            arg
        }
    })
}

fn integer_match_excluding(
    selector: &Selector,
    exclude_index: u32,
    path: &str,
) -> Result<Option<SyscallArgMatch>, TranslationError> {
    let mut found = None;
    for arg in &selector.match_args {
        if arg.index == exclude_index {
            continue;
        }
        if !matches!(arg.operator.as_str(), "Equal" | "NotEqual" | "Mask") {
            return Err(TranslationError::new(
                format!("{path}.matchArgs"),
                format!(
                    "integer matchArgs support Equal, NotEqual and Mask, not {:?}",
                    arg.operator
                ),
            ));
        }
        if arg.values.len() != 1 {
            return Err(TranslationError::new(
                format!("{path}.matchArgs"),
                "integer matchArgs require exactly one value",
            ));
        }
        if found.is_some() {
            return Err(TranslationError::new(
                format!("{path}.matchArgs"),
                "at most one integer matchArg is supported per selector",
            ));
        }
        let value = parse_u64(&arg.values[0]).ok_or_else(|| {
            TranslationError::new(
                format!("{path}.matchArgs"),
                format!("integer value {:?} is not a number", arg.values[0]),
            )
        })?;
        let operator = match arg.operator.as_str() {
            "Equal" => ArgOperator::Equal,
            "NotEqual" => ArgOperator::NotEqual,
            _ => ArgOperator::Mask,
        };
        found = Some(SyscallArgMatch {
            index: u8::try_from(arg.index).map_err(|_| {
                TranslationError::new(format!("{path}.matchArgs"), "argument index must be 0..5")
            })?,
            operator,
            value,
        });
    }
    Ok(found)
}

fn parse_u64(value: &str) -> Option<u64> {
    if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

#[cfg(test)]
mod tests;
