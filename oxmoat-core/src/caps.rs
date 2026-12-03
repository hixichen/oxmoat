//! Kernel capability probing and attach-method planning (DESIGN §14).
//!
//! Everything here except the filesystem/`BpfLoad` probes is pure: the text
//! parsers and [`plan`] are unit-tested on any OS with synthetic inputs.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::policy::{CompiledPolicy, Mode, RuleAction};

// ---------------------------------------------------------------------------
// Pure parsers
// ---------------------------------------------------------------------------

/// Kernel release parsed from `uname -r`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl KernelVersion {
    /// Kernel version from its major, minor and patch parts.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// `self >= other` by `(major, minor)` (patch level is irrelevant for the
    /// feature gates in §4).
    #[must_use]
    pub const fn at_least(self, major: u32, minor: u32) -> bool {
        self.major > major || (self.major == major && self.minor >= minor)
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parse strings such as `6.8.0-49-generic`, `5.14.0-427.el9.x86_64`, or
/// `6.13.0-rc1+`.
#[must_use]
pub fn parse_uname_release(release: &str) -> Option<KernelVersion> {
    let core = release.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
    Some(KernelVersion {
        major,
        minor,
        patch,
    })
}

/// Whether `text` sets `key` to `y` (`CONFIG_BPF_LSM=y`).
#[must_use]
pub fn config_flag(text: &str, key: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line.strip_prefix(key).is_some_and(|rest| rest == "=y")
    })
}

/// Whether the comma-separated `/sys/kernel/security/lsm` list contains `bpf`.
#[must_use]
pub fn lsm_has_bpf(text: &str) -> bool {
    text.split(',').any(|name| name.trim() == "bpf")
}

/// Whether `text` (kallsyms or `available_filter_functions`) defines `symbol`.
///
/// kallsyms lines are `<addr> <type> <name> [module]`; the function list is one
/// symbol per line. Both are accepted by comparing the last whitespace token
/// of the first three.
#[must_use]
pub fn has_symbol(text: &str, symbol: &str) -> bool {
    text.lines().any(|line| {
        let mut tokens = line.split_whitespace();
        match (tokens.next(), tokens.next(), tokens.next()) {
            (Some(_), Some(_), Some(name)) => name == symbol,
            (Some(name), None, None) => name == symbol,
            _ => false,
        }
    })
}

/// Syscall wrapper symbol prefix used by this kernel's kallsyms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyscallPrefix {
    X64,
    Arm64,
    Se,
    Sys,
}

impl SyscallPrefix {
    /// Symbol prefix this variant puts before a syscall name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X64 => "__x64_sys_",
            Self::Arm64 => "__arm64_sys_",
            Self::Se => "__se_sys_",
            Self::Sys => "sys_",
        }
    }
}

impl fmt::Display for SyscallPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detect the syscall symbol prefix from a kallsyms dump, in §14.1 order.
#[must_use]
pub fn detect_syscall_prefix(text: &str) -> Option<SyscallPrefix> {
    for prefix in [
        SyscallPrefix::X64,
        SyscallPrefix::Arm64,
        SyscallPrefix::Se,
        SyscallPrefix::Sys,
    ] {
        let found = text.split_whitespace().any(|word| {
            word.strip_prefix(prefix.as_str())
                .is_some_and(|rest| !rest.is_empty())
        });
        if found {
            return Some(prefix);
        }
    }
    None
}

/// Whether the kernel can dispatch 32-bit compat syscalls at all
/// (DESIGN §23.2). Oxmoat does not model them; this only feeds the `doctor`
/// note and the compat guard's coverage report. Checked against kallsyms
/// because the wrappers are what the syscall dispatch actually reaches.
#[must_use]
pub fn detect_compat_syscalls(text: &str) -> bool {
    [
        "__ia32_sys_",
        "__ia32_compat_sys_",
        "__arm64_compat_sys_",
        "compat_sys_",
    ]
    .iter()
    .any(|prefix| {
        text.split_whitespace().any(|word| {
            word.strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty())
        })
    })
}

/// Whether `/sys/kernel/debug/error_injection/list` contains `symbol`.
///
/// Each line is `<symbol>\t<type>` (e.g. `__arm64_sys_ptrace\tERRNO`), so the
/// first whitespace-separated token is compared, not the whole line.
#[must_use]
pub fn error_injection_has(text: &str, symbol: &str) -> bool {
    text.lines()
        .any(|line| line.split_whitespace().next() == Some(symbol))
}

/// Parse a tracefs event `id` file (a positive decimal number).
#[must_use]
pub fn parse_tracepoint_id(text: &str) -> Option<u32> {
    text.trim().parse::<u32>().ok().filter(|id| *id > 0)
}

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

/// Outcome of a real try-load+try-attach probe of a trampoline-based rung.
///
/// Version tables only predict; an attach is the only authority (DESIGN §14.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachAttempt {
    pub ok: bool,
    pub detail: String,
}

impl AttachAttempt {
    /// Successful attach attempt with the given detail.
    #[must_use]
    pub fn ok(detail: impl Into<String>) -> Self {
        Self {
            ok: true,
            detail: detail.into(),
        }
    }

    /// Failed attach attempt with the given detail.
    #[must_use]
    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            detail: detail.into(),
        }
    }
}

/// Result of the startup capability probes (DESIGN §14.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub version: Option<KernelVersion>,
    pub btf: bool,
    /// BPF LSM is in the active `lsm=` list (authoritative for enforcement).
    pub bpf_lsm_active: bool,
    /// `CONFIG_BPF_LSM=y` was found in the kernel config.
    pub bpf_lsm_compiled: bool,
    /// BPF trampolines can be attached (arm64 ≥ 6.0, and not the 6.3
    /// `CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS` build that returns ENOTSUPP).
    pub trampolines: bool,
    pub fentry: bool,
    pub kprobe: bool,
    pub override_return: bool,
    /// `fmod_ret/security_*` can be loaded and attached (BTF + BPF
    /// trampolines; proven by try-load+attach in the loader, predicted here).
    pub fmod_ret: bool,
    pub syscall_prefix: Option<SyscallPrefix>,
    /// The kernel accepts 32-bit compat syscalls (DESIGN §23.2). Oxmoat alerts
    /// and, where a hook is attached, denies them; it does not model them.
    #[serde(default)]
    pub compat_syscalls: bool,
    /// The compat marker field this architecture needs was resolved from BTF
    /// (x86 `thread_info.status`, aarch64 `thread_info.flags`). `false` means
    /// the 32-bit guard is disabled, never guessed (DESIGN §23.2).
    #[serde(default)]
    pub compat_guard: bool,
    /// Runtime page size (4/16/64 KiB), for the sizing report (DESIGN §23.5).
    #[serde(default)]
    pub page_size: u32,
    /// Unified cgroup v2 hierarchy is mounted (DESIGN §24.3).
    #[serde(default)]
    pub cgroup_v2: bool,
    pub ring_buffer: bool,
    pub d_path: bool,
    pub current_task_btf: bool,
    pub send_signal: bool,
    pub ktime_boot_ns: bool,
    pub tracepoints: bool,
    pub raw_tracepoint: bool,
    pub uprobes: bool,
    pub tracefs: bool,
    /// Result of the try-load+try-attach probe for each trampoline rung.
    /// `None` when the probe was not run (non-Linux builds, no BTF, no root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsm_attach: Option<AttachAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fentry_attach: Option<AttachAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmod_attach: Option<AttachAttempt>,
}

/// One line of the `doctor` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityLine {
    pub name: String,
    pub supported: bool,
    pub detail: String,
}

impl Capabilities {
    /// Stable ordering for `doctor` and startup logs.
    #[must_use]
    pub fn lines(&self) -> Vec<CapabilityLine> {
        let version = self
            .version
            .map_or_else(|| "unknown".to_owned(), |version| version.to_string());
        let lines = [
            ("kernel", true, version),
            (
                "byte_order",
                cfg!(all(
                    target_endian = "little",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )),
                if cfg!(all(
                    target_endian = "little",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )) {
                    "64-bit little-endian x86_64/aarch64".into()
                } else {
                    "unsupported architecture; Oxmoat supports 64-bit little-endian x86_64/aarch64 only"
                        .to_owned()
                },
            ),
            ("page_size", true, format!("{} bytes", self.page_size)),
            ("btf", self.btf, "CO-RE, BTF tracepoints".into()),
            (
                "bpf_lsm",
                self.bpf_lsm_active,
                if self.bpf_lsm_active {
                    "active (load+attach probe ok)".into()
                } else if let Some(attempt) = &self.lsm_attach {
                    if !attempt.ok {
                        format!("attach probe failed: {}", attempt.detail)
                    } else if self.bpf_lsm_compiled {
                        "compiled but inactive; add 'bpf' to lsm=".into()
                    } else {
                        "not available".into()
                    }
                } else if self.bpf_lsm_compiled && !self.trampolines {
                    "compiled; this kernel cannot attach BPF trampolines (arm64 < 6.0 or 6.3 call-ops)".into()
                } else if self.bpf_lsm_compiled {
                    "compiled but inactive; add 'bpf' to lsm=".into()
                } else {
                    "not available".into()
                },
            ),
            (
                "fentry",
                self.fentry,
                match &self.fentry_attach {
                    Some(attempt) if !attempt.ok => {
                        format!("load+attach probe failed: {}", attempt.detail)
                    }
                    _ => "BTF trampolines".into(),
                },
            ),
            (
                "fmod_ret",
                self.fmod_ret,
                match &self.fmod_attach {
                    Some(attempt) if !attempt.ok => {
                        format!("load+attach probe failed: {}", attempt.detail)
                    }
                    _ => "BPF_MODIFY_RETURN on security_* (needs trampolines)".into(),
                },
            ),
            ("kprobe", self.kprobe, "kprobe_events".into()),
            (
                "override_return",
                self.override_return,
                "CONFIG_BPF_KPROBE_OVERRIDE + error_injection".into(),
            ),
            (
                "syscall_prefix",
                self.syscall_prefix.is_some(),
                self.syscall_prefix
                    .map_or_else(|| "unknown".to_owned(), |prefix| prefix.to_string()),
            ),
            (
                "compat_syscalls",
                false,
                if self.compat_syscalls {
                    "present; kernel accepts 32-bit syscalls; Oxmoat blocks/kills/alerts them, does not model them"
                        .to_owned()
                } else {
                    "absent".to_owned()
                },
            ),
            (
                "compat_guard",
                self.compat_guard,
                if self.compat_guard {
                    "BTF has the arch compat marker (x86 thread_info.status, aarch64 thread_info.flags)"
                        .to_owned()
                } else {
                    "disabled: BTF is missing the arch compat marker; 32-bit syscalls are not detected (DESIGN §23.2)"
                        .to_owned()
                },
            ),
            ("ring_buffer", self.ring_buffer, "BPF ring buffer".into()),
            (
                "cgroup_v2",
                self.cgroup_v2,
                "unified cgroup hierarchy; cgroup egress/device programs".into(),
            ),
            ("d_path", self.d_path, "bpf_d_path file strings".into()),
            (
                "current_task_btf",
                self.current_task_btf,
                "bpf_get_current_task_btf".into(),
            ),
            ("send_signal", self.send_signal, "bpf_send_signal".into()),
            (
                "ktime_boot_ns",
                self.ktime_boot_ns,
                "bpf_ktime_get_boot_ns".into(),
            ),
            ("tracepoints", self.tracepoints, "tracefs events".into()),
            (
                "raw_tracepoint",
                self.raw_tracepoint,
                "raw_tp/sys_enter".into(),
            ),
            ("uprobes", self.uprobes, "libpam uprobes".into()),
        ];
        let mut lines: Vec<_> = lines.into_iter().collect();
        for (name, attempt) in [
            ("lsm_attach", &self.lsm_attach),
            ("fentry_attach", &self.fentry_attach),
            ("fmod_attach", &self.fmod_attach),
        ] {
            if let Some(attempt) = attempt {
                lines.push((name, attempt.ok, attempt.detail.clone()));
            }
        }
        lines
            .into_iter()
            .map(|(name, supported, detail)| CapabilityLine {
                name: name.to_owned(),
                supported,
                detail,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Attach plan (DESIGN §14.2)
// ---------------------------------------------------------------------------

/// How a feature is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    None,
    Lsm,
    FmodRet,
    Fentry,
    Kprobe,
    Tracepoint,
    RawTracepoint,
    Uprobe,
}

impl Method {
    /// Stable lowercase name used in plans and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lsm => "lsm",
            Self::FmodRet => "fmod_ret",
            Self::Fentry => "fentry",
            Self::Kprobe => "kprobe",
            Self::Tracepoint => "tracepoint",
            Self::RawTracepoint => "raw_tp",
            Self::Uprobe => "uprobe",
        }
    }

    /// True unless no attach method is available.
    #[must_use]
    pub const fn is_available(self) -> bool {
        !matches!(self, Self::None)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Event transport selected at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    RingBuf,
    PerfEventArray,
}

/// How the current task and namespace fields are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskSource {
    CurrentTaskBtf,
    ProbeRead,
}

/// How path strings are produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathSource {
    DPath,
    InodeOnly,
}

/// Enforcement strength for a feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    None,
    /// Can block, but with caveats (kprobe + `bpf_override_return`, TOCTOU).
    Weak,
    /// `fmod_ret/security_*`: same decision point as LSM, no `lsm=bpf`.
    FmodRet,
    Strong,
}

/// How one rule's `block`/`kill` action is enforced on this kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforceMethod {
    Lsm,
    FmodRet,
    KprobeOverride,
    KillOnly,
    Audit,
}

impl EnforceMethod {
    /// Stable lowercase name used in reports and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lsm => "lsm",
            Self::FmodRet => "fmod_ret",
            Self::KprobeOverride => "kprobe_override",
            Self::KillOnly => "kill",
            Self::Audit => "audit",
        }
    }
}

/// Per-rule chosen rung (DESIGN §16). Reported by `/readyz` and `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEnforceMethod {
    pub rule: String,
    pub method: EnforceMethod,
}

impl Enforcement {
    /// True when this enforcement level can deny an operation.
    #[must_use]
    pub const fn can_block(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// One feature's chosen method plus the reason when it is degraded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeaturePlan {
    pub method: Method,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl FeaturePlan {
    fn new(method: Method) -> Self {
        Self {
            method,
            degraded: false,
            reason: None,
        }
    }

    /// A plan entry with an explicit degradation reason (used by overrides
    /// and by the runtime attach fallback).
    #[must_use]
    pub fn degraded(method: Method, reason: impl Into<String>) -> Self {
        Self {
            method,
            degraded: method.is_available(),
            reason: Some(reason.into()),
        }
    }
}

/// The complete load/attach decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachPlan {
    pub exec: FeaturePlan,
    pub files: FeaturePlan,
    pub syscalls: FeaturePlan,
    pub ssh_auth: FeaturePlan,
    pub transport: Transport,
    pub task_source: TaskSource,
    pub path_source: PathSource,
    pub files_enforcement: Enforcement,
    pub exec_enforcement: Enforcement,
    pub syscalls_enforcement: Enforcement,
    /// Whether the fmod_ret shells are part of the plan.
    pub files_fmod: bool,
    pub exec_fmod: bool,
    pub syscalls_fmod: bool,
    /// Chosen rung per enforce rule.
    pub enforce_methods: Vec<RuleEnforceMethod>,
    /// Rules whose `block`/`kill` action must be downgraded to `observe`.
    pub downgraded_rules: Vec<String>,
    /// Programs actually attached per feature after the runtime attach pass.
    /// Empty until the loader has attached (the plan is also the `/readyz` body).
    #[serde(default)]
    pub attached: BTreeMap<String, u64>,
    /// Features the policy needs but for which no rung attached (no "healthy
    /// but blind" state: `/readyz` reports these and readiness fails).
    #[serde(default)]
    pub unavailable: Vec<String>,
    /// Agent-level mode and per-rule effective modes (DESIGN §16.1). Filled by
    /// the loader before `/readyz` serves the plan.
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub rule_modes: BTreeMap<String, String>,
    #[serde(default)]
    pub policy_modes: BTreeMap<String, String>,
    /// `(feature, method)` attach attempts that failed.
    #[serde(default)]
    pub attach_failures: Vec<(String, String)>,
}

/// Operator-forced lower rungs (`--attach-override files=kprobe,exec=tp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttachOverride {
    pub exec: Option<Method>,
    pub files: Option<Method>,
    pub syscalls: Option<Method>,
    pub ssh_auth: Option<Method>,
}

/// Parse `feature=method[,feature=method...]`.
///
/// # Errors
/// Unknown feature or method names, or an empty entry.
pub fn parse_attach_override(text: &str) -> Result<AttachOverride, String> {
    let mut overrides = AttachOverride::default();
    for entry in text
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (feature, method) = entry
            .split_once('=')
            .ok_or_else(|| format!("attach override entry {entry:?} is not feature=method"))?;
        let method = match method.trim() {
            "lsm" => Method::Lsm,
            "fmod" | "fmod_ret" => Method::FmodRet,
            "fentry" => Method::Fentry,
            "kprobe" => Method::Kprobe,
            "tp" | "tracepoint" => Method::Tracepoint,
            "rawtp" | "raw_tp" => Method::RawTracepoint,
            "uprobe" => Method::Uprobe,
            other => return Err(format!("unknown attach method {other:?}")),
        };
        match feature.trim() {
            "exec" => overrides.exec = Some(method),
            "files" => overrides.files = Some(method),
            "syscalls" => overrides.syscalls = Some(method),
            "ssh" | "ssh_auth" => overrides.ssh_auth = Some(method),
            other => return Err(format!("unknown attach feature {other:?}")),
        }
    }
    Ok(overrides)
}

/// Whether the kernel supports an attach method (after the real attach probe).
#[must_use]
pub fn supports(caps: &Capabilities, method: Method) -> bool {
    match method {
        Method::Lsm => caps.bpf_lsm_active,
        Method::FmodRet => caps.fmod_ret,
        Method::Fentry => caps.fentry,
        Method::Kprobe => caps.kprobe,
        Method::Tracepoint => caps.tracepoints,
        Method::RawTracepoint => caps.raw_tracepoint,
        Method::Uprobe => caps.uprobes,
        Method::None => false,
    }
}

/// First supported method from a ladder, or [`Method::None`].
#[must_use]
pub fn first_available(caps: &Capabilities, ladder: &[Method]) -> Method {
    ladder
        .iter()
        .copied()
        .find(|method| supports(caps, *method))
        .unwrap_or(Method::None)
}

/// File and exec enforcement is LSM-only: a kprobe on `security_*` runs after
/// the security decision and cannot veto it, and an override on the syscall
/// wrapper uses a user-space path (TOCTOU) we do not ship (DESIGN §14.2).
fn file_enforcement(caps: &Capabilities) -> Enforcement {
    if caps.bpf_lsm_active {
        Enforcement::Strong
    } else if caps.fmod_ret {
        Enforcement::FmodRet
    } else {
        Enforcement::None
    }
}

fn exec_enforcement(caps: &Capabilities) -> Enforcement {
    if caps.bpf_lsm_active {
        Enforcement::Strong
    } else if caps.fmod_ret {
        Enforcement::FmodRet
    } else {
        Enforcement::None
    }
}

fn syscall_enforcement(caps: &Capabilities) -> Enforcement {
    if caps.bpf_lsm_active {
        Enforcement::Strong
    } else if caps.fmod_ret {
        // Only ptrace/bpf/mount have an LSM hook this object can mirror.
        Enforcement::FmodRet
    } else if caps.kprobe && caps.override_return {
        Enforcement::Weak
    } else {
        Enforcement::None
    }
}

fn blocks(action: RuleAction) -> bool {
    !matches!(action, RuleAction::Observe)
}

/// Choose the attach method for each feature (DESIGN §14.2).
#[must_use]
pub fn plan(caps: &Capabilities, policy: &CompiledPolicy) -> AttachPlan {
    let firecracker_blocks = policy.firecracker_enabled
        && [
            &policy.firecracker_guard.exec,
            &policy.firecracker_guard.file,
            &policy.firecracker_guard.syscall,
        ]
        .iter()
        .any(|guard| guard.mode == Mode::Enforce && blocks(guard.action));
    let files_need_block = policy.file_rules.iter().any(|rule| blocks(rule.action))
        || policy
            .container_path_rules
            .iter()
            .any(|rule| blocks(rule.action))
        || (firecracker_blocks && policy.firecracker_guard.file.mode == Mode::Enforce);
    let exec_need_block = blocks(policy.container_exec.action)
        || (firecracker_blocks && policy.firecracker_guard.exec.mode == Mode::Enforce);
    let files_enforcement = file_enforcement(caps);
    let exec_enforcement = exec_enforcement(caps);
    let mut syscalls_enforcement = syscall_enforcement(caps);
    // A syscall rule with an integer argument condition cannot be decided by
    // the ptrace/bpf/mount LSM hooks (they do not receive the arguments); the
    // kprobe override can read them, so prefer that rung when available.
    let has_arg_block = policy
        .syscall_rules
        .iter()
        .any(|rule| blocks(rule.action) && rule.arg.is_some());
    if has_arg_block && caps.kprobe && caps.override_return {
        syscalls_enforcement = Enforcement::Weak;
    }

    let files = if files_need_block && !files_enforcement.can_block() {
        // No blocking method: still observe with the best rung and report why.
        let method = first_available(caps, &[Method::Lsm, Method::Fentry, Method::Kprobe]);
        FeaturePlan::degraded(method, "no enforcement-capable file hook (needs BPF LSM)")
    } else if !files_need_block && policy.container_path_rules.is_empty() {
        // Observe-only plan: fentry on `security_file_open` is measurably
        // cheaper than the LSM hook (M12 perf) and has identical matching
        // semantics. In-container path rules remain an LSM feature (DESIGN
        // §5.5), so those policies keep the LSM hook.
        FeaturePlan::new(first_available(
            caps,
            &[Method::Fentry, Method::Lsm, Method::Kprobe],
        ))
    } else {
        match first_available(caps, &[Method::Lsm, Method::Fentry, Method::Kprobe]) {
            Method::Fentry => {
                FeaturePlan::degraded(Method::Fentry, "BPF LSM not active; fentry is observe-only")
            }
            Method::Kprobe => {
                FeaturePlan::degraded(Method::Kprobe, "BPF LSM/fentry unavailable; using kprobes")
            }
            method => FeaturePlan::new(method),
        }
    };

    let exec = if exec_need_block && !exec_enforcement.can_block() {
        let method = first_available(caps, &[Method::Lsm, Method::Fentry, Method::Kprobe]);
        FeaturePlan::degraded(method, "no enforcement-capable exec hook (needs BPF LSM)")
    } else if exec_need_block {
        match first_available(caps, &[Method::Lsm, Method::Kprobe]) {
            Method::Kprobe => {
                FeaturePlan::degraded(Method::Kprobe, "exec enforcement is weak (kprobe override)")
            }
            method => FeaturePlan::new(method),
        }
    } else {
        // Observe: the tracepoint carries the filename and is cheapest.
        match first_available(
            caps,
            &[
                Method::Tracepoint,
                Method::Fentry,
                Method::Lsm,
                Method::Kprobe,
            ],
        ) {
            Method::Fentry | Method::Lsm | Method::Kprobe => FeaturePlan::degraded(
                first_available(
                    caps,
                    &[
                        Method::Tracepoint,
                        Method::Fentry,
                        Method::Lsm,
                        Method::Kprobe,
                    ],
                ),
                "sched_process_exec tracepoint unavailable",
            ),
            method => FeaturePlan::new(method),
        }
    };

    let syscalls = {
        let method = first_available(caps, &[Method::RawTracepoint, Method::Tracepoint]);
        match method {
            Method::Tracepoint => {
                FeaturePlan::degraded(Method::Tracepoint, "raw sys_enter tracepoint unavailable")
            }
            method => FeaturePlan::new(method),
        }
    };

    let ssh_auth = if caps.uprobes {
        FeaturePlan::new(Method::Uprobe)
    } else {
        FeaturePlan::degraded(Method::None, "uprobes unavailable")
    };

    let mut downgraded_rules = downgraded_rules(
        policy,
        files_enforcement,
        exec_enforcement,
        syscalls_enforcement,
    );
    if has_arg_block && !(caps.kprobe && caps.override_return) {
        for rule in &policy.syscall_rules {
            if blocks(rule.action) && rule.arg.is_some() {
                downgraded_rules.push(rule.rule.clone());
            }
        }
        downgraded_rules.sort();
        downgraded_rules.dedup();
    }

    AttachPlan {
        exec,
        files,
        syscalls,
        ssh_auth,
        transport: if caps.ring_buffer {
            Transport::RingBuf
        } else {
            Transport::PerfEventArray
        },
        task_source: if caps.current_task_btf {
            TaskSource::CurrentTaskBtf
        } else {
            TaskSource::ProbeRead
        },
        path_source: if caps.d_path {
            PathSource::DPath
        } else {
            PathSource::InodeOnly
        },
        files_fmod: files_need_block && files_enforcement == Enforcement::FmodRet,
        exec_fmod: exec_need_block && exec_enforcement == Enforcement::FmodRet,
        // The built-in 32-bit guard always needs the syscall LSM/fmod shells,
        // even when the policy has no syscall block rule (DESIGN §23.2).
        syscalls_fmod: syscalls_enforcement == Enforcement::FmodRet,
        enforce_methods: rule_methods(
            policy,
            caps,
            files_enforcement,
            exec_enforcement,
            syscalls_enforcement,
            &downgraded_rules,
        ),
        files_enforcement,
        exec_enforcement,
        syscalls_enforcement,
        downgraded_rules,
        attached: BTreeMap::new(),
        unavailable: Vec::new(),
        mode: String::new(),
        rule_modes: BTreeMap::new(),
        policy_modes: BTreeMap::new(),
        attach_failures: Vec::new(),
    }
}

/// Enforcement strength implied by a forced method, per feature. Only syscall
/// rules have a working `bpf_override_return` fallback (DESIGN §14.2).
fn enforcement_for_method(caps: &Capabilities, feature: &str, method: Method) -> Enforcement {
    match method {
        Method::Lsm => Enforcement::Strong,
        Method::FmodRet if caps.fmod_ret => Enforcement::FmodRet,
        Method::Kprobe if feature == "syscalls" && caps.override_return => Enforcement::Weak,
        _ => Enforcement::None,
    }
}

/// The rung each `block`/`kill` rule will use on this kernel.
fn rule_methods(
    policy: &CompiledPolicy,
    caps: &Capabilities,
    files: Enforcement,
    exec: Enforcement,
    syscalls: Enforcement,
    downgraded: &[String],
) -> Vec<RuleEnforceMethod> {
    let mut out = Vec::new();
    let mut push = |rule: &str, action: RuleAction, method: EnforceMethod| {
        if action == RuleAction::Observe {
            return;
        }
        let method = if downgraded.iter().any(|name| name == rule) {
            EnforceMethod::Audit
        } else {
            method
        };
        out.push(RuleEnforceMethod {
            rule: rule.to_owned(),
            method,
        });
    };
    let file_method = match files {
        Enforcement::Strong => EnforceMethod::Lsm,
        Enforcement::FmodRet => EnforceMethod::FmodRet,
        Enforcement::Weak | Enforcement::None => EnforceMethod::Audit,
    };
    for rule in &policy.file_rules {
        push(&rule.name, rule.action, file_method);
    }
    for rule in &policy.container_path_rules {
        push(&rule.name, rule.action, file_method);
    }
    let exec_method = match exec {
        Enforcement::Strong => EnforceMethod::Lsm,
        Enforcement::FmodRet => EnforceMethod::FmodRet,
        Enforcement::Weak | Enforcement::None => EnforceMethod::Audit,
    };
    push("container-exec", policy.container_exec.action, exec_method);
    for rule in &policy.syscall_rules {
        if rule.action == RuleAction::Observe {
            continue;
        }
        let method = if rule.action == RuleAction::Kill {
            EnforceMethod::KillOnly
        } else if rule.arg.is_some() {
            if caps.kprobe && caps.override_return {
                EnforceMethod::KprobeOverride
            } else {
                EnforceMethod::Audit
            }
        } else {
            match syscalls {
                Enforcement::Strong => EnforceMethod::Lsm,
                Enforcement::FmodRet => EnforceMethod::FmodRet,
                Enforcement::Weak => EnforceMethod::KprobeOverride,
                Enforcement::None => EnforceMethod::Audit,
            }
        };
        push(&rule.rule, rule.action, method);
    }
    out.sort_by(|a, b| a.rule.cmp(&b.rule));
    out.dedup_by(|a, b| a.rule == b.rule && a.method == b.method);
    out
}

/// Rules that need `observe` downgrading for the given enforcement levels.
fn downgraded_rules(
    policy: &CompiledPolicy,
    files: Enforcement,
    exec: Enforcement,
    syscalls: Enforcement,
) -> Vec<String> {
    let mut downgraded = Vec::new();
    if !files.can_block() {
        for rule in &policy.file_rules {
            if blocks(rule.action) {
                downgraded.push(rule.name.clone());
            }
        }
    }
    if !files.can_block() {
        for rule in &policy.container_path_rules {
            if blocks(rule.action) {
                downgraded.push(rule.name.clone());
            }
        }
    }
    if !exec.can_block() && blocks(policy.container_exec.action) {
        downgraded.push("container-exec".to_owned());
    }
    if !syscalls.can_block() {
        for rule in &policy.syscall_rules {
            if blocks(rule.action) && !downgraded.iter().any(|name| name == &rule.rule) {
                downgraded.push(rule.rule.clone());
            }
        }
    }
    downgraded.sort();
    downgraded.dedup();
    downgraded
}

/// Operations each file attach hook can enforce, as `file_op` bits.
///
/// `path_chmod` is the dedicated chmod hook; when it is missing,
/// `inode_setattr` still covers mode-only changes (`CONFIG.dedupe_chmod` stays
/// 0), so [`covered_file_ops`] accounts for that fallback.
#[must_use]
pub fn file_hook_ops(hook: &str) -> u32 {
    use oxmoat_common::file_op;
    match hook {
        "file_open" => file_op::READ | file_op::WRITE,
        "inode_create" => file_op::CREATE,
        "inode_unlink" => file_op::UNLINK,
        "inode_rename" => file_op::RENAME,
        "path_chmod" => file_op::CHMOD,
        "inode_setattr" => file_op::CHOWN | file_op::TRUNCATE,
        _ => 0,
    }
}

/// Operations covered by the file hooks that actually attached.
#[must_use]
pub fn covered_file_ops(attached: &[&str]) -> u32 {
    let mut ops = 0;
    for hook in attached {
        ops |= file_hook_ops(hook);
    }
    if attached.contains(&"inode_setattr") && !attached.contains(&"path_chmod") {
        ops |= oxmoat_common::file_op::CHMOD;
    }
    ops
}

/// File `block` rules with at least one requested operation not covered by the
/// attached hooks. A partially attached hook set cannot veto every op of such
/// a rule, so the whole rule is downgraded to observe (DESIGN §14.2).
#[must_use]
pub fn downgraded_file_rules(compiled: &CompiledPolicy, attached: &[&str]) -> Vec<String> {
    let covered = covered_file_ops(attached);
    let mut rules: Vec<String> = compiled
        .file_rules
        .iter()
        .filter(|rule| rule.action != RuleAction::Observe && rule.ops_mask & !covered != 0)
        .map(|rule| rule.name.clone())
        .collect();
    rules.sort();
    rules.dedup();
    rules
}

/// Container path `block` rules with an operation not covered by the attached
/// file hooks. The kernel evaluates them in the file hooks, so the same
/// partial-attach downgrade applies (DESIGN §5.5, §14.2).
#[must_use]
pub fn downgraded_container_path_rules(
    compiled: &CompiledPolicy,
    attached: &[&str],
) -> Vec<String> {
    let covered = covered_file_ops(attached);
    let mut rules: Vec<String> = compiled
        .container_path_rules
        .iter()
        .filter(|rule| rule.action != RuleAction::Observe && rule.ops_mask & !covered != 0)
        .map(|rule| rule.name.clone())
        .collect();
    rules.sort();
    rules.dedup();
    rules
}

/// Apply operator overrides, rejecting methods the kernel cannot support.
///
/// Forcing a lower rung changes what can be enforced, so the enforcement
/// levels and the downgraded-rule list are recomputed.
///
/// # Errors
/// The override names a method that is unavailable on this kernel.
pub fn apply_override(
    plan: &mut AttachPlan,
    overrides: &AttachOverride,
    caps: &Capabilities,
    policy: &CompiledPolicy,
) -> Result<(), String> {
    let apply =
        |feature: &str, requested: Option<Method>, slot: &mut FeaturePlan| -> Result<(), String> {
            let Some(method) = requested else {
                return Ok(());
            };
            if !supports(caps, method) {
                return Err(format!(
                    "--attach-override {feature}={method}: method is not available on this kernel"
                ));
            }
            *slot = FeaturePlan::degraded(
                method,
                format!("forced by --attach-override {feature}={method}"),
            );
            Ok(())
        };
    if overrides.exec == Some(Method::FmodRet) {
        if !caps.fmod_ret {
            return Err("--attach-override exec=fmod_ret: fmod_ret is not available".to_owned());
        }
        plan.exec_enforcement = Enforcement::FmodRet;
        plan.exec_fmod = true;
        // Observe with a hook that cannot veto on its own; the fmod shell is
        // the only blocking path.
        plan.exec = FeaturePlan::new(first_available(caps, &[Method::Kprobe, Method::Fentry]));
    } else {
        apply("exec", overrides.exec, &mut plan.exec)?;
    }
    if overrides.files == Some(Method::FmodRet) {
        if !caps.fmod_ret {
            return Err("--attach-override files=fmod_ret: fmod_ret is not available".to_owned());
        }
        plan.files_enforcement = Enforcement::FmodRet;
        plan.files_fmod = true;
        plan.files = FeaturePlan::new(first_available(caps, &[Method::Kprobe, Method::Fentry]));
    } else {
        apply("files", overrides.files, &mut plan.files)?;
    }
    // `syscalls=kprobe` selects the weak enforcement fallback, not a
    // monitoring method: there is no kprobe syscall-monitoring program, so
    // monitoring stays on raw_tp/tp and only the verdict path changes.
    if overrides.syscalls == Some(Method::Kprobe) {
        if !supports(caps, Method::Kprobe) {
            return Err(
                "--attach-override syscalls=kprobe: kprobes are not available on this kernel"
                    .to_owned(),
            );
        }
    } else {
        apply("syscalls", overrides.syscalls, &mut plan.syscalls)?;
    }
    apply("ssh", overrides.ssh_auth, &mut plan.ssh_auth)?;

    // Only the overridden feature changes enforcement; a file override must
    // not degrade syscall rules that keep their LSM hooks.
    if overrides.files.is_some() && overrides.files != Some(Method::FmodRet) {
        plan.files_enforcement = enforcement_for_method(caps, "files", plan.files.method);
    }
    if overrides.exec.is_some() && overrides.exec != Some(Method::FmodRet) {
        plan.exec_enforcement = enforcement_for_method(caps, "exec", plan.exec.method);
    }
    if overrides.syscalls == Some(Method::Kprobe) {
        plan.syscalls_enforcement = if caps.override_return {
            Enforcement::Weak
        } else {
            Enforcement::None
        };
    } else if overrides.syscalls.is_some() {
        plan.syscalls_enforcement = enforcement_for_method(caps, "syscalls", plan.syscalls.method);
    }
    refresh_methods(plan, policy, caps);
    Ok(())
}

/// Human-readable one-line plan summary for logs.
#[must_use]
pub fn summary(plan: &AttachPlan) -> String {
    let mut parts = BTreeMap::new();
    parts.insert("exec", plan.exec.method.as_str());
    parts.insert("files", plan.files.method.as_str());
    parts.insert("syscalls", plan.syscalls.method.as_str());
    parts.insert("ssh", plan.ssh_auth.method.as_str());
    let features = parts
        .into_iter()
        .map(|(name, method)| format!("{name}={method}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{features} transport={} enforcement(files={:?} exec={:?} syscalls={:?})",
        match plan.transport {
            Transport::RingBuf => "ringbuf",
            Transport::PerfEventArray => "perf",
        },
        plan.files_enforcement,
        plan.exec_enforcement,
        plan.syscalls_enforcement,
    )
}

/// Recompute per-rule methods after a try-load+attach changed the rung.
pub fn refresh_methods(plan: &mut AttachPlan, policy: &CompiledPolicy, caps: &Capabilities) {
    plan.files_fmod = plan.files_enforcement == Enforcement::FmodRet
        && (policy.file_rules.iter().any(|rule| blocks(rule.action))
            || policy
                .container_path_rules
                .iter()
                .any(|rule| blocks(rule.action)));
    plan.exec_fmod =
        plan.exec_enforcement == Enforcement::FmodRet && blocks(policy.container_exec.action);
    plan.syscalls_fmod = plan.syscalls_enforcement == Enforcement::FmodRet
        && policy.syscall_rules.iter().any(|rule| blocks(rule.action));
    plan.downgraded_rules = downgraded_rules(
        policy,
        plan.files_enforcement,
        plan.exec_enforcement,
        plan.syscalls_enforcement,
    );
    plan.enforce_methods = rule_methods(
        policy,
        caps,
        plan.files_enforcement,
        plan.exec_enforcement,
        plan.syscalls_enforcement,
        &plan.downgraded_rules,
    );
}

/// Whether the policy requires refusing to start because it cannot enforce.
#[must_use]
pub fn enforcement_blocker(policy: &CompiledPolicy, plan: &AttachPlan) -> Option<String> {
    if !policy.require_enforcement || plan.downgraded_rules.is_empty() {
        return None;
    }
    Some(format!(
        "requireEnforcement is set but these rules cannot be enforced: {}",
        plan.downgraded_rules.join(", ")
    ))
}

/// Audit mode means block/kill rules only record `would_block`.
#[must_use]
pub fn is_audit(policy: &CompiledPolicy) -> bool {
    policy.mode == Mode::Audit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use crate::syscalls::Arch;

    fn release(text: &str) -> Option<KernelVersion> {
        parse_uname_release(text)
    }

    #[test]
    fn capability_lines_cover_every_attach_probe_branch() {
        let mut caps = caps_ubuntu_2404();
        // Predicted-but-unavailable with no probe result: the 6.3 call-ops text.
        caps.trampolines = false;
        let lines = caps.lines();
        assert!(lines
            .iter()
            .any(|line| line.name == "bpf_lsm" && !line.supported));
        assert!(lines
            .iter()
            .any(|line| line.name == "fentry" && line.supported));

        // Failed load+attach probes explain themselves.
        caps.trampolines = true;
        caps.lsm_attach = Some(AttachAttempt::failed("ENOTSUPP"));
        caps.fentry_attach = Some(AttachAttempt::failed("ENOTSUPP"));
        caps.fmod_attach = Some(AttachAttempt::failed("ENOTSUPP"));
        let lines = caps.lines();
        assert!(lines
            .iter()
            .any(|line| line.name == "lsm_attach" && line.detail.contains("ENOTSUPP")));
        assert!(lines
            .iter()
            .any(|line| line.name == "fentry_attach" && !line.supported));
        assert!(lines
            .iter()
            .any(|line| line.name == "fmod_attach" && !line.supported));
        assert!(lines
            .iter()
            .any(|line| line.name == "bpf_lsm" && line.detail.contains("ENOTSUPP")));

        // A successful probe on an active LSM.
        caps.bpf_lsm_active = true;
        caps.lsm_attach = Some(AttachAttempt::ok("load+attach ok"));
        caps.fentry_attach = Some(AttachAttempt::ok("load+attach ok"));
        caps.fmod_attach = Some(AttachAttempt::ok("load+attach ok"));
        let lines = caps.lines();
        assert!(lines
            .iter()
            .any(|line| line.name == "bpf_lsm" && line.supported));
        assert!(lines
            .iter()
            .any(|line| line.name == "fmod_ret" && line.supported));

        // No probe result and no compiled LSM: "not available".
        let bare = Capabilities {
            bpf_lsm_compiled: false,
            ..Capabilities::default()
        };
        assert!(bare
            .lines()
            .iter()
            .any(|line| line.name == "bpf_lsm" && line.detail == "not available"));
    }

    #[test]
    fn parses_release_strings() {
        assert_eq!(
            release("6.8.0-49-generic"),
            Some(KernelVersion::new(6, 8, 0))
        );
        assert_eq!(
            release("5.14.0-427.el9.x86_64"),
            Some(KernelVersion::new(5, 14, 0))
        );
        assert_eq!(release("6.13.0-rc1+"), Some(KernelVersion::new(6, 13, 0)));
        assert_eq!(release("garbage"), None);
    }

    #[test]
    fn parses_config_and_lsm_text() {
        let config = "CONFIG_BPF_LSM=y\nCONFIG_BPF_SYSCALL=y\n# CONFIG_FOO is not set\n";
        assert!(config_flag(config, "CONFIG_BPF_LSM"));
        assert!(!config_flag(config, "CONFIG_FOO"));
        assert!(lsm_has_bpf(
            "lockdown,capability,landlock,yama,apparmor,bpf\n"
        ));
        assert!(!lsm_has_bpf("lockdown,apparmor\n"));
    }

    #[test]
    fn parses_symbols_and_prefixes() {
        let kallsyms = "\
ffffffff81000000 T __x64_sys_read
ffffffff81000100 T __x64_sys_write
ffffffff81000200 T security_file_open
";
        assert!(has_symbol(kallsyms, "__x64_sys_read"));
        assert!(has_symbol(kallsyms, "security_file_open"));
        assert!(!has_symbol(kallsyms, "security_file_open_missing"));
        assert_eq!(detect_syscall_prefix(kallsyms), Some(SyscallPrefix::X64));

        let arm = "ffffc0000100 t __arm64_sys_openat\n";
        assert_eq!(detect_syscall_prefix(arm), Some(SyscallPrefix::Arm64));
        assert_eq!(detect_syscall_prefix("nope\n"), None);
        assert!(detect_compat_syscalls("ffffffff8100 T __ia32_sys_ptrace\n"));
        assert!(detect_compat_syscalls(
            "ffffc000 t __arm64_compat_sys_openat\n"
        ));
        assert!(!detect_compat_syscalls(kallsyms));

        // The real debugfs file is `<symbol>\tERRNO`; accept both that and a
        // bare symbol list.
        let error_injection =
            "should_fail\tERRNO\n__x64_sys_ptrace\tERRNO\n__arm64_sys_bpf\tERRNO\n";
        assert!(error_injection_has(error_injection, "__x64_sys_ptrace"));
        assert!(error_injection_has(error_injection, "__arm64_sys_bpf"));
        assert!(!error_injection_has(error_injection, "__x64_sys_bpf"));
        assert!(!error_injection_has(
            "__x64_sys_ptraceX\tERRNO\n",
            "__x64_sys_ptrace"
        ));

        assert_eq!(parse_tracepoint_id("  421\n"), Some(421));
        assert_eq!(parse_tracepoint_id("0"), None);
        assert_eq!(parse_tracepoint_id("garbage"), None);
    }

    fn caps_ubuntu_2404() -> Capabilities {
        Capabilities {
            version: Some(KernelVersion::new(6, 8, 0)),
            btf: true,
            bpf_lsm_active: false,
            bpf_lsm_compiled: true,
            trampolines: true,
            fentry: true,
            fmod_ret: true,
            kprobe: true,
            override_return: false,
            syscall_prefix: Some(SyscallPrefix::Arm64),
            ring_buffer: true,
            d_path: true,
            current_task_btf: true,
            send_signal: true,
            ktime_boot_ns: true,
            tracepoints: true,
            raw_tracepoint: true,
            uprobes: true,
            tracefs: true,
            ..Default::default()
        }
    }

    fn policy(text: &str) -> CompiledPolicy {
        Policy::from_yaml_str(text)
            .unwrap()
            .compile(Arch::X86_64)
            .unwrap()
    }

    const SMOKE: &str = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: smoke
    paths: ["/tmp/oxmoat-smoke/**"]
    ops: [read, write]
    action: observe
containerExec:
  action: observe
"#;

    const BLOCKING: &str = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
files:
  - name: pki
    paths: ["/etc/kubernetes/pki/**"]
    ops: [write]
    action: block
syscalls:
  rules:
    - name: no-ptrace
      syscalls: [ptrace]
      action: block
containerExec:
  action: block
requireEnforcement: true
"#;

    #[test]
    fn ubuntu_default_prefers_fentry_for_observe() {
        let caps = caps_ubuntu_2404();
        let attach = plan(&caps, &policy(SMOKE));
        assert_eq!(attach.exec.method, Method::Tracepoint);
        assert_eq!(attach.files.method, Method::Fentry);
        // Observe-only: fentry is the cheap rung, not a degradation.
        assert!(!attach.files.degraded);
        assert_eq!(attach.syscalls.method, Method::RawTracepoint);
        assert_eq!(attach.transport, Transport::RingBuf);
        assert_eq!(attach.path_source, PathSource::DPath);
        assert!(
            attach.downgraded_rules.is_empty(),
            "observe rules never downgrade"
        );
    }

    #[test]
    fn ubuntu_with_block_rules_uses_fmod_ret_without_lsm() {
        let caps = caps_ubuntu_2404();
        let compiled = policy(BLOCKING);
        let attach = plan(&caps, &compiled);
        assert_eq!(attach.files_enforcement, Enforcement::FmodRet);
        assert_eq!(attach.exec_enforcement, Enforcement::FmodRet);
        assert!(attach.files_fmod && attach.exec_fmod);
        assert!(attach.downgraded_rules.is_empty());
        assert!(enforcement_blocker(&compiled, &attach).is_none());
        let method = |name: &str| {
            attach
                .enforce_methods
                .iter()
                .find(|entry| entry.rule == name)
                .map(|entry| entry.method)
        };
        assert_eq!(method("pki"), Some(EnforceMethod::FmodRet));
        assert_eq!(method("container-exec"), Some(EnforceMethod::FmodRet));
    }

    #[test]
    fn no_fmod_ret_falls_back_and_downgrades() {
        let mut caps = caps_ubuntu_2404();
        caps.fmod_ret = false;
        let compiled = policy(BLOCKING);
        let attach = plan(&caps, &compiled);
        assert_eq!(attach.files_enforcement, Enforcement::None);
        assert_eq!(
            attach.downgraded_rules,
            vec!["container-exec", "no-ptrace", "pki"]
        );
        assert!(enforcement_blocker(&compiled, &attach).is_some());
    }

    #[test]
    fn lsm_active_keeps_strong_enforcement() {
        let mut caps = caps_ubuntu_2404();
        caps.bpf_lsm_active = true;
        caps.override_return = true;
        let compiled = policy(BLOCKING);
        let attach = plan(&caps, &compiled);
        assert_eq!(attach.files.method, Method::Lsm);
        assert_eq!(attach.exec.method, Method::Lsm);
        assert_eq!(attach.files_enforcement, Enforcement::Strong);
        assert!(attach.downgraded_rules.is_empty());
        assert!(enforcement_blocker(&compiled, &attach).is_none());
    }

    #[test]
    fn older_kernels_fall_back_through_the_ladder() {
        // Debian 11: 5.10 (no bpf_get_current_task_btf), ring buffer present.
        let mut caps = caps_ubuntu_2404();
        caps.version = Some(KernelVersion::new(5, 10, 0));
        caps.bpf_lsm_compiled = true;
        caps.current_task_btf = false;
        let attach = plan(&caps, &policy(SMOKE));
        assert_eq!(attach.task_source, TaskSource::ProbeRead);
        assert_eq!(attach.files.method, Method::Fentry);

        // 5.4: no ring buffer, no fentry, no d_path.
        let mut old = caps;
        old.version = Some(KernelVersion::new(5, 4, 0));
        old.ring_buffer = false;
        old.fentry = false;
        old.d_path = false;
        old.tracepoints = true;
        old.raw_tracepoint = false;
        old.current_task_btf = false;
        let attach = plan(&old, &policy(SMOKE));
        assert_eq!(attach.transport, Transport::PerfEventArray);
        assert_eq!(attach.files.method, Method::Kprobe);
        assert_eq!(attach.syscalls.method, Method::Tracepoint);
        assert_eq!(attach.path_source, PathSource::InodeOnly);
    }

    #[test]
    fn rhel9_and_full_lsm_matrix() {
        // RHEL 9: 5.14, BTF, kprobe, ring buffer, LSM compiled but inactive.
        let mut caps = caps_ubuntu_2404();
        caps.version = Some(KernelVersion::new(5, 14, 0));
        caps.current_task_btf = true;
        let attach = plan(&caps, &policy(SMOKE));
        assert_eq!(attach.files.method, Method::Fentry);
        assert_eq!(attach.task_source, TaskSource::CurrentTaskBtf);

        // 6.8 with lsm=...,bpf: an observe-only plan still prefers fentry,
        // which measured cheaper than the LSM hook (M12).
        caps.bpf_lsm_active = true;
        let attach = plan(&caps, &policy(SMOKE));
        assert_eq!(attach.files.method, Method::Fentry);
        assert!(!attach.files.degraded);
        // A block rule requires LSM.
        let attach = plan(&caps, &policy(BLOCKING));
        assert_eq!(attach.files.method, Method::Lsm);
    }

    #[test]
    fn overrides_replace_the_chosen_method_and_validate_availability() {
        let caps = caps_ubuntu_2404();
        let overrides = parse_attach_override("files=kprobe,exec=tp").unwrap();
        let mut attach = plan(&caps, &policy(SMOKE));
        apply_override(&mut attach, &overrides, &caps, &policy(SMOKE)).unwrap();
        assert_eq!(attach.files.method, Method::Kprobe);
        assert_eq!(attach.exec.method, Method::Tracepoint);
        assert!(attach.files.degraded);

        let unavailable = parse_attach_override("files=lsm").unwrap();
        let mut attach = plan(&caps, &policy(SMOKE));
        assert!(apply_override(&mut attach, &unavailable, &caps, &policy(SMOKE)).is_err());
        assert!(parse_attach_override("nope=kprobe").is_err());
        assert!(parse_attach_override("files=nope").is_err());
    }

    #[test]
    fn syscalls_kprobe_forces_the_weak_verdict_path_but_keeps_monitoring() {
        let mut caps = caps_ubuntu_2404();
        caps.bpf_lsm_active = true;
        caps.override_return = true;
        let compiled = policy(BLOCKING);
        let overrides = parse_attach_override("syscalls=kprobe").unwrap();
        let mut attach = plan(&caps, &compiled);
        assert_eq!(attach.syscalls_enforcement, Enforcement::Strong);
        apply_override(&mut attach, &overrides, &caps, &compiled).unwrap();
        assert_eq!(attach.syscalls_enforcement, Enforcement::Weak);
        assert_eq!(
            attach.syscalls.method,
            Method::RawTracepoint,
            "syscall monitoring must not be replaced by a kprobe"
        );
        assert!(!attach.downgraded_rules.contains(&"no-ptrace".to_owned()));

        caps.override_return = false;
        let mut attach = plan(&caps, &compiled);
        apply_override(&mut attach, &overrides, &caps, &compiled).unwrap();
        assert_eq!(attach.syscalls_enforcement, Enforcement::None);
        assert!(attach.downgraded_rules.contains(&"no-ptrace".to_owned()));
    }

    #[test]
    fn forcing_a_lower_file_rung_clears_fmod_enforcement() {
        let caps = caps_ubuntu_2404();
        let compiled = policy(BLOCKING);
        let overrides = parse_attach_override("files=kprobe").unwrap();
        let mut attach = plan(&caps, &compiled);
        assert!(attach.files_fmod);
        apply_override(&mut attach, &overrides, &caps, &compiled).unwrap();
        assert!(!attach.files_fmod);
        assert_eq!(attach.files_enforcement, Enforcement::None);
        assert!(attach.downgraded_rules.contains(&"pki".to_owned()));
    }

    #[test]
    fn syscall_block_uses_the_weak_kprobe_override_without_lsm() {
        let mut caps = caps_ubuntu_2404();
        caps.fmod_ret = false;
        caps.override_return = true;
        let compiled = policy(BLOCKING);
        let attach = plan(&caps, &compiled);
        assert_eq!(attach.syscalls_enforcement, Enforcement::Weak);
        assert_eq!(attach.files_enforcement, Enforcement::None);
        assert!(!attach.downgraded_rules.contains(&"no-ptrace".to_owned()));
        assert!(attach.downgraded_rules.contains(&"pki".to_owned()));
    }

    #[test]
    fn file_override_downgrades_only_file_rules() {
        let mut caps = caps_ubuntu_2404();
        caps.bpf_lsm_active = true;
        let compiled = policy(BLOCKING);
        let overrides = parse_attach_override("files=kprobe").unwrap();
        let mut attach = plan(&caps, &compiled);
        apply_override(&mut attach, &overrides, &caps, &compiled).unwrap();
        assert_eq!(attach.files.method, Method::Kprobe);
        assert_eq!(attach.files_enforcement, Enforcement::None);
        assert_eq!(attach.syscalls_enforcement, Enforcement::Strong);
        assert_eq!(attach.exec_enforcement, Enforcement::Strong);
        assert_eq!(attach.downgraded_rules, vec!["pki"]);
    }

    #[test]
    fn partial_file_hook_attach_downgrades_only_the_affected_rules() {
        let compiled = policy(
            r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
files:
  - name: pki
    paths: ["/etc/kubernetes/pki/**"]
    ops: [write, unlink]
    action: block
  - name: ssh-keys
    paths: ["/root/.ssh/**"]
    ops: [chmod]
    action: block
  - name: observe-only
    paths: ["/tmp/**"]
    ops: [read]
    action: observe
containerExec:
  action: observe
"#,
        );
        let all = [
            "file_open",
            "inode_create",
            "inode_unlink",
            "inode_rename",
            "path_chmod",
            "inode_setattr",
        ];
        assert!(downgraded_file_rules(&compiled, &all).is_empty());

        let without_unlink: Vec<&str> = all
            .iter()
            .copied()
            .filter(|hook| *hook != "inode_unlink")
            .collect();
        assert_eq!(
            downgraded_file_rules(&compiled, &without_unlink),
            vec!["pki"],
            "only the rule whose ops lost coverage is downgraded"
        );

        // chmod survives on inode_setattr when path_chmod is missing.
        let without_chmod_hook: Vec<&str> = all
            .iter()
            .copied()
            .filter(|hook| *hook != "path_chmod")
            .collect();
        assert!(downgraded_file_rules(&compiled, &without_chmod_hook).is_empty());
        let without_setattr: Vec<&str> = all
            .iter()
            .copied()
            .filter(|hook| *hook != "inode_setattr" && *hook != "path_chmod")
            .collect();
        assert_eq!(
            downgraded_file_rules(&compiled, &without_setattr),
            vec!["ssh-keys"]
        );
        assert_eq!(
            covered_file_ops(&without_setattr) & oxmoat_common::file_op::CHMOD,
            0
        );
    }

    #[test]
    fn container_path_rules_follow_file_hook_coverage() {
        let compiled = policy(
            r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
containerPaths:
  - name: bin-drift
    prefixes: [/usr/bin]
    ops: [write, create]
    action: block
  - name: token-read
    prefixes: [/var/run/secrets]
    ops: [read]
    action: block
containerExec:
  action: observe
"#,
        );
        let all = [
            "file_open",
            "inode_create",
            "inode_unlink",
            "inode_rename",
            "path_chmod",
            "inode_setattr",
        ];
        assert!(downgraded_container_path_rules(&compiled, &all).is_empty());
        let without_create: Vec<&str> = all
            .iter()
            .copied()
            .filter(|hook| *hook != "inode_create")
            .collect();
        assert_eq!(
            downgraded_container_path_rules(&compiled, &without_create),
            vec!["bin-drift"]
        );
        let without_open: Vec<&str> = all
            .iter()
            .copied()
            .filter(|hook| *hook != "file_open")
            .collect();
        assert_eq!(
            downgraded_container_path_rules(&compiled, &without_open),
            vec!["bin-drift", "token-read"]
        );

        // Without BPF LSM or fmod_ret the plan itself downgrades them.
        let mut caps = caps_ubuntu_2404();
        caps.fmod_ret = false;
        let attach = plan(&caps, &compiled);
        assert!(attach.downgraded_rules.contains(&"bin-drift".to_owned()));
        assert!(attach.downgraded_rules.contains(&"token-read".to_owned()));
    }
    #[test]
    fn container_path_observe_keeps_the_lsm_hook() {
        let mut caps = caps_ubuntu_2404();
        caps.bpf_lsm_active = true;
        let policy = policy(
            r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
containerPaths:
  - name: bin-drift
    prefixes: [/usr/bin]
    ops: [write]
    action: observe
"#,
        );
        let attach = plan(&caps, &policy);
        assert_eq!(attach.files.method, Method::Lsm);
        assert!(!attach.files.degraded);
    }
}
