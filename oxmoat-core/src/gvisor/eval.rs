//! User-space policy evaluation for gVisor events (DESIGN §26).
//!
//! The kernel maps are not involved: gVisor points arrive after the operation
//! and the sandbox's syscalls never reach the host kernel. The compiled policy
//! (native or Tetragon-translated) is therefore matched here, with the same
//! rule names, scopes and actions. Enforcement is impossible through the
//! remote sink, so the caller records a matching `block`/`kill` rule as
//! `would_block` with reason `gvisor_async`.

use globset::{Glob, GlobMatcher};

use crate::event::{Event, EventKind, Severity};
use crate::policy::{CompiledPolicy, FileOp, RuleAction, Scope};

/// The strongest matching rule for one gVisor event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: String,
    pub policy: Option<String>,
    pub action: RuleAction,
    pub severity: Severity,
}

impl RuleHit {
    fn rank(&self) -> u8 {
        match self.action {
            RuleAction::Kill => 3,
            RuleAction::Block => 2,
            RuleAction::Observe => 1,
        }
    }
}

struct FileMatcher {
    rule: String,
    policy: Option<String>,
    paths: Vec<GlobMatcher>,
    exclude: Vec<GlobMatcher>,
    /// OR of `FileOp::mask()` values.
    ops_mask: u32,
    allow_exe: Vec<GlobMatcher>,
    match_exe: Vec<GlobMatcher>,
    action: RuleAction,
    severity: Severity,
    suppress: bool,
}

impl FileMatcher {
    fn matches(&self, path: &str, op_mask: u32, exe: Option<&str>) -> bool {
        if op_mask & self.ops_mask == 0 {
            return false;
        }
        if !self.paths.iter().any(|glob| glob.is_match(path)) {
            return false;
        }
        if self.exclude.iter().any(|glob| glob.is_match(path)) {
            return false;
        }
        if !self.match_exe.is_empty() {
            // A binary-restricted rule cannot match when the executable is
            // unknown; failing closed here would be a false positive.
            return exe.is_some_and(|exe| self.match_exe.iter().any(|glob| glob.is_match(exe)));
        }
        if let Some(exe) = exe {
            if self.allow_exe.iter().any(|glob| glob.is_match(exe)) {
                return false;
            }
        }
        true
    }
}

struct PrefixMatcher {
    rule: String,
    policy: Option<String>,
    prefix: String,
    ops_mask: u32,
    action: RuleAction,
    severity: Severity,
    suppress: bool,
}

struct SyscallMatcher {
    rule: String,
    policy: Option<String>,
    syscall: String,
    scope: Scope,
    action: RuleAction,
    severity: Severity,
    suppress: bool,
}

/// Immutable matcher compiled once at listener start.
pub struct Evaluator {
    file_rules: Vec<FileMatcher>,
    container_rules: Vec<PrefixMatcher>,
    syscall_rules: Vec<SyscallMatcher>,
    container_exec: Option<ContainerExecRule>,
}

struct ContainerExecRule {
    rule: String,
    policy: Option<String>,
    action: RuleAction,
    severity: Severity,
    suppress: bool,
    binaries: Vec<GlobMatcher>,
    exclude: Vec<GlobMatcher>,
    ignore_parent_comm: Vec<String>,
}

fn globs(patterns: &[String]) -> Vec<GlobMatcher> {
    patterns
        .iter()
        .filter_map(|pattern| Glob::new(pattern).ok())
        .map(|glob| glob.compile_matcher())
        .collect()
}

/// File operation mask for an event's `op` string.
#[must_use]
pub fn op_mask(op: Option<&str>) -> u32 {
    match op {
        Some("read") => FileOp::Read.mask(),
        Some("write") => FileOp::Write.mask(),
        Some("create") => FileOp::Create.mask(),
        Some("truncate") => FileOp::Truncate.mask(),
        Some("rename") => FileOp::Rename.mask(),
        Some("unlink") => FileOp::Unlink.mask(),
        Some("chmod") => FileOp::Chmod.mask(),
        Some("chown") => FileOp::Chown.mask(),
        _ => 0,
    }
}

impl Evaluator {
    /// Build from a compiled policy. Rule order is preserved; the strongest
    /// action wins and ties keep the first rule.
    #[must_use]
    pub fn new(compiled: &CompiledPolicy) -> Self {
        let file_rules = compiled
            .file_rules
            .iter()
            .map(|rule| FileMatcher {
                rule: rule.name.clone(),
                policy: compiled.rule_policies.get(&rule.name).cloned(),
                paths: globs(&rule.paths),
                exclude: globs(&rule.exclude_paths),
                ops_mask: rule.ops_mask,
                allow_exe: globs(&rule.allow_exe),
                match_exe: globs(&rule.match_exe),
                action: rule.action,
                severity: rule.severity,
                suppress: rule.suppress,
            })
            .collect();
        let container_rules = compiled
            .container_path_rules
            .iter()
            .map(|rule| PrefixMatcher {
                rule: rule.name.clone(),
                policy: compiled.rule_policies.get(&rule.name).cloned(),
                prefix: rule.prefix.trim_end_matches('/').to_owned(),
                ops_mask: rule.ops_mask,
                action: rule.action,
                severity: rule.severity,
                suppress: rule.suppress,
            })
            .collect();
        let syscall_rules = compiled
            .syscall_rules
            .iter()
            .map(|rule| SyscallMatcher {
                rule: rule.rule.clone(),
                policy: Some(rule.policy.clone()).filter(|policy| !policy.is_empty()),
                syscall: rule.syscall.clone(),
                scope: rule.scope,
                action: rule.action,
                severity: Severity::Medium,
                suppress: rule.suppress,
            })
            .collect();
        let target = &compiled.container_exec;
        let container_exec = (target.action != RuleAction::Observe
            || !target.binaries.is_empty()
            || !target.ignore_parent_comm.is_empty())
        .then(|| ContainerExecRule {
            rule: "container-exec".to_owned(),
            policy: None,
            action: target.action,
            severity: Severity::High,
            suppress: false,
            binaries: globs(&target.binaries),
            exclude: globs(&target.exclude_binaries),
            ignore_parent_comm: target.ignore_parent_comm.clone(),
        });
        Self {
            file_rules,
            container_rules,
            syscall_rules,
            container_exec,
        }
    }

    /// Evaluate one event. `in_container` comes from the gVisor container id.
    #[must_use]
    pub fn evaluate(&self, event: &Event, in_container: bool) -> Option<RuleHit> {
        let mut best: Option<RuleHit> = None;
        let mut consider = |hit: RuleHit| {
            let replace = best
                .as_ref()
                .is_none_or(|current| hit.rank() > current.rank());
            if replace {
                best = Some(hit);
            }
        };

        match event.kind {
            EventKind::File => {
                let path = event.path.as_deref()?;
                let mask = op_mask(event.op.as_deref());
                let exe = event.process.exe.as_deref();
                for rule in &self.file_rules {
                    if rule.suppress || !rule.matches(path, mask, exe) {
                        continue;
                    }
                    consider(RuleHit {
                        rule: rule.rule.clone(),
                        policy: rule.policy.clone(),
                        action: rule.action,
                        severity: rule.severity,
                    });
                }
                if in_container {
                    for rule in &self.container_rules {
                        if rule.suppress
                            || rule.ops_mask & mask == 0
                            || !prefix_matches(&rule.prefix, path)
                        {
                            continue;
                        }
                        consider(RuleHit {
                            rule: rule.rule.clone(),
                            policy: rule.policy.clone(),
                            action: rule.action,
                            severity: rule.severity,
                        });
                    }
                }
            }
            EventKind::Exec => {
                if in_container {
                    if let Some(rule) = &self.container_exec {
                        let parent = event.parent.as_ref().map(|parent| parent.comm.as_str());
                        if !rule.suppress
                            && !parent.is_some_and(|comm| {
                                rule.ignore_parent_comm.iter().any(|value| value == comm)
                            })
                            && binary_matches(
                                &rule.binaries,
                                &rule.exclude,
                                event.exec.as_ref().map(|exec| exec.filename.as_str()),
                            )
                        {
                            consider(RuleHit {
                                rule: rule.rule.clone(),
                                policy: rule.policy.clone(),
                                action: rule.action,
                                severity: rule.severity,
                            });
                        }
                    }
                }
                self.match_syscall(event, in_container, &mut consider);
            }
            EventKind::Syscall | EventKind::Process | EventKind::Network => {
                self.match_syscall(event, in_container, &mut consider);
            }
            _ => {}
        }
        best
    }

    fn match_syscall(&self, event: &Event, in_container: bool, consider: &mut impl FnMut(RuleHit)) {
        let Some(syscall) = event.syscall.as_deref() else {
            return;
        };
        for rule in &self.syscall_rules {
            if rule.suppress || rule.syscall != syscall {
                continue;
            }
            let scope_matches = match rule.scope {
                Scope::All => true,
                Scope::Containers => in_container,
                Scope::Host => !in_container,
            };
            if !scope_matches {
                continue;
            }
            consider(RuleHit {
                rule: rule.rule.clone(),
                policy: rule.policy.clone(),
                action: rule.action,
                severity: rule.severity,
            });
        }
    }
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

fn binary_matches(
    binaries: &[GlobMatcher],
    exclude: &[GlobMatcher],
    filename: Option<&str>,
) -> bool {
    let Some(filename) = filename else {
        return binaries.is_empty();
    };
    if exclude.iter().any(|glob| glob.is_match(filename)) {
        return false;
    }
    binaries.is_empty() || binaries.iter().any(|glob| glob.is_match(filename))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Action, ExecInfo, Process};
    use crate::gvisor::proto::common::ContextData;
    use crate::gvisor::proto::syscall;
    use crate::policy::Policy;
    use crate::syscalls::Arch;

    const POLICY: &str = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: pki
    paths: ["/etc/kubernetes/pki/**"]
    ops: [read, write]
    allow_exe: ["/usr/bin/kubelet"]
    action: block
    severity: critical
  - name: observe-tmp
    paths: ["/tmp/**"]
    ops: [write]
    action: observe
    severity: low
containerPaths:
  - name: bin-drift
    prefixes: ["/usr/bin"]
    ops: [write, create]
    action: block
    severity: high
syscalls:
  rules:
    - name: no-ptrace
      syscalls: [ptrace]
      scope: containers
      action: block
    - name: execve-observe
      syscalls: [execve]
      action: observe
containerExec:
  action: block
  binaries: ["/bin/sh"]
"#;

    fn evaluator() -> Evaluator {
        let compiled = Policy::from_yaml_str(POLICY)
            .unwrap()
            .compile(Arch::X86_64)
            .unwrap();
        Evaluator::new(&compiled)
    }

    fn process() -> Process {
        Process {
            pid: 10,
            ppid: 1,
            tid: None,
            comm: "cat".to_owned(),
            exe: Some("/usr/bin/cat".to_owned()),
            uid: Some(0),
            gid: Some(0),
            cmdline: None,
            cgroup_id: None,
            pid_ns: None,
            mnt_ns: None,
        }
    }

    fn file(path: &str, op: &str, exe: Option<&str>) -> Event {
        let mut process = process();
        process.exe = exe.map(str::to_owned);
        let mut event = Event::new(EventKind::File, "h", process);
        event.path = Some(path.to_owned());
        event.op = Some(op.to_owned());
        event.action = Action::Observed;
        event
    }

    #[test]
    fn file_rules_match_path_op_and_executable() {
        let evaluator = evaluator();
        let hit = evaluator
            .evaluate(&file("/etc/kubernetes/pki/ca.key", "read", None), false)
            .unwrap();
        assert_eq!(hit.rule, "pki");
        assert_eq!(hit.action, RuleAction::Block);
        assert_eq!(hit.severity, Severity::Critical);
        assert!(evaluator
            .evaluate(
                &file(
                    "/etc/kubernetes/pki/ca.key",
                    "read",
                    Some("/usr/bin/kubelet")
                ),
                false
            )
            .is_none());
        assert!(evaluator
            .evaluate(&file("/etc/kubernetes/pki/ca.key", "chmod", None), false)
            .is_none());
        assert!(
            evaluator
                .evaluate(&file("/tmp/x", "write", None), false)
                .unwrap()
                .action
                == RuleAction::Observe
        );
    }

    #[test]
    fn container_path_rules_only_apply_inside_a_container() {
        let evaluator = evaluator();
        assert!(evaluator
            .evaluate(&file("/usr/bin/curl", "write", None), false)
            .is_none());
        let hit = evaluator
            .evaluate(&file("/usr/bin/curl", "write", None), true)
            .unwrap();
        assert_eq!(hit.rule, "bin-drift");
        assert!(evaluator
            .evaluate(&file("/usr/bin/curl", "read", None), true)
            .is_none());
    }

    #[test]
    fn syscall_rules_honour_scope() {
        let evaluator = evaluator();
        let mut event = Event::new(EventKind::Syscall, "h", process());
        event.syscall = Some("ptrace".to_owned());
        assert!(evaluator.evaluate(&event, false).is_none());
        assert_eq!(evaluator.evaluate(&event, true).unwrap().rule, "no-ptrace");
    }

    #[test]
    fn container_exec_matches_binaries() {
        let evaluator = evaluator();
        let mut event = Event::new(EventKind::Exec, "h", process());
        event.exec = Some(ExecInfo {
            filename: "/bin/sh".to_owned(),
            argv: vec!["sh".to_owned()],
            vpid: 10,
            flags: 0,
            interp: None,
        });
        assert!(evaluator.evaluate(&event, false).is_none());
        let hit = evaluator.evaluate(&event, true).unwrap();
        assert_eq!(hit.rule, "container-exec");
        event.exec.as_mut().unwrap().filename = "/usr/bin/cat".to_owned();
        assert!(evaluator.evaluate(&event, true).is_none());
    }

    #[test]
    fn the_strongest_action_wins() {
        let evaluator = evaluator();
        // /tmp/x is observe-only; /usr/bin/x is a container block. A path that
        // matches both would keep the block.
        let mut event = file("/etc/kubernetes/pki/ca.key", "write", None);
        event.op = Some("write".to_owned());
        let hit = evaluator.evaluate(&event, true).unwrap();
        assert_eq!(hit.action, RuleAction::Block);
    }

    #[test]
    fn mapping_a_raw_open_event_evaluates_the_resolved_path() {
        let evaluator = evaluator();
        let context = ContextData {
            cwd: "/etc/kubernetes/pki".to_owned(),
            thread_group_id: 7,
            process_name: "cat".to_owned(),
            ..Default::default()
        };
        let mapped = crate::gvisor::point::map(
            crate::gvisor::wire::Decoded::Open(syscall::Open {
                context_data: Some(context),
                exit: None,
                sysno: 257,
                fd: -100,
                fd_path: String::new(),
                pathname: "ca.key".to_owned(),
                flags: 0,
                mode: 0,
            }),
            Arch::X86_64,
        )
        .unwrap();
        let event = mapped.into_event("h", None);
        assert_eq!(event.path.as_deref(), Some("/etc/kubernetes/pki/ca.key"));
        assert_eq!(evaluator.evaluate(&event, true).unwrap().rule, "pki");
    }
}
