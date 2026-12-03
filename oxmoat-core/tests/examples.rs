//! Every file in `policies/` must parse, validate, and compile for both
//! supported architectures.
//!
//! The samples are embedded (`include_str!`) because tests must not read
//! workspace files at runtime (blaze runs them sandboxed). The expected counts
//! are deliberate: a rule that silently stops translating or compiling fails
//! this test instead of disappearing from a sample.

use oxmoat_core::baseline::Baseline;
use oxmoat_core::config::AgentConfig;
use oxmoat_core::policy::{self, Mode, RuleAction};
use oxmoat_core::syscalls::Arch;

/// Compiled rule counts for one sample, identical on x86_64 and aarch64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Expected {
    syscall_filter: usize,
    syscall_rules: usize,
    file_rules: usize,
    container_paths: usize,
    /// Selectors reported by a Tetragon translation; 0 for native policies.
    selectors: usize,
    container_exec: RuleAction,
}

const fn expected(
    syscall_filter: usize,
    syscall_rules: usize,
    file_rules: usize,
    container_paths: usize,
    selectors: usize,
    container_exec: RuleAction,
) -> Expected {
    Expected {
        syscall_filter,
        syscall_rules,
        file_rules,
        container_paths,
        selectors,
        container_exec,
    }
}

const POLICY_SAMPLES: &[(&str, &str, Expected)] = &[
    (
        "host/audit-baseline.yaml",
        include_str!("../../policies/host/audit-baseline.yaml"),
        expected(9, 0, 1, 0, 0, RuleAction::Observe),
    ),
    (
        "kubernetes/control-plane-pki.yaml",
        include_str!("../../policies/kubernetes/control-plane-pki.yaml"),
        expected(0, 0, 3, 0, 0, RuleAction::Observe),
    ),
    (
        "container/kernel-guard.yaml",
        include_str!("../../policies/container/kernel-guard.yaml"),
        expected(4, 4, 0, 0, 0, RuleAction::Observe),
    ),
    (
        "container/drift-token.yaml",
        include_str!("../../policies/container/drift-token.yaml"),
        expected(0, 0, 0, 9, 0, RuleAction::Observe),
    ),
    (
        "kubernetes/kubectl-exec.yaml",
        include_str!("../../policies/kubernetes/kubectl-exec.yaml"),
        expected(1, 1, 0, 0, 0, RuleAction::Block),
    ),
    (
        "host/sshd-protection.yaml",
        include_str!("../../policies/host/sshd-protection.yaml"),
        expected(0, 0, 1, 0, 0, RuleAction::Observe),
    ),
    (
        "container/escape.tetragon.yaml",
        include_str!("../../policies/container/escape.tetragon.yaml"),
        expected(10, 10, 1, 0, 11, RuleAction::Observe),
    ),
    (
        "container/kernel-guard.tetragon.yaml",
        include_str!("../../policies/container/kernel-guard.tetragon.yaml"),
        expected(4, 4, 0, 0, 4, RuleAction::Observe),
    ),
    (
        "default.yaml",
        include_str!("../../policies/default.yaml"),
        expected(8, 1, 2, 6, 0, RuleAction::Observe),
    ),
    (
        "kubernetes/control-plane-node.yaml",
        include_str!("../../policies/kubernetes/control-plane-node.yaml"),
        expected(8, 1, 4, 6, 0, RuleAction::Observe),
    ),
    (
        "kubernetes/pki.tetragon.yaml",
        include_str!("../../policies/kubernetes/pki.tetragon.yaml"),
        expected(0, 0, 1, 0, 1, RuleAction::Observe),
    ),
    (
        "kubernetes/kubeconfig.tetragon.yaml",
        include_str!("../../policies/kubernetes/kubeconfig.tetragon.yaml"),
        expected(0, 0, 1, 0, 1, RuleAction::Observe),
    ),
    (
        "kubernetes/serviceaccount-token.tetragon.yaml",
        include_str!("../../policies/kubernetes/serviceaccount-token.tetragon.yaml"),
        expected(0, 0, 0, 1, 1, RuleAction::Observe),
    ),
    (
        "container/runtime-sockets.tetragon.yaml",
        include_str!("../../policies/container/runtime-sockets.tetragon.yaml"),
        expected(0, 0, 1, 0, 1, RuleAction::Observe),
    ),
    (
        "container/mount-block.tetragon.yaml",
        include_str!("../../policies/container/mount-block.tetragon.yaml"),
        expected(1, 1, 0, 0, 1, RuleAction::Observe),
    ),
    (
        "host/sensitive-files.tetragon.yaml",
        include_str!("../../policies/host/sensitive-files.tetragon.yaml"),
        expected(0, 0, 1, 0, 1, RuleAction::Observe),
    ),
    (
        "sandbox/firecracker-escape.tetragon.yaml",
        include_str!("../../policies/sandbox/firecracker-escape.tetragon.yaml"),
        expected(6, 6, 0, 0, 6, RuleAction::Observe),
    ),
];

const AGENT_CONFIGS: &[(&str, &str)] = &[
    (
        "agent-config/firecracker-node.yaml",
        include_str!("../../policies/agent-config/firecracker-node.yaml"),
    ),
    (
        "agent-config/agent-config.yaml",
        include_str!("../../policies/agent-config/agent-config.yaml"),
    ),
    (
        "agent-config/gvisor-node.yaml",
        include_str!("../../policies/agent-config/gvisor-node.yaml"),
    ),
];

const BASELINES: &[(&str, &str)] = &[(
    "baseline/process-baseline.yaml",
    include_str!("../../policies/baseline/process-baseline.yaml"),
)];

#[test]
fn every_policy_sample_parses_validates_and_compiles_for_both_arches() {
    assert_eq!(
        POLICY_SAMPLES.len() + AGENT_CONFIGS.len() + BASELINES.len(),
        21,
        "update policies/README.md and docs/POLICY.md when adding a file"
    );
    for (name, text, want) in POLICY_SAMPLES {
        let documents = policy::parse_documents(text)
            .unwrap_or_else(|err| panic!("{name}: parse/validate failed: {err}"));
        assert_eq!(documents.len(), 1, "{name}: one document");
        let loaded = policy::merge_documents(&documents)
            .unwrap_or_else(|err| panic!("{name}: merge failed: {err}"));

        let translators = documents
            .iter()
            .filter(|document| matches!(document, policy::PolicyDocument::Tetragon(_)))
            .count();
        if want.selectors == 0 {
            assert_eq!(translators, 0, "{name}: native policy expected");
            assert!(loaded.reports.is_empty(), "{name}: no translation report");
        } else {
            assert_eq!(translators, 1, "{name}: Tetragon policy expected");
            assert_eq!(
                loaded.reports[0].selectors.len(),
                want.selectors,
                "{name}: translated selectors"
            );
        }

        for arch in Arch::ALL {
            let compiled = loaded
                .policy
                .compile(arch)
                .unwrap_or_else(|err| panic!("{name}: compile for {arch} failed: {err}"));
            assert_eq!(
                compiled.syscall_filter.len(),
                want.syscall_filter,
                "{name} {arch}: syscall filter entries"
            );
            assert_eq!(
                compiled.syscall_rules.len(),
                want.syscall_rules,
                "{name} {arch}: syscall rules"
            );
            assert_eq!(
                compiled.file_rules.len(),
                want.file_rules,
                "{name} {arch}: file rules"
            );
            assert_eq!(
                compiled.container_path_rules.len(),
                want.container_paths,
                "{name} {arch}: container path rules"
            );
            assert_eq!(
                compiled.container_exec.action, want.container_exec,
                "{name} {arch}: containerExec action"
            );
            // Every sample starts in audit: a later promotion is an explicit
            // operator action, never a property of the example.
            assert_eq!(compiled.mode, Mode::Audit, "{name} {arch}: mode");
            assert!(
                compiled
                    .rule_modes
                    .values()
                    .all(|mode| *mode == Mode::Audit),
                "{name} {arch}: a rule starts outside audit"
            );
        }
    }
}

#[test]
fn agent_config_samples_parse_and_validate() {
    assert_eq!(AGENT_CONFIGS.len(), 3);
    for (name, text) in AGENT_CONFIGS {
        let config = AgentConfig::from_yaml_str(text)
            .unwrap_or_else(|err| panic!("{name}: parse/validate failed: {err}"));
        assert_eq!(config.mode, Mode::Audit, "{name}: starts in audit");
        match *name {
            "agent-config/firecracker-node.yaml" => {
                assert!(config.firecracker.enabled);
                assert_eq!(config.firecracker.chroot_base_dirs.len(), 1);
                assert_eq!(config.firecracker.exec_names.len(), 1);
                assert_eq!(config.firecracker.allowed_devices.len(), 2);
                assert!(config.firecracker.require_seccomp);
                assert!(!config.firecracker.allow_userfaultfd);
                assert!(config.detectors.container_escape.is_some());
            }
            "agent-config/agent-config.yaml" => {
                assert_eq!(config.output.as_ref().map(Vec::len), Some(2));
                assert_eq!(config.ports.allow.len(), 3);
                assert!(config.detectors.container_exec.is_some());
                assert!(config.detectors.ssh.is_some());
                let egress = config.egress.rules.len();
                assert_eq!(egress, 1);
                // `ports: [80, 443]` expands to two kernel entries.
                let compiled = oxmoat_core::cgroup::compile(&config.egress, &config.devices)
                    .expect("cgroup rules compile");
                assert_eq!(compiled.egress.len(), 2, "{name}: egress entries");
                assert_eq!(compiled.devices.len(), 1, "{name}: device entries");
            }
            "agent-config/gvisor-node.yaml" => {
                assert!(config.gvisor.enabled);
                assert_eq!(config.gvisor.max_connections, 256);
                assert_eq!(
                    config.gvisor.socket,
                    std::path::Path::new("/run/oxmoat/gvisor.sock")
                );
                assert!(config.detectors.container_escape.is_some());
            }
            other => panic!("unexpected AgentConfig sample {other}"),
        }
    }
}

#[test]
fn baseline_sample_parses_and_validates() {
    assert_eq!(BASELINES.len(), 1);
    for (name, text) in BASELINES {
        let baseline = Baseline::from_yaml_str(text)
            .unwrap_or_else(|err| panic!("{name}: parse/validate failed: {err}"));
        assert_eq!(baseline.version, oxmoat_core::baseline::FORMAT_VERSION);
        assert_eq!(baseline.entries.len(), 4, "{name}: entries");
    }
}
