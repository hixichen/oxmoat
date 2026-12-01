use super::*;
use crate::policy::ContainerPathRule;
use crate::syscalls::Arch;

const CORPUS: &[(&str, &str)] = &[
    (
        "k8s-pki",
        include_str!("../../../../policies/tetragon/k8s-pki.yaml"),
    ),
    (
        "k8s-kubeconfig",
        include_str!("../../../../policies/tetragon/k8s-kubeconfig.yaml"),
    ),
    (
        "sshd-config",
        include_str!("../../../../policies/tetragon/sshd-config.yaml"),
    ),
    (
        "sensitive-files",
        include_str!("../../../../policies/tetragon/sensitive-files.yaml"),
    ),
    (
        "ptrace-sigkill",
        include_str!("../../../../policies/tetragon/ptrace-sigkill.yaml"),
    ),
    (
        "bpf-override",
        include_str!("../../../../policies/tetragon/bpf-override.yaml"),
    ),
    (
        "mount-detect",
        include_str!("../../../../policies/tetragon/mount-detect.yaml"),
    ),
    (
        "mount-override",
        include_str!("../../../../policies/tetragon/mount-override.yaml"),
    ),
    (
        "unshare-syscall",
        include_str!("../../../../policies/tetragon/unshare-syscall.yaml"),
    ),
    (
        "kubectl-exec",
        include_str!("../../../../policies/tetragon/kubectl-exec.yaml"),
    ),
    (
        "container-paths",
        include_str!("../../../../policies/tetragon/container-paths.yaml"),
    ),
    (
        "serviceaccount-token",
        include_str!("../../../../policies/tetragon/serviceaccount-token.yaml"),
    ),
    (
        "kernel-module",
        include_str!("../../../../policies/tetragon/kernel-module.yaml"),
    ),
    (
        "container-runtime-sockets",
        include_str!("../../../../policies/tetragon/container-runtime-sockets.yaml"),
    ),
    (
        "ssh-auth",
        include_str!("../../../../policies/tetragon/ssh-auth.yaml"),
    ),
    (
        "read-only-kubelet",
        include_str!("../../../../policies/tetragon/read-only-kubelet.yaml"),
    ),
];

#[test]
fn corpus_parses_translates_and_compiles_for_both_arches() {
    assert!(CORPUS.len() >= 12);
    for (name, text) in CORPUS {
        let policy =
            TracingPolicy::from_yaml_str(text).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(policy.metadata.name, *name);
        let translation = policy
            .translate()
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert!(
            !translation.report.selectors.is_empty(),
            "{name}: no selectors translated"
        );
        for arch in Arch::ALL {
            translation
                .policy
                .compile(arch)
                .unwrap_or_else(|err| panic!("{name} {arch}: {err}"));
        }
    }
}

#[test]
fn unsupported_fields_name_the_yaml_path() {
    let err = TracingPolicy::from_yaml_str(
        r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: bad
spec:
  kprobes:
    - call: security_file_open
      selectors:
        - matchArgs:
            - index: 0
              operator: Equal
              values: ["/etc/passwd"]
          matchPIDs:
            - operator: In
              values: ["1"]
"#,
    )
    .unwrap_err();
    assert_eq!(err.path, "spec.kprobes[0].selectors[0].matchPIDs");
    assert!(err.to_string().contains("not supported"), "{err}");
}

#[test]
fn unsupported_action_and_hook_are_rejected() {
    let err = TracingPolicy::from_yaml_str(
        r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: { name: bad }
spec:
  kprobes:
    - call: do_exit
      selectors:
        - matchActions:
            - action: GetUrl
"#,
    )
    .unwrap_err();
    assert_eq!(err.path, "spec.kprobes[0].call");

    let err = TracingPolicy::from_yaml_str(
        r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: { name: bad }
spec:
  kprobes:
    - call: security_file_open
      selectors:
        - matchActions:
            - action: GetUrl
"#,
    )
    .unwrap_err();
    assert_eq!(
        err.path,
        "spec.kprobes[0].selectors[0].matchActions[0].action"
    );
    assert!(err.to_string().contains("GetUrl"), "{err}");
}

#[test]
fn override_with_positive_errno_is_rejected() {
    let err = TracingPolicy::from_yaml_str(
        r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: { name: bad }
spec:
  lsmhooks:
    - hook: bpf
      selectors:
        - matchActions:
            - action: Override
              argError: 13
"#,
    )
    .unwrap_err();
    assert!(err.path.ends_with("argError"), "{err}");
}

#[test]
fn actions_map_to_rule_actions() {
    let policy = TracingPolicy::from_yaml_str(CORPUS[4].1).unwrap();
    let translation = policy.translate().unwrap();
    assert_eq!(
        translation.policy.syscalls.rules[0].action,
        RuleAction::Kill
    );
    let arg = translation.policy.syscalls.rules[0].arg.unwrap();
    assert_eq!(arg.index, 0);
    assert_eq!(arg.operator, ArgOperator::Equal);
    assert_eq!(arg.value, 16);

    let policy = TracingPolicy::from_yaml_str(CORPUS[5].1).unwrap();
    let translation = policy.translate().unwrap();
    assert_eq!(
        translation.policy.syscalls.rules[0].action,
        RuleAction::Block
    );
}

#[test]
fn container_scope_uses_container_path_rules() {
    let policy = TracingPolicy::from_yaml_str(CORPUS[10].1).unwrap();
    let translation = policy.translate().unwrap();
    assert_eq!(translation.policy.container_paths.len(), 1);
    let rule: &ContainerPathRule = &translation.policy.container_paths[0];
    assert_eq!(rule.prefixes, vec!["/bin", "/usr/bin"]);
    assert_eq!(rule.action, RuleAction::Observe);
    assert!(translation.policy.files.is_empty());
}

#[test]
fn exec_binaries_translate_to_detector_lists() {
    let policy = TracingPolicy::from_yaml_str(CORPUS[9].1).unwrap();
    let translation = policy.translate().unwrap();
    assert_eq!(translation.policy.container_exec.action, RuleAction::Block);
    assert_eq!(
        translation.policy.container_exec.binaries,
        vec!["/bin/sh", "/bin/bash"]
    );
}

#[test]
fn mode_annotation_forces_audit() {
    let text = CORPUS[0].1.replace(
        "  name: k8s-pki",
        "  name: k8s-pki\n  annotations:\n    oxmoat.dev/mode: audit",
    );
    let translation = TracingPolicy::from_yaml_str(&text)
        .unwrap()
        .translate()
        .unwrap();
    assert_eq!(translation.report.mode, Mode::Audit);
    assert_eq!(translation.policy.mode, Mode::Audit);
}

#[test]
fn limits_are_enforced() {
    let err = TracingPolicy::from_yaml_str(
        r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: { name: too-many }
spec:
  kprobes:
    - call: security_file_open
      selectors:
        - matchArgs:
            - index: 0
              operator: Equal
              values: ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("limit of 8"), "{err}");
}

#[test]
fn multi_document_policies_merge() {
    let text = format!(
        "{}\n---\n{}",
        include_str!("../../../../policies/tetragon/k8s-pki.yaml"),
        include_str!("../../../../policies/tetragon/bpf-override.yaml")
    );
    let documents = crate::policy::parse_documents(&text).unwrap();
    assert_eq!(documents.len(), 2);
    let loaded = crate::policy::merge_documents(&documents).unwrap();
    assert_eq!(loaded.policy.files.len(), 1);
    assert_eq!(loaded.policy.syscalls.rules.len(), 1);
    assert_eq!(loaded.document_modes, vec![Mode::Enforce, Mode::Enforce]);
    assert_eq!(loaded.reports.len(), 2);
}
