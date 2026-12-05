use super::*;
use crate::policy::ContainerPathRule;
use crate::syscalls::Arch;

const CORPUS: &[(&str, &str)] = &[
    (
        "k8s-pki",
        include_str!("../../../../policies/kubernetes/pki.yaml"),
    ),
    (
        "k8s-kubeconfig",
        include_str!("../../../../policies/kubernetes/kubeconfig.yaml"),
    ),
    (
        "sshd-config",
        include_str!("../../../../testbed/policies/tetragon/sshd-config.yaml"),
    ),
    (
        "sensitive-files",
        include_str!("../../../../policies/host/sensitive-files.yaml"),
    ),
    (
        "ptrace-sigkill",
        include_str!("../../../../testbed/policies/tetragon/ptrace-sigkill.yaml"),
    ),
    (
        "bpf-override",
        include_str!("../../../../testbed/policies/tetragon/bpf-override.yaml"),
    ),
    (
        "mount-detect",
        include_str!("../../../../testbed/policies/tetragon/mount-detect.yaml"),
    ),
    (
        "mount-override",
        include_str!("../../../../policies/container/mount-block.yaml"),
    ),
    (
        "unshare-syscall",
        include_str!("../../../../testbed/policies/tetragon/unshare-syscall.yaml"),
    ),
    (
        "kubectl-exec",
        include_str!("../../../../testbed/policies/tetragon/kubectl-exec.yaml"),
    ),
    (
        "container-paths",
        include_str!("../../../../testbed/policies/tetragon/container-paths.yaml"),
    ),
    (
        "serviceaccount-token",
        include_str!("../../../../policies/kubernetes/serviceaccount-token.yaml"),
    ),
    (
        "kernel-module",
        include_str!("../../../../testbed/policies/tetragon/kernel-module.yaml"),
    ),
    (
        "container-runtime-sockets",
        include_str!("../../../../policies/container/runtime-sockets.yaml"),
    ),
    (
        "ssh-auth",
        include_str!("../../../../testbed/policies/tetragon/ssh-auth.yaml"),
    ),
    (
        "read-only-kubelet",
        include_str!("../../../../testbed/policies/tetragon/read-only-kubelet.yaml"),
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

/// A Tetragon policy runs unchanged after replacing only its `apiVersion`
/// with Oxmoat's: both API groups must select the identical translation and
/// compiled maps for every corpus document.
#[test]
fn both_api_versions_select_the_same_translation() {
    for (name, text) in CORPUS {
        let mut outputs = Vec::new();
        for version in TRACING_POLICY_API_VERSIONS {
            let documents = crate::policy::parse_documents(&with_api_version(text, version))
                .unwrap_or_else(|err| panic!("{name} as {version}: {err}"));
            let loaded = crate::policy::merge_documents(&documents)
                .unwrap_or_else(|err| panic!("{name} as {version}: {err}"));
            let compiled: Vec<String> = Arch::ALL
                .iter()
                .map(|arch| {
                    let compiled = loaded.policy.compile(*arch).expect("compiles");
                    serde_json::to_string(&compiled).expect("serializes")
                })
                .collect();
            let reports = serde_json::to_string(&loaded.reports).expect("serializes");
            outputs.push((compiled, reports));
        }
        assert_eq!(
            outputs[0], outputs[1],
            "{name}: apiVersion changed the result"
        );
    }
}

/// `text` with its single top-level `apiVersion:` line replaced.
fn with_api_version(text: &str, version: &str) -> String {
    let mut replaced = 0;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            if line.starts_with("apiVersion:") {
                replaced += 1;
                format!("apiVersion: {version}")
            } else {
                line.to_owned()
            }
        })
        .collect();
    assert_eq!(replaced, 1, "exactly one apiVersion line");
    lines.join("\n")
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
        include_str!("../../../../policies/kubernetes/pki.yaml"),
        include_str!("../../../../testbed/policies/tetragon/bpf-override.yaml")
    );
    let documents = crate::policy::parse_documents(&text).unwrap();
    assert_eq!(documents.len(), 2);
    let loaded = crate::policy::merge_documents(&documents).unwrap();
    assert_eq!(loaded.policy.files.len(), 1);
    assert_eq!(loaded.policy.syscalls.rules.len(), 1);
    assert_eq!(loaded.document_modes, vec![Mode::Audit, Mode::Audit]);
    assert_eq!(loaded.reports.len(), 2);
}

#[test]
fn every_tetragon_validation_error_is_reported() {
    fn doc(metadata: &str, spec: &str) -> String {
        format!(
            "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n{metadata}\nspec:\n{spec}"
        )
    }
    let valid_meta = "  name: t\n";
    let mut cases: Vec<(String, String, &str)> = vec![
        (
            "apiVersion".to_owned(),
            "apiVersion: cilium.io/v1alpha2\nkind: TracingPolicy\nmetadata:\n  name: t\nspec:\n  kprobes:\n    - call: security_file_open\n".to_owned(),
            "unsupported apiVersion",
        ),
        (
            "kind".to_owned(),
            "apiVersion: cilium.io/v1alpha1\nkind: Other\nmetadata:\n  name: t\nspec:\n  kprobes:\n    - call: security_file_open\n".to_owned(),
            "unsupported kind",
        ),
        (
            "empty name".to_owned(),
            doc("  name: \"\"\n", "  kprobes:\n    - call: security_file_open\n"),
            "must not be empty",
        ),
        (
            "mode annotation".to_owned(),
            doc(
                "  name: t\n  annotations:\n    oxmoat.dev/mode: nope\n",
                "  kprobes:\n    - call: security_file_open\n",
            ),
            "must be audit or enforce",
        ),
        (
            "no hooks".to_owned(),
            doc(valid_meta, "  {}\n"),
            "no hooks defined",
        ),
        (
            "kprobe call".to_owned(),
            doc(valid_meta, "  kprobes:\n    - call: not_a_hook\n"),
            "not in the supported subset",
        ),
        (
            "tracepoint".to_owned(),
            doc(
                valid_meta,
                "  tracepoints:\n    - subsystem: sched\n      event: sched_switch\n",
            ),
            "is not supported",
        ),
        (
            "lsmhook".to_owned(),
            doc(valid_meta, "  lsmhooks:\n    - hook: nope\n"),
            "not in the supported subset",
        ),
        (
            "uprobe symbols".to_owned(),
            doc(valid_meta, "  uprobes:\n    - path: /lib/libpam.so.0\n"),
            "at least one libpam symbol",
        ),
        (
            "uprobe symbol".to_owned(),
            doc(
                valid_meta,
                "  uprobes:\n    - path: /lib/libpam.so.0\n      symbols: [pam_chauthtok]\n",
            ),
            "is not supported",
        ),
        (
            "arg type".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      args:\n        - index: 0\n          type: bogus\n",
            ),
            "argument type",
        ),
        (
            "too many selectors".to_owned(),
            doc(
                valid_meta,
                &format!(
                    "  kprobes:\n    - call: security_file_open\n      selectors:\n{}",
                    "        - {}\n".repeat(6)
                ),
            ),
            "exceed the limit of 5",
        ),
        (
            "too many match args".to_owned(),
            doc(
                valid_meta,
                &format!(
                    "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchArgs:\n{}",
                    "            - index: 0\n              operator: Equal\n              values: [\"a\"]\n".repeat(6)
                ),
            ),
            "matchArgs exceed the limit of 5",
        ),
        (
            "operator".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchArgs:\n            - index: 0\n              operator: Greater\n              values: [\"1\"]\n",
            ),
            "operator",
        ),
        (
            "too many values".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchArgs:\n            - index: 0\n              operator: Equal\n              values: [\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\"]\n",
            ),
            "limit of 8",
        ),
        (
            "long value".to_owned(),
            doc(
                valid_meta,
                &format!(
                    "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchArgs:\n            - index: 0\n              operator: Equal\n              values: [\"{}\"]\n",
                    "a".repeat(257)
                ),
            ),
            "exceeds 256 bytes",
        ),
        (
            "binary operator".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchBinaries:\n            - operator: Equal\n              values: [/bin/cat]\n",
            ),
            "binary operator",
        ),
        (
            "relative binary".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchBinaries:\n            - operator: In\n              values: [cat]\n",
            ),
            "absolute path",
        ),
        (
            "namespace".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchNamespaces:\n            - namespace: Net\n              operator: In\n              values: [\"1\"]\n",
            ),
            "namespace",
        ),
        (
            "namespace operator".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchNamespaces:\n            - namespace: Mnt\n              operator: Equal\n              values: [\"1\"]\n",
            ),
            "namespace operator",
        ),
        (
            "namespace values".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchNamespaces:\n            - namespace: Mnt\n              operator: In\n",
            ),
            "at least one namespace",
        ),
        (
            "match action".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchActions:\n            - action: Explode\n",
            ),
            "action",
        ),
        (
            "argUrl".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchActions:\n            - action: Sigkill\n              argUrl: /tmp/x\n",
            ),
            "argUrl is not supported",
        ),
        (
            "argError".to_owned(),
            doc(
                valid_meta,
                "  kprobes:\n    - call: security_file_open\n      selectors:\n        - matchActions:\n            - action: Override\n              argError: 1\n",
            ),
            "negative errno",
        ),
        (
            "unknown field".to_owned(),
            doc(valid_meta, "  kprobes:\n    - call: security_file_open\n      nope: true\n"),
            "is not supported",
        ),
    ];
    cases.push(("unused".to_owned(), String::new(), ""));
    cases.pop();
    for (name, yaml, expected) in cases {
        let err = TracingPolicy::from_yaml_str(&yaml)
            .err()
            .unwrap_or_else(|| panic!("{name}: expected an error"))
            .to_string();
        assert!(
            err.contains(expected),
            "{name}: error {err:?} does not contain {expected:?}"
        );
    }
}

#[test]
fn annotations_set_mode_severity_and_metadata() {
    let text = r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: annotated
  annotations:
    oxmoat.dev/mode: audit
    oxmoat.dev/selector-modes: "0=enforce,1=audit"
    oxmoat.dev/severity: critical
    oxmoat.dev/min-enforcement: lsm
    oxmoat.dev/require-enforcement: "true"
    oxmoat.dev/owner: team-sec
    oxmoat.dev/runbook: https://example/runbook
spec:
  kprobes:
    - call: security_file_open
      selectors:
        - matchArgs:
            - index: 0
              operator: Prefix
              values: ["/etc/secret"]
          matchActions:
            - action: Override
        - matchArgs:
            - index: 0
              operator: Prefix
              values: ["/etc/public"]
          matchActions:
            - action: Override
"#;
    let tracing = TracingPolicy::from_yaml_str(text).unwrap();
    let translation = tracing.translate().unwrap();
    assert_eq!(translation.policy.mode, Mode::Audit);
    assert_eq!(translation.policy.owner.as_deref(), Some("team-sec"));
    assert_eq!(
        translation.policy.min_enforcement,
        Some(crate::policy::MinEnforcement::Lsm)
    );
    assert!(translation.policy.require_enforcement);
    assert_eq!(translation.policy.files.len(), 2);
    assert_eq!(
        translation.policy.files[0].selector_mode,
        Some(Mode::Enforce)
    );
    assert_eq!(translation.policy.files[1].selector_mode, Some(Mode::Audit));
    assert_eq!(
        translation.policy.files[0].severity,
        crate::event::Severity::Critical
    );
}

#[test]
fn unknown_oxmoat_annotations_are_rejected() {
    let text = r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: typo
  annotations:
    oxmoat.dev/sekector-modes: "0=enforce"
spec:
  kprobes:
    - call: security_file_open
"#;
    let err = TracingPolicy::from_yaml_str(text).unwrap_err();
    assert!(
        err.to_string().contains("unknown Oxmoat annotation"),
        "{err}"
    );
}

#[test]
fn non_oxmoat_annotations_are_ignored() {
    let text = r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: ignored
  annotations:
    tetragon.io/whatever: "x"
spec:
  kprobes:
    - call: security_file_open
"#;
    assert!(TracingPolicy::from_yaml_str(text).is_ok());
}
