use super::*;
use crate::syscalls::Arch;

const BASE: &str = "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\n";

fn parse(extra: &str) -> Policy {
    Policy::from_yaml_str(&format!("{BASE}{extra}")).unwrap()
}

fn parse_err(extra: &str) -> String {
    Policy::from_yaml_str(&format!("{BASE}{extra}"))
        .unwrap_err()
        .to_string()
}

#[test]
fn defaults_are_safe() {
    let policy = parse("");
    assert_eq!(policy.mode, Mode::Audit);
    assert_eq!(policy.scope, Scope::All);
    assert_eq!(policy.output.len(), 1);
    assert_eq!(policy.output[0], Output::Stdout(StdoutSink::Stdout));
    assert_eq!(policy.container_exec.action, RuleAction::Observe);
    assert!(policy.files.is_empty());
    assert!(!policy.ssh.config);
    assert!(!policy.ssh.auth);
}

#[test]
fn full_document_parses() {
    let policy = parse(
        r#"
mode: enforce
scope: containers
output:
  - stdout
  - file: /var/log/oxmoat/events.jsonl
syscalls:
  observe: [ptrace, bpf]
  rules:
    - name: no-ptrace
      syscalls: [ptrace]
      scope: containers
      action: block
files:
  - name: pki
    paths: ["/etc/kubernetes/pki/**", "/etc/kubernetes/*.conf"]
    ops: [read, write, rename, unlink, chmod, chown]
    allow_exe: [/usr/local/bin/kube-apiserver, /usr/bin/kubelet]
    action: observe
    severity: critical
containerPaths:
  - name: bin-drift
    prefixes: [/bin, /sbin]
    ops: [write, create]
    action: observe
    severity: high
ssh:
  config: true
  auth: true
containerExec:
  action: block
  ignore_parent_comm: [ci-runner]
"#,
    );
    assert_eq!(policy.mode, Mode::Enforce);
    assert_eq!(policy.scope, Scope::Containers);
    assert_eq!(policy.output.len(), 2);
    assert_eq!(policy.syscalls.rules[0].scope, Some(Scope::Containers));
    assert_eq!(policy.files[0].severity, Severity::Critical);
    assert_eq!(policy.container_paths[0].prefixes, vec!["/bin", "/sbin"]);
    assert_eq!(policy.container_exec.ignore_parent_comm, vec!["ci-runner"]);
}

#[test]
fn api_version_and_kind_are_checked() {
    let err = Policy::from_yaml_str("apiVersion: v1\nkind: Policy\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("apiVersion"), "{err}");

    let err = Policy::from_yaml_str("apiVersion: oxmoat.dev/v1alpha1\nkind: Pod\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("kind"), "{err}");
}

#[test]
fn unknown_fields_are_rejected() {
    let err = parse_err("bogus: true\n");
    assert!(err.contains("unknown field"), "{err}");
}

#[test]
fn unknown_syscall_names_the_rule() {
    let err = parse_err(
        r#"
syscalls:
  rules:
    - name: bad-rule
      syscalls: [definitely_not_a_syscall]
      action: observe
"#,
    );
    assert!(err.contains("bad-rule"), "{err}");
    assert!(err.contains("definitely_not_a_syscall"), "{err}");
}

#[test]
fn duplicate_names_and_syscalls_are_rejected() {
    let err = parse_err(
        r#"
syscalls:
  rules:
    - name: same
      syscalls: [ptrace]
      action: observe
files:
  - name: same
    paths: ["/etc/**"]
    ops: [write]
    action: observe
"#,
    );
    assert!(err.contains("duplicate rule name"), "{err}");

    let err = parse_err(
        r#"
syscalls:
  observe: [ptrace, ptrace]
"#,
    );
    assert!(err.contains("duplicate syscall"), "{err}");
}

#[test]
fn invalid_globs_and_relative_paths_are_rejected() {
    assert!(parse_err(
        r#"
files:
  - name: bad
    paths: ["/etc/["]
    ops: [read]
    action: observe
"#,
    )
    .contains("invalid glob"));

    assert!(parse_err(
        r#"
files:
  - name: relative
    paths: [etc/passwd]
    ops: [read]
    action: observe
"#,
    )
    .contains("absolute"));

    assert!(parse_err(
        r#"
files:
  - name: exe
    paths: ["/etc/**"]
    ops: [read]
    allow_exe: [kubelet]
    action: observe
"#,
    )
    .contains("must be absolute"));
}

#[test]
fn conflicting_syscall_actions_are_rejected_only_when_scopes_overlap() {
    let err = parse_err(
        r#"
syscalls:
  rules:
    - name: allow-ptrace
      syscalls: [ptrace]
      action: observe
    - name: deny-ptrace
      syscalls: [ptrace]
      action: block
"#,
    );
    assert!(err.contains("allow-ptrace"), "{err}");
    assert!(err.contains("deny-ptrace"), "{err}");
    assert!(err.contains("conflict"), "{err}");

    // Disjoint scopes may assign different actions.
    let policy = parse(
        r#"
syscalls:
  rules:
    - name: host-observe
      syscalls: [ptrace]
      scope: host
      action: observe
    - name: container-block
      syscalls: [ptrace]
      scope: containers
      action: block
"#,
    );
    assert_eq!(policy.syscalls.rules.len(), 2);

    // `all` overlaps both, so it conflicts with either.
    assert!(parse_err(
        r#"
syscalls:
  rules:
    - name: all-block
      syscalls: [ptrace]
      action: block
    - name: host-observe
      syscalls: [ptrace]
      scope: host
      action: observe
"#,
    )
    .contains("conflict"));
}

#[test]
fn conflicting_file_actions_need_overlapping_ops() {
    assert!(parse_err(
        r#"
files:
  - name: a
    paths: ["/etc/passwd"]
    ops: [write]
    action: observe
  - name: b
    paths: ["/etc/passwd"]
    ops: [write, unlink]
    action: block
"#,
    )
    .contains("conflict"));

    // Read vs write do not overlap.
    let policy = parse(
        r#"
files:
  - name: reader
    paths: ["/etc/passwd"]
    ops: [read]
    action: block
  - name: writer
    paths: ["/etc/passwd"]
    ops: [write]
    action: observe
"#,
    );
    assert_eq!(policy.files.len(), 2);
}

#[test]
fn builtin_ssh_rules_participate_in_name_and_conflict_checks() {
    let err = parse_err(
        r#"
ssh:
  config: true
files:
  - name: custom-ssh
    paths: ["/etc/ssh/sshd_config"]
    ops: [write]
    action: block
"#,
    );
    assert!(err.contains("ssh-config"), "{err}");
    assert!(err.contains("conflict"), "{err}");

    let err = parse_err(
        r#"
ssh:
  config: true
files:
  - name: ssh-config
    paths: ["/etc/other"]
    ops: [write]
    action: observe
"#,
    );
    assert!(err.contains("duplicate rule name"), "{err}");
}

#[test]
fn container_path_limits_are_enforced() {
    assert!(parse_err(
        r#"
containerPaths:
  - name: glob
    prefixes: ["/usr/*"]
    ops: [write]
    action: observe
"#,
    )
    .contains("literal"));

    let long_prefix = format!("/{}", "a".repeat(128));
    let err = Policy::from_yaml_str(&format!(
        "{BASE}containerPaths:\n  - name: long\n    prefixes: [\"{long_prefix}\"]\n    ops: [write]\n    action: observe\n"
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("limit"), "{err}");

    let mut yaml = format!("{BASE}containerPaths:\n");
    for index in 0..65 {
        yaml.push_str(&format!(
            "  - name: rule{index}\n    prefixes: [/p{index}]\n    ops: [write]\n    action: observe\n"
        ));
    }
    let err = Policy::from_yaml_str(&yaml).unwrap_err().to_string();
    assert!(err.contains("exceed the kernel limit"), "{err}");
}

#[test]
fn container_exec_action_and_comm_are_validated() {
    assert!(parse_err("containerExec:\n  action: kill\n").contains("kill"));
    assert!(parse_err(
        "containerExec:\n  action: observe\n  ignore_parent_comm: [\"this-comm-is-way-too-long\"]\n"
    )
    .contains("ignore_parent_comm"));
}

#[test]
fn output_paths_must_be_absolute() {
    assert!(parse_err("output:\n  - file: relative.jsonl\n").contains("must be absolute"));
    let policy = parse("output:\n  - file: /var/log/oxmoat/events.jsonl\n");
    assert_eq!(policy.output.len(), 1);
}

#[test]
fn empty_sections_are_rejected() {
    assert!(parse_err("output: []\n").contains("output"));
    assert!(parse_err(
        r#"
files:
  - name: empty-ops
    paths: ["/etc/**"]
    ops: []
    action: observe
"#,
    )
    .contains("ops"));
}

#[test]
fn example_policies_compile_for_both_arches() {
    // Embedded with include_str! so the files are tracked compile inputs; tests
    // must not read the workspace at runtime (blaze runs them in a sandbox).
    for (name, text) in [
        (
            "default.yaml",
            include_str!("../../../policies/default.yaml"),
        ),
        (
            "control-plane-node.yaml",
            include_str!("../../../policies/kubernetes/control-plane-node.yaml"),
        ),
        (
            "test-smoke.yaml",
            include_str!("../../../testbed/policies/test-smoke.yaml"),
        ),
        (
            "test-enforce.yaml",
            include_str!("../../../testbed/policies/test-enforce.yaml"),
        ),
        (
            "test-kill.yaml",
            include_str!("../../../testbed/policies/test-kill.yaml"),
        ),
        (
            "test-container-paths.yaml",
            include_str!("../../../testbed/policies/test-container-paths.yaml"),
        ),
        (
            "test-fmod.yaml",
            include_str!("../../../testbed/policies/test-fmod.yaml"),
        ),
    ] {
        let policy = Policy::from_yaml_str(text).unwrap_or_else(|err| panic!("{name}: {err}"));
        for arch in Arch::ALL {
            policy
                .compile(arch)
                .unwrap_or_else(|err| panic!("{name} ({arch}): {err}"));
        }
    }
}

#[test]
fn file_rule_count_is_bounded_by_the_exe_allow_mask() {
    let mut yaml = format!("{BASE}files:\n");
    for index in 0..=oxmoat_common::consts::MAX_FILE_RULES {
        yaml.push_str(&format!(
            "  - name: rule{index}\n    paths: [\"/etc/file{index}\"]\n    ops: [write]\n    action: observe\n"
        ));
    }
    let err = Policy::from_yaml_str(&yaml).unwrap_err().to_string();
    assert!(err.contains("EXE_ALLOW"), "{err}");
}

#[test]
fn scope_matches_the_process_mount_namespace() {
    assert!(Scope::All.matches_mnt_ns(0, 0));
    assert!(Scope::All.matches_mnt_ns(7, 3));
    assert!(!Scope::Containers.matches_mnt_ns(3, 0));
    assert!(Scope::Containers.matches_mnt_ns(7, 3));
    assert!(!Scope::Containers.matches_mnt_ns(3, 3));
    assert!(Scope::Host.matches_mnt_ns(3, 3));
    assert!(!Scope::Host.matches_mnt_ns(7, 3));
}

#[test]
fn truncate_op_compiles_to_its_mask() {
    let policy = parse(
        r#"
files:
  - name: trunc
    paths: ["/etc/kubernetes/pki/**"]
    ops: [truncate]
    action: observe
"#,
    );
    let compiled = policy.compile(Arch::X86_64).unwrap();
    assert_eq!(
        compiled.file_rules[0].ops_mask,
        oxmoat_common::file_op::TRUNCATE
    );
}

#[test]
fn every_validation_error_path_is_reported() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "apiVersion",
            "apiVersion: oxmoat.dev/v0\nkind: Policy\n",
            "unsupported apiVersion",
        ),
        (
            "kind",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: TracingPolicy\n",
            "unsupported kind",
        ),
        (
            "empty output",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\noutput: []\n",
            "at least one sink",
        ),
        (
            "relative output file",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\noutput:\n  - file: relative.log\n",
            "absolute",
        ),
        (
            "duplicate names",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: same\n    paths: [\"/a\"]\n    ops: [read]\n    action: observe\n  - name: same\n    paths: [\"/b\"]\n    ops: [read]\n    action: observe\n",
            "duplicate",
        ),
        (
            "empty syscalls",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nsyscalls:\n  rules:\n    - name: r\n      syscalls: []\n      action: observe\n",
            "must not be empty",
        ),
        (
            "arg index",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nsyscalls:\n  rules:\n    - name: r\n      syscalls: [ptrace]\n      action: observe\n      arg:\n        index: 6\n        operator: equal\n        value: 1\n",
            "out of range",
        ),
        (
            "empty paths",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: []\n    ops: [read]\n    action: observe\n",
            "paths must not be empty",
        ),
        (
            "duplicate path",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/a\", \"/a\"]\n    ops: [read]\n    action: observe\n",
            "duplicate path",
        ),
        (
            "invalid glob",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/[abc\"]\n    ops: [read]\n    action: observe\n",
            "invalid glob",
        ),
        (
            "empty ops",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/a\"]\n    ops: []\n    action: observe\n",
            "ops",
        ),
        (
            "relative allow_exe",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/a\"]\n    ops: [read]\n    action: observe\n    allow_exe: [kube-apiserver]\n",
            "absolute",
        ),
        (
            "allow and match exe",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/a\"]\n    ops: [read]\n    action: observe\n    allow_exe: [/bin/a]\n    match_exe: [/bin/b]\n",
            "cannot be combined",
        ),
        (
            "relative match_exe",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/a\"]\n    ops: [read]\n    action: observe\n    match_exe: [bin/b]\n",
            "absolute",
        ),
        (
            "invalid exclude glob",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nfiles:\n  - name: f\n    paths: [\"/a\"]\n    ops: [read]\n    action: observe\n    exclude_paths: [\"/[bad\"]\n",
            "invalid glob",
        ),
        (
            "container prefix glob",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\ncontainerPaths:\n  - name: c\n    prefixes: [\"/usr/*\"]\n    ops: [write]\n    action: observe\n",
            "literal; globs are not supported",
        ),
        (
            "container empty prefixes",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\ncontainerPaths:\n  - name: c\n    prefixes: []\n    ops: [write]\n    action: observe\n",
            "prefixes",
        ),
        (
            "unknown yaml field",
            "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nunknownField: true\n",
            "unknown field",
        ),
    ];
    for (name, yaml, expected) in cases {
        let err = Policy::from_yaml_str(yaml)
            .err()
            .unwrap_or_else(|| panic!("{name}: expected an error"))
            .to_string();
        assert!(
            err.contains(expected),
            "{name}: error {err:?} does not contain {expected:?}"
        );
    }
}
