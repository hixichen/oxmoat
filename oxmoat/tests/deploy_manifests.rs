//! Security-relevant invariants of the shipped Kubernetes manifests.
//!
//! The VM test exercises the container image but has no Kubernetes, so these
//! tests are the guard for hostPID, capabilities, read-only host mounts,
//! tolerations, resources, the policy ConfigMap and image tags. Fixtures are
//! embedded at compile time (blaze runs tests sandboxed).

use oxmoat_core::policy::{Output, Policy, StdoutSink};
use oxmoat_core::syscalls::Arch;
use serde_yaml::Value;

const NAMESPACE: &str = include_str!("../../deploy/k8s/namespace.yaml");
const SERVICE_ACCOUNT: &str = include_str!("../../deploy/k8s/serviceaccount.yaml");
const CONFIG_MAP: &str = include_str!("../../deploy/k8s/configmap.yaml");
const DAEMON_SET: &str = include_str!("../../deploy/k8s/daemonset.yaml");
const CONTAINERFILE: &str = include_str!("../../deploy/Containerfile");

const NAMESPACE_NAME: &str = "oxmoat";
const POLICY_CONFIGMAP: &str = "oxmoat-policy";
const IMAGE: &str = concat!("ghcr.io/hixichen/oxmoat:", env!("CARGO_PKG_VERSION"));

fn parse(text: &str) -> Value {
    serde_yaml::from_str(text).expect("deploy YAML parses")
}

fn yaml<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    let mut current = value;
    for key in path {
        current = current
            .get(*key)
            .unwrap_or_else(|| panic!("missing YAML key {key:?} at {path:?}"));
    }
    current
}

fn str_at<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    yaml(value, path)
        .as_str()
        .unwrap_or_else(|| panic!("{path:?} is not a string"))
}

fn bool_at(value: &Value, path: &[&str]) -> bool {
    yaml(value, path)
        .as_bool()
        .unwrap_or_else(|| panic!("{path:?} is not a bool"))
}

#[test]
fn every_manifest_parses_and_has_no_rbac() {
    let docs = [
        parse(NAMESPACE),
        parse(SERVICE_ACCOUNT),
        parse(CONFIG_MAP),
        parse(DAEMON_SET),
    ];
    let kinds: Vec<&str> = docs.iter().map(|doc| str_at(doc, &["kind"])).collect();
    assert_eq!(
        kinds,
        ["Namespace", "ServiceAccount", "ConfigMap", "DaemonSet"]
    );
    for doc in &docs {
        let kind = str_at(doc, &["kind"]);
        assert!(
            !matches!(
                kind,
                "Role" | "ClusterRole" | "RoleBinding" | "ClusterRoleBinding"
            ),
            "oxmoat uses no Kubernetes API; found {kind}"
        );
        if kind != "Namespace" {
            assert_eq!(str_at(doc, &["metadata", "namespace"]), NAMESPACE_NAME);
        }
    }
    assert_eq!(str_at(&docs[0], &["metadata", "name"]), NAMESPACE_NAME);
}

#[test]
fn configmap_policy_is_valid_and_compiles_for_both_arches() {
    let config_map = parse(CONFIG_MAP);
    assert_eq!(str_at(&config_map, &["metadata", "name"]), POLICY_CONFIGMAP);
    let text = str_at(&config_map, &["data", "policy.yaml"]);
    let policy = Policy::from_yaml_str(text).expect("ConfigMap policy is valid");
    assert_eq!(
        policy.mode,
        oxmoat_core::policy::Mode::Audit,
        "default is audit"
    );
    assert!(!policy.require_enforcement);
    assert_eq!(policy.output, vec![Output::Stdout(StdoutSink::Stdout)]);
    assert!(policy.files.iter().any(|rule| rule.name == "k8s-pki"));
    assert!(policy.files.iter().any(|rule| rule
        .paths
        .iter()
        .any(|path| path == "/etc/kubernetes/pki/**")));
    assert!(!policy.container_paths.is_empty());
    for arch in Arch::ALL {
        let compiled = policy
            .compile(arch)
            .unwrap_or_else(|err| panic!("ConfigMap policy ({arch}): {err}"));
        assert!(!compiled.file_rules.is_empty());
        assert!(!compiled.container_path_rules.is_empty());
        assert!(!compiled.syscall_filter.is_empty());
    }
}

#[test]
fn daemonset_uses_host_pid_and_a_single_pinned_image() {
    let daemonset = parse(DAEMON_SET);
    assert_eq!(str_at(&daemonset, &["metadata", "name"]), "oxmoat");
    let spec = &daemonset["spec"]["template"]["spec"];
    assert!(
        bool_at(spec, &["hostPID"]),
        "host pid namespace is required for host pid attribution"
    );
    assert_eq!(str_at(spec, &["serviceAccountName"]), "oxmoat");
    assert!(!bool_at(spec, &["automountServiceAccountToken"]));

    let containers = yaml(spec, &["containers"]).as_sequence().unwrap();
    assert_eq!(containers.len(), 1);
    let container = &containers[0];
    let image = str_at(container, &["image"]);
    assert_eq!(image, IMAGE);
    assert!(!image.ends_with(":latest"), "image tag must be pinned");
    assert_eq!(str_at(container, &["imagePullPolicy"]), "IfNotPresent");

    // The exact command/args are exec-form (no shell) and use the mounted policy.
    let command = yaml(container, &["command"]).as_sequence().unwrap();
    assert_eq!(command[0].as_str(), Some("/oxmoat"));
    let args: Vec<&str> = yaml(container, &["args"])
        .as_sequence()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(args.contains(&"--policy"));
    assert!(args.contains(&"/etc/oxmoat/policy.yaml"));
}

#[test]
fn daemonset_is_privileged_with_a_read_only_root_and_resource_limits() {
    let daemonset = parse(DAEMON_SET);
    let container = &daemonset["spec"]["template"]["spec"]["containers"][0];
    let security = yaml(container, &["securityContext"]);
    // Privileged is the documented way to get CAP_BPF/CAP_SYS_ADMIN/CAP_PERFMON
    // plus host tracing; a capability-only variant has to keep this invariant.
    assert!(
        bool_at(security, &["privileged"]),
        "BPF LSM attach needs privileged or an equivalent capability set"
    );
    assert!(bool_at(security, &["readOnlyRootFilesystem"]));
    for resource in ["requests", "limits"] {
        assert!(
            !yaml(container, &["resources", resource])
                .as_mapping()
                .unwrap()
                .is_empty(),
            "missing {resource}"
        );
    }
    assert!(yaml(container, &["resources", "limits"])
        .get("memory")
        .is_some());
    assert!(yaml(container, &["resources", "limits"])
        .get("cpu")
        .is_some());
}

#[test]
fn daemonset_mounts_host_paths_read_only_except_bpf() {
    let daemonset = parse(DAEMON_SET);
    let pod = &daemonset["spec"]["template"]["spec"];
    let volumes = yaml(pod, &["volumes"]).as_sequence().unwrap();
    let mounts = yaml(&pod["containers"][0], &["volumeMounts"])
        .as_sequence()
        .unwrap();
    let mut mounted = Vec::new();
    for mount in mounts {
        let name = mount["name"].as_str().unwrap();
        let path = mount["mountPath"].as_str().unwrap();
        let read_only = mount["readOnly"].as_bool().unwrap_or(false);
        mounted.push(path.to_owned());
        let volume = volumes
            .iter()
            .find(|volume| volume["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("volume {name} is not defined"));
        if let Some(host_path) = volume.get("hostPath") {
            let source = host_path["path"].as_str().unwrap();
            assert!(
                !matches!(source, "/" | "/proc" | "/dev" | "/etc" | "/usr" | "/var"),
                "refusing to mount host directory {source} into the agent"
            );
            assert!(
                !source.starts_with("/oxmoat"),
                "refusing to mount the repository into the agent"
            );
            if path == "/sys/fs/bpf" {
                assert!(!read_only, "/sys/fs/bpf is the only writable host mount");
            } else {
                assert!(read_only, "host mount {path} must be read-only");
            }
        } else {
            assert!(read_only, "non-host mount {path} must be read-only");
        }
    }
    for required in [
        "/sys/kernel/btf",
        "/sys/kernel/debug",
        "/sys/kernel/tracing",
        "/sys/kernel/security",
        "/sys/fs/bpf",
        "/etc/kubernetes",
        "/var/lib/kubelet",
        "/var/lib/containerd",
        "/var/lib/docker",
        "/etc/ssh",
        "/etc/oxmoat",
    ] {
        assert!(
            mounted.iter().any(|mount| mount == required),
            "missing required mount {required}"
        );
    }
    let policy_volume = volumes
        .iter()
        .find(|volume| volume["name"].as_str() == Some("policy"))
        .expect("policy volume");
    assert_eq!(
        policy_volume["configMap"]["name"].as_str(),
        Some(POLICY_CONFIGMAP)
    );
}

#[test]
fn daemonset_tolerates_control_plane_and_has_a_liveness_probe() {
    let daemonset = parse(DAEMON_SET);
    let pod = &daemonset["spec"]["template"]["spec"];
    let tolerations = yaml(pod, &["tolerations"]).as_sequence().unwrap();
    assert!(
        tolerations.iter().any(|toleration| {
            toleration["operator"].as_str() == Some("Exists")
                || toleration["key"]
                    .as_str()
                    .is_some_and(|key| key.contains("control-plane") || key.contains("master"))
        }),
        "control-plane taints must be tolerated"
    );
    let command = yaml(&pod["containers"][0], &["livenessProbe", "exec", "command"])
        .as_sequence()
        .unwrap();
    let command: Vec<&str> = command
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(command, ["/oxmoat", "version"]);
}

#[test]
fn containerfile_is_shell_less_and_copies_binary_and_policy() {
    assert!(CONTAINERFILE.contains("FROM scratch"));
    assert!(CONTAINERFILE.contains("COPY ${BINARY} /oxmoat"));
    assert!(CONTAINERFILE.contains("COPY ${POLICY} /etc/oxmoat/policy.yaml"));
    assert!(CONTAINERFILE.contains("ENTRYPOINT [\"/oxmoat\"]"));
    assert!(!CONTAINERFILE.contains(":latest"));
}
