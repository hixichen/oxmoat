//! Security-relevant invariants of the shipped Kubernetes manifests and the
//! Helm chart's default render.
//!
//! The VM test exercises the container image but has no Kubernetes, so these
//! tests guard hostPID, capabilities, read-only host mounts, tolerations,
//! resources, probes, policy rendering and image tags. Fixtures are embedded at
//! compile time (blaze runs tests sandboxed).

use oxmoat_core::policy::{Output, Policy, StdoutSink};
use oxmoat_core::syscalls::Arch;
use serde_yaml::Value;

const NAMESPACE: &str = include_str!("../../deploy/k8s/namespace.yaml");
const SERVICE_ACCOUNT: &str = include_str!("../../deploy/k8s/serviceaccount.yaml");
const AGENT_CONFIG: &str = include_str!("../../deploy/k8s/configmap-agent.yaml");
const POLICY_CONFIG: &str = include_str!("../../deploy/k8s/configmap-policies.yaml");
const SERVICE: &str = include_str!("../../deploy/k8s/service.yaml");
const DAEMON_SET: &str = include_str!("../../deploy/k8s/daemonset.yaml");
const GOLDEN: &str = include_str!("../../deploy/helm/oxmoat/tests/golden/default.yaml");
const CONTAINERFILE: &str = include_str!("../../deploy/Containerfile");
const SYSTEMD_UNIT: &str = include_str!("../../deploy/systemd/oxmoat.service");

const NAMESPACE_NAME: &str = "oxmoat";
const POLICY_CONFIGMAP: &str = "oxmoat-policies";
const AGENT_CONFIGMAP: &str = "oxmoat-config";
const METRICS_SERVICE: &str = "oxmoat-metrics";
const IMAGE: &str = concat!("ghcr.io/hixichen/oxmoat:", env!("CARGO_PKG_VERSION"));

fn parse(text: &str) -> Value {
    serde_yaml::from_str(text).expect("deploy YAML parses")
}

/// Split a multi-document Helm render into parsed documents.
fn parse_documents(text: &str) -> Vec<Value> {
    text.split("\n---")
        .map(str::trim)
        .filter(|document| !document.is_empty())
        .map(parse)
        .collect()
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

fn daemonset_from(documents: &[Value]) -> &Value {
    documents
        .iter()
        .find(|document| document["kind"].as_str() == Some("DaemonSet"))
        .expect("DaemonSet in the manifests")
}

fn policy_from(documents: &[Value]) -> &Value {
    documents
        .iter()
        .find(|document| {
            document["kind"].as_str() == Some("ConfigMap")
                && document["metadata"]["name"].as_str() == Some(POLICY_CONFIGMAP)
                || document["kind"].as_str() == Some("ConfigMap")
                    && document["data"]
                        .as_mapping()
                        .is_some_and(|mapping| mapping.contains_key("default.yaml"))
        })
        .expect("policy ConfigMap in the manifests")
}

fn assert_daemonset_invariants(daemonset: &Value) {
    let pod = &daemonset["spec"]["template"]["spec"];
    assert!(bool_at(pod, &["hostPID"]));
    assert_eq!(str_at(pod, &["serviceAccountName"]), "oxmoat");
    assert!(!bool_at(pod, &["automountServiceAccountToken"]));

    let containers = yaml(pod, &["containers"]).as_sequence().unwrap();
    assert_eq!(containers.len(), 1);
    let container = &containers[0];
    let image = str_at(container, &["image"]);
    assert_eq!(image, IMAGE);
    assert!(!image.ends_with(":latest"), "image tag must be pinned");
    assert_eq!(str_at(container, &["imagePullPolicy"]), "IfNotPresent");
    let command = yaml(container, &["command"]).as_sequence().unwrap();
    assert_eq!(command[0].as_str(), Some("/oxmoat"));
    let args: Vec<&str> = yaml(container, &["args"])
        .as_sequence()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(args.contains(&"--policy"));
    assert!(args.contains(&"/etc/oxmoat/policies/default.yaml"));
    assert!(args.contains(&"--listen"));
    assert!(args.contains(&"0.0.0.0:9464"));
    assert!(args.contains(&"--stats-interval"));

    let security = yaml(container, &["securityContext"]);
    assert!(bool_at(security, &["privileged"]));
    assert!(bool_at(security, &["readOnlyRootFilesystem"]));
    for resource in ["requests", "limits"] {
        assert!(!yaml(container, &["resources", resource])
            .as_mapping()
            .unwrap()
            .is_empty());
    }

    let liveness = yaml(container, &["livenessProbe", "httpGet"]);
    assert_eq!(str_at(liveness, &["path"]), "/healthz");
    assert_eq!(str_at(liveness, &["port"]), "metrics");
    let readiness = yaml(container, &["readinessProbe", "httpGet"]);
    assert_eq!(str_at(readiness, &["path"]), "/readyz");
    assert_eq!(str_at(readiness, &["port"]), "metrics");
    let port = yaml(container, &["ports"])
        .as_sequence()
        .unwrap()
        .iter()
        .find(|port| port["name"].as_str() == Some("metrics"))
        .expect("metrics container port");
    assert_eq!(port["containerPort"].as_u64(), Some(9464));

    let tolerations = yaml(pod, &["tolerations"]).as_sequence().unwrap();
    assert!(tolerations.iter().any(|toleration| {
        toleration["operator"].as_str() == Some("Exists")
            || toleration["key"]
                .as_str()
                .is_some_and(|key| key.contains("control-plane") || key.contains("master"))
    }));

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
            assert!(!source.starts_with("/oxmoat"));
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
        "/etc/oxmoat/policies",
        "/etc/oxmoat/oxmoat.yaml",
    ] {
        assert!(
            mounted.iter().any(|mount| mount == required),
            "missing required mount {required}"
        );
    }
    for (name, configmap) in [
        ("policies", POLICY_CONFIGMAP),
        ("agent-config", AGENT_CONFIGMAP),
    ] {
        let volume = volumes
            .iter()
            .find(|volume| volume["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("{name} volume"));
        assert_eq!(
            volume["configMap"]["name"].as_str(),
            Some(configmap),
            "{name} volume must use {configmap}"
        );
    }

    let annotations = &daemonset["spec"]["template"]["metadata"]["annotations"];
    assert!(annotations["checksum/policies"].as_str().is_some());
    assert!(annotations["checksum/config"].as_str().is_some());
}

#[test]
fn every_manifest_parses_and_has_no_rbac() {
    let docs = [
        parse(NAMESPACE),
        parse(SERVICE_ACCOUNT),
        parse(AGENT_CONFIG),
        parse(POLICY_CONFIG),
        parse(SERVICE),
        parse(DAEMON_SET),
    ];
    let kinds: Vec<&str> = docs.iter().map(|doc| str_at(doc, &["kind"])).collect();
    assert_eq!(
        kinds,
        [
            "Namespace",
            "ServiceAccount",
            "ConfigMap",
            "ConfigMap",
            "Service",
            "DaemonSet"
        ]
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
    assert_eq!(str_at(&docs[2], &["metadata", "name"]), AGENT_CONFIGMAP);
    assert_eq!(str_at(&docs[3], &["metadata", "name"]), POLICY_CONFIGMAP);
    assert_eq!(str_at(&docs[4], &["metadata", "name"]), METRICS_SERVICE);
    assert_eq!(str_at(&docs[5], &["metadata", "name"]), "oxmoat");
}

#[test]
fn configmap_policy_is_valid_and_compiles_for_both_arches() {
    let config_map = parse(POLICY_CONFIG);
    assert_eq!(str_at(&config_map, &["metadata", "name"]), POLICY_CONFIGMAP);
    let text = str_at(&config_map, &["data", "default.yaml"]);
    let policy = Policy::from_yaml_str(text).expect("ConfigMap policy is valid");
    assert_eq!(policy.mode, oxmoat_core::policy::Mode::Audit);
    assert!(!policy.require_enforcement);
    assert_eq!(policy.output, vec![Output::Stdout(StdoutSink::Stdout)]);
    assert!(policy.files.iter().any(|rule| rule.name == "k8s-pki"));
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
fn agent_config_documents_mode_and_listen() {
    let config_map = parse(AGENT_CONFIG);
    assert_eq!(str_at(&config_map, &["metadata", "name"]), AGENT_CONFIGMAP);
    let text = str_at(&config_map, &["data", "oxmoat.yaml"]);
    assert!(text.contains("mode: audit"));
    assert!(text.contains("listen: \"0.0.0.0:9464\""));
    assert!(text.contains("statsInterval: 60"));
}

#[test]
fn daemonset_is_consistent_with_the_security_posture() {
    assert_daemonset_invariants(&parse(DAEMON_SET));
}

#[test]
fn metrics_service_is_headless_on_the_metrics_port() {
    let service = parse(SERVICE);
    assert_eq!(str_at(&service, &["spec", "clusterIP"]), "None");
    let ports = yaml(&service, &["spec", "ports"]).as_sequence().unwrap();
    let port = ports
        .iter()
        .find(|port| port["name"].as_str() == Some("metrics"))
        .expect("metrics port");
    assert_eq!(port["port"].as_u64(), Some(9464));
    assert_eq!(port["targetPort"].as_str(), Some("metrics"));
}

#[test]
fn golden_chart_render_has_the_same_invariants() {
    let documents = parse_documents(GOLDEN);
    let kinds: Vec<&str> = documents
        .iter()
        .map(|document| document["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"DaemonSet"));
    assert!(kinds.contains(&"Service"));
    assert!(kinds.contains(&"ServiceAccount"));
    assert!(kinds.iter().filter(|kind| **kind == "ConfigMap").count() >= 2);
    assert_daemonset_invariants(daemonset_from(&documents));

    // The policies rendered by the chart are the current native format and
    // compile for both architectures, exactly like deploy/k8s.
    let policy_map = policy_from(&documents);
    let text = str_at(policy_map, &["data", "default.yaml"]);
    let policy = Policy::from_yaml_str(text).expect("golden policy is valid");
    for arch in Arch::ALL {
        policy
            .compile(arch)
            .unwrap_or_else(|err| panic!("golden policy ({arch}): {err}"));
    }

    // The rendered DaemonSet and policy ConfigMap are valid YAML documents.
    for document in &documents {
        assert!(document["apiVersion"].as_str().is_some());
        assert!(document["metadata"]["name"].as_str().is_some());
    }
}

#[test]
fn containerfile_is_shell_less_and_copies_binary_and_policy() {
    assert!(CONTAINERFILE.contains("FROM scratch"));
    assert!(CONTAINERFILE.contains("COPY ${BINARY} /oxmoat"));
    assert!(CONTAINERFILE.contains("COPY ${POLICY} /etc/oxmoat/policy.yaml"));
    assert!(CONTAINERFILE.contains("ENTRYPOINT [\"/oxmoat\"]"));
    assert!(!CONTAINERFILE.contains(":latest"));
}

#[test]
fn systemd_unit_has_the_memory_budget_and_hardening() {
    assert!(SYSTEMD_UNIT.contains("MemoryMax=256M"));
    assert!(SYSTEMD_UNIT.contains("ProtectSystem=strict"));
    assert!(SYSTEMD_UNIT.contains("NoNewPrivileges=yes"));
    assert!(!SYSTEMD_UNIT.contains("MemoryMax=64M"));
}
