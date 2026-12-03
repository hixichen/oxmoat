//! L4 golden tests (DESIGN §12.1): Tetragon translation reports, `policy
//! compile` output and both event formats must be byte-identical.
//!
//! Regenerate with `UPDATE_GOLDEN=1 cargo test -p oxmoat-core --test golden`.
//! Fixtures are embedded (`include_str!`) so the test does not read the
//! workspace at runtime.

use std::path::PathBuf;

use oxmoat_core::event::tetragon;
use oxmoat_core::event::{Action, Event, EventKind, Process};
use oxmoat_core::policy::{parse_documents, PolicyDocument};
use oxmoat_core::syscalls::Arch;
use serde_json::json;

const TETRAGON: &[(&str, &str)] = &[
    (
        "bpf-override.yaml",
        include_str!("../../testbed/policies/tetragon/bpf-override.yaml"),
    ),
    (
        "container-escape.yaml",
        include_str!("../../policies/container/escape.tetragon.yaml"),
    ),
    (
        "firecracker-escape.yaml",
        include_str!("../../policies/sandbox/firecracker-escape.tetragon.yaml"),
    ),
    (
        "container-paths.yaml",
        include_str!("../../testbed/policies/tetragon/container-paths.yaml"),
    ),
    (
        "container-runtime-sockets.yaml",
        include_str!("../../policies/container/runtime-sockets.tetragon.yaml"),
    ),
    (
        "k8s-kubeconfig.yaml",
        include_str!("../../policies/kubernetes/kubeconfig.tetragon.yaml"),
    ),
    (
        "k8s-pki.yaml",
        include_str!("../../policies/kubernetes/pki.tetragon.yaml"),
    ),
    (
        "kernel-module.yaml",
        include_str!("../../testbed/policies/tetragon/kernel-module.yaml"),
    ),
    (
        "kubectl-exec.yaml",
        include_str!("../../testbed/policies/tetragon/kubectl-exec.yaml"),
    ),
    (
        "mount-detect.yaml",
        include_str!("../../testbed/policies/tetragon/mount-detect.yaml"),
    ),
    (
        "mount-override.yaml",
        include_str!("../../policies/container/mount-block.tetragon.yaml"),
    ),
    (
        "ptrace-sigkill.yaml",
        include_str!("../../testbed/policies/tetragon/ptrace-sigkill.yaml"),
    ),
    (
        "read-only-kubelet.yaml",
        include_str!("../../testbed/policies/tetragon/read-only-kubelet.yaml"),
    ),
    (
        "sensitive-files.yaml",
        include_str!("../../policies/host/sensitive-files.tetragon.yaml"),
    ),
    (
        "serviceaccount-token.yaml",
        include_str!("../../policies/kubernetes/serviceaccount-token.tetragon.yaml"),
    ),
    (
        "ssh-auth.yaml",
        include_str!("../../testbed/policies/tetragon/ssh-auth.yaml"),
    ),
    (
        "sshd-config.yaml",
        include_str!("../../testbed/policies/tetragon/sshd-config.yaml"),
    ),
    (
        "unshare-syscall.yaml",
        include_str!("../../testbed/policies/tetragon/unshare-syscall.yaml"),
    ),
];

const NATIVE: &[(&str, &str)] = &[
    ("default.yaml", include_str!("../../policies/default.yaml")),
    (
        "control-plane-node.yaml",
        include_str!("../../policies/kubernetes/control-plane-node.yaml"),
    ),
    (
        "test-container-paths.yaml",
        include_str!("../../testbed/policies/test-container-paths.yaml"),
    ),
    (
        "test-enforce.yaml",
        include_str!("../../testbed/policies/test-enforce.yaml"),
    ),
    (
        "test-kill.yaml",
        include_str!("../../testbed/policies/test-kill.yaml"),
    ),
    (
        "test-smoke.yaml",
        include_str!("../../testbed/policies/test-smoke.yaml"),
    ),
];

/// Embedded so the test never reads the workspace at runtime (blaze sandbox).
fn embedded(name: &str) -> &'static str {
    match name {
        "tetragon-reports.json" => include_str!("golden/tetragon-reports.json"),
        "policy-compile.json" => include_str!("golden/policy-compile.json"),
        "events.json" => include_str!("golden/events.json"),
        "gvisor-events.json" => include_str!("golden/gvisor-events.json"),
        "gvisor-pod-init.json" => include_str!("golden/gvisor-pod-init.json"),
        other => panic!("unknown golden {other}"),
    }
}

fn golden(name: &str, actual: &str) {
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("creating the golden directory");
        }
        std::fs::write(&path, actual).expect("writing the golden file");
        return;
    }
    assert_eq!(embedded(name), actual, "golden mismatch: {name}");
}

#[test]
fn tetragon_translation_reports_are_stable() {
    let mut reports = Vec::new();
    for (file, text) in TETRAGON {
        let documents = parse_documents(text).unwrap_or_else(|err| panic!("{file}: {err}"));
        for document in &documents {
            if let PolicyDocument::Tetragon(translation) = document {
                reports.push(json!({
                    "file": file,
                    "policy": translation.report.policy,
                    "report": translation.report,
                }));
            }
        }
    }
    reports.sort_by_key(|a| a.to_string());
    let actual = serde_json::to_string_pretty(&reports).expect("serializing reports");
    golden("tetragon-reports.json", &format!("{actual}\n"));
}

#[test]
fn policy_compile_output_is_stable() {
    let mut compiled = Vec::new();
    for (file, text) in NATIVE {
        let documents = parse_documents(text).unwrap_or_else(|err| panic!("{file}: {err}"));
        let loaded = oxmoat_core::policy::merge_documents(&documents)
            .unwrap_or_else(|err| panic!("{file}: {err}"));
        for arch in Arch::ALL {
            let output = loaded
                .policy
                .compile(arch)
                .unwrap_or_else(|err| panic!("{file} {arch}: {err}"));
            compiled.push(json!({ "file": file, "arch": arch.to_string(), "compiled": output }));
        }
    }
    // Translated Tetragon policies use the same compiler.
    for (file, text) in TETRAGON {
        let documents = parse_documents(text).unwrap_or_else(|err| panic!("{file}: {err}"));
        for document in &documents {
            if let PolicyDocument::Tetragon(translation) = document {
                for arch in Arch::ALL {
                    let output = translation
                        .policy
                        .compile(arch)
                        .expect("translated compile");
                    compiled.push(json!({
                        "file": file,
                        "arch": arch.to_string(),
                        "compiled": output,
                    }));
                }
            }
        }
    }
    let actual = serde_json::to_string_pretty(&compiled).expect("serializing compiled policies");
    golden("policy-compile.json", &format!("{actual}\n"));
}

fn file_event() -> Event {
    let mut event = Event::new(
        EventKind::File,
        "golden-host",
        Process {
            pid: 4242,
            ppid: 1,
            tid: None,
            comm: "cat".to_owned(),
            exe: Some("/usr/bin/cat".to_owned()),
            uid: Some(0),
            gid: Some(0),
            cmdline: Some("cat /etc/kubernetes/pki/ca.key".to_owned()),
            cgroup_id: Some(99),
            pid_ns: Some(4026531836),
            mnt_ns: Some(4026531841),
        },
    );
    event.ts = "2026-01-01T00:00:00.000Z".to_owned();
    event.action = Action::Blocked;
    event.severity = Some(oxmoat_core::event::Severity::Critical);
    event.rule = Some("sensitive-files".to_owned());
    event.source = Some("lsm".to_owned());
    event.op = Some("read".to_owned());
    event.path = Some("/etc/kubernetes/pki/ca.key".to_owned());
    event.parent = Some(oxmoat_core::event::Parent {
        pid: Some(1),
        comm: "systemd".to_owned(),
        exe: Some("/usr/lib/systemd/systemd".to_owned()),
    });
    event.container = Some(oxmoat_core::event::Container {
        id: "0123456789ab".to_owned(),
        runtime: "containerd".to_owned(),
    });
    event
}

fn exec_event() -> Event {
    let mut event = Event::new(
        EventKind::Exec,
        "golden-host",
        Process {
            pid: 777,
            ppid: 1,
            tid: None,
            comm: "bash".to_owned(),
            exe: Some("/usr/bin/bash".to_owned()),
            uid: Some(1000),
            gid: Some(1000),
            cmdline: Some("bash -lc id".to_owned()),
            cgroup_id: Some(42),
            pid_ns: None,
            mnt_ns: None,
        },
    );
    event.ts = "2026-01-01T00:00:01.000Z".to_owned();
    event.action = Action::Observed;
    event.source = Some("tracepoint".to_owned());
    event.exec = Some(oxmoat_core::event::ExecInfo {
        filename: "/usr/bin/id".to_owned(),
        argv: vec!["id".to_owned()],
        vpid: 777,
        flags: 0,
        interp: None,
    });
    event
}

fn mode_drift_event() -> Event {
    let mut event = Event::new(
        EventKind::ProcessDrift,
        "golden-host",
        Process {
            pid: 900,
            ppid: 1,
            tid: None,
            comm: "bash".to_owned(),
            exe: Some("/bin/bash".to_owned()),
            uid: Some(0),
            gid: Some(0),
            cmdline: None,
            cgroup_id: None,
            pid_ns: None,
            mnt_ns: None,
        },
    );
    event.ts = "2026-01-01T00:00:02.000Z".to_owned();
    event.mode = Some(oxmoat_core::policy::Mode::Audit);
    event.severity = Some(oxmoat_core::event::Severity::High);
    event.rule = Some("baseline".to_owned());
    event.detail = Some("process identity outside the baseline".to_owned());
    event.drift = Some(oxmoat_core::event::DriftInfo {
        reason: "new_exe".to_owned(),
        scope: "host".to_owned(),
        exe: "/bin/bash".to_owned(),
        parent_exe: None,
        user: Some(0),
        container: None,
    });
    event
}

fn escape_event() -> Event {
    let mut event = mode_drift_event();
    event.kind = EventKind::ContainerEscape;
    event.ts = "2026-01-01T00:00:03.000Z".to_owned();
    event.rule = Some("container-escape".to_owned());
    event.signal = Some("host_namespace".to_owned());
    event.detail = Some("setns from a container".to_owned());
    event.drift = None;
    event
}

fn port_event() -> Event {
    let mut event = mode_drift_event();
    event.kind = EventKind::PortListen;
    event.ts = "2026-01-01T00:00:04.000Z".to_owned();
    event.rule = Some("ports".to_owned());
    event.drift = None;
    event.port = Some(oxmoat_core::event::PortInfo {
        proto: "tcp".to_owned(),
        family: "v4".to_owned(),
        addr: "0.0.0.0".to_owned(),
        port: 8080,
        exposure: "wildcard".to_owned(),
        netns: Some("host".to_owned()),
        allowed: false,
    });
    event
}

fn egress_event() -> Event {
    let mut event = file_event();
    event.kind = EventKind::Egress;
    event.rule = Some("egress".to_owned());
    event.op = None;
    event.path = None;
    event.source = Some("cgroup".to_owned());
    event.net = Some(oxmoat_core::event::NetInfo {
        family: "ipv4".to_owned(),
        proto: "tcp".to_owned(),
        addr: "169.254.169.254".to_owned(),
        port: 80,
    });
    event
}

fn device_event() -> Event {
    let mut event = file_event();
    event.kind = EventKind::Device;
    event.rule = Some("device".to_owned());
    event.op = None;
    event.path = None;
    event.source = Some("cgroup".to_owned());
    event.device = Some(oxmoat_core::event::DeviceInfo {
        kind: "node".to_owned(),
        major: 195,
        minor: 0,
        access: "read,write".to_owned(),
    });
    event
}

fn firecracker_event() -> Event {
    let mut event = mode_drift_event();
    event.kind = EventKind::FirecrackerEscape;
    event.ts = "2026-01-01T00:00:05.000Z".to_owned();
    event.rule = Some("firecracker-file-escape".to_owned());
    event.policy = Some("builtin".to_owned());
    event.signal = Some("F3_file_escape".to_owned());
    event.detail = Some("/etc/shadow outside the jail root".to_owned());
    event.severity = Some(oxmoat_core::event::Severity::Critical);
    event.enforce_method = Some("lsm".to_owned());
    event.would_block = true;
    event.drift = None;
    event.firecracker = Some(oxmoat_core::event::FirecrackerInfo {
        jail: "vm1".to_owned(),
        root: "/srv/jailer/firecracker/vm1/root".to_owned(),
        uid: 12345,
        gid: 12345,
        cgroup: Some("/firecracker/vm1".to_owned()),
        seccomp: Some("filter".to_owned()),
        mnt_ns: Some(4026532000),
        pid_ns: Some(4026532001),
        net_ns: Some(4026532002),
    });
    event
}

#[test]
fn both_event_formats_are_stable() {
    let file = file_event();
    let exec = exec_event();
    let drift = mode_drift_event();
    let escape = escape_event();
    let port = port_event();
    let egress = egress_event();
    let device = device_event();
    let firecracker = firecracker_event();
    let actual = serde_json::to_string_pretty(&json!({
        "oxmoat": {
            "file": file,
            "exec": exec,
            "drift": drift,
            "escape": escape,
            "port": port,
            "egress": egress,
            "device": device,
            "firecracker": firecracker,
        },
        "tetragon": {
            "file": tetragon::render(&file, "golden-node"),
            "exec": tetragon::render(&exec, "golden-node"),
            "drift": tetragon::render(&drift, "golden-node"),
            "escape": tetragon::render(&escape, "golden-node"),
            "port": tetragon::render(&port, "golden-node"),
            "egress": tetragon::render(&egress, "golden-node"),
            "device": tetragon::render(&device, "golden-node"),
            "firecracker": tetragon::render(&firecracker, "golden-node"),
        },
    }))
    .expect("serializing events");
    golden("events.json", &format!("{actual}\n"));
}

// ---------------------------------------------------------------------------
// gVisor points (DESIGN §26)

const GVISOR_FIXTURES: &[(&str, &[u8])] = &[
    ("openat", include_bytes!("fixtures/gvisor/openat.bin")),
    ("exec", include_bytes!("fixtures/gvisor/exec.bin")),
    ("connect", include_bytes!("fixtures/gvisor/connect.bin")),
    ("ptrace", include_bytes!("fixtures/gvisor/ptrace.bin")),
    (
        "container-start",
        include_bytes!("fixtures/gvisor/container-start.bin"),
    ),
];

fn gvisor_event(name: &str, bytes: &[u8]) -> Event {
    let (_, decoded) = oxmoat_core::gvisor::wire::decode_datagram(bytes)
        .unwrap_or_else(|err| panic!("{name}: {err}"));
    let mapped = oxmoat_core::gvisor::point::map(decoded, Arch::X86_64)
        .unwrap_or_else(|| panic!("{name}: point is ignored"));
    let mut event = mapped.into_event("golden-host", Some("/usr/bin/cat"));
    if name != "container-start" {
        event.rule = Some("gvisor-golden".to_owned());
        event.severity = Some(oxmoat_core::event::Severity::High);
        event.mode = Some(oxmoat_core::policy::Mode::Audit);
        event.would_block = true;
        event.reason = Some("gvisor_async".to_owned());
        event.enforce_method = Some("gvisor_async".to_owned());
    }
    event
}

#[test]
fn gvisor_events_are_stable_in_both_formats() {
    let mut entries = Vec::new();
    for (name, bytes) in GVISOR_FIXTURES {
        let event = gvisor_event(name, bytes);
        entries.push(json!({
            "fixture": name,
            "oxmoat": event,
            "tetragon": tetragon::render(&event, "golden-host"),
        }));
    }
    let actual = serde_json::to_string_pretty(&entries).expect("serializing gVisor events");
    golden("gvisor-events.json", &format!("{actual}\n"));
}

#[test]
fn gvisor_pod_init_config_is_stable() {
    let actual = oxmoat_core::gvisor::config::render(
        std::path::Path::new("/run/oxmoat/gvisor.sock"),
        &oxmoat_core::gvisor::config::Points::Default,
    )
    .unwrap();
    golden("gvisor-pod-init.json", &format!("{actual}\n"));
}
