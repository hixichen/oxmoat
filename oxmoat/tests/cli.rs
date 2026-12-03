//! End-to-end CLI contract: exit codes, error text and output shape.
//!
//! Runs the real binary on macOS and Linux. Fixtures are embedded or written
//! to a tempdir; tests never read the workspace at runtime (blaze sandbox).

use std::fs;
use std::process::{Command, Output};
use std::sync::Mutex;

use tempfile::TempDir;

const VALID_POLICY: &str = include_str!("../../policies/default.yaml");
const TETRAGON_POLICY: &str = include_str!("../../testbed/policies/tetragon/ptrace-sigkill.yaml");

/// blaze's sandbox intermittently fails concurrent subprocess spawns; serialize
/// them so the default parallel test run is deterministic.
static BIN_LOCK: Mutex<()> = Mutex::new(());

/// blaze runs test binaries in a sandbox without `CARGO_BIN_EXE_*`; the CLI
/// contract is authoritative under cargo, so skip there instead of panicking.
fn binary_available() -> bool {
    let _guard = BIN_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    // `exists()` is not enough in the blaze sandbox: the compile-time path can
    // be visible while the executable itself is not. Spawning it is the only
    // reliable probe.
    Command::new(env!("CARGO_BIN_EXE_oxmoat"))
        .arg("version")
        .output()
        .is_ok()
}

fn run(args: &[&str]) -> Output {
    let _guard = BIN_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    Command::new(env!("CARGO_BIN_EXE_oxmoat"))
        .args(args)
        .output()
        .expect("spawn oxmoat")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn write_policy(dir: &TempDir, text: &str) -> std::path::PathBuf {
    let path = dir.path().join("policy.yaml");
    fs::write(&path, text).expect("write policy");
    path
}

#[test]
fn version_prints_the_package_version() {
    if !binary_available() {
        return;
    }
    let output = run(&["version"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        format!("oxmoat {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn policy_check_accepts_the_shipped_policy() {
    if !binary_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(&dir, VALID_POLICY);
    let output = run(&["policy", "check", policy.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("valid"), "{text}");
    assert!(text.contains("apiVersion: oxmoat.dev/v1alpha1"), "{text}");
    assert!(text.contains("mode: audit  scope: all"), "{text}");
    assert!(text.contains("aarch64:"), "{text}");
    assert!(text.contains("x86_64:"), "{text}");
}

#[test]
fn tetragon_policy_check_and_translate_report() {
    if !binary_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(&dir, TETRAGON_POLICY);
    let output = run(&["policy", "check", policy.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("ptrace-sigkill/0"), "{text}");
    assert!(text.contains("syscall rule"), "{text}");

    let output = run(&["policy", "translate", policy.to_str().unwrap(), "--json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("\"action\": \"kill\""), "{text}");
    assert!(text.contains("\"hook\": \"sys_ptrace\""), "{text}");
}

#[test]
fn policy_check_rejects_invalid_yaml() {
    if !binary_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(&dir, "apiVersion: [unterminated\n");
    let output = run(&["policy", "check", policy.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("invalid policy YAML"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn policy_check_rejects_unknown_syscall_with_rule_context() {
    if !binary_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(
        &dir,
        "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nsyscalls:\n  observe: [definitely_not_a_syscall]\n",
    );
    let output = run(&["policy", "check", policy.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(err.contains("unknown syscall"), "{err}");
    assert!(err.contains("definitely_not_a_syscall"), "{err}");
}

#[test]
fn policy_compile_emits_json_for_both_arches() {
    if !binary_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let policy = write_policy(&dir, VALID_POLICY);
    for arch in ["aarch64", "x86_64"] {
        let output = run(&[
            "policy",
            "compile",
            policy.to_str().unwrap(),
            "--arch",
            arch,
        ]);
        assert!(output.status.success(), "{}", stderr(&output));
        let value: serde_json::Value =
            serde_json::from_str(&stdout(&output)).expect("compile prints JSON");
        assert_eq!(value["apiVersion"], "oxmoat.dev/v1alpha1");
        assert_eq!(value["mode"], "audit");
        assert_eq!(value["arch"], arch);
        assert!(
            !value["syscall_filter"].as_array().unwrap().is_empty(),
            "compiled policy has no syscall filter entries"
        );
        assert!(!value["file_rules"].as_array().unwrap().is_empty());
    }
}

#[test]
fn policy_compile_rejects_a_missing_file() {
    if !binary_available() {
        return;
    }
    let output = run(&["policy", "compile", "/nonexistent/oxmoat-policy.yaml"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("loading policy"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn unknown_flags_and_subcommands_are_usage_errors() {
    if !binary_available() {
        return;
    }
    let output = run(&["--definitely-not-a-flag"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("unexpected argument"),
        "{}",
        stderr(&output)
    );

    let output = run(&["not-a-command"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("unrecognized subcommand"),
        "{}",
        stderr(&output)
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn run_and_doctor_report_linux_only_on_other_platforms() {
    if !binary_available() {
        return;
    }
    for command in ["run", "doctor"] {
        let mut args = vec![command];
        if command == "run" {
            args.extend(["--policy", "unused.yaml"]);
        }
        let output = run(&args);
        assert_eq!(output.status.code(), Some(1));
        assert!(
            stderr(&output).contains("requires Linux"),
            "{}",
            stderr(&output)
        );
    }
    let output = run(&["firecracker", "list"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("requires Linux"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn audit_report_aggregates_would_block_events() {
    if !binary_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    fs::write(
        &events,
        concat!(
            r#"{"v":1,"ts":"2026-01-01T00:00:00.000Z","kind":"file","action":"observed","rule":"pki","would_block":true,"path":"/etc/kubernetes/pki/ca.key","op":"read","mode":"audit","policy":"k8s","process":{"pid":1,"ppid":0,"comm":"cat","exe":"/bin/cat"},"container":null,"host":"h"}"#,
            "\n",
            r#"{"v":1,"ts":"2026-01-01T00:00:01.000Z","kind":"file","action":"observed","rule":"pki","would_block":true,"path":"/etc/kubernetes/pki/ca.key","op":"write","mode":"audit","policy":"k8s","process":{"pid":2,"ppid":0,"comm":"vim","exe":"/usr/bin/vim"},"container":null,"host":"h"}"#,
            "\n"
        ),
    )
    .unwrap();
    let output = run(&["audit", "report", "--events", events.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("audit report: 2 events, 1 rules"), "{text}");
    assert!(text.contains("pki"), "{text}");
    assert!(text.contains("would_block=2"), "{text}");
    assert!(text.contains("exes=2"), "{text}");
}

#[test]
fn gvisor_config_prints_pod_init_json() {
    if !binary_available() {
        return;
    }
    let output = run(&["gvisor", "config", "--socket", "/run/oxmoat/gvisor.sock"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let document: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(document["trace_session"]["name"], "Default");
    assert_eq!(
        document["trace_session"]["sinks"][0]["config"]["endpoint"],
        "/run/oxmoat/gvisor.sock"
    );
    assert_eq!(document["trace_session"]["sinks"][0]["name"], "remote");
    assert!(document["trace_session"]["points"]
        .as_array()
        .unwrap()
        .iter()
        .any(|point| point["name"] == "syscall/openat/enter"));
}

#[test]
fn gvisor_config_rejects_a_missing_point_file() {
    if !binary_available() {
        return;
    }
    let output = run(&["gvisor", "config", "--points", "/nonexistent/points.json"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("point list"),
        "{}",
        stderr(&output)
    );
}
