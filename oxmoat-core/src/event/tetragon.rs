//! Tetragon-compatible event rendering (DESIGN §15.4).
//!
//! The output is a compatible subset: `process_kprobe` (file and syscall
//! rules), `process_exec`, `process_exit` and `process_uprobe` (libpam), with
//! Tetragon's `process`/`parent`/`args`/`action`/`policy_name`/`node_name`/
//! `time` fields. Oxmoat-only data goes under `oxmoat` so a Tetragon consumer
//! can ignore it and an Oxmoat consumer never loses information.

use serde_json::{json, Map, Value};

use super::{Action, Event, EventKind, Process};

/// Render one event for `--event-format tetragon`.
#[must_use]
pub fn render(event: &Event, node_name: &str) -> Value {
    let process = process_value(&event.process);
    let parent = event.parent.as_ref().map(|parent| {
        json!({
            "pid": parent.pid.unwrap_or(0),
            "uid": event.process.uid.unwrap_or(0),
            "binary": parent.exe.clone().unwrap_or_default(),
            "arguments": parent.comm,
        })
    });
    let action = action_name(event);
    let policy_name = event.rule.clone().unwrap_or_else(|| "oxmoat".to_owned());
    let mut body = match event.kind {
        EventKind::Exec | EventKind::ContainerExec | EventKind::Container | EventKind::Process => {
            let mut body = Map::new();
            body.insert("process".to_owned(), process.clone());
            if let Some(parent) = &parent {
                body.insert("parent".to_owned(), parent.clone());
            }
            if let Some(gvisor) = &event.gvisor {
                body.insert("function_name".to_owned(), json!(gvisor.point));
            }
            return json!({
                "process_exec": Value::Object(body),
                "node_name": node_name,
                "time": event.ts,
                "oxmoat": oxmoat_value(event),
            });
        }
        EventKind::Exit => {
            let mut body = Map::new();
            body.insert("process".to_owned(), process.clone());
            if let Some(parent) = &parent {
                body.insert("parent".to_owned(), parent.clone());
            }
            if let Some(gvisor) = &event.gvisor {
                body.insert("function_name".to_owned(), json!(gvisor.point));
            }
            return json!({
                "process_exit": Value::Object(body),
                "node_name": node_name,
                "time": event.ts,
                "oxmoat": oxmoat_value(event),
            });
        }
        EventKind::SshAuth => {
            let mut body = Map::new();
            body.insert("process".to_owned(), process.clone());
            if let Some(parent) = &parent {
                body.insert("parent".to_owned(), parent.clone());
            }
            body.insert(
                "function_name".to_owned(),
                json!(event
                    .pam_func
                    .clone()
                    .unwrap_or_else(|| "pam_authenticate".to_owned())),
            );
            body.insert("policy_name".to_owned(), json!(policy_name));
            return json!({
                "process_uprobe": Value::Object(body),
                "node_name": node_name,
                "time": event.ts,
                "oxmoat": oxmoat_value(event),
            });
        }
        _ => {
            let mut body = Map::new();
            body.insert("process".to_owned(), process.clone());
            if let Some(parent) = &parent {
                body.insert("parent".to_owned(), parent.clone());
            }
            body.insert("function_name".to_owned(), json!(function_name(event)));
            body.insert("args".to_owned(), args_value(event));
            body.insert("action".to_owned(), json!(action));
            body.insert("policy_name".to_owned(), json!(policy_name));
            body
        }
    };
    if event.kind == EventKind::Agent {
        body.insert("function_name".to_owned(), json!("oxmoat_agent"));
    }
    json!({
        "process_kprobe": Value::Object(body),
        "node_name": node_name,
        "time": event.ts,
        "oxmoat": oxmoat_value(event),
    })
}

fn process_value(process: &Process) -> Value {
    let mut value = json!({
        "pid": process.pid,
        "uid": process.uid.unwrap_or(0),
        "binary": process.exe.clone().unwrap_or_else(|| process.comm.clone()),
        "arguments": process.cmdline.clone().unwrap_or_else(|| process.comm.clone()),
        "start_time": "",
    });
    if let Some(tid) = process.tid {
        value["tid"] = json!(tid);
    }
    if let Some(gid) = process.gid {
        value["gid"] = json!(gid);
    }
    value
}

fn action_name(event: &Event) -> &'static str {
    if event.action == Action::Killed {
        return "KPROBE_ACTION_SIGKILL";
    }
    if event.action == Action::Blocked
        || (matches!(event.kind, EventKind::Syscall | EventKind::CompatSyscall)
            && event.rule.is_some()
            && event.would_block)
    {
        "KPROBE_ACTION_OVERRIDE"
    } else {
        "KPROBE_ACTION_POST"
    }
}

fn function_name(event: &Event) -> String {
    // DESIGN §26: gVisor points keep their own names so a Tetragon consumer
    // can filter on `container/start`, `sentry/exec`, `syscall/openat/enter`.
    if let Some(gvisor) = &event.gvisor {
        return gvisor.point.clone();
    }
    match event.kind {
        // The kernel hook Oxmoat attaches for each operation (DESIGN §5), so Tetragon users
        // filtering on `function_name` see the function their policy's `call` named.
        EventKind::File => match event.op.as_deref() {
            Some("unlink") => "security_inode_unlink",
            Some("rename") => "security_inode_rename",
            Some("chmod") => "security_path_chmod",
            Some("chown" | "truncate") => "security_inode_setattr",
            Some("create") => "security_inode_create",
            _ => "security_file_open", // read / write / unknown: opened via file_open
        }
        .to_owned(),
        EventKind::Syscall => event
            .syscall
            .as_ref()
            .map_or_else(|| "sys_enter".to_owned(), |name| format!("sys_{name}")),
        EventKind::CompatSyscall => "compat_syscall".to_owned(),
        EventKind::Agent => "oxmoat_agent".to_owned(),
        EventKind::Exit => "process_exit".to_owned(),
        EventKind::Exec | EventKind::ContainerExec => event.exec.as_ref().map_or_else(
            || "security_bprm_check".to_owned(),
            |exec| exec.filename.clone(),
        ),
        EventKind::ProcessDrift => "oxmoat_process_drift".to_owned(),
        EventKind::ContainerEscape => "oxmoat_container_escape".to_owned(),
        EventKind::PortListen => "oxmoat_port_listen".to_owned(),
        EventKind::PortClose => "oxmoat_port_close".to_owned(),
        EventKind::SshAuth | EventKind::SshSession => "oxmoat_ssh".to_owned(),
        EventKind::Egress => "oxmoat_cgroup_egress".to_owned(),
        EventKind::Device => "oxmoat_cgroup_device".to_owned(),
        EventKind::Container => "oxmoat_container_start".to_owned(),
        EventKind::Process => "process_exec".to_owned(),
        EventKind::Network => "oxmoat_network".to_owned(),
        EventKind::FirecrackerEscape => "oxmoat_firecracker_escape".to_owned(),
    }
}

fn args_value(event: &Event) -> Value {
    if let Some(path) = &event.path {
        return json!([{ "file_arg": { "path": path }, "index": 0 }]);
    }
    if let Some(args) = event.args {
        let mut values = Vec::new();
        for (index, value) in args.iter().enumerate() {
            values.push(json!({ "int_arg": value, "index": index }));
        }
        return Value::Array(values);
    }
    json!([])
}

fn oxmoat_value(event: &Event) -> Value {
    let mut value = json!({
        "source": event.source,
        "rule": event.rule,
        "syscall_nr": event.syscall_nr,
        "arch": event.arch,
        "kind": format!("{:?}", event.kind).to_lowercase(),
        "severity": event.severity.map(|severity| severity.to_string()),
        "would_block": event.would_block,
        "break_glass": event.break_glass,
        "mode": event.mode.map(|mode| mode.to_string()),
        "policy": event.policy,
        "enforce_method": event.enforce_method,
        "previous_comm": event.previous_comm,
        "owner": event.owner,
        "runbook": event.runbook,
        "signal": event.signal,
        "detail": event.detail,
        "drift": event.drift,
        "port": event.port,
        "reason": event.reason,
        "net": event.net,
        "device": event.device,
    });
    if let Some(firecracker) = &event.firecracker {
        value["firecracker"] = json!(firecracker);
    }
    // Additive field: absent for host-kernel events (existing goldens stay
    // byte-identical).
    if let Some(gvisor) = &event.gvisor {
        value["gvisor"] = json!(gvisor);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Container, ExecInfo, Parent, Process};

    fn process() -> Process {
        Process {
            pid: 4242,
            ppid: 4000,
            tid: None,
            comm: "cat".to_owned(),
            exe: Some("/usr/bin/cat".to_owned()),
            uid: Some(0),
            gid: Some(0),
            cmdline: Some("cat /etc/kubernetes/pki/ca.key".to_owned()),
            cgroup_id: None,
            pid_ns: None,
            mnt_ns: None,
        }
    }

    fn event(kind: EventKind) -> Event {
        let mut event = Event::new(kind, "cp-1", process());
        event.ts = "2026-12-01T00:00:00.000Z".to_owned();
        event
    }

    #[test]
    fn file_event_is_process_kprobe() {
        let mut event = event(EventKind::File);
        event.rule = Some("pki".to_owned());
        event.op = Some("read".to_owned());
        event.path = Some("/etc/kubernetes/pki/ca.key".to_owned());
        event.source = Some("lsm".to_owned());
        event.severity = Some(crate::event::Severity::Critical);
        let value = render(&event, "cp-1");
        assert_eq!(
            value["process_kprobe"]["function_name"],
            "security_file_open"
        );
        assert_eq!(
            value["process_kprobe"]["args"][0]["file_arg"]["path"],
            "/etc/kubernetes/pki/ca.key"
        );
        assert_eq!(value["process_kprobe"]["action"], "KPROBE_ACTION_POST");
        assert_eq!(value["process_kprobe"]["policy_name"], "pki");
        assert_eq!(value["node_name"], "cp-1");
        assert_eq!(value["oxmoat"]["source"], "lsm");
    }

    #[test]
    fn file_ops_map_to_real_kernel_hooks() {
        for (op, hook) in [
            ("read", "security_file_open"),
            ("write", "security_file_open"),
            ("unlink", "security_inode_unlink"),
            ("rename", "security_inode_rename"),
            ("chmod", "security_path_chmod"),
            ("chown", "security_inode_setattr"),
            ("truncate", "security_inode_setattr"),
            ("create", "security_inode_create"),
        ] {
            let mut event = event(EventKind::File);
            event.op = Some(op.to_owned());
            let value = render(&event, "n");
            assert_eq!(value["process_kprobe"]["function_name"], hook, "op {op}");
        }
    }

    #[test]
    fn blocked_syscall_is_override() {
        let mut event = event(EventKind::Syscall);
        event.rule = Some("no-ptrace".to_owned());
        event.syscall = Some("ptrace".to_owned());
        event.args = Some([0, 16, 0, 0, 0, 0]);
        event.action = Action::Blocked;
        let value = render(&event, "n1");
        assert_eq!(value["process_kprobe"]["function_name"], "sys_ptrace");
        assert_eq!(value["process_kprobe"]["action"], "KPROBE_ACTION_OVERRIDE");
        assert_eq!(value["process_kprobe"]["args"][1]["int_arg"], 16);
    }

    #[test]
    fn exec_and_exit_shapes() {
        let mut exec = event(EventKind::Exec);
        exec.exec = Some(ExecInfo {
            filename: "/bin/sh".to_owned(),
            argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), "id".to_owned()],
            vpid: 12,
            flags: 0,
            interp: None,
        });
        exec.parent = Some(Parent {
            pid: Some(4000),
            comm: "runc".to_owned(),
            exe: Some("/usr/bin/runc".to_owned()),
        });
        let value = render(&exec, "n1");
        assert_eq!(value["process_exec"]["process"]["pid"], 4242);
        assert_eq!(value["process_exec"]["parent"]["binary"], "/usr/bin/runc");

        let mut exit = event(EventKind::Exit);
        exit.source = Some("tracepoint".to_owned());
        let value = render(&exit, "n1");
        assert_eq!(value["process_exit"]["process"]["pid"], 4242);
        assert_eq!(value["oxmoat"]["kind"], "exit");

        let agent = event(EventKind::Agent);
        let value = render(&agent, "n1");
        assert_eq!(value["process_kprobe"]["function_name"], "oxmoat_agent");
    }

    #[test]
    fn ssh_auth_is_process_uprobe() {
        let mut event = event(EventKind::SshAuth);
        event.rule = Some("ssh-auth".to_owned());
        event.pam_func = Some("pam_authenticate".to_owned());
        event.container = Some(Container {
            id: "abc".to_owned(),
            runtime: "containerd".to_owned(),
        });
        let value = render(&event, "n1");
        assert_eq!(value["process_uprobe"]["function_name"], "pam_authenticate");
        assert_eq!(value["oxmoat"]["rule"], "ssh-auth");
    }
}
