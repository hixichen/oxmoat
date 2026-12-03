//! Regenerate the fixed gVisor wire fixtures used by the L4 golden test.
//!
//! Run from the workspace root:
//! `cargo run -p oxmoat-core --example gvisor_fixtures`
//!
//! The files are committed; the agent and the tests never write them.

use std::fs;
use std::path::PathBuf;

use oxmoat_core::gvisor::proto::{common, sentry, syscall};
use oxmoat_core::gvisor::wire::encode_datagram;
use prost::Message;

fn context() -> common::ContextData {
    common::ContextData {
        time_ns: 1_767_225_600_123_000_000, // 2026-01-01T00:00:00.123Z
        thread_id: 101,
        thread_start_time_ns: 1_767_225_600_000_000_000,
        thread_group_id: 100,
        thread_group_start_time_ns: 1_767_225_600_000_000_000,
        container_id: "0123456789abcdef".to_owned(),
        credentials: Some(common::Credentials {
            real_uid: 0,
            effective_uid: 1000,
            saved_uid: 0,
            real_gid: 0,
            effective_gid: 1000,
            saved_gid: 0,
        }),
        cwd: "/etc/kubernetes/pki".to_owned(),
        process_name: "cat".to_owned(),
        parent_thread_group_id: 1,
        is_exec_session: false,
    }
}

fn datagram<T: Message>(message_type: u16, message: &T) -> Vec<u8> {
    encode_datagram(message_type, 0, &message.encode_to_vec())
}

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gvisor");
    fs::create_dir_all(&dir).expect("creating fixture directory");
    let fixtures = [
        (
            "openat.bin",
            datagram(
                common::MessageType::MessageSyscallOpen as u16,
                &syscall::Open {
                    context_data: Some(context()),
                    exit: None,
                    sysno: 257, // openat
                    fd: -100,
                    fd_path: String::new(),
                    pathname: "ca.key".to_owned(),
                    flags: 0, // O_RDONLY
                    mode: 0,
                },
            ),
        ),
        (
            "exec.bin",
            datagram(
                common::MessageType::MessageSentryExec as u16,
                &sentry::ExecveInfo {
                    context_data: Some(context()),
                    binary_path: "/usr/bin/cat".to_owned(),
                    execfn: "/usr/bin/cat".to_owned(),
                    argv: vec!["cat".to_owned(), "ca.key".to_owned()],
                    ..Default::default()
                },
            ),
        ),
        (
            "connect.bin",
            datagram(
                common::MessageType::MessageSyscallConnect as u16,
                &syscall::Connect {
                    context_data: Some(context()),
                    exit: None,
                    sysno: 203,
                    fd: 3,
                    fd_path: String::new(),
                    address: vec![2, 0, 0x1f, 0x90, 10, 0, 0, 7], // 10.0.0.7:8080
                },
            ),
        ),
        (
            "ptrace.bin",
            datagram(
                common::MessageType::MessageSyscallPtrace as u16,
                &syscall::Ptrace {
                    context_data: Some(context()),
                    exit: None,
                    sysno: 101,
                    request: 16,
                    pid: 42,
                },
            ),
        ),
        (
            "container-start.bin",
            datagram(
                common::MessageType::MessageContainerStart as u16,
                &oxmoat_core::gvisor::proto::container::Start {
                    context_data: Some(context()),
                    id: "0123456789abcdef".to_owned(),
                    cwd: "/app".to_owned(),
                    args: vec!["/app".to_owned()],
                    env: vec![],
                    terminal: false,
                },
            ),
        ),
    ];
    for (name, bytes) in fixtures {
        let path = dir.join(name);
        fs::write(&path, bytes).expect("writing fixture");
        println!("{}", path.display());
    }
}
