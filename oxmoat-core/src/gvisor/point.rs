//! Map decoded gVisor points to the Oxmoat event model (DESIGN §26).
//!
//! Everything here is pure: path and sockaddr resolution, syscall naming and
//! the event shape. The agent adds the per-tgid executable path from the
//! `sentry/exec` stream, evaluates policy and writes the event.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::event::{Action, Container, Event, EventKind, ExecInfo, GvisorInfo, NetInfo, Process};
use crate::policy::Mode;
use crate::syscalls::{self, Arch};

use super::proto::common::ContextData;
use super::proto::container::Start;
use super::proto::sentry;
use super::proto::syscall;
use super::wire::{message_type_name, Decoded};

/// Linux `O_*` bits used to classify an open.
const O_ACCMODE: u32 = 0o3;
const O_WRONLY: u32 = 0o1;
const O_RDWR: u32 = 0o2;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
/// `PROT_EXEC` in `mmap(2)`.
const PROT_EXEC: u32 = 0x4;

/// `gvisor.common.ContextData` with the absent-message case flattened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context {
    pub time_ns: i64,
    pub thread_id: i32,
    pub thread_start_time_ns: i64,
    pub group_id: i32,
    pub group_start_time_ns: i64,
    pub container_id: String,
    pub real_uid: Option<u32>,
    pub effective_uid: Option<u32>,
    pub real_gid: Option<u32>,
    pub effective_gid: Option<u32>,
    pub cwd: String,
    pub process_name: String,
    pub parent_group_id: i32,
    pub is_exec_session: bool,
}

impl Context {
    /// Context from the Tetragon proto payload, defaulted when it is absent.
    #[must_use]
    pub fn from_proto(data: Option<&ContextData>) -> Self {
        let Some(data) = data else {
            return Self::default();
        };
        let credentials = data.credentials.as_ref();
        Self {
            time_ns: data.time_ns,
            thread_id: data.thread_id,
            thread_start_time_ns: data.thread_start_time_ns,
            group_id: data.thread_group_id,
            group_start_time_ns: data.thread_group_start_time_ns,
            container_id: data.container_id.clone(),
            real_uid: credentials.map(|value| value.real_uid),
            effective_uid: credentials.map(|value| value.effective_uid),
            real_gid: credentials.map(|value| value.real_gid),
            effective_gid: credentials.map(|value| value.effective_gid),
            cwd: data.cwd.clone(),
            process_name: data.process_name.clone(),
            parent_group_id: data.parent_thread_group_id,
            is_exec_session: data.is_exec_session,
        }
    }

    fn process(&self, exe: Option<&str>) -> Process {
        let tgid = self.group_id.max(0) as u32;
        let tid = self.thread_id.max(0) as u32;
        Process {
            pid: tgid,
            ppid: self.parent_group_id.max(0) as u32,
            tid: (tid != tgid).then_some(tid),
            comm: self.process_name.clone(),
            exe: exe.map(str::to_owned),
            uid: self.real_uid,
            gid: self.real_gid,
            cmdline: None,
            cgroup_id: None,
            pid_ns: None,
            mnt_ns: None,
        }
    }

    fn container(&self, fallback_id: Option<&str>) -> Option<Container> {
        let id = if self.container_id.is_empty() {
            fallback_id.unwrap_or("")
        } else {
            &self.container_id
        };
        (!id.is_empty()).then(|| Container {
            id: id.to_owned(),
            runtime: "gvisor".to_owned(),
        })
    }

    fn info(&self, message_type: u16) -> GvisorInfo {
        GvisorInfo {
            point: message_type_name(message_type).to_owned(),
            message_type,
            thread_id: self.thread_id,
            thread_start_time_ns: self.thread_start_time_ns,
            group_id: self.group_id,
            group_start_time_ns: self.group_start_time_ns,
            cwd: self.cwd.clone(),
            euid: self.effective_uid,
            is_exec_session: self.is_exec_session,
        }
    }
}

/// A decoded point before policy evaluation and sink formatting.
#[derive(Debug, Clone, PartialEq)]
pub struct MappedEvent {
    pub message_type: u16,
    pub context: Context,
    pub kind: EventKind,
    pub op: Option<String>,
    pub path: Option<String>,
    pub syscall: Option<String>,
    pub args: Option<[u64; 6]>,
    pub net: Option<NetInfo>,
    pub exec: Option<ExecInfo>,
    pub detail: Option<String>,
}

impl MappedEvent {
    /// Build the wire event. `exe` is joined from the sandbox's exec stream.
    #[must_use]
    pub fn into_event(self, host: &str, exe: Option<&str>) -> Event {
        let process = self.context.process(exe);
        let mut event = if self.context.time_ns > 0 {
            Event::new_at_nanos(self.kind, host, process, self.context.time_ns)
        } else {
            Event::new(self.kind, host, process)
        };
        event.source = Some("gvisor".to_owned());
        event.action = Action::Observed;
        // The remote sink is asynchronous and post-hoc: a gVisor event can
        // never be blocked by Oxmoat, so the recorded mode is always audit.
        event.mode = Some(Mode::Audit);
        event.op = self.op;
        event.path = self.path.clone();
        event.syscall = self.syscall;
        event.args = self.args;
        event.syscall_args = None;
        event.net = self.net;
        event.exec = self.exec;
        event.detail = self.detail;
        event.container = self.context.container(None);
        if self.context.is_exec_session {
            event.exec_session_id = Some(self.context.group_id.max(0) as u64);
        }
        event.gvisor = Some(self.context.info(self.message_type));
        event
    }
}

fn process_name(arch: Arch, nr: u64) -> String {
    if let Ok(nr) = u16::try_from(nr) {
        if let Some(name) = arch.name(nr) {
            return name.to_owned();
        }
    }
    format!("syscall_{nr}")
}

fn args6(values: [u64; 6]) -> Option<[u64; 6]> {
    Some(values)
}

fn open_op(flags: u32, syscall: &str) -> String {
    if syscall == "creat" || flags & O_CREAT != 0 {
        return "create".to_owned();
    }
    if flags & O_TRUNC != 0 {
        return "truncate".to_owned();
    }
    match flags & O_ACCMODE {
        O_WRONLY | O_RDWR => "write".to_owned(),
        _ => "read".to_owned(),
    }
}

/// Lexically join `path` onto `base`, resolving `.` and `..` without touching
/// the filesystem. An absolute `path` is returned normalized.
#[must_use]
pub fn resolve_path(path: &str, cwd: &str, fd: i64, fd_path: &str) -> String {
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else if fd >= 0 && !fd_path.is_empty() {
        format!("{}/{}", fd_path.trim_end_matches('/'), path)
    } else if cwd.is_empty() {
        path.to_owned()
    } else {
        format!("{}/{}", cwd.trim_end_matches('/'), path)
    };
    normalize(&joined)
}

fn normalize(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let body = parts.join("/");
    if absolute {
        format!("/{body}")
    } else if body.is_empty() {
        ".".to_owned()
    } else {
        body
    }
}

/// Decode a raw Linux `sockaddr` from a gVisor point.
#[must_use]
pub fn decode_sockaddr(bytes: &[u8]) -> (String, String, u16) {
    const AF_UNIX: u16 = 1;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;
    if bytes.len() < 2 {
        return ("unknown".to_owned(), String::new(), 0);
    }
    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
    match family {
        AF_INET if bytes.len() >= 8 => {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let addr = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            ("inet".to_owned(), addr.to_string(), port)
        }
        AF_INET6 if bytes.len() >= 24 => {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            let addr = Ipv6Addr::from(octets);
            ("inet6".to_owned(), addr.to_string(), port)
        }
        AF_UNIX => {
            let path = bytes[2..]
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default();
            (
                "unix".to_owned(),
                String::from_utf8_lossy(path).into_owned(),
                0,
            )
        }
        other => (
            format!("af_{other}"),
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            0,
        ),
    }
}

fn socket_proto(kind: i32) -> &'static str {
    match kind {
        1 => "tcp", // SOCK_STREAM
        2 => "udp", // SOCK_DGRAM
        _ => "unknown",
    }
}

fn network(
    context: Context,
    message_type: u16,
    op: &str,
    syscall: &str,
    net: NetInfo,
    path: Option<String>,
) -> MappedEvent {
    MappedEvent {
        message_type,
        context,
        kind: EventKind::Network,
        op: Some(op.to_owned()),
        path,
        syscall: Some(syscall.to_owned()),
        args: None,
        net: Some(net),
        exec: None,
        detail: None,
    }
}

fn syscall_event(
    context: Context,
    message_type: u16,
    name: String,
    args: Option<[u64; 6]>,
    path: Option<String>,
    detail: Option<String>,
) -> MappedEvent {
    MappedEvent {
        message_type,
        context,
        kind: EventKind::Syscall,
        op: Some(name.clone()),
        path,
        syscall: Some(name),
        args,
        net: None,
        exec: None,
        detail,
    }
}

/// Map a decoded point. `None` means the point is deliberately ignored
/// (for example an `mmap` without `PROT_EXEC`).
#[must_use]
pub fn map(decoded: Decoded, arch: Arch) -> Option<MappedEvent> {
    use super::proto::common::MessageType as T;
    match decoded {
        Decoded::ContainerStart(start) => Some(container_start(start)),
        Decoded::SentryClone(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(MappedEvent {
                message_type: T::MessageSentryClone as u16,
                kind: EventKind::Process,
                op: Some("clone".to_owned()),
                path: None,
                syscall: None,
                args: None,
                net: None,
                exec: None,
                detail: Some(format!(
                    "created thread {} group {} flags {:#x}",
                    info.created_thread_id, info.created_thread_group_id, info.flags
                )),
                context,
            })
        }
        Decoded::SentryExec(info) => Some(sentry_exec(info)),
        Decoded::ExitNotifyParent(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(exit_event(
                context,
                T::MessageSentryExitNotifyParent as u16,
                info.exit_status,
            ))
        }
        Decoded::TaskExit(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(exit_event(
                context,
                T::MessageSentryTaskExit as u16,
                info.exit_status,
            ))
        }
        Decoded::SentryMmap(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSentryMmap as u16,
                "mmap".to_owned(),
                None,
                (!info.mapped_path.is_empty()).then_some(info.mapped_path.clone()),
                Some(format!(
                    "initial_mmap={} mode={:#o}",
                    info.is_initial_mmap, info.mapped_mode
                )),
            ))
        }
        Decoded::RawSyscall(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let name = process_name(arch, info.sysno);
            Some(syscall_event(
                context,
                T::MessageSyscallRaw as u16,
                name,
                args6([
                    info.arg1, info.arg2, info.arg3, info.arg4, info.arg5, info.arg6,
                ]),
                None,
                None,
            ))
        }
        Decoded::Open(info) => Some(open_event(info, arch)),
        Decoded::Close(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallClose as u16,
                "close".to_owned(),
                args6([info.fd.max(0) as u64, 0, 0, 0, 0, 0]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::Read(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallRead as u16,
                "read".to_owned(),
                args6([info.fd.max(0) as u64, info.count, 0, 0, 0, 0]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::Write(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallWrite as u16,
                "write".to_owned(),
                args6([info.fd.max(0) as u64, info.count, 0, 0, 0, 0]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::Connect(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let (family, addr, port) = decode_sockaddr(&info.address);
            Some(network(
                context,
                T::MessageSyscallConnect as u16,
                "connect",
                "connect",
                NetInfo {
                    family,
                    proto: "tcp".to_owned(),
                    addr,
                    port,
                },
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
            ))
        }
        Decoded::Execve(info) => Some(execve(info, arch)),
        Decoded::Socket(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let (family, _, _) = decode_sockaddr(&(info.domain as u16).to_le_bytes());
            Some(network(
                context,
                T::MessageSyscallSocket as u16,
                "socket",
                "socket",
                NetInfo {
                    family,
                    proto: socket_proto(info.r#type).to_owned(),
                    addr: String::new(),
                    port: 0,
                },
                None,
            ))
        }
        Decoded::Chdir(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let path = resolve_path(&info.pathname, &context.cwd, -1, "");
            Some(syscall_event(
                context,
                T::MessageSyscallChdir as u16,
                "chdir".to_owned(),
                None,
                Some(path),
                None,
            ))
        }
        Decoded::Setid(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let name = process_name(arch, info.sysno);
            Some(syscall_event(
                context,
                T::MessageSyscallSetid as u16,
                name,
                args6([u64::from(info.id), 0, 0, 0, 0, 0]),
                None,
                None,
            ))
        }
        Decoded::Setresid(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let name = process_name(arch, info.sysno);
            Some(syscall_event(
                context,
                T::MessageSyscallSetresid as u16,
                name,
                args6([
                    u64::from(info.rid),
                    u64::from(info.eid),
                    u64::from(info.sid),
                    0,
                    0,
                    0,
                ]),
                None,
                None,
            ))
        }
        Decoded::Prlimit(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallPrlimit64 as u16,
                "prlimit64".to_owned(),
                args6([
                    info.pid.max(0) as u64,
                    info.resource.max(0) as u64,
                    0,
                    0,
                    0,
                    0,
                ]),
                None,
                None,
            ))
        }
        Decoded::Pipe(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallPipe as u16,
                "pipe".to_owned(),
                args6([u64::from(info.flags), 0, 0, 0, 0, 0]),
                None,
                None,
            ))
        }
        Decoded::Fcntl(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallFcntl as u16,
                "fcntl".to_owned(),
                args6([
                    info.fd.max(0) as u64,
                    info.cmd.max(0) as u64,
                    info.args.max(0) as u64,
                    0,
                    0,
                    0,
                ]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::Dup(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let name = process_name(arch, info.sysno);
            Some(syscall_event(
                context,
                T::MessageSyscallDup as u16,
                name,
                args6([
                    info.old_fd.max(0) as u64,
                    info.new_fd.max(0) as u64,
                    u64::from(info.flags),
                    0,
                    0,
                    0,
                ]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::Signalfd(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallSignalfd as u16,
                "signalfd".to_owned(),
                args6([
                    info.fd.max(0) as u64,
                    info.sigset,
                    info.flags.max(0) as u64,
                    0,
                    0,
                    0,
                ]),
                None,
                None,
            ))
        }
        Decoded::Chroot(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallChroot as u16,
                "chroot".to_owned(),
                None,
                Some(info.pathname.clone()),
                None,
            ))
        }
        Decoded::Eventfd(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let name = process_name(arch, info.sysno);
            Some(syscall_event(
                context,
                T::MessageSyscallEventfd as u16,
                name,
                args6([info.val.max(0) as u64, u64::from(info.flags), 0, 0, 0, 0]),
                None,
                None,
            ))
        }
        Decoded::Clone(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(MappedEvent {
                message_type: T::MessageSyscallClone as u16,
                kind: EventKind::Process,
                op: Some("clone".to_owned()),
                path: None,
                syscall: Some("clone".to_owned()),
                args: args6([info.flags, info.stack, info.new_tid, info.tls, 0, 0]),
                net: None,
                exec: None,
                detail: Some(format!("new_tid={}", info.new_tid)),
                context,
            })
        }
        Decoded::Bind(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let (family, addr, port) = decode_sockaddr(&info.address);
            Some(network(
                context,
                T::MessageSyscallBind as u16,
                "bind",
                "bind",
                NetInfo {
                    family,
                    proto: "tcp".to_owned(),
                    addr,
                    port,
                },
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
            ))
        }
        Decoded::Accept(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let (family, addr, port) = decode_sockaddr(&info.address);
            let name = process_name(arch, info.sysno);
            Some(network(
                context,
                T::MessageSyscallAccept as u16,
                "accept",
                &name,
                NetInfo {
                    family,
                    proto: "tcp".to_owned(),
                    addr,
                    port,
                },
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
            ))
        }
        Decoded::TimerfdCreate(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallTimerfdCreate as u16,
                "timerfd_create".to_owned(),
                args6([
                    info.clock_id.max(0) as u64,
                    info.flags.max(0) as u64,
                    0,
                    0,
                    0,
                    0,
                ]),
                None,
                None,
            ))
        }
        Decoded::TimerfdSetTime(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallTimerfdSettime as u16,
                "timerfd_settime".to_owned(),
                args6([info.fd.max(0) as u64, info.flags.max(0) as u64, 0, 0, 0, 0]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::TimerfdGetTime(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallTimerfdGettime as u16,
                "timerfd_gettime".to_owned(),
                args6([info.fd.max(0) as u64, 0, 0, 0, 0, 0]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                None,
            ))
        }
        Decoded::Fork(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(MappedEvent {
                message_type: T::MessageSyscallFork as u16,
                kind: EventKind::Process,
                op: Some("fork".to_owned()),
                path: None,
                syscall: Some("fork".to_owned()),
                args: None,
                net: None,
                exec: None,
                detail: None,
                context,
            })
        }
        Decoded::InotifyInit(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallInotifyInit as u16,
                "inotify_init".to_owned(),
                args6([info.flags.max(0) as u64, 0, 0, 0, 0, 0]),
                None,
                None,
            ))
        }
        Decoded::InotifyAddWatch(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let path = resolve_path(&info.pathname, &context.cwd, -1, "");
            Some(syscall_event(
                context,
                T::MessageSyscallInotifyAddWatch as u16,
                "inotify_add_watch".to_owned(),
                args6([info.fd.max(0) as u64, u64::from(info.mask), 0, 0, 0, 0]),
                Some(path),
                None,
            ))
        }
        Decoded::InotifyRmWatch(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallInotifyRmWatch as u16,
                "inotify_rm_watch".to_owned(),
                args6([info.fd.max(0) as u64, info.wd.max(0) as u64, 0, 0, 0, 0]),
                None,
                None,
            ))
        }
        Decoded::SocketPair(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let (family, _, _) = decode_sockaddr(&(info.domain as u16).to_le_bytes());
            Some(network(
                context,
                T::MessageSyscallSocketpair as u16,
                "socketpair",
                "socketpair",
                NetInfo {
                    family,
                    proto: socket_proto(info.r#type).to_owned(),
                    addr: String::new(),
                    port: 0,
                },
                None,
            ))
        }
        Decoded::Mmap(info) => {
            if info.prot & PROT_EXEC == 0 {
                return None;
            }
            let context = Context::from_proto(info.context_data.as_ref());
            Some(syscall_event(
                context,
                T::MessageSyscallMmap as u16,
                "mmap".to_owned(),
                args6([
                    info.addr,
                    info.length,
                    u64::from(info.prot),
                    u64::from(info.flags),
                    info.fd.max(0) as u64,
                    info.offset.max(0) as u64,
                ]),
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
                Some("PROT_EXEC".to_owned()),
            ))
        }
        Decoded::Listen(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let (family, addr, port) = decode_sockaddr(&info.address);
            Some(network(
                context,
                T::MessageSyscallListen as u16,
                "listen",
                "listen",
                NetInfo {
                    family: if family == "unknown" {
                        format!("af_{}", info.socket_family)
                    } else {
                        family
                    },
                    proto: socket_proto(info.socket_type).to_owned(),
                    addr,
                    port,
                },
                (!info.fd_path.is_empty()).then_some(info.fd_path.clone()),
            ))
        }
        Decoded::Ptrace(info) => {
            let context = Context::from_proto(info.context_data.as_ref());
            let request = info.request.max(0) as u64;
            Some(syscall_event(
                context,
                T::MessageSyscallPtrace as u16,
                "ptrace".to_owned(),
                args6([request, info.pid.max(0) as u64, 0, 0, 0, 0]),
                None,
                Some(syscalls::ptrace_request(request)),
            ))
        }
        Decoded::Unknown(other) => Some(MappedEvent {
            message_type: other,
            context: Context::default(),
            kind: EventKind::Agent,
            op: Some("unknown".to_owned()),
            path: None,
            syscall: None,
            args: None,
            net: None,
            exec: None,
            detail: None,
        }),
    }
}

fn container_start(start: Start) -> MappedEvent {
    let context = Context::from_proto(start.context_data.as_ref());
    MappedEvent {
        message_type: super::proto::common::MessageType::MessageContainerStart as u16,
        context: Context {
            container_id: if start.id.is_empty() {
                context.container_id.clone()
            } else {
                start.id.clone()
            },
            ..context
        },
        kind: EventKind::Container,
        op: Some("start".to_owned()),
        path: (!start.cwd.is_empty()).then_some(start.cwd.clone()),
        syscall: None,
        args: None,
        net: None,
        exec: None,
        detail: Some(format!(
            "terminal={} args={} env={}",
            start.terminal,
            start.args.len(),
            start.env.len()
        )),
    }
}

fn sentry_exec(info: sentry::ExecveInfo) -> MappedEvent {
    let context = Context::from_proto(info.context_data.as_ref());
    let filename = if info.binary_path.is_empty() {
        info.execfn.clone()
    } else {
        info.binary_path.clone()
    };
    let filename = if filename.is_empty() {
        context.process_name.clone()
    } else {
        filename
    };
    MappedEvent {
        message_type: super::proto::common::MessageType::MessageSentryExec as u16,
        path: Some(filename.clone()),
        exec: Some(ExecInfo {
            filename,
            argv: info.argv.clone(),
            vpid: context.group_id.max(0) as u32,
            flags: 0,
            interp: None,
        }),
        op: Some("exec".to_owned()),
        syscall: None,
        args: None,
        net: None,
        detail: Some(format!(
            "binary_uid={} binary_gid={} mode={:#o}",
            info.binary_uid, info.binary_gid, info.binary_mode
        )),
        context,
        kind: EventKind::Exec,
    }
}

fn execve(info: syscall::Execve, _arch: Arch) -> MappedEvent {
    let context = Context::from_proto(info.context_data.as_ref());
    let filename = resolve_path(&info.pathname, &context.cwd, -1, "");
    MappedEvent {
        message_type: super::proto::common::MessageType::MessageSyscallExecve as u16,
        path: Some(filename.clone()),
        exec: Some(ExecInfo {
            filename,
            argv: info.argv.clone(),
            vpid: context.group_id.max(0) as u32,
            flags: info.flags,
            interp: None,
        }),
        op: Some("exec".to_owned()),
        syscall: Some("execve".to_owned()),
        args: None,
        net: None,
        detail: None,
        context,
        kind: EventKind::Exec,
    }
}

fn exit_event(context: Context, message_type: u16, status: i32) -> MappedEvent {
    MappedEvent {
        message_type,
        kind: EventKind::Exit,
        op: Some("exit".to_owned()),
        path: None,
        syscall: None,
        args: None,
        net: None,
        exec: None,
        detail: Some(format!("exit_status={status}")),
        context,
    }
}

fn open_event(info: syscall::Open, arch: Arch) -> MappedEvent {
    let context = Context::from_proto(info.context_data.as_ref());
    let syscall = process_name(arch, info.sysno);
    let path = resolve_path(&info.pathname, &context.cwd, info.fd, &info.fd_path);
    MappedEvent {
        message_type: super::proto::common::MessageType::MessageSyscallOpen as u16,
        kind: EventKind::File,
        op: Some(open_op(info.flags, &syscall)),
        path: Some(path),
        syscall: Some(syscall),
        args: args6([
            u64::from(info.flags),
            u64::from(info.mode),
            info.fd.max(0) as u64,
            0,
            0,
            0,
        ]),
        net: None,
        exec: None,
        detail: None,
        context,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gvisor::proto::common::{self, Credentials, MessageType};
    use crate::gvisor::proto::syscall;

    const O_RDONLY: u32 = 0;

    fn context(cwd: &str) -> common::ContextData {
        common::ContextData {
            time_ns: 1_700_000_000_123_000_000,
            thread_id: 12,
            thread_start_time_ns: 10,
            thread_group_id: 11,
            thread_group_start_time_ns: 5,
            container_id: "sandbox-1".to_owned(),
            credentials: Some(Credentials {
                real_uid: 1000,
                effective_uid: 1001,
                saved_uid: 1000,
                real_gid: 2000,
                effective_gid: 2001,
                saved_gid: 2000,
            }),
            cwd: cwd.to_owned(),
            process_name: "cat".to_owned(),
            parent_thread_group_id: 1,
            is_exec_session: true,
        }
    }

    fn event(decoded: Decoded) -> Event {
        map(decoded, Arch::X86_64)
            .expect("point maps")
            .into_event("node-1", None)
    }

    #[test]
    fn paths_resolve_against_cwd_and_directory_fds() {
        assert_eq!(resolve_path("../x", "/work/a", -100, ""), "/work/x");
        assert_eq!(resolve_path("x", "/work", 3, "/etc"), "/etc/x");
        assert_eq!(resolve_path("/abs/./x", "/work", 3, "/etc"), "/abs/x");
        assert_eq!(resolve_path("..", "/", -100, ""), "/");
        assert_eq!(resolve_path("x", "", -100, ""), "x");
    }

    #[test]
    fn sockaddrs_decode_ipv4_ipv6_and_unix() {
        let v4 = decode_sockaddr(&[2, 0, 0, 80, 127, 0, 0, 1]);
        assert_eq!(v4, ("inet".to_owned(), "127.0.0.1".to_owned(), 80));
        let mut v6 = vec![10, 0, 0, 80, 0, 0, 0, 0];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            decode_sockaddr(&v6),
            ("inet6".to_owned(), "::1".to_owned(), 80)
        );
        let mut unix = vec![1, 0];
        unix.extend_from_slice(b"/run/x.sock\0");
        assert_eq!(
            decode_sockaddr(&unix),
            ("unix".to_owned(), "/run/x.sock".to_owned(), 0)
        );
    }

    #[test]
    fn open_maps_flags_to_file_operations() {
        let open = |flags| {
            event(Decoded::Open(syscall::Open {
                context_data: Some(context("/work")),
                exit: None,
                sysno: 257,
                fd: -100,
                fd_path: String::new(),
                pathname: "notes.txt".to_owned(),
                flags,
                mode: 0,
            }))
        };
        let read = open(O_RDONLY);
        assert_eq!(read.kind, EventKind::File);
        assert_eq!(read.op.as_deref(), Some("read"));
        assert_eq!(read.path.as_deref(), Some("/work/notes.txt"));
        assert_eq!(read.syscall.as_deref(), Some("openat"));
        assert_eq!(read.container.as_ref().unwrap().id, "sandbox-1");
        assert_eq!(read.container.as_ref().unwrap().runtime, "gvisor");
        assert_eq!(read.source.as_deref(), Some("gvisor"));
        assert_eq!(read.mode, Some(Mode::Audit));
        assert_eq!(read.ts, "2023-11-14T22:13:20.123Z");
        assert!(read.gvisor.is_some());
        assert_eq!(open(O_WRONLY).op.as_deref(), Some("write"));
        assert_eq!(open(O_CREAT | O_TRUNC).op.as_deref(), Some("create"));
        assert_eq!(open(O_TRUNC).op.as_deref(), Some("truncate"));
    }

    #[test]
    fn sentry_exec_carries_the_binary_and_context() {
        let exec = event(Decoded::SentryExec(sentry::ExecveInfo {
            context_data: Some(context("/work")),
            binary_path: "/usr/bin/cat".to_owned(),
            argv: vec!["cat".to_owned(), "x".to_owned()],
            ..Default::default()
        }));
        assert_eq!(exec.kind, EventKind::Exec);
        assert_eq!(exec.exec.as_ref().unwrap().filename, "/usr/bin/cat");
        assert_eq!(exec.process.pid, 11);
        assert_eq!(exec.process.tid, Some(12));
        assert_eq!(exec.process.comm, "cat");
        assert_eq!(exec.process.uid, Some(1000));
        assert_eq!(exec.process.gid, Some(2000));
        assert_eq!(exec.exec_session_id, Some(11));
        assert!(exec.gvisor.as_ref().unwrap().is_exec_session);
        assert_eq!(exec.gvisor.as_ref().unwrap().euid, Some(1001));
        assert_eq!(exec.gvisor.as_ref().unwrap().cwd, "/work");
    }

    #[test]
    fn syscall_points_map_to_named_syscalls() {
        let ptrace = event(Decoded::Ptrace(syscall::Ptrace {
            context_data: Some(context("/")),
            exit: None,
            sysno: 101,
            request: 16,
            pid: 42,
        }));
        assert_eq!(ptrace.kind, EventKind::Syscall);
        assert_eq!(ptrace.syscall.as_deref(), Some("ptrace"));
        assert_eq!(ptrace.args, Some([16, 42, 0, 0, 0, 0]));
        assert_eq!(ptrace.detail.as_deref(), Some("PTRACE_ATTACH (16)"));

        let mmap = map(
            Decoded::Mmap(syscall::Mmap {
                context_data: Some(context("/")),
                exit: None,
                sysno: 222,
                fd: -1,
                fd_path: String::new(),
                addr: 0,
                length: 4096,
                prot: PROT_EXEC,
                flags: 2,
                offset: 0,
            }),
            Arch::X86_64,
        )
        .unwrap();
        assert_eq!(mmap.op.as_deref(), Some("mmap"));
        assert_eq!(mmap.detail.as_deref(), Some("PROT_EXEC"));
        assert!(map(
            Decoded::Mmap(syscall::Mmap {
                context_data: Some(context("/")),
                exit: None,
                sysno: 222,
                fd: -1,
                fd_path: String::new(),
                addr: 0,
                length: 4096,
                prot: 0,
                flags: 2,
                offset: 0,
            }),
            Arch::X86_64,
        )
        .is_none());
    }

    #[test]
    fn network_points_decode_addresses() {
        let connect = event(Decoded::Connect(syscall::Connect {
            context_data: Some(context("/")),
            exit: None,
            sysno: 203,
            fd: 3,
            fd_path: String::new(),
            address: vec![2, 0, 0, 80, 10, 0, 0, 1],
        }));
        assert_eq!(connect.kind, EventKind::Network);
        assert_eq!(connect.op.as_deref(), Some("connect"));
        let net = connect.net.unwrap();
        assert_eq!(net.family, "inet");
        assert_eq!(net.addr, "10.0.0.1");
        assert_eq!(net.port, 80);
        assert_eq!(connect.syscall.as_deref(), Some("connect"));
    }

    #[test]
    fn container_start_and_lifecycle_points() {
        let start = event(Decoded::ContainerStart(Start {
            context_data: Some(context("/")),
            id: "sandbox-2".to_owned(),
            cwd: "/app".to_owned(),
            args: vec!["/app".to_owned()],
            env: vec![],
            terminal: true,
        }));
        assert_eq!(start.kind, EventKind::Container);
        assert_eq!(start.container.as_ref().unwrap().id, "sandbox-2");
        assert_eq!(start.path.as_deref(), Some("/app"));

        let clone = event(Decoded::SentryClone(sentry::CloneInfo {
            context_data: Some(context("/")),
            created_thread_id: 30,
            created_thread_group_id: 30,
            created_thread_start_time_ns: 1,
            flags: 0x11,
        }));
        assert_eq!(clone.kind, EventKind::Process);
        assert_eq!(clone.op.as_deref(), Some("clone"));
        assert!(clone.detail.unwrap().contains("created thread 30"));

        let exit = event(Decoded::TaskExit(sentry::TaskExit {
            context_data: Some(context("/")),
            exit_status: 2,
        }));
        assert_eq!(exit.kind, EventKind::Exit);
        assert!(exit.detail.unwrap().contains("exit_status=2"));
    }

    #[test]
    fn message_types_map_to_point_names() {
        let start = map(
            Decoded::ContainerStart(Start {
                context_data: Some(context("/")),
                id: "c".to_owned(),
                ..Default::default()
            }),
            Arch::X86_64,
        )
        .unwrap();
        assert_eq!(
            start.message_type,
            MessageType::MessageContainerStart as u16
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use crate::gvisor::proto::common::{self, MessageType};
    use crate::gvisor::proto::sentry;
    use crate::gvisor::proto::syscall;

    fn ctx() -> common::ContextData {
        common::ContextData {
            thread_group_id: 5,
            thread_id: 5,
            process_name: "p".to_owned(),
            cwd: "/".to_owned(),
            ..Default::default()
        }
    }

    fn info(decoded: Decoded) -> (EventKind, Option<String>) {
        let mapped = map(decoded, Arch::X86_64).expect("maps");
        let syscall = mapped.syscall.clone();
        let event = mapped.into_event("h", Some("/bin/p"));
        assert_eq!(event.source.as_deref(), Some("gvisor"));
        (event.kind, syscall)
    }

    #[test]
    fn every_decoded_point_maps_to_an_event() {
        let c = ctx();
        let cases = vec![
            (
                Decoded::SentryMmap(sentry::MmapInfo {
                    context_data: Some(c.clone()),
                    mapped_path: "/bin/p".to_owned(),
                    ..Default::default()
                }),
                EventKind::Syscall,
                Some("mmap"),
            ),
            (
                Decoded::RawSyscall(syscall::Syscall {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 221,
                    arg1: 1,
                    arg2: 0,
                    arg3: 0,
                    arg4: 0,
                    arg5: 0,
                    arg6: 0,
                }),
                EventKind::Syscall,
                None,
            ),
            (
                Decoded::Close(syscall::Close {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 57,
                    fd: 3,
                    fd_path: String::new(),
                }),
                EventKind::Syscall,
                Some("close"),
            ),
            (
                Decoded::Read(syscall::Read {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 63,
                    fd: 3,
                    fd_path: String::new(),
                    count: 4,
                    has_offset: false,
                    offset: 0,
                    flags: 0,
                }),
                EventKind::Syscall,
                Some("read"),
            ),
            (
                Decoded::Write(syscall::Write {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 64,
                    fd: 3,
                    fd_path: String::new(),
                    count: 4,
                    has_offset: false,
                    offset: 0,
                    flags: 0,
                }),
                EventKind::Syscall,
                Some("write"),
            ),
            (
                Decoded::Execve(syscall::Execve {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 221,
                    fd: -100,
                    fd_path: String::new(),
                    pathname: "/bin/p".to_owned(),
                    argv: vec![],
                    envv: vec![],
                    flags: 0,
                }),
                EventKind::Exec,
                Some("execve"),
            ),
            (
                Decoded::Socket(syscall::Socket {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 198,
                    domain: 2,
                    r#type: 1,
                    protocol: 0,
                }),
                EventKind::Network,
                Some("socket"),
            ),
            (
                Decoded::Chdir(syscall::Chdir {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 49,
                    fd: -100,
                    fd_path: String::new(),
                    pathname: "x".to_owned(),
                }),
                EventKind::Syscall,
                Some("chdir"),
            ),
            (
                Decoded::Setid(syscall::Setid {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 105,
                    id: 0,
                }),
                EventKind::Syscall,
                None,
            ),
            (
                Decoded::Setresid(syscall::Setresid {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 119,
                    rid: 0,
                    eid: 0,
                    sid: 0,
                }),
                EventKind::Syscall,
                None,
            ),
            (
                Decoded::Prlimit(syscall::Prlimit {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 302,
                    pid: 0,
                    resource: 7,
                    new_limit: None,
                    old_limit: None,
                }),
                EventKind::Syscall,
                Some("prlimit64"),
            ),
            (
                Decoded::Pipe(syscall::Pipe {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 59,
                    flags: 0,
                    reader: 3,
                    writer: 4,
                }),
                EventKind::Syscall,
                Some("pipe"),
            ),
            (
                Decoded::Fcntl(syscall::Fcntl {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 55,
                    fd: 3,
                    fd_path: String::new(),
                    cmd: 2,
                    args: 0,
                }),
                EventKind::Syscall,
                Some("fcntl"),
            ),
            (
                Decoded::Dup(syscall::Dup {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 23,
                    old_fd: 3,
                    new_fd: 4,
                    fd_path: String::new(),
                    flags: 0,
                }),
                EventKind::Syscall,
                None,
            ),
            (
                Decoded::Signalfd(syscall::Signalfd {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 74,
                    fd: 3,
                    fd_path: String::new(),
                    sigset: 0,
                    flags: 0,
                }),
                EventKind::Syscall,
                Some("signalfd"),
            ),
            (
                Decoded::Chroot(syscall::Chroot {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 51,
                    pathname: "/".to_owned(),
                }),
                EventKind::Syscall,
                Some("chroot"),
            ),
            (
                Decoded::Eventfd(syscall::Eventfd {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 19,
                    val: 0,
                    flags: 0,
                }),
                EventKind::Syscall,
                None,
            ),
            (
                Decoded::Clone(syscall::Clone {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 220,
                    flags: 17,
                    stack: 0,
                    new_tid: 9,
                    tls: 0,
                }),
                EventKind::Process,
                Some("clone"),
            ),
            (
                Decoded::Bind(syscall::Bind {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 200,
                    fd: 3,
                    fd_path: String::new(),
                    address: vec![2, 0, 0, 80, 10, 0, 0, 1],
                }),
                EventKind::Network,
                Some("bind"),
            ),
            (
                Decoded::Accept(syscall::Accept {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 202,
                    fd: 3,
                    fd_path: String::new(),
                    address: vec![2, 0, 0, 80, 10, 0, 0, 1],
                    flags: 0,
                }),
                EventKind::Network,
                None,
            ),
            (
                Decoded::TimerfdCreate(syscall::TimerfdCreate {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 85,
                    clock_id: 0,
                    flags: 0,
                }),
                EventKind::Syscall,
                Some("timerfd_create"),
            ),
            (
                Decoded::TimerfdSetTime(syscall::TimerfdSetTime {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 86,
                    fd: 3,
                    fd_path: String::new(),
                    flags: 0,
                    new_value: None,
                    old_value: None,
                }),
                EventKind::Syscall,
                Some("timerfd_settime"),
            ),
            (
                Decoded::TimerfdGetTime(syscall::TimerfdGetTime {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 87,
                    fd: 3,
                    fd_path: String::new(),
                    cur_value: None,
                }),
                EventKind::Syscall,
                Some("timerfd_gettime"),
            ),
            (
                Decoded::Fork(syscall::Fork {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 220,
                }),
                EventKind::Process,
                Some("fork"),
            ),
            (
                Decoded::InotifyInit(syscall::InotifyInit {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 26,
                    flags: 0,
                }),
                EventKind::Syscall,
                Some("inotify_init"),
            ),
            (
                Decoded::InotifyAddWatch(syscall::InotifyAddWatch {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 27,
                    fd: 3,
                    fd_path: String::new(),
                    pathname: "x".to_owned(),
                    mask: 0,
                }),
                EventKind::Syscall,
                Some("inotify_add_watch"),
            ),
            (
                Decoded::InotifyRmWatch(syscall::InotifyRmWatch {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 28,
                    fd: 3,
                    fd_path: String::new(),
                    wd: 1,
                }),
                EventKind::Syscall,
                Some("inotify_rm_watch"),
            ),
            (
                Decoded::SocketPair(syscall::SocketPair {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 199,
                    domain: 2,
                    r#type: 1,
                    protocol: 0,
                    socket1: 3,
                    socket2: 4,
                }),
                EventKind::Network,
                Some("socketpair"),
            ),
            (
                Decoded::Listen(syscall::Listen {
                    context_data: Some(c.clone()),
                    exit: None,
                    sysno: 201,
                    fd: 3,
                    fd_path: String::new(),
                    backlog: 5,
                    address: vec![2, 0, 0, 80, 10, 0, 0, 1],
                    socket_family: 2,
                    socket_type: 1,
                }),
                EventKind::Network,
                Some("listen"),
            ),
            (
                Decoded::ExitNotifyParent(sentry::ExitNotifyParentInfo {
                    context_data: Some(c.clone()),
                    exit_status: 0,
                }),
                EventKind::Exit,
                None,
            ),
            (Decoded::Unknown(999), EventKind::Agent, None),
        ];
        for (index, (decoded, kind, syscall)) in cases.into_iter().enumerate() {
            let (actual_kind, actual_syscall) = info(decoded);
            assert_eq!(actual_kind, kind, "case {index}");
            if let Some(syscall) = syscall {
                assert_eq!(actual_syscall.as_deref(), Some(syscall), "case {index}");
            }
        }
    }

    #[test]
    fn sockaddr_edge_cases_are_bounded() {
        assert_eq!(decode_sockaddr(&[]).0, "unknown");
        assert_eq!(decode_sockaddr(&[99, 0]).0, "af_99");
        assert_eq!(decode_sockaddr(&[2, 0]).0, "af_2", "short inet");
        assert_eq!(decode_sockaddr(&[10, 0]).0, "af_10", "short inet6");
        assert_eq!(resolve_path("/a/b/../../c", "/x", -100, ""), "/c");
    }

    #[test]
    fn message_type_values_are_named() {
        assert_eq!(MessageType::MessageSyscallOpen as u16, 7);
    }
}
