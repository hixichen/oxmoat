//! gVisor remote-sink wire format (DESIGN §26).
//!
//! One `SOCK_SEQPACKET` datagram is one message. The handshake is a bare
//! `gvisor.common.Handshake` protobuf; after it every datagram starts with an
//! 8-byte native-endian header (`u16 header_size, u16 message_type,
//! u32 dropped_count`) and the payload begins at `header_size`.

use prost::Message;
use thiserror::Error;

use super::proto::{common, container, sentry, syscall};

/// Wire/protocol version (`wire.CurrentVersion` in gVisor).
pub const PROTOCOL_VERSION: u32 = 1;
/// Fixed part of the message header.
pub const HEADER_BYTES: usize = 8;
/// gVisor's server reads into a 1 MiB buffer; larger datagrams are truncated
/// there and are not a point Oxmoat can decode.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// A protocol violation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("message is shorter than the {HEADER_BYTES}-byte header")]
    Truncated,
    #[error("header size {size} is outside [{HEADER_BYTES}, {len}]")]
    HeaderSize { size: u16, len: usize },
    #[error("message type {0} has no schema in this build")]
    UnknownType(u16),
    #[error("protobuf decode failed: {0}")]
    Decode(String),
}

/// First 8 bytes of every post-handshake datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub header_size: u16,
    pub message_type: u16,
    pub dropped_count: u32,
}

impl Header {
    /// Parse and validate a header against the whole datagram.
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < HEADER_BYTES {
            return Err(WireError::Truncated);
        }
        // gVisor marshals the header natively; every supported target is
        // little-endian (DESIGN §23).
        let header_size = u16::from_le_bytes([bytes[0], bytes[1]]);
        if header_size < HEADER_BYTES as u16 || usize::from(header_size) > bytes.len() {
            return Err(WireError::HeaderSize {
                size: header_size,
                len: bytes.len(),
            });
        }
        Ok(Self {
            header_size,
            message_type: u16::from_le_bytes([bytes[2], bytes[3]]),
            dropped_count: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }

    /// Payload slice, honouring a future header expansion.
    #[must_use]
    pub fn payload(self, bytes: &[u8]) -> &[u8] {
        &bytes[usize::from(self.header_size)..]
    }
}

/// A decoded message payload.
///
/// One of these exists at a time per connection; the largest (an exec point)
/// is under 1 KiB, so boxing would add an allocation to every datagram for no
/// memory benefit in practice.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Decoded {
    ContainerStart(container::Start),
    SentryClone(sentry::CloneInfo),
    SentryExec(sentry::ExecveInfo),
    ExitNotifyParent(sentry::ExitNotifyParentInfo),
    TaskExit(sentry::TaskExit),
    SentryMmap(sentry::MmapInfo),
    RawSyscall(syscall::Syscall),
    Open(syscall::Open),
    Close(syscall::Close),
    Read(syscall::Read),
    Write(syscall::Write),
    Connect(syscall::Connect),
    Execve(syscall::Execve),
    Socket(syscall::Socket),
    Chdir(syscall::Chdir),
    Setid(syscall::Setid),
    Setresid(syscall::Setresid),
    Prlimit(syscall::Prlimit),
    Pipe(syscall::Pipe),
    Fcntl(syscall::Fcntl),
    Dup(syscall::Dup),
    Signalfd(syscall::Signalfd),
    Chroot(syscall::Chroot),
    Eventfd(syscall::Eventfd),
    Clone(syscall::Clone),
    Bind(syscall::Bind),
    Accept(syscall::Accept),
    TimerfdCreate(syscall::TimerfdCreate),
    TimerfdSetTime(syscall::TimerfdSetTime),
    TimerfdGetTime(syscall::TimerfdGetTime),
    Fork(syscall::Fork),
    InotifyInit(syscall::InotifyInit),
    InotifyAddWatch(syscall::InotifyAddWatch),
    InotifyRmWatch(syscall::InotifyRmWatch),
    SocketPair(syscall::SocketPair),
    Mmap(syscall::Mmap),
    Listen(syscall::Listen),
    Ptrace(syscall::Ptrace),
    /// A valid header whose type this build does not decode.
    Unknown(u16),
}

fn decode<T: Message + Default>(payload: &[u8]) -> Result<T, WireError> {
    T::decode(payload).map_err(|err| WireError::Decode(err.to_string()))
}

/// Decode one post-handshake datagram.
pub fn decode_datagram(bytes: &[u8]) -> Result<(Header, Decoded), WireError> {
    let header = Header::parse(bytes)?;
    let payload = header.payload(bytes);
    use common::MessageType as T;
    let decoded = match header.message_type {
        x if x == T::MessageContainerStart as u16 => Decoded::ContainerStart(decode(payload)?),
        x if x == T::MessageSentryClone as u16 => Decoded::SentryClone(decode(payload)?),
        x if x == T::MessageSentryExec as u16 => Decoded::SentryExec(decode(payload)?),
        x if x == T::MessageSentryExitNotifyParent as u16 => {
            Decoded::ExitNotifyParent(decode(payload)?)
        }
        x if x == T::MessageSentryTaskExit as u16 => Decoded::TaskExit(decode(payload)?),
        x if x == T::MessageSentryMmap as u16 => Decoded::SentryMmap(decode(payload)?),
        x if x == T::MessageSyscallRaw as u16 => Decoded::RawSyscall(decode(payload)?),
        x if x == T::MessageSyscallOpen as u16 => Decoded::Open(decode(payload)?),
        x if x == T::MessageSyscallClose as u16 => Decoded::Close(decode(payload)?),
        x if x == T::MessageSyscallRead as u16 => Decoded::Read(decode(payload)?),
        x if x == T::MessageSyscallWrite as u16 => Decoded::Write(decode(payload)?),
        x if x == T::MessageSyscallConnect as u16 => Decoded::Connect(decode(payload)?),
        x if x == T::MessageSyscallExecve as u16 => Decoded::Execve(decode(payload)?),
        x if x == T::MessageSyscallSocket as u16 => Decoded::Socket(decode(payload)?),
        x if x == T::MessageSyscallChdir as u16 => Decoded::Chdir(decode(payload)?),
        x if x == T::MessageSyscallSetid as u16 => Decoded::Setid(decode(payload)?),
        x if x == T::MessageSyscallSetresid as u16 => Decoded::Setresid(decode(payload)?),
        x if x == T::MessageSyscallPrlimit64 as u16 => Decoded::Prlimit(decode(payload)?),
        x if x == T::MessageSyscallPipe as u16 => Decoded::Pipe(decode(payload)?),
        x if x == T::MessageSyscallFcntl as u16 => Decoded::Fcntl(decode(payload)?),
        x if x == T::MessageSyscallDup as u16 => Decoded::Dup(decode(payload)?),
        x if x == T::MessageSyscallSignalfd as u16 => Decoded::Signalfd(decode(payload)?),
        x if x == T::MessageSyscallChroot as u16 => Decoded::Chroot(decode(payload)?),
        x if x == T::MessageSyscallEventfd as u16 => Decoded::Eventfd(decode(payload)?),
        x if x == T::MessageSyscallClone as u16 => Decoded::Clone(decode(payload)?),
        x if x == T::MessageSyscallBind as u16 => Decoded::Bind(decode(payload)?),
        x if x == T::MessageSyscallAccept as u16 => Decoded::Accept(decode(payload)?),
        x if x == T::MessageSyscallTimerfdCreate as u16 => Decoded::TimerfdCreate(decode(payload)?),
        x if x == T::MessageSyscallTimerfdSettime as u16 => {
            Decoded::TimerfdSetTime(decode(payload)?)
        }
        x if x == T::MessageSyscallTimerfdGettime as u16 => {
            Decoded::TimerfdGetTime(decode(payload)?)
        }
        x if x == T::MessageSyscallFork as u16 => Decoded::Fork(decode(payload)?),
        x if x == T::MessageSyscallInotifyInit as u16 => Decoded::InotifyInit(decode(payload)?),
        x if x == T::MessageSyscallInotifyAddWatch as u16 => {
            Decoded::InotifyAddWatch(decode(payload)?)
        }
        x if x == T::MessageSyscallInotifyRmWatch as u16 => {
            Decoded::InotifyRmWatch(decode(payload)?)
        }
        x if x == T::MessageSyscallSocketpair as u16 => Decoded::SocketPair(decode(payload)?),
        x if x == T::MessageSyscallMmap as u16 => Decoded::Mmap(decode(payload)?),
        x if x == T::MessageSyscallListen as u16 => Decoded::Listen(decode(payload)?),
        x if x == T::MessageSyscallPtrace as u16 => Decoded::Ptrace(decode(payload)?),
        other => Decoded::Unknown(other),
    };
    Ok((header, decoded))
}

/// Decode the single handshake datagram (no 8-byte header).
pub fn decode_handshake(bytes: &[u8]) -> Result<u32, WireError> {
    Ok(decode::<common::Handshake>(bytes)?.version)
}

/// Encode a handshake datagram (server reply, or a test client request).
#[must_use]
pub fn encode_handshake(version: u32) -> Vec<u8> {
    common::Handshake { version }.encode_to_vec()
}

/// Encode one message with the current header layout (fake client / tests).
#[must_use]
pub fn encode_datagram(message_type: u16, dropped_count: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
    out.extend_from_slice(&(HEADER_BYTES as u16).to_le_bytes());
    out.extend_from_slice(&message_type.to_le_bytes());
    out.extend_from_slice(&dropped_count.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// gVisor point name for a `MessageType`, used in events and metric labels.
#[must_use]
pub const fn message_type_name(message_type: u16) -> &'static str {
    use common::MessageType as T;
    match message_type {
        x if x == T::MessageContainerStart as u16 => "container/start",
        x if x == T::MessageSentryClone as u16 => "sentry/clone",
        x if x == T::MessageSentryExec as u16 => "sentry/execve",
        x if x == T::MessageSentryExitNotifyParent as u16 => "sentry/exit_notify_parent",
        x if x == T::MessageSentryTaskExit as u16 => "sentry/task_exit",
        x if x == T::MessageSentryMmap as u16 => "sentry/mmap",
        x if x == T::MessageSyscallRaw as u16 => "syscall/raw",
        x if x == T::MessageSyscallOpen as u16 => "syscall/open",
        x if x == T::MessageSyscallClose as u16 => "syscall/close",
        x if x == T::MessageSyscallRead as u16 => "syscall/read",
        x if x == T::MessageSyscallWrite as u16 => "syscall/write",
        x if x == T::MessageSyscallConnect as u16 => "syscall/connect",
        x if x == T::MessageSyscallExecve as u16 => "syscall/execve",
        x if x == T::MessageSyscallSocket as u16 => "syscall/socket",
        x if x == T::MessageSyscallChdir as u16 => "syscall/chdir",
        x if x == T::MessageSyscallSetid as u16 => "syscall/setid",
        x if x == T::MessageSyscallSetresid as u16 => "syscall/setresid",
        x if x == T::MessageSyscallPrlimit64 as u16 => "syscall/prlimit64",
        x if x == T::MessageSyscallPipe as u16 => "syscall/pipe",
        x if x == T::MessageSyscallFcntl as u16 => "syscall/fcntl",
        x if x == T::MessageSyscallDup as u16 => "syscall/dup",
        x if x == T::MessageSyscallSignalfd as u16 => "syscall/signalfd",
        x if x == T::MessageSyscallChroot as u16 => "syscall/chroot",
        x if x == T::MessageSyscallEventfd as u16 => "syscall/eventfd",
        x if x == T::MessageSyscallClone as u16 => "syscall/clone",
        x if x == T::MessageSyscallBind as u16 => "syscall/bind",
        x if x == T::MessageSyscallAccept as u16 => "syscall/accept",
        x if x == T::MessageSyscallTimerfdCreate as u16 => "syscall/timerfd_create",
        x if x == T::MessageSyscallTimerfdSettime as u16 => "syscall/timerfd_settime",
        x if x == T::MessageSyscallTimerfdGettime as u16 => "syscall/timerfd_gettime",
        x if x == T::MessageSyscallFork as u16 => "syscall/fork",
        x if x == T::MessageSyscallInotifyInit as u16 => "syscall/inotify_init",
        x if x == T::MessageSyscallInotifyAddWatch as u16 => "syscall/inotify_add_watch",
        x if x == T::MessageSyscallInotifyRmWatch as u16 => "syscall/inotify_rm_watch",
        x if x == T::MessageSyscallSocketpair as u16 => "syscall/socketpair",
        x if x == T::MessageSyscallMmap as u16 => "syscall/mmap",
        x if x == T::MessageSyscallListen as u16 => "syscall/listen",
        x if x == T::MessageSyscallPtrace as u16 => "syscall/ptrace",
        _ => "unknown",
    }
}

/// Message type constant by point name, for the config generator.
#[must_use]
pub fn message_type_for_point(point: &str) -> Option<u16> {
    use common::MessageType as T;
    let table: &[(&str, u16)] = &[
        ("container/start", T::MessageContainerStart as u16),
        ("sentry/clone", T::MessageSentryClone as u16),
        ("sentry/execve", T::MessageSentryExec as u16),
        (
            "sentry/exit_notify_parent",
            T::MessageSentryExitNotifyParent as u16,
        ),
        ("sentry/task_exit", T::MessageSentryTaskExit as u16),
        ("sentry/mmap", T::MessageSentryMmap as u16),
        ("syscall/raw", T::MessageSyscallRaw as u16),
        ("syscall/open", T::MessageSyscallOpen as u16),
        ("syscall/close", T::MessageSyscallClose as u16),
        ("syscall/read", T::MessageSyscallRead as u16),
        ("syscall/write", T::MessageSyscallWrite as u16),
        ("syscall/connect", T::MessageSyscallConnect as u16),
        ("syscall/execve", T::MessageSyscallExecve as u16),
        ("syscall/socket", T::MessageSyscallSocket as u16),
        ("syscall/chdir", T::MessageSyscallChdir as u16),
        ("syscall/setid", T::MessageSyscallSetid as u16),
        ("syscall/setresid", T::MessageSyscallSetresid as u16),
        ("syscall/prlimit64", T::MessageSyscallPrlimit64 as u16),
        ("syscall/pipe", T::MessageSyscallPipe as u16),
        ("syscall/fcntl", T::MessageSyscallFcntl as u16),
        ("syscall/dup", T::MessageSyscallDup as u16),
        ("syscall/signalfd", T::MessageSyscallSignalfd as u16),
        ("syscall/chroot", T::MessageSyscallChroot as u16),
        ("syscall/eventfd", T::MessageSyscallEventfd as u16),
        ("syscall/clone", T::MessageSyscallClone as u16),
        ("syscall/bind", T::MessageSyscallBind as u16),
        ("syscall/accept", T::MessageSyscallAccept as u16),
        (
            "syscall/timerfd_create",
            T::MessageSyscallTimerfdCreate as u16,
        ),
        (
            "syscall/timerfd_settime",
            T::MessageSyscallTimerfdSettime as u16,
        ),
        (
            "syscall/timerfd_gettime",
            T::MessageSyscallTimerfdGettime as u16,
        ),
        ("syscall/fork", T::MessageSyscallFork as u16),
        ("syscall/inotify_init", T::MessageSyscallInotifyInit as u16),
        (
            "syscall/inotify_add_watch",
            T::MessageSyscallInotifyAddWatch as u16,
        ),
        (
            "syscall/inotify_rm_watch",
            T::MessageSyscallInotifyRmWatch as u16,
        ),
        ("syscall/socketpair", T::MessageSyscallSocketpair as u16),
        ("syscall/mmap", T::MessageSyscallMmap as u16),
        ("syscall/listen", T::MessageSyscallListen as u16),
        ("syscall/ptrace", T::MessageSyscallPtrace as u16),
    ];
    table
        .iter()
        .find(|(name, _)| *name == point)
        .map(|(_, ty)| *ty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn context() -> common::ContextData {
        common::ContextData {
            time_ns: 1_700_000_000_123_456_789,
            thread_id: 11,
            thread_start_time_ns: 100,
            thread_group_id: 10,
            thread_group_start_time_ns: 90,
            container_id: "c1".to_owned(),
            credentials: Some(common::Credentials {
                real_uid: 0,
                effective_uid: 0,
                saved_uid: 0,
                real_gid: 0,
                effective_gid: 0,
                saved_gid: 0,
            }),
            cwd: "/work".to_owned(),
            process_name: "cat".to_owned(),
            parent_thread_group_id: 1,
            is_exec_session: false,
        }
    }

    fn datagram<T: Message>(ty: u16, message: &T) -> Vec<u8> {
        encode_datagram(ty, 0, &message.encode_to_vec())
    }

    #[test]
    fn header_parsing_honours_the_declared_size() {
        let mut bytes = encode_datagram(7, 3, &[1, 2, 3]);
        let header = Header::parse(&bytes).unwrap();
        assert_eq!(header.header_size, 8);
        assert_eq!(header.message_type, 7);
        assert_eq!(header.dropped_count, 3);
        assert_eq!(header.payload(&bytes), &[1, 2, 3]);

        // A future header may grow; the payload begins at header_size.
        bytes[0] = 10;
        bytes[1] = 0;
        bytes.extend_from_slice(&[9, 9]);
        let header = Header::parse(&bytes).unwrap();
        assert_eq!(header.header_size, 10);
        assert_eq!(header.payload(&bytes), &[3, 9, 9]);
    }

    #[test]
    fn header_rejects_truncated_and_impossible_sizes() {
        assert_eq!(Header::parse(&[0; 7]), Err(WireError::Truncated));
        let bytes = encode_datagram(1, 0, &[]);
        let mut bad = bytes.clone();
        bad[0] = 4;
        assert!(matches!(
            Header::parse(&bad),
            Err(WireError::HeaderSize { size: 4, .. })
        ));
        let mut bad = bytes;
        bad[0] = 200;
        assert!(matches!(
            Header::parse(&bad),
            Err(WireError::HeaderSize { size: 200, .. })
        ));
    }

    #[test]
    fn every_mapped_type_decodes() {
        use common::MessageType as T;
        let cases: Vec<(u16, Vec<u8>)> = vec![
            (
                T::MessageContainerStart as u16,
                datagram(
                    T::MessageContainerStart as u16,
                    &container::Start {
                        context_data: Some(context()),
                        id: "c1".to_owned(),
                        cwd: "/".to_owned(),
                        args: vec!["/bin/sh".to_owned()],
                        env: vec![],
                        terminal: false,
                    },
                ),
            ),
            (
                T::MessageSentryClone as u16,
                datagram(
                    T::MessageSentryClone as u16,
                    &sentry::CloneInfo {
                        context_data: Some(context()),
                        created_thread_id: 12,
                        created_thread_group_id: 12,
                        created_thread_start_time_ns: 1,
                        flags: 0x11,
                    },
                ),
            ),
            (
                T::MessageSentryExec as u16,
                datagram(
                    T::MessageSentryExec as u16,
                    &sentry::ExecveInfo {
                        context_data: Some(context()),
                        binary_path: "/bin/cat".to_owned(),
                        execfn: "/bin/cat".to_owned(),
                        argv: vec!["cat".to_owned()],
                        ..Default::default()
                    },
                ),
            ),
            (
                T::MessageSentryExitNotifyParent as u16,
                datagram(
                    T::MessageSentryExitNotifyParent as u16,
                    &sentry::ExitNotifyParentInfo {
                        context_data: Some(context()),
                        exit_status: 0,
                    },
                ),
            ),
            (
                T::MessageSentryTaskExit as u16,
                datagram(
                    T::MessageSentryTaskExit as u16,
                    &sentry::TaskExit {
                        context_data: Some(context()),
                        exit_status: 1,
                    },
                ),
            ),
            (
                T::MessageSentryMmap as u16,
                datagram(
                    T::MessageSentryMmap as u16,
                    &sentry::MmapInfo {
                        context_data: Some(context()),
                        mapped_path: "/bin/cat".to_owned(),
                        is_initial_mmap: true,
                        ..Default::default()
                    },
                ),
            ),
            (
                T::MessageSyscallRaw as u16,
                datagram(
                    T::MessageSyscallRaw as u16,
                    &syscall::Syscall {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 221,
                        arg1: 1,
                        arg2: 2,
                        arg3: 3,
                        arg4: 4,
                        arg5: 5,
                        arg6: 6,
                    },
                ),
            ),
            (
                T::MessageSyscallOpen as u16,
                datagram(
                    T::MessageSyscallOpen as u16,
                    &syscall::Open {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 257,
                        fd: -100,
                        fd_path: String::new(),
                        pathname: "x".to_owned(),
                        flags: 0,
                        mode: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallConnect as u16,
                datagram(
                    T::MessageSyscallConnect as u16,
                    &syscall::Connect {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 203,
                        fd: 3,
                        fd_path: String::new(),
                        address: vec![2, 0, 0, 80, 127, 0, 0, 1],
                    },
                ),
            ),
            (
                T::MessageSyscallExecve as u16,
                datagram(
                    T::MessageSyscallExecve as u16,
                    &syscall::Execve {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 221,
                        fd: -100,
                        fd_path: String::new(),
                        pathname: "/bin/cat".to_owned(),
                        argv: vec!["cat".to_owned()],
                        envv: vec![],
                        flags: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallSocket as u16,
                datagram(
                    T::MessageSyscallSocket as u16,
                    &syscall::Socket {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 198,
                        domain: 2,
                        r#type: 1,
                        protocol: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallBind as u16,
                datagram(
                    T::MessageSyscallBind as u16,
                    &syscall::Bind {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 200,
                        fd: 3,
                        fd_path: String::new(),
                        address: vec![2, 0, 0, 80, 127, 0, 0, 1],
                    },
                ),
            ),
            (
                T::MessageSyscallListen as u16,
                datagram(
                    T::MessageSyscallListen as u16,
                    &syscall::Listen {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 201,
                        fd: 3,
                        fd_path: String::new(),
                        backlog: 5,
                        address: vec![2, 0, 0, 80, 127, 0, 0, 1],
                        socket_family: 2,
                        socket_type: 1,
                    },
                ),
            ),
            (
                T::MessageSyscallAccept as u16,
                datagram(
                    T::MessageSyscallAccept as u16,
                    &syscall::Accept {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 202,
                        fd: 3,
                        fd_path: String::new(),
                        address: vec![2, 0, 0, 80, 127, 0, 0, 1],
                        flags: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallPtrace as u16,
                datagram(
                    T::MessageSyscallPtrace as u16,
                    &syscall::Ptrace {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 117,
                        request: 16,
                        pid: 42,
                    },
                ),
            ),
            (
                T::MessageSyscallChroot as u16,
                datagram(
                    T::MessageSyscallChroot as u16,
                    &syscall::Chroot {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 51,
                        pathname: "/".to_owned(),
                    },
                ),
            ),
            (
                T::MessageSyscallSetid as u16,
                datagram(
                    T::MessageSyscallSetid as u16,
                    &syscall::Setid {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 105,
                        id: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallSetresid as u16,
                datagram(
                    T::MessageSyscallSetresid as u16,
                    &syscall::Setresid {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 119,
                        rid: 0,
                        eid: 0,
                        sid: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallPrlimit64 as u16,
                datagram(
                    T::MessageSyscallPrlimit64 as u16,
                    &syscall::Prlimit {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 302,
                        pid: 0,
                        resource: 7,
                        new_limit: None,
                        old_limit: None,
                    },
                ),
            ),
            (
                T::MessageSyscallMmap as u16,
                datagram(
                    T::MessageSyscallMmap as u16,
                    &syscall::Mmap {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 222,
                        fd: -1,
                        fd_path: String::new(),
                        addr: 0,
                        length: 4096,
                        prot: 4,
                        flags: 2,
                        offset: 0,
                    },
                ),
            ),
            (
                T::MessageSyscallFork as u16,
                datagram(
                    T::MessageSyscallFork as u16,
                    &syscall::Fork {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 220,
                    },
                ),
            ),
            (
                T::MessageSyscallClone as u16,
                datagram(
                    T::MessageSyscallClone as u16,
                    &syscall::Clone {
                        context_data: Some(context()),
                        exit: None,
                        sysno: 220,
                        flags: 17,
                        stack: 0,
                        new_tid: 44,
                        tls: 0,
                    },
                ),
            ),
        ];
        for (ty, bytes) in cases {
            let (header, decoded) = decode_datagram(&bytes).unwrap();
            assert_eq!(header.message_type, ty);
            assert!(!matches!(decoded, Decoded::Unknown(_)), "type {ty}");
        }
    }

    #[test]
    fn unknown_types_are_counted_not_failures() {
        let bytes = encode_datagram(999, 0, b"payload");
        let (header, decoded) = decode_datagram(&bytes).unwrap();
        assert_eq!(header.message_type, 999);
        assert_eq!(decoded, Decoded::Unknown(999));
        assert_eq!(message_type_name(999), "unknown");
    }

    #[test]
    fn handshake_round_trip() {
        let bytes = encode_handshake(PROTOCOL_VERSION);
        assert_eq!(decode_handshake(&bytes), Ok(1));
        let bytes = encode_handshake(2);
        assert_eq!(decode_handshake(&bytes), Ok(2));
        assert!(decode_handshake(&[0xff, 0xff]).is_err());
    }

    #[test]
    fn point_names_are_stable() {
        use common::MessageType as T;
        assert_eq!(
            message_type_name(T::MessageContainerStart as u16),
            "container/start"
        );
        assert_eq!(
            message_type_name(T::MessageSyscallPtrace as u16),
            "syscall/ptrace"
        );
        assert_eq!(
            message_type_for_point("syscall/openat/enter"),
            None,
            "a point name carries a syscall suffix; the message type is open"
        );
        assert_eq!(
            message_type_for_point("syscall/open"),
            Some(T::MessageSyscallOpen as u16)
        );
        assert_eq!(
            message_type_name(T::MessageSentryExec as u16),
            "sentry/execve"
        );
    }

    #[test]
    fn oversized_header_is_rejected_without_panicking() {
        let mut bytes = encode_datagram(1, 0, &[0u8; 32]);
        bytes[0] = 0xff;
        bytes[1] = 0xff;
        assert!(Header::parse(&bytes).is_err());
    }
}
