//! Decode ring-buffer records (the `#[repr(C)]` structs in `oxmoat-common`)
//! into typed Rust values.
//!
//! The decoder is pure and platform independent; the agent only hands it the
//! bytes from the `EVENTS` ring buffer.

use std::mem::size_of;

use oxmoat_common::{
    read_struct, CompatSyscallEvent, EventHeader, EventKind, ExecEvent, ExitEvent, FileEvent,
    FirecrackerEvent, ForkEvent, SshAuthEvent, SshSessionEvent, SyscallEvent,
};
use thiserror::Error;

/// A decoded kernel record.
///
/// Records stay inline: they are fixed-size `#[repr(C)]` copies from the ring
/// buffer, and boxing them would add an allocation to the event hot path.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Decoded {
    Syscall(SyscallEvent),
    /// A 32-bit compat syscall (raw number, no name; DESIGN §23.2).
    CompatSyscall(CompatSyscallEvent),
    Exec(ExecEvent),
    File(FileEvent),
    SshAuth(SshAuthEvent),
    SshSession(SshSessionEvent),
    Fork(ForkEvent),
    Exit(ExitEvent),
    Egress(oxmoat_common::EgressEvent),
    Device(oxmoat_common::DeviceEvent),
    /// Kernel-produced Firecracker jail signal (DESIGN §27).
    Firecracker(FirecrackerEvent),
    Agent(EventHeader),
}

impl Decoded {
    /// Stable name used in tracing fields and logs.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Syscall(_) => "syscall",
            Self::CompatSyscall(_) => "compat_syscall",
            Self::Exec(_) => "exec",
            Self::File(_) => "file",
            Self::SshAuth(_) => "ssh_auth",
            Self::SshSession(_) => "ssh_session",
            Self::Fork(_) => "fork",
            Self::Exit(_) => "exit",
            Self::Egress(_) => "egress",
            Self::Device(_) => "device",
            Self::Firecracker(_) => "firecracker",
            Self::Agent(_) => "agent",
        }
    }

    /// Shared event header carried by the decoded record.
    #[must_use]
    pub fn header(&self) -> &EventHeader {
        match self {
            Self::Syscall(event) => &event.hdr,
            Self::CompatSyscall(event) => &event.hdr,
            Self::Exec(event) => &event.hdr,
            Self::File(event) => &event.hdr,
            Self::SshAuth(event) => &event.hdr,
            Self::SshSession(event) => &event.hdr,
            Self::Fork(event) => &event.hdr,
            Self::Exit(event) => &event.hdr,
            Self::Egress(event) => &event.hdr,
            Self::Device(event) => &event.hdr,
            Self::Firecracker(event) => &event.hdr,
            Self::Agent(header) => header,
        }
    }
}

/// Error decoding one ring-buffer record into a typed event.
#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("event record is {got} bytes, need at least {need}")]
    Short { got: usize, need: usize },
    #[error("unknown event kind {0}")]
    UnknownKind(u16),
    #[error("event kind {0:?} has no user-space decoder")]
    Unsupported(EventKind),
}

/// Decode one complete ring-buffer record.
pub fn decode(bytes: &[u8]) -> Result<Decoded, DecodeError> {
    let header: EventHeader =
        read_struct(bytes).ok_or_else(|| short(bytes.len(), size_of::<EventHeader>()))?;
    let kind = EventKind::from_u16(header.kind).ok_or(DecodeError::UnknownKind(header.kind))?;
    match kind {
        EventKind::Syscall => Ok(Decoded::Syscall(read(bytes)?)),
        EventKind::CompatSyscall => Ok(Decoded::CompatSyscall(read(bytes)?)),
        EventKind::Exec => Ok(Decoded::Exec(read(bytes)?)),
        EventKind::File => Ok(Decoded::File(read(bytes)?)),
        EventKind::SshAuth => Ok(Decoded::SshAuth(read(bytes)?)),
        EventKind::SshSession => Ok(Decoded::SshSession(read(bytes)?)),
        EventKind::Fork => Ok(Decoded::Fork(read(bytes)?)),
        EventKind::Exit => Ok(Decoded::Exit(read(bytes)?)),
        EventKind::Egress => Ok(Decoded::Egress(read(bytes)?)),
        EventKind::Device => Ok(Decoded::Device(read(bytes)?)),
        EventKind::Firecracker => Ok(Decoded::Firecracker(read(bytes)?)),
        EventKind::Agent => Ok(Decoded::Agent(header)),
        EventKind::ContainerExec => Err(DecodeError::Unsupported(kind)),
    }
}

fn read<T: oxmoat_common::Plain>(bytes: &[u8]) -> Result<T, DecodeError> {
    read_struct(bytes).ok_or_else(|| short(bytes.len(), size_of::<T>()))
}

fn short(got: usize, need: usize) -> DecodeError {
    DecodeError::Short { got, need }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxmoat_common::{as_bytes, consts, exec_flags, Action, Mode, Scope};

    fn header(kind: EventKind) -> EventHeader {
        EventHeader {
            kind: kind as u16,
            action: Action::Observed as u8,
            source: oxmoat_common::event_source::TRACEPOINT,
            flags: 0,
            ts_ns: 7,
            pid: 100,
            tid: 100,
            ppid: 1,
            uid: 0,
            gid: 0,
            _pad1: 0,
            cgroup_id: 42,
            mnt_ns: 0,
            pid_ns: 0,
            comm: *b"bash\0\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    #[test]
    fn decodes_syscall_event() {
        let event = SyscallEvent {
            hdr: header(EventKind::Syscall),
            nr: 59,
            _pad: 0,
            args: [1, 2, 3, 4, 5, 6],
            strs: [[0; consts::SYSCALL_STR_BYTES]; consts::SYSCALL_STR_SLOTS],
        };
        let decoded = decode(as_bytes(&event)).unwrap();
        match decoded {
            Decoded::Syscall(decoded) => {
                assert_eq!(decoded.nr, 59);
                assert_eq!(decoded.args, [1, 2, 3, 4, 5, 6]);
                assert_eq!(decoded.hdr.pid, 100);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decodes_compat_syscall_event() {
        let event = CompatSyscallEvent {
            hdr: header(EventKind::CompatSyscall),
            nr: 26,
            _pad: 0,
        };
        let decoded = decode(as_bytes(&event)).unwrap();
        assert_eq!(decoded.kind(), "compat_syscall");
        match decoded {
            Decoded::CompatSyscall(decoded) => assert_eq!(decoded.nr, 26),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decodes_exec_event() {
        let mut exec = ExecEvent {
            hdr: header(EventKind::Exec),
            flags: exec_flags::FROM_OUTSIDE,
            vpid: 1,
            parent_comm: [0; consts::COMM_LEN],
            filename: [0; consts::FILENAME_BYTES],
            interp: [0; consts::FILENAME_BYTES],
        };
        exec.parent_comm[..4].copy_from_slice(b"runc");
        exec.filename[..7].copy_from_slice(b"/bin/sh");

        let decoded = decode(as_bytes(&exec)).unwrap();
        match decoded {
            Decoded::Exec(decoded) => {
                assert_eq!(decoded.flags, exec_flags::FROM_OUTSIDE);
                assert_eq!(decoded.vpid, 1);
                assert_eq!(crate::event::bytes_to_string(&decoded.parent_comm), "runc");
                assert_eq!(crate::event::bytes_to_string(&decoded.filename), "/bin/sh");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decodes_file_event() {
        let mut file = FileEvent {
            hdr: header(EventKind::File),
            op: oxmoat_common::file_event_op::WRITE,
            rule_id: 7,
            dev: 42,
            ino: 99,
            path: [0; consts::PATH_BYTES],
        };
        file.path[..13].copy_from_slice(b"/etc/pki/ca.k");
        match decode(as_bytes(&file)).unwrap() {
            Decoded::File(decoded) => {
                assert_eq!(decoded.op, oxmoat_common::file_event_op::WRITE);
                assert_eq!(decoded.rule_id, 7);
                assert_eq!((decoded.dev, decoded.ino), (42, 99));
                assert_eq!(
                    crate::event::bytes_to_string(&decoded.path),
                    "/etc/pki/ca.k"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decodes_fork_and_exit() {
        let fork = ForkEvent {
            hdr: header(EventKind::Fork),
            child_pid: 101,
            _pad: 0,
            child_comm: *b"sh\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        };
        match decode(as_bytes(&fork)).unwrap() {
            Decoded::Fork(decoded) => assert_eq!(decoded.child_pid, 101),
            other => panic!("unexpected {other:?}"),
        }

        let exit = ExitEvent {
            hdr: header(EventKind::Exit),
        };
        match decode(as_bytes(&exit)).unwrap() {
            Decoded::Exit(decoded) => assert_eq!(decoded.hdr.pid, 100),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decoded_kind_and_header_cover_every_variant() {
        let syscall = SyscallEvent {
            hdr: header(EventKind::Syscall),
            nr: 1,
            _pad: 0,
            args: [0; 6],
            strs: [[0; consts::SYSCALL_STR_BYTES]; consts::SYSCALL_STR_SLOTS],
        };
        let decoded = decode(as_bytes(&syscall)).unwrap();
        assert_eq!(decoded.kind(), "syscall");
        assert_eq!(decoded.header().pid, 100);

        let exec = ExecEvent {
            hdr: header(EventKind::Exec),
            flags: 0,
            vpid: 0,
            parent_comm: [0; consts::COMM_LEN],
            filename: [0; consts::FILENAME_BYTES],
            interp: [0; consts::FILENAME_BYTES],
        };
        assert_eq!(decode(as_bytes(&exec)).unwrap().kind(), "exec");

        let file = FileEvent {
            hdr: header(EventKind::File),
            op: 0,
            rule_id: 0,
            dev: 0,
            ino: 0,
            path: [0; consts::PATH_BYTES],
        };
        assert_eq!(decode(as_bytes(&file)).unwrap().kind(), "file");

        let fork = ForkEvent {
            hdr: header(EventKind::Fork),
            child_pid: 0,
            _pad: 0,
            child_comm: [0; consts::COMM_LEN],
        };
        assert_eq!(decode(as_bytes(&fork)).unwrap().kind(), "fork");

        let exit = ExitEvent {
            hdr: header(EventKind::Exit),
        };
        assert_eq!(decode(as_bytes(&exit)).unwrap().kind(), "exit");

        let session = SshSessionEvent {
            hdr: header(EventKind::SshSession),
        };
        let decoded = decode(as_bytes(&session)).unwrap();
        assert_eq!(decoded.kind(), "ssh_session");
        assert_eq!(decoded.header().kind, EventKind::SshSession as u16);

        let mut agent = header(EventKind::Agent);
        agent.pid = 7;
        let decoded = decode(as_bytes(&agent)).unwrap();
        assert_eq!(decoded.kind(), "agent");
        assert_eq!(decoded.header().pid, 7);
    }

    #[test]
    fn rejects_short_records() {
        let event = SyscallEvent {
            hdr: header(EventKind::Syscall),
            nr: 1,
            _pad: 0,
            args: [0; 6],
            strs: [[0; consts::SYSCALL_STR_BYTES]; consts::SYSCALL_STR_SLOTS],
        };
        let bytes = as_bytes(&event);
        let err = decode(&bytes[..size_of::<EventHeader>() + 4]).unwrap_err();
        assert!(matches!(err, DecodeError::Short { .. }), "{err}");
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn rejects_unknown_kind() {
        let mut header = header(EventKind::Exec);
        header.kind = 999;
        let err = decode(as_bytes(&header)).unwrap_err();
        assert!(matches!(err, DecodeError::UnknownKind(999)), "{err}");
    }

    #[test]
    fn header_only_kinds_decode() {
        let mut agent_header = header(EventKind::Agent);
        agent_header.uid = 1000;
        assert!(matches!(
            decode(as_bytes(&agent_header)).unwrap(),
            Decoded::Agent(header) if header.uid == 1000
        ));

        let session = SshSessionEvent {
            hdr: header(EventKind::SshSession),
        };
        assert!(matches!(
            decode(as_bytes(&session)).unwrap(),
            Decoded::SshSession(_)
        ));
    }

    #[test]
    fn common_enums_are_stable() {
        assert_eq!(Action::Observed as u8, 0);
        assert_eq!(Action::Blocked as u8, 1);
        assert_eq!(Mode::Audit as u8, 0);
        assert_eq!(Mode::Enforce as u8, 1);
        assert_eq!(Scope::All as u8, 0);
        assert_eq!(Scope::Containers as u8, 1);
        assert_eq!(Scope::Host as u8, 2);
    }
    #[test]
    fn decodes_cgroup_events() {
        let egress = oxmoat_common::EgressEvent {
            hdr: header(EventKind::Egress),
            family: 4,
            proto: 6,
            action: 1,
            _pad: 0,
            port: 443,
            rule: 7,
            addr: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            _pad2: [0; 4],
            _pad3: [0; 4],
        };
        match decode(as_bytes(&egress)).unwrap() {
            Decoded::Egress(decoded) => {
                assert_eq!(decoded.port, 443);
                assert_eq!(decoded.rule, 7);
                assert_eq!(decoded.addr[0], 10);
                assert_eq!(decoded.action, 1);
            }
            other => panic!("unexpected {other:?}"),
        }
        let device = oxmoat_common::DeviceEvent {
            hdr: header(EventKind::Device),
            access: 3,
            major: 1,
            minor: 3,
            action: 1,
            rule: 2,
            _pad: 0,
        };
        assert!(matches!(
            decode(as_bytes(&device)).unwrap(),
            Decoded::Device(decoded) if decoded.major == 1 && decoded.minor == 3
        ));
    }
    #[test]
    fn decodes_firecracker_event() {
        let mut event = FirecrackerEvent {
            hdr: header(EventKind::Firecracker),
            signal: oxmoat_common::firecracker_signal::FILE_ESCAPE,
            _pad: 0,
            detail1: 10,
            detail2: 20,
            path: [0u8; consts::PATH_BYTES],
        };
        event.path[..4].copy_from_slice(b"/etc");
        let decoded = decode(as_bytes(&event)).unwrap();
        match decoded {
            Decoded::Firecracker(event) => {
                assert_eq!(event.signal, oxmoat_common::firecracker_signal::FILE_ESCAPE);
                assert_eq!(event.detail1, 10);
                assert_eq!(&event.path[..4], b"/etc");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
