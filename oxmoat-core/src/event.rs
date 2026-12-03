//! The serializable event model written to the output sinks (DESIGN §8).
//!
//! Events are JSON Lines, versioned with `"v": 1`. Field names are part of the
//! external contract; keep them stable and additive.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use oxmoat_common::EventHeader;
use serde::{Deserialize, Serialize};

use crate::policy::Mode;

pub mod tetragon;

/// Schema version carried in every event.
pub const SCHEMA_VERSION: u8 = 1;

/// Event kinds from DESIGN §8. Kernel-only lifecycle records (`Fork`, `Exit`)
/// are not user-visible and therefore not part of this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Syscall,
    /// A 32-bit compat syscall (raw number; DESIGN §23.2).
    CompatSyscall,
    File,
    Exec,
    ContainerExec,
    Exit,
    SshAuth,
    SshSession,
    Agent,
    /// M11: a process outside the captured baseline (DESIGN §20).
    ProcessDrift,
    /// M11: a container-escape signal (DESIGN §21).
    ContainerEscape,
    /// M11: a socket entered LISTEN/bind (DESIGN §22).
    PortListen,
    /// M11: a listening socket disappeared (DESIGN §22).
    PortClose,
    /// M12: sampled cgroup egress decision (DESIGN §24.3).
    Egress,
    /// M12: sampled cgroup device-access decision (DESIGN §24.3).
    Device,
    /// M14: a gVisor sandbox started (DESIGN §26).
    Container,
    /// M14: a gVisor process lifecycle point (clone/fork, DESIGN §26).
    Process,
    /// M14: a gVisor network operation (DESIGN §26).
    Network,
    /// M15: a Firecracker jailer escape signal (DESIGN §27).
    FirecrackerEscape,
}

/// Whether the kernel observed or denied the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Observed,
    Blocked,
    /// The operation completed but the task was killed (32-bit guard).
    Killed,
}

impl Action {
    /// Convert to the kernel-shared `oxmoat_common::Action` value.
    #[must_use]
    pub const fn as_common(self) -> oxmoat_common::Action {
        match self {
            Self::Observed => oxmoat_common::Action::Observed,
            Self::Blocked => oxmoat_common::Action::Blocked,
            Self::Killed => oxmoat_common::Action::Killed,
        }
    }
}

/// Rule severity.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

/// Process identity attached to an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    pub comm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_id: Option<u64>,
    /// Inode of the process's active pid namespace (`task_active_pid_ns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_ns: Option<u32>,
    /// Inode of the process's mount namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnt_ns: Option<u32>,
}

impl Process {
    /// Base process record from the kernel header. User-space enrichment fills
    /// `exe`, `cmdline`, and the real parent after this.
    #[must_use]
    pub fn from_header(hdr: &EventHeader) -> Self {
        Self {
            pid: hdr.pid,
            ppid: hdr.ppid,
            tid: (hdr.tid != hdr.pid).then_some(hdr.tid),
            comm: bytes_to_string(&hdr.comm),
            exe: None,
            uid: Some(hdr.uid),
            gid: Some(hdr.gid),
            cmdline: None,
            cgroup_id: Some(hdr.cgroup_id),
            pid_ns: (hdr.pid_ns != 0).then_some(hdr.pid_ns),
            mnt_ns: (hdr.mnt_ns != 0).then_some(hdr.mnt_ns),
        }
    }
}

/// Parent process summary. Used by the container-exec detector so the event
/// identifies the injector (`runc`, `nsenter`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub comm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

/// Container attribution. `runtime` is `containerd`, `crio`, `docker`, or
/// `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub runtime: String,
}

impl From<crate::container::ContainerRef> for Container {
    fn from(value: crate::container::ContainerRef) -> Self {
        Self {
            id: value.id,
            runtime: value.runtime.to_string(),
        }
    }
}

/// Exec-specific payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecInfo {
    pub filename: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    /// PID inside the container's pid namespace (0 when unavailable).
    pub vpid: u32,
    /// `oxmoat_common::exec_flags` bits.
    pub flags: u32,
    /// `bprm->interp` when it differs from `filename` (binfmt_misc / qemu-user,
    /// DESIGN §23.7). Absent for native binaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interp: Option<String>,
}

/// Process identity that differed from the captured baseline (DESIGN §20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftInfo {
    pub reason: String,
    pub scope: String,
    pub exe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

/// Destination of a sampled cgroup egress decision (DESIGN §24.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetInfo {
    pub family: String,
    pub proto: String,
    pub addr: String,
    pub port: u16,
}

/// gVisor seccheck provenance (DESIGN §26). The sandbox is the source of these
/// events, not the host kernel; the context fields are the ones gVisor sends in
/// `gvisor.common.ContextData`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GvisorInfo {
    /// gVisor point name, e.g. `syscall/openat/enter`.
    pub point: String,
    /// Raw `MessageType` value from the wire header.
    pub message_type: u16,
    pub thread_id: i32,
    /// CLOCK_REALTIME start time of the thread, in nanoseconds.
    pub thread_start_time_ns: i64,
    pub group_id: i32,
    /// CLOCK_REALTIME start time of the thread group, in nanoseconds.
    pub group_start_time_ns: i64,
    pub cwd: String,
    /// Effective uid from the sandbox credentials (the `uid`/`gid` fields of
    /// `process` carry the real ids).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub euid: Option<u32>,
    /// The task originated from `runsc exec` / `kubectl exec`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_exec_session: bool,
}

/// Firecracker jail provenance attached to a `firecracker_escape` event
/// (DESIGN §27.2). The jail id comes from the jailer path and is the operator's
/// handle for the microVM; namespace inodes let an operator correlate the
/// event with `/proc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerInfo {
    pub jail: String,
    pub root: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// `filter` (2), `strict` (1), `disabled` (0), or absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnt_ns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_ns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_ns: Option<u32>,
}

/// One cgroup device-access decision (DESIGN §24.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// `char`, `block` or `any`.
    pub kind: String,
    pub major: u32,
    pub minor: u32,
    pub access: String,
}

/// Listening-socket detail (DESIGN §22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortInfo {
    pub proto: String,
    pub family: String,
    pub addr: String,
    pub port: u16,
    pub exposure: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns: Option<String>,
    #[serde(default)]
    pub allowed: bool,
}

/// One JSON Lines event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub v: u8,
    /// RFC 3339 UTC timestamp with millisecond precision.
    pub ts: String,
    pub kind: EventKind,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Attach method that produced the kernel record (`lsm`, `fentry`,
    /// `kprobe`, `tracepoint`, ...); DESIGN §14.3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub process: Process,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Parent>,
    /// Always present (may be `null`) so consumers see a stable shape.
    pub container: Option<Container>,
    pub host: String,
    /// Set when a `block`/`kill` rule fired in audit mode, or while
    /// enforcement was disabled by break-glass.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub would_block: bool,
    /// Enforcement was disabled by break-glass (SIGUSR1) when this record was
    /// produced. The kernel sets `header_flags::BREAK_GLASS` on the record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub break_glass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    /// Raw syscall number, set for `compat_syscall` (there is no name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall_nr: Option<u32>,
    /// Target architecture, set for `compat_syscall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<[u64; 6]>,
    /// Human-readable syscall arguments for the syscalls oxmoat knows how to
    /// decode (`ptrace` request, `mount`/`unshare`/`setns` flags).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall_args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_session_id: Option<u64>,
    /// Login user for `ssh_auth` / `ssh_session` (DESIGN §5.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Remote peer for `ssh_auth` / `ssh_session`, e.g. `127.0.0.1:50000`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rhost: Option<String>,
    /// `success` or `failure` for `ssh_auth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pam_func: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pam_retval: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Effective enforcement mode at the time the event was produced
    /// (DESIGN §16.1). `audit` means a block rule would have fired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Policy document that owns the rule (annotation or file stem).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Rung that made the decision (`lsm`, `fmod_ret`, `kprobe_override`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforce_method: Option<String>,
    /// `comm` before an exec replaced the process image (DESIGN §5.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_comm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook: Option<String>,
    /// Container-escape signal name (DESIGN §21).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// Free-form detail for drift/escape events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<DriftInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<PortInfo>,
    /// Why a verdict was not enforced (`break_glass`, `audit`, `downgraded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Destination of a sampled cgroup egress decision (DESIGN §24.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetInfo>,
    /// Target of a sampled cgroup device decision (DESIGN §24.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceInfo>,
    /// gVisor seccheck provenance (DESIGN §26); absent for host-kernel events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gvisor: Option<GvisorInfo>,
    /// Firecracker jail provenance (DESIGN §27); absent for other events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker: Option<FirecrackerInfo>,
}

impl Event {
    /// Start an event with the schema version, current time and `Observed` action.
    #[must_use]
    pub fn new(kind: EventKind, host: &str, process: Process) -> Self {
        Self {
            v: SCHEMA_VERSION,
            ts: format_timestamp(SystemTime::now()),
            kind,
            action: Action::Observed,
            severity: None,
            rule: None,
            source: None,
            op: None,
            path: None,
            process,
            parent: None,
            container: None,
            host: host.to_owned(),
            would_block: false,
            break_glass: false,
            syscall: None,
            syscall_nr: None,
            arch: None,
            args: None,
            syscall_args: None,
            exec: None,
            via: None,
            exec_session_id: None,
            user: None,
            rhost: None,
            result: None,
            pam_func: None,
            pam_retval: None,
            message: None,
            mode: None,
            policy: None,
            enforce_method: None,
            previous_comm: None,
            owner: None,
            runbook: None,
            signal: None,
            detail: None,
            drift: None,
            port: None,
            reason: None,
            net: None,
            device: None,
            gvisor: None,
            firecracker: None,
        }
    }

    /// Same as [`Event::new`] with the timestamp taken from a gVisor point
    /// (`ContextData.time_ns`, CLOCK_REALTIME nanoseconds).
    #[must_use]
    pub fn new_at_nanos(kind: EventKind, host: &str, process: Process, time_ns: i64) -> Self {
        let mut event = Self::new(kind, host, process);
        event.ts = format_timestamp_nanos(time_ns);
        event
    }
}

/// Format a CLOCK_REALTIME nanosecond count as RFC 3339 UTC with millisecond
/// precision (the event schema's timestamp).
#[must_use]
pub fn format_timestamp_nanos(time_ns: i64) -> String {
    let secs = time_ns.div_euclid(1_000_000_000);
    let millis = (time_ns.rem_euclid(1_000_000_000) / 1_000_000) as u32;
    format_timestamp_secs(secs, millis)
}

/// Whether an observed record should carry `would_block: true`.
///
/// True when the matching rule asked for `block`/`kill`, the kernel did not
/// deny the operation, and the reason was audit mode, a downgraded rule, or
/// break-glass. A denied record never carries `would_block` (it really was
/// blocked).
#[must_use]
pub fn would_block(
    blocked: bool,
    action: crate::policy::RuleAction,
    mode: crate::policy::Mode,
    downgraded: bool,
    break_glass: bool,
) -> bool {
    !blocked
        && action != crate::policy::RuleAction::Observe
        && (mode == crate::policy::Mode::Audit || downgraded || break_glass)
}

/// Mode to record on an event: what the kernel actually did, not what the agent's
/// mode is when user space gets round to the record. A runtime switch can land between
/// the kernel verdict and the ring-buffer read, so a `Blocked` record always reports
/// `enforce` and a break-glass record always reports `audit`; otherwise the current
/// per-rule mode is the best information available.
#[must_use]
pub fn effective_event_mode(
    blocked: bool,
    break_glass: bool,
    current: crate::policy::Mode,
) -> crate::policy::Mode {
    if blocked {
        crate::policy::Mode::Enforce
    } else if break_glass {
        crate::policy::Mode::Audit
    } else {
        current
    }
}

/// User-visible name for `oxmoat_common::file_event_op`.
#[must_use]
pub fn file_op_name(op: u32) -> &'static str {
    use oxmoat_common::file_event_op;
    match op {
        file_event_op::READ => "read",
        file_event_op::WRITE => "write",
        file_event_op::UNLINK => "unlink",
        file_event_op::RENAME => "rename",
        file_event_op::CHMOD => "chmod",
        file_event_op::CHOWN => "chown",
        file_event_op::CREATE => "create",
        file_event_op::TRUNCATE => "truncate",
        file_event_op::PATH_TRUNCATED => "path_truncated",
        _ => "unknown",
    }
}

/// Join a watched parent directory path with a new dentry name. The kernel
/// reports only the name for `inode_create`; the parent comes from the watch
/// map's inode→path index.
#[must_use]
pub fn join_child_path(parent: &str, name: &str) -> String {
    let parent = parent.trim_end_matches('/');
    if name.is_empty() {
        return parent.to_owned();
    }
    if name.starts_with('/') {
        return name.to_owned();
    }
    if parent.is_empty() {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// Decode a fixed-size, NUL-padded kernel string (`comm`, `filename`, ...).
#[must_use]
pub fn bytes_to_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Format a `SystemTime` as RFC 3339 UTC (`2026-11-29T22:10:01.123Z`).
#[must_use]
pub fn format_timestamp(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    format_timestamp_secs(duration.as_secs() as i64, duration.subsec_millis())
}

fn format_timestamp_secs(secs: i64, millis: u32) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's `civil_from_days`, for days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxmoat_common::consts::COMM_LEN;

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(format_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_timestamp(UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20.000Z"
        );
        assert_eq!(
            format_timestamp(UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_123)),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn process_from_header_trims_comm() {
        let mut comm = [0u8; COMM_LEN];
        comm[..3].copy_from_slice(b"cat");
        let hdr = EventHeader {
            kind: 3,
            action: 0,
            source: 0,
            flags: 0,
            ts_ns: 1,
            pid: 42,
            tid: 42,
            ppid: 1,
            uid: 0,
            gid: 0,
            _pad1: 0,
            cgroup_id: 99,
            mnt_ns: 0,
            pid_ns: 0,
            comm,
        };
        let process = Process::from_header(&hdr);
        assert_eq!(process.pid, 42);
        assert_eq!(process.ppid, 1);
        assert_eq!(process.comm, "cat");
        assert_eq!(process.tid, None);
        assert_eq!(process.cgroup_id, Some(99));
    }

    #[test]
    fn event_json_shape() {
        let process = Process {
            pid: 91822,
            ppid: 1,
            tid: None,
            comm: "sh".into(),
            exe: Some("/bin/sh".into()),
            uid: Some(0),
            gid: Some(0),
            cmdline: None,
            cgroup_id: None,
            pid_ns: None,
            mnt_ns: None,
        };
        let mut event = Event::new(EventKind::ContainerExec, "cp-1", process);
        event.severity = Some(Severity::High);
        event.rule = Some("container-exec".into());
        event.parent = Some(Parent {
            pid: Some(1234),
            comm: "runc:[2:INIT]".into(),
            exe: None,
        });
        event.container = Some(Container {
            id: "3f1c".into(),
            runtime: "containerd".into(),
        });
        event.via = Some("kubectl/crictl exec".into());

        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["kind"], "container_exec");
        assert_eq!(value["action"], "observed");
        assert_eq!(value["severity"], "high");
        assert_eq!(value["process"]["comm"], "sh");
        assert_eq!(value["parent"]["comm"], "runc:[2:INIT]");
        assert_eq!(value["container"]["runtime"], "containerd");
        // Omitted when false so the common case stays compact.
        assert!(value.get("would_block").is_none());

        let round_trip: Event = serde_json::from_value(value).unwrap();
        assert_eq!(round_trip, event);
    }

    #[test]
    fn joins_dentry_names_onto_parent_paths() {
        assert_eq!(
            join_child_path("/etc/kubernetes/pki", "ca.key"),
            "/etc/kubernetes/pki/ca.key"
        );
        assert_eq!(
            join_child_path("/etc/kubernetes/pki/", "ca.key"),
            "/etc/kubernetes/pki/ca.key"
        );
        assert_eq!(join_child_path("/", "ca.key"), "/ca.key");
        assert_eq!(join_child_path("/etc", "/absolute"), "/absolute");
        assert_eq!(join_child_path("/etc", ""), "/etc");
    }

    #[test]
    fn file_operation_names_cover_policy_ops() {
        use oxmoat_common::file_event_op;
        assert_eq!(file_op_name(file_event_op::CHOWN), "chown");
        assert_eq!(file_op_name(file_event_op::TRUNCATE), "truncate");
        assert_eq!(file_op_name(file_event_op::CHMOD), "chmod");
        assert_eq!(
            file_op_name(file_event_op::PATH_TRUNCATED),
            "path_truncated"
        );
        assert_eq!(file_op_name(u32::MAX), "unknown");
    }

    #[test]
    fn effective_event_mode_follows_the_kernel_verdict() {
        use crate::policy::Mode;
        // A block that raced a switch to audit still reports enforce.
        assert_eq!(
            effective_event_mode(true, false, Mode::Audit),
            Mode::Enforce
        );
        assert_eq!(effective_event_mode(true, true, Mode::Audit), Mode::Enforce);
        // Break-glass records were observed, whatever the configured mode.
        assert_eq!(
            effective_event_mode(false, true, Mode::Enforce),
            Mode::Audit
        );
        assert_eq!(
            effective_event_mode(false, false, Mode::Enforce),
            Mode::Enforce
        );
        assert_eq!(effective_event_mode(false, false, Mode::Audit), Mode::Audit);
    }

    #[test]
    fn would_block_covers_audit_downgrade_and_break_glass() {
        use crate::policy::{Mode, RuleAction};
        assert!(!would_block(
            false,
            RuleAction::Observe,
            Mode::Enforce,
            false,
            false
        ));
        assert!(
            !would_block(true, RuleAction::Block, Mode::Enforce, false, false),
            "a denied record really was blocked"
        );
        assert!(would_block(
            false,
            RuleAction::Block,
            Mode::Audit,
            false,
            false
        ));
        assert!(would_block(
            false,
            RuleAction::Block,
            Mode::Enforce,
            true,
            false
        ));
        assert!(would_block(
            false,
            RuleAction::Block,
            Mode::Enforce,
            false,
            true
        ));
        assert!(!would_block(
            true,
            RuleAction::Block,
            Mode::Enforce,
            false,
            true
        ));
    }

    #[test]
    fn null_container_is_explicit() {
        let event = Event::new(
            EventKind::Exec,
            "h",
            Process {
                pid: 1,
                ppid: 0,
                tid: None,
                comm: "x".into(),
                exe: None,
                uid: None,
                gid: None,
                cmdline: None,
                cgroup_id: None,
                pid_ns: None,
                mnt_ns: None,
            },
        );
        let value = serde_json::to_value(&event).unwrap();
        assert!(value["container"].is_null());
    }
}
