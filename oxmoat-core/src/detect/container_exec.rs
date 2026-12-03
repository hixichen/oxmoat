//! G6: container exec from outside the container's own process tree.
//!
//! The kernel side emits `sched_process_exec`; user space fills in pid
//! namespace attribution from `/proc` (see DESIGN §5.7 and the M1 note in
//! §5.1). The decision itself is pure and lives here so it is tested on macOS.

use std::collections::HashMap;
use std::fmt;

use crate::event::Severity;

/// What the exec'd process's parent looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Injector {
    /// `runc`, `crun`, or `conmon`: an out-of-band exec driven through the
    /// container runtime (typically `kubectl exec` / `crictl exec`).
    ExecTooling,
    /// `nsenter` entered the container namespaces from the host.
    Nsenter,
    /// A host-side process we do not recognize.
    UnknownInjector,
}

impl Injector {
    /// Stable label for the injector kind used in events and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExecTooling => "kubectl/crictl exec",
            Self::Nsenter => "nsenter",
            Self::UnknownInjector => "unknown-injector",
        }
    }
}

impl fmt::Display for Injector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inputs needed to decide whether an exec came from outside the container.
///
/// All namespace values are inode numbers as read from `/proc/<pid>/ns/pid`
/// (0 means "unknown"). `vpid` is the pid inside the process's own pid
/// namespace (the last `NSpid` entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecObservation {
    pub pid: u32,
    pub ppid: u32,
    pub vpid: u32,
    pub pid_ns: u32,
    pub parent_pid_ns: u32,
    pub host_pid_ns: u32,
    pub parent_comm: String,
    pub exe: Option<String>,
    /// The kernel compared the pid-namespace inodes directly
    /// (`ExecEvent.flags & exec_flags::FROM_OUTSIDE`), so user space does not
    /// need `/proc/<pid>/ns` for the decision.
    pub kernel_from_outside: bool,
}

/// A positive detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub via: Injector,
    pub severity: Severity,
}

/// Decide whether `observation` is a container exec from outside.
///
/// Returns `None` (fail open) whenever attribution is incomplete. Container
/// **start** is identified by `vpid == 1` and is never an alert. A parent in
/// the same pid namespace is the application's own process tree and is also
/// not an alert.
#[must_use]
#[tracing::instrument(
    level = "debug",
    skip(observation, ignore_parent_comm),
    fields(pid = observation.pid, pid_ns = observation.pid_ns, vpid = observation.vpid)
)]
pub fn detect(observation: &ExecObservation, ignore_parent_comm: &[String]) -> Option<Finding> {
    if ignore_parent_comm
        .iter()
        .any(|ignored| ignored == &observation.parent_comm)
    {
        return None;
    }
    if observation.kernel_from_outside {
        // The kernel already established child pidns != host pidns and
        // parent pidns != child pidns; only container start is excluded.
        if observation.vpid <= 1 {
            return None;
        }
        return Some(Finding {
            via: classify(&observation.parent_comm),
            severity: Severity::High,
        });
    }
    if observation.pid_ns == 0 || observation.host_pid_ns == 0 || observation.parent_pid_ns == 0 {
        return None;
    }
    // Host process: not a container exec at all.
    if observation.pid_ns == observation.host_pid_ns {
        return None;
    }
    // vpid 0 means unknown; vpid 1 is the container init (container start).
    if observation.vpid <= 1 {
        return None;
    }
    // Parent lives in the same container: normal in-container process tree.
    if observation.parent_pid_ns == observation.pid_ns {
        return None;
    }
    Some(Finding {
        via: classify(&observation.parent_comm),
        severity: Severity::High,
    })
}

/// `detect`, scoped by the agent config's `containerExec` binary filters
/// (Tetragon `matchBinaries` translation).
#[must_use]
pub fn detect_with_filter(
    observation: &ExecObservation,
    filter: &crate::policy::ContainerExec,
) -> Option<Finding> {
    if let Some(exe) = &observation.exe {
        let path = std::path::Path::new(exe);
        if !filter.binaries.is_empty() && !crate::fswatch::matches(&filter.binaries, path) {
            return None;
        }
        if !filter.exclude_binaries.is_empty()
            && crate::fswatch::matches(&filter.exclude_binaries, path)
        {
            return None;
        }
    } else if !filter.binaries.is_empty() {
        return None;
    }
    detect(observation, &filter.ignore_parent_comm)
}

fn classify(parent_comm: &str) -> Injector {
    let comm = parent_comm.trim();
    if comm.starts_with("runc") || comm.starts_with("crun") || comm.starts_with("conmon") {
        Injector::ExecTooling
    } else if comm.starts_with("nsenter") {
        Injector::Nsenter
    } else {
        Injector::UnknownInjector
    }
}

/// pid -> `exec_session_id`, fed by exec, fork, and exit records so a whole
/// interactive session under a `kubectl exec` carries the same id.
#[derive(Debug)]
pub struct ExecSessions {
    next: u64,
    sessions: HashMap<u32, u64>,
}

impl Default for ExecSessions {
    fn default() -> Self {
        Self {
            next: 1,
            sessions: HashMap::new(),
        }
    }
}

impl ExecSessions {
    /// Empty session table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Session id for `pid`, starting a new session if it has none. Re-execing
    /// within an existing session keeps the original id.
    pub fn assign(&mut self, pid: u32) -> u64 {
        if let Some(id) = self.sessions.get(&pid) {
            return *id;
        }
        let id = self.next;
        self.next += 1;
        self.sessions.insert(pid, id);
        id
    }

    /// Session id previously assigned to `pid`, if any.
    #[must_use]
    pub fn get(&self, pid: u32) -> Option<u64> {
        self.sessions.get(&pid).copied()
    }

    /// A child of a tracked process inherits the session.
    pub fn on_fork(&mut self, parent: u32, child: u32) {
        if let Some(id) = self.get(parent) {
            self.sessions.insert(child, id);
        }
    }

    /// Forget the session assigned to the exiting `pid`.
    pub fn on_exit(&mut self, pid: u32) {
        self.sessions.remove(&pid);
    }

    /// Number of pids with a tracked session.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// True when no pid has a tracked session.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(
        vpid: u32,
        pid_ns: u32,
        parent_pid_ns: u32,
        parent_comm: &str,
    ) -> ExecObservation {
        ExecObservation {
            pid: 91822,
            ppid: 4100,
            vpid,
            pid_ns,
            parent_pid_ns,
            host_pid_ns: 4_026_531_836,
            parent_comm: parent_comm.into(),
            exe: Some("/bin/sh".into()),
            kernel_from_outside: false,
        }
    }

    #[test]
    fn host_process_is_ignored() {
        let obs = observation(91822, 4_026_531_836, 4_026_531_836, "runc");
        assert_eq!(detect(&obs, &[]), None);
    }

    #[test]
    fn container_start_is_ignored() {
        // Container init: vpid 1 even though the parent is on the host.
        let obs = observation(1, 4_026_560_000, 4_026_531_836, "runc:[2:INIT]");
        assert_eq!(detect(&obs, &[]), None);
    }

    #[test]
    fn in_container_parent_is_ignored() {
        let obs = observation(91822, 4_026_560_000, 4_026_560_000, "bash");
        assert_eq!(detect(&obs, &[]), None);
    }

    #[test]
    fn unknown_namespace_is_ignored() {
        let obs = observation(91822, 0, 0, "runc");
        assert_eq!(detect(&obs, &[]), None);
    }

    #[test]
    fn runc_exec_is_detected() {
        let obs = observation(91822, 4_026_560_000, 4_026_531_836, "runc:[2:INIT]");
        let finding = detect(&obs, &[]).unwrap();
        assert_eq!(finding.via, Injector::ExecTooling);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.via.as_str(), "kubectl/crictl exec");
    }

    #[test]
    fn crun_and_conmon_are_exec_tooling() {
        for comm in ["crun", "conmon", "runc"] {
            let obs = observation(91822, 1, 2, comm);
            assert_eq!(detect(&obs, &[]).unwrap().via, Injector::ExecTooling);
        }
    }

    #[test]
    fn nsenter_is_detected() {
        let obs = observation(91822, 1, 2, "nsenter");
        assert_eq!(detect(&obs, &[]).unwrap().via, Injector::Nsenter);
    }

    #[test]
    fn unknown_injector_is_detected() {
        let obs = observation(91822, 1, 2, "containerd-shim");
        assert_eq!(detect(&obs, &[]).unwrap().via, Injector::UnknownInjector);
    }

    #[test]
    fn kernel_flag_detects_without_proc_namespaces() {
        let mut obs = observation(91822, 0, 0, "runc:[2:INIT]");
        obs.kernel_from_outside = true;
        assert_eq!(detect(&obs, &[]).unwrap().via, Injector::ExecTooling);

        // Container start is still not an alert.
        obs.vpid = 1;
        assert_eq!(detect(&obs, &[]), None);
    }

    #[test]
    fn kernel_flag_respects_ignore_list() {
        let mut obs = observation(91822, 0, 0, "ci-runner");
        obs.kernel_from_outside = true;
        assert_eq!(detect(&obs, &["ci-runner".to_owned()]), None);
    }

    #[test]
    fn ignored_parent_comm_suppresses() {
        let obs = observation(91822, 1, 2, "ci-runner");
        assert_eq!(detect(&obs, &["ci-runner".to_owned()]), None);
    }

    #[test]
    fn sessions_inherit_and_expire() {
        let mut sessions = ExecSessions::new();
        let id = sessions.assign(100);
        assert_eq!(sessions.assign(100), id, "session is stable across exec");
        sessions.on_fork(100, 101);
        assert_eq!(sessions.get(101), Some(id));
        sessions.on_fork(101, 102);
        assert_eq!(sessions.get(102), Some(id));
        assert_ne!(sessions.assign(200), id);
        sessions.on_exit(100);
        assert_eq!(sessions.get(100), None);
        // Untracked children are not retroactively assigned.
        sessions.on_fork(100, 103);
        assert_eq!(sessions.get(103), None);
    }
}
