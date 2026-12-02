//! Container-escape signals (DESIGN §21).
//!
//! The kernel and `/proc` attribution layer feeds a [`Observation`]; the
//! decision whether it constitutes an escape attempt is pure and lives here so
//! it is unit-tested on any host OS. Host-only activity never alerts: an
//! observation must look like it comes from a container (or carry a container
//! id for the four signals that accept it) before anything fires.

use serde::{Deserialize, Serialize};

use crate::event::Severity;
use crate::policy::RuleAction;

/// Upper bound for the human-readable detail attached to a [`Finding`].
pub const MAX_DETAIL_CHARS: usize = 256;

/// The kind of escape signal that matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    /// `setns`/`unshare` moved the task into another (host) namespace.
    HostNamespace,
    /// Container task that already shares the host mount namespace.
    EscapedProcess,
    /// `mount`/`umount2` from a container task.
    ContainerMount,
    /// Write to a host-escape knob (`core_pattern`, `modprobe`, `release_agent`, ...).
    HostControlWrite,
    /// `open_by_handle_at`, the "shocker" breakout.
    OpenByHandle,
    /// Access to a container runtime socket or kubelet directory.
    RuntimeSocket,
    /// `/proc/1/root`, another pid namespace's `/proc/<pid>/root` or `/proc/<pid>/mem`.
    HostProcAccess,
    /// Kernel attack surface (`init_module`, `bpf`, `kexec_load`, ...).
    KernelSurface,
    /// Privileged capability use (observed only; too broad to block).
    PrivilegedCapability,
}

impl Signal {
    /// Stable identifier used in events and metric labels.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostNamespace => "host_namespace",
            Self::EscapedProcess => "escaped_process",
            Self::ContainerMount => "container_mount",
            Self::HostControlWrite => "host_control_write",
            Self::OpenByHandle => "open_by_handle",
            Self::RuntimeSocket => "runtime_socket",
            Self::HostProcAccess => "host_proc_access",
            Self::KernelSurface => "kernel_surface",
            Self::PrivilegedCapability => "privileged_capability",
        }
    }

    /// Severity assigned to the signal (DESIGN §21).
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::HostNamespace
            | Self::EscapedProcess
            | Self::HostControlWrite
            | Self::OpenByHandle => Severity::Critical,
            Self::ContainerMount
            | Self::RuntimeSocket
            | Self::HostProcAccess
            | Self::KernelSurface => Severity::High,
            Self::PrivilegedCapability => Severity::Medium,
        }
    }

    /// Whether enforcement may deny the operation by default. Capability use
    /// is observe-only: blocking `capable` is far too broad.
    #[must_use]
    pub const fn default_blockable(self) -> bool {
        !matches!(self, Self::PrivilegedCapability)
    }
}

/// `containerEscape` detector configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContainerEscape {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: RuleAction,
}

impl Default for ContainerEscape {
    fn default() -> Self {
        Self {
            enabled: true,
            action: RuleAction::Observe,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Everything the detector needs to know about one task/task event.
///
/// Namespace values are inode numbers from `/proc/<pid>/ns/*`; `0` means
/// "unknown". The `host_*` fields are the host's namespace inodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observation {
    /// The attribution layer decided this task lives in a container.
    pub in_container: bool,
    pub mnt_ns: u32,
    pub host_mnt_ns: u32,
    pub pid_ns: u32,
    pub host_pid_ns: u32,
    pub container_id: Option<String>,
    /// Syscall name as decoded by oxmoat (`setns`, `unshare`, `mount`,
    /// `open_by_handle_at`, `init_module`, ...).
    pub syscall: Option<String>,
    /// Decoded file path from a file event or a syscall string argument.
    pub path: Option<String>,
    /// The syscall's target pid belongs to a different pid namespace than the
    /// task.
    pub target_outside_pid_ns: bool,
}

/// A positive detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub signal: Signal,
    pub detail: String,
}

/// Syscalls that move a task into another namespace.
const NAMESPACE_SYSCALLS: &[&str] = &["setns", "unshare"];
/// Mount-related syscalls.
const MOUNT_SYSCALLS: &[&str] = &["mount", "umount2"];
/// Kernel attack-surface syscalls.
const KERNEL_SYSCALLS: &[&str] = &[
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "kexec_load",
    "keyctl",
    "userfaultfd",
];

/// Container runtime sockets (exact path matches).
const RUNTIME_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/run/crio/crio.sock",
];

/// Host-escape write targets (exact path matches).
const HOST_CONTROL_PATHS: &[&str] = &[
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/sys/kernel/uevent_helper",
];

/// Whether the observation is clearly a container task from namespace
/// attribution.
fn clearly_in_container(observation: &Observation) -> bool {
    observation.in_container
        || (observation.mnt_ns != 0
            && observation.host_mnt_ns != 0
            && observation.mnt_ns != observation.host_mnt_ns)
}

/// The four signals that also accept a host process as long as the attribution
/// layer assigned it a container id.
fn is_container_context(observation: &Observation) -> bool {
    clearly_in_container(observation) || observation.container_id.is_some()
}

fn finding(signal: Signal, detail: String) -> Finding {
    let detail = if detail.chars().count() > MAX_DETAIL_CHARS {
        detail.chars().take(MAX_DETAIL_CHARS).collect()
    } else {
        detail
    };
    Finding { signal, detail }
}

/// Decide whether `observation` is a container-escape signal.
///
/// Returns `None` (fail open) unless the observation can be attributed to a
/// container or the active signal accepts a container id. First match wins.
#[must_use]
#[tracing::instrument(
    level = "debug",
    skip(observation, config),
    fields(in_container = observation.in_container, container_id = ?observation.container_id)
)]
pub fn detect(observation: &Observation, config: &ContainerEscape) -> Option<Finding> {
    if !config.enabled {
        return None;
    }
    let in_container = clearly_in_container(observation);
    let container_context = is_container_context(observation);

    // Host-only activity: nothing can fire.
    if !in_container && observation.container_id.is_none() {
        return None;
    }

    // Escaped process: cgroup says container, namespaces say host.
    if in_container
        && observation.mnt_ns != 0
        && observation.host_mnt_ns != 0
        && observation.mnt_ns == observation.host_mnt_ns
    {
        return Some(finding(
            Signal::EscapedProcess,
            "container task shares the host mount namespace".to_owned(),
        ));
    }

    if in_container {
        match observation.syscall.as_deref() {
            Some(syscall) if NAMESPACE_SYSCALLS.contains(&syscall) => {
                return Some(finding(
                    Signal::HostNamespace,
                    format!("container task called {syscall}"),
                ));
            }
            Some(syscall) if MOUNT_SYSCALLS.contains(&syscall) => {
                return Some(finding(
                    Signal::ContainerMount,
                    format!("container task called {syscall}"),
                ));
            }
            Some("open_by_handle_at") => {
                return Some(finding(
                    Signal::OpenByHandle,
                    "container task called open_by_handle_at".to_owned(),
                ));
            }
            _ => {}
        }
    }

    // Kernel surface accepts a container id on an otherwise host-looking task.
    if container_context {
        match observation.syscall.as_deref() {
            Some(syscall) if KERNEL_SYSCALLS.contains(&syscall) => {
                return Some(finding(
                    Signal::KernelSurface,
                    format!("container task called {syscall}"),
                ));
            }
            _ => {}
        }
    }

    if container_context {
        match observation.path.as_deref() {
            Some(path) if is_host_control_path(path) => {
                return Some(finding(
                    Signal::HostControlWrite,
                    format!("write to host control knob {path}"),
                ));
            }
            Some(path) if is_runtime_socket(path) => {
                return Some(finding(
                    Signal::RuntimeSocket,
                    format!("access to runtime socket {path}"),
                ));
            }
            Some(path) => {
                if let Some(kind) = proc_escape_path(path, observation.target_outside_pid_ns) {
                    return Some(finding(
                        Signal::HostProcAccess,
                        format!("container task accessed {kind} {path}"),
                    ));
                }
            }
            None => {}
        }
    }

    if container_context
        && observation.target_outside_pid_ns
        && observation.syscall.as_deref() == Some("ptrace")
    {
        return Some(finding(
            Signal::HostProcAccess,
            "container task ptraced a process outside its pid namespace".to_owned(),
        ));
    }

    None
}

fn is_host_control_path(path: &str) -> bool {
    HOST_CONTROL_PATHS.contains(&path) || path.ends_with("/release_agent")
}

fn is_runtime_socket(path: &str) -> bool {
    RUNTIME_SOCKETS.contains(&path)
        || path == "/var/lib/kubelet"
        || path.strip_prefix("/var/lib/kubelet/").is_some()
}

/// Classify `/proc/<pid>/{root,mem}` paths. Returns the path kind on a match.
///
/// `/proc/1/root` (and below) always counts. Other pids only when the target
/// lives outside the task's pid namespace; `/proc/<pid>/mem` additionally
/// needs that flag.
fn proc_escape_path(path: &str, target_outside_pid_ns: bool) -> Option<&'static str> {
    let rest = path.strip_prefix("/proc/")?;
    let (pid_segment, tail) = match rest.split_once('/') {
        Some((pid, tail)) => (pid, tail),
        None => return None,
    };
    if pid_segment.is_empty() || !pid_segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let is_pid_one = pid_segment == "1";
    if tail == "root" || tail.starts_with("root/") {
        if is_pid_one || target_outside_pid_ns {
            return Some("root");
        }
        return None;
    }
    if tail == "mem" && target_outside_pid_ns {
        return Some("mem");
    }
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn container() -> Observation {
        Observation {
            in_container: true,
            mnt_ns: 4026531840,
            host_mnt_ns: 4026531841,
            pid_ns: 4026531836,
            host_pid_ns: 4026531837,
            ..Observation::default()
        }
    }

    fn host() -> Observation {
        Observation {
            in_container: false,
            mnt_ns: 4026531841,
            host_mnt_ns: 4026531841,
            pid_ns: 4026531837,
            host_pid_ns: 4026531837,
            ..Observation::default()
        }
    }

    fn signal(observation: &Observation) -> Option<Signal> {
        detect(observation, &ContainerEscape::default()).map(|found| found.signal)
    }

    #[test]
    fn disabled_config_returns_none() {
        let config = ContainerEscape {
            enabled: false,
            action: RuleAction::Observe,
        };
        let observation = container();
        assert_eq!(detect(&observation, &config), None);
    }

    #[test]
    fn host_process_does_not_fire() {
        let mut observation = host();
        observation.syscall = Some("setns".to_owned());
        observation.path = Some("/proc/1/root".to_owned());
        assert_eq!(signal(&observation), None);
    }

    #[test]
    fn mnt_ns_mismatch_alone_counts_as_container() {
        let observation = Observation {
            mnt_ns: 111,
            host_mnt_ns: 222,
            syscall: Some("setns".to_owned()),
            ..Observation::default()
        };
        assert_eq!(signal(&observation), Some(Signal::HostNamespace));
    }

    #[test]
    fn escaped_process_positive_and_negative() {
        let mut observation = container();
        observation.mnt_ns = observation.host_mnt_ns;
        assert_eq!(signal(&observation), Some(Signal::EscapedProcess));

        let in_container = container();
        assert_eq!(signal(&in_container), None);
    }

    #[test]
    fn host_namespace_positive_and_negative() {
        let mut observation = container();
        observation.syscall = Some("unshare".to_owned());
        assert_eq!(signal(&observation), Some(Signal::HostNamespace));

        let mut negative = container();
        negative.syscall = Some("mkdir".to_owned());
        assert_eq!(signal(&negative), None);
    }

    #[test]
    fn container_mount_positive_and_negative() {
        let mut observation = container();
        observation.syscall = Some("mount".to_owned());
        assert_eq!(signal(&observation), Some(Signal::ContainerMount));

        let mut negative = container();
        negative.syscall = Some("chdir".to_owned());
        assert_eq!(signal(&negative), None);
    }

    #[test]
    fn open_by_handle_positive_and_negative() {
        let mut observation = container();
        observation.syscall = Some("open_by_handle_at".to_owned());
        assert_eq!(signal(&observation), Some(Signal::OpenByHandle));

        let mut negative = container();
        negative.syscall = Some("openat".to_owned());
        assert_eq!(signal(&negative), None);
    }

    #[test]
    fn host_control_write_positive_and_negative() {
        let mut observation = container();
        observation.path = Some("/proc/sys/kernel/core_pattern".to_owned());
        assert_eq!(signal(&observation), Some(Signal::HostControlWrite));

        let mut release_agent = container();
        release_agent.path = Some("/sys/fs/cgroup/rdma/release_agent".to_owned());
        assert_eq!(signal(&release_agent), Some(Signal::HostControlWrite));

        let mut negative = container();
        negative.path = Some("/etc/passwd".to_owned());
        assert_eq!(signal(&negative), None);
    }

    #[test]
    fn runtime_socket_positive_and_negative() {
        let mut observation = container();
        observation.path = Some("/run/docker.sock".to_owned());
        assert_eq!(signal(&observation), Some(Signal::RuntimeSocket));

        let mut kubelet = container();
        kubelet.path = Some("/var/lib/kubelet/pods/abc/volumes".to_owned());
        assert_eq!(signal(&kubelet), Some(Signal::RuntimeSocket));

        let mut negative = container();
        negative.path = Some("/run/not-a-runtime.sock".to_owned());
        assert_eq!(signal(&negative), None);
    }

    #[test]
    fn host_proc_access_positive_and_negative() {
        let mut pid_one = container();
        pid_one.path = Some("/proc/1/root".to_owned());
        assert_eq!(signal(&pid_one), Some(Signal::HostProcAccess));

        let mut outside = container();
        outside.path = Some("/proc/4242/root/etc/shadow".to_owned());
        outside.target_outside_pid_ns = true;
        assert_eq!(signal(&outside), Some(Signal::HostProcAccess));

        let mut mem = container();
        mem.path = Some("/proc/4242/mem".to_owned());
        mem.target_outside_pid_ns = true;
        assert_eq!(signal(&mem), Some(Signal::HostProcAccess));

        let mut negative = container();
        negative.path = Some("/proc/4242/root".to_owned());
        assert_eq!(signal(&negative), None);

        let mut ptrace = container();
        ptrace.syscall = Some("ptrace".to_owned());
        ptrace.target_outside_pid_ns = true;
        assert_eq!(signal(&ptrace), Some(Signal::HostProcAccess));

        let mut local_ptrace = container();
        local_ptrace.syscall = Some("ptrace".to_owned());
        assert_eq!(signal(&local_ptrace), None);
    }

    #[test]
    fn kernel_surface_positive_and_negative() {
        for syscall in [
            "init_module",
            "finit_module",
            "delete_module",
            "bpf",
            "kexec_load",
            "keyctl",
            "userfaultfd",
        ] {
            let mut observation = container();
            observation.syscall = Some(syscall.to_owned());
            assert_eq!(signal(&observation), Some(Signal::KernelSurface));
        }

        let mut negative = container();
        negative.syscall = Some("read".to_owned());
        assert_eq!(signal(&negative), None);
    }

    #[test]
    fn container_id_extends_the_four_host_allowed_signals() {
        let mut observation = host();
        observation.container_id = Some("c0ffee".to_owned());
        observation.syscall = Some("bpf".to_owned());
        assert_eq!(signal(&observation), Some(Signal::KernelSurface));

        let mut mount = host();
        mount.container_id = Some("c0ffee".to_owned());
        mount.syscall = Some("mount".to_owned());
        assert_eq!(signal(&mount), None);
    }

    #[test]
    fn syscall_names_are_case_sensitive() {
        let mut observation = container();
        observation.syscall = Some("SETNS".to_owned());
        assert_eq!(signal(&observation), None);

        let mut mixed = container();
        mixed.syscall = Some("Init_module".to_owned());
        assert_eq!(signal(&mixed), None);
    }

    #[test]
    fn detail_is_bounded() {
        let mut observation = container();
        observation.path = Some(format!("/var/lib/kubelet/{}", "a".repeat(4000)));
        let found = detect(&observation, &ContainerEscape::default()).expect("runtime socket");
        assert!(found.detail.chars().count() <= MAX_DETAIL_CHARS);
    }

    #[test]
    fn severity_and_blockability_mapping() {
        use Severity::{Critical, High, Medium};
        let expected = [
            (Signal::HostNamespace, Critical, true),
            (Signal::EscapedProcess, Critical, true),
            (Signal::ContainerMount, High, true),
            (Signal::HostControlWrite, Critical, true),
            (Signal::OpenByHandle, Critical, true),
            (Signal::RuntimeSocket, High, true),
            (Signal::HostProcAccess, High, true),
            (Signal::KernelSurface, High, true),
            (Signal::PrivilegedCapability, Medium, false),
        ];
        for (signal, severity, blockable) in expected {
            assert_eq!(signal.severity(), severity, "{signal:?}");
            assert_eq!(signal.default_blockable(), blockable, "{signal:?}");
        }
    }

    #[test]
    fn signal_names_round_trip() {
        assert_eq!(Signal::HostNamespace.as_str(), "host_namespace");
        assert_eq!(Signal::OpenByHandle.as_str(), "open_by_handle");
        let json = serde_json::to_string(&Signal::HostProcAccess).expect("serialize");
        assert_eq!(json, "\"host_proc_access\"");
        let back: Signal = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, Signal::HostProcAccess);
    }

    #[test]
    fn default_config_is_enabled_observe() {
        let config = ContainerEscape::default();
        assert!(config.enabled);
        assert_eq!(config.action, RuleAction::Observe);
    }

    proptest! {
        #[test]
        fn arbitrary_observation_never_panics(
            in_container in any::<bool>(),
            mnt_ns in any::<u32>(),
            host_mnt_ns in any::<u32>(),
            pid_ns in any::<u32>(),
            host_pid_ns in any::<u32>(),
            container_id in any::<Option<String>>(),
            syscall in any::<Option<String>>(),
            path in any::<Option<String>>(),
            target_outside_pid_ns in any::<bool>(),
        ) {
            let observation = Observation {
                in_container,
                mnt_ns,
                host_mnt_ns,
                pid_ns,
                host_pid_ns,
                container_id,
                syscall,
                path,
                target_outside_pid_ns,
            };
            if let Some(found) = detect(&observation, &ContainerEscape::default()) {
                prop_assert!(found.detail.chars().count() <= MAX_DETAIL_CHARS);
                prop_assert!(!found.detail.is_empty());
            }
        }
    }
}
