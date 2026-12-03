//! Firecracker jailer escape detection (DESIGN §27).
//!
//! Firecracker is normally run under its `jailer`: the jailer creates
//! `<chroot_base>/<exec_name>/<id>/root`, pivots into it, drops uid/gid and
//! execs the VMM. A VMM never forks, never execs, never mounts and never
//! changes credentials. The detectors below turn those invariants into
//! signals over the identical event stream the rest of the agent consumes.
//!
//! Everything in this module is pure: `/proc` and kernel records are parsed
//! into owned values by the agent, so the identity and detector decisions are
//! unit-tested on macOS. Unknown jail state never alerts.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::event::Severity;

/// Maximum number of jails tracked at once (DESIGN §27.1). Oldest entries are
/// evicted first; the bound keeps the agent's memory flat on a busy host.
pub const JAIL_TABLE_CAPACITY: usize = 256;
/// Largest jail id accepted from a path or `--id=` argument.
pub const MAX_JAIL_ID_BYTES: usize = 64;
/// Upper bound for the human-readable evidence attached to a finding.
pub const MAX_DETAIL_CHARS: usize = 256;

/// The ten escape signals from DESIGN §27.2, plus the jailer's own
/// configuration weakness (F7 seccomp disabled / no pid namespace).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    /// F1: a jailed task (or a descendant) executed a program.
    Exec,
    /// F2: a jailed task created a new process (not a thread).
    Fork,
    /// F3: a file open/exec/mmap outside the jail root.
    FileEscape,
    /// F4: credential change or capability gain.
    CredentialChange,
    /// F5: namespace, mount or root change after the VMM started.
    NamespaceChange,
    /// F6: a syscall a VMM never needs (ptrace, bpf, modules, ...).
    DangerousSyscall,
    /// F7: seccomp missing on a thread, `--no-seccomp`, or a delivered SIGSYS.
    Seccomp,
    /// F8: AF_INET/AF_INET6/AF_PACKET/AF_NETLINK socket use.
    Network,
    /// F9: cgroup or namespace drift after registration.
    Drift,
    /// F10: a host task tampering with a jail.
    HostTamper,
    /// Jailer configuration weakness (uid 0 / no `--new-pid-ns`); info.
    JailerConfig,
}

impl Signal {
    /// Stable rule id used in events and metrics.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::Exec => "firecracker-exec",
            Self::Fork => "firecracker-fork",
            Self::FileEscape => "firecracker-file-escape",
            Self::CredentialChange => "firecracker-credential",
            Self::NamespaceChange => "firecracker-namespace",
            Self::DangerousSyscall => "firecracker-syscall",
            Self::Seccomp => "firecracker-seccomp",
            Self::Network => "firecracker-network",
            Self::Drift => "firecracker-drift",
            Self::HostTamper => "firecracker-host-tamper",
            Self::JailerConfig => "firecracker-jailer-config",
        }
    }

    /// Stable signal label used in events and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "F1_exec",
            Self::Fork => "F2_fork",
            Self::FileEscape => "F3_file_escape",
            Self::CredentialChange => "F4_credential_change",
            Self::NamespaceChange => "F5_namespace_change",
            Self::DangerousSyscall => "F6_dangerous_syscall",
            Self::Seccomp => "F7_seccomp",
            Self::Network => "F8_network",
            Self::Drift => "F9_drift",
            Self::HostTamper => "F10_host_tamper",
            Self::JailerConfig => "jailer_config",
        }
    }

    /// DESIGN §27.2 severity.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::Exec | Self::FileEscape | Self::CredentialChange | Self::NamespaceChange => {
                Severity::Critical
            }
            Self::Seccomp => Severity::High,
            Self::Fork | Self::DangerousSyscall | Self::Network | Self::HostTamper => {
                Severity::High
            }
            Self::Drift => Severity::Critical,
            Self::JailerConfig => Severity::Info,
        }
    }

    /// Whether the kernel can veto the operation on kernels with BPF LSM.
    /// F1 uses `bprm_check_security`, F3 `file_open`, F5 is kill-only from
    /// `sys_enter` (the current syscall may complete).
    #[must_use]
    pub const fn enforcement(self) -> Enforcement {
        match self {
            Self::Exec => Enforcement::DenyExec,
            Self::FileEscape => Enforcement::DenyFile,
            Self::NamespaceChange => Enforcement::Kill,
            _ => Enforcement::Observe,
        }
    }
}

/// What the ladder can do for a signal (DESIGN §16, §27.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// `lsm/bprm_check_security` returns `-EPERM`.
    DenyExec,
    /// `lsm/file_open` returns `-EPERM`.
    DenyFile,
    /// `sys_enter` sends SIGKILL; the current syscall may complete.
    Kill,
    /// Audit only.
    Observe,
}

/// `firecracker:` section of the agent config (DESIGN §27.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Firecracker {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Directories the jailer was told to use (`--chroot-base-dir`, default
    /// `/srv/jailer`). Nested bases are matched component-wise.
    #[serde(default = "default_chroot_base_dirs")]
    pub chroot_base_dirs: Vec<PathBuf>,
    /// Accepted `<exec_name>` path components (the jailer's exec file name).
    #[serde(default = "default_exec_names")]
    pub exec_names: Vec<String>,
    /// Device paths a jailed VMM may open outside its own tree.
    #[serde(default = "default_allowed_devices")]
    pub allowed_devices: Vec<PathBuf>,
    /// Extra absolute paths a jailed VMM may open (operator allow-list).
    #[serde(default)]
    pub allow_paths: Vec<PathBuf>,
    /// Permit `userfaultfd` (needed by some snapshot/restore setups).
    #[serde(default)]
    pub allow_userfaultfd: bool,
    /// Emit F7 when `--no-seccomp` is in argv even if every thread filters.
    #[serde(default = "default_true")]
    pub require_seccomp: bool,
}

impl Default for Firecracker {
    fn default() -> Self {
        Self {
            enabled: true,
            chroot_base_dirs: default_chroot_base_dirs(),
            exec_names: default_exec_names(),
            allowed_devices: default_allowed_devices(),
            allow_paths: Vec::new(),
            allow_userfaultfd: false,
            require_seccomp: true,
        }
    }
}

const fn default_true() -> bool {
    true
}

fn default_chroot_base_dirs() -> Vec<PathBuf> {
    vec![PathBuf::from("/srv/jailer")]
}

fn default_exec_names() -> Vec<String> {
    vec!["firecracker".to_owned()]
}

fn default_allowed_devices() -> Vec<PathBuf> {
    [
        "/dev/kvm",
        "/dev/net/tun",
        "/dev/nitro_enclaves",
        "/dev/userfaultfd",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

impl Firecracker {
    /// Cross-field validation (called by `AgentConfig::validate`).
    pub fn validate(&self) -> Result<(), String> {
        if self.chroot_base_dirs.is_empty() {
            return Err("firecracker.chrootBaseDirs must list at least one directory".to_owned());
        }
        for (index, dir) in self.chroot_base_dirs.iter().enumerate() {
            if !is_normal_absolute(dir) {
                return Err(format!(
                    "firecracker.chrootBaseDirs[{index}] {:?} must be an absolute path without `.` or `..`",
                    dir.display()
                ));
            }
        }
        if self.exec_names.is_empty() {
            return Err("firecracker.execNames must list at least one name".to_owned());
        }
        for (index, name) in self.exec_names.iter().enumerate() {
            if name.is_empty()
                || name.contains('/')
                || name == "."
                || name == ".."
                || name.len() > MAX_JAIL_ID_BYTES
            {
                return Err(format!(
                    "firecracker.execNames[{index}] {name:?} must be one path component"
                ));
            }
        }
        for (index, path) in self.allow_paths.iter().enumerate() {
            if !is_normal_absolute(path) {
                return Err(format!(
                    "firecracker.allowPaths[{index}] {:?} must be an absolute path without `.` or `..`",
                    path.display()
                ));
            }
        }
        for (index, path) in self.allowed_devices.iter().enumerate() {
            if !is_normal_absolute(path) {
                return Err(format!(
                    "firecracker.allowedDevices[{index}] {:?} must be an absolute path without `.` or `..`",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    /// Whether a path is one of the configured device nodes.
    #[must_use]
    pub fn is_allowed_device(&self, path: &str) -> bool {
        self.allowed_devices
            .iter()
            .any(|device| device.as_os_str() == path)
    }

    /// Whether a path is one of the configured operator allow-list entries.
    #[must_use]
    pub fn is_allowed_path(&self, path: &str) -> bool {
        self.allow_paths
            .iter()
            .any(|allowed| allowed.as_os_str() == path)
    }
}

fn is_normal_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                Component::RootDir | Component::Normal(_) | Component::Prefix(_)
            )
        })
}

/// `/proc/<pid>/status` fields the detectors use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcStatus {
    pub pid: Option<u32>,
    pub tgid: Option<u32>,
    pub name: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// `Seccomp:` 0 = disabled, 1 = strict, 2 = filter.
    pub seccomp: Option<u8>,
}

/// Parse the subset of `/proc/<pid>/status` used by the identity table.
#[must_use]
pub fn parse_status(text: &str) -> ProcStatus {
    let mut status = ProcStatus::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Pid" => status.pid = value.parse().ok(),
            "Tgid" => status.tgid = value.parse().ok(),
            "Name" => status.name = Some(value.to_owned()),
            "Uid" => status.uid = value.split_whitespace().next().and_then(|v| v.parse().ok()),
            "Gid" => status.gid = value.split_whitespace().next().and_then(|v| v.parse().ok()),
            "Seccomp" => status.seccomp = value.parse().ok(),
            _ => {}
        }
    }
    status
}

/// `ns` inode from a `/proc/<pid>/ns/<kind>` value such as `mnt:[4026531840]`.
#[must_use]
pub fn parse_ns_inode(value: &str) -> Option<u32> {
    let start = value.find('[')? + 1;
    let end = value[start..].find(']')? + start;
    value[start..end].parse().ok()
}

/// One cgroup line: hierarchy id, controller list and path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupLine {
    pub hierarchy: u32,
    pub controllers: String,
    pub path: String,
}

/// Parse `/proc/<pid>/cgroup` (v1 lines and the v2 single line).
#[must_use]
pub fn parse_cgroup(text: &str) -> Vec<CgroupLine> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ':');
            let hierarchy = parts.next()?.parse().ok()?;
            let controllers = parts.next()?.to_owned();
            let path = parts.next()?.to_owned();
            Some(CgroupLine {
                hierarchy,
                controllers,
                path,
            })
        })
        .collect()
}

/// The cgroup path carrying the jailer id, if any. Jailer places the VMM in a
/// cgroup named after the id (v1 and v2 both end in `/firecracker/<id>`).
#[must_use]
pub fn cgroup_jail_path(lines: &[CgroupLine]) -> Option<&CgroupLine> {
    lines
        .iter()
        .find(|line| line.path.contains("/firecracker/"))
}

/// A jail's root directory as derived from the exec path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailRoot {
    pub base: PathBuf,
    pub exec_name: String,
    pub id: String,
    pub root: PathBuf,
}

impl JailRoot {
    /// Whether `path` is lexically inside this jail root.
    #[must_use]
    pub fn contains(&self, path: &str) -> bool {
        path_within(self.root.to_str().unwrap_or_default(), path)
    }
}

/// Match `<base>/<exec_name>/<id>/root/...` against the configured bases.
#[must_use]
pub fn jail_root_from_exe(exe: &str, config: &Firecracker) -> Option<JailRoot> {
    if !exe.starts_with('/') {
        return None;
    }
    let exe_components: Vec<&str> = exe.trim_start_matches('/').split('/').collect();
    for base in &config.chroot_base_dirs {
        let base_components: Vec<&str> = base
            .to_str()?
            .trim_start_matches('/')
            .split('/')
            .filter(|component| !component.is_empty())
            .collect();
        if exe_components.len() < base_components.len() + 4 {
            continue;
        }
        if exe_components[..base_components.len()] != base_components[..] {
            continue;
        }
        let exec_name = exe_components[base_components.len()];
        if !config.exec_names.iter().any(|name| name == exec_name) {
            continue;
        }
        let id = exe_components[base_components.len() + 1];
        if exe_components[base_components.len() + 2] != "root" {
            continue;
        }
        if !valid_jail_id(id) {
            continue;
        }
        // The executable itself lives inside the root directory.
        if exe_components.len() == base_components.len() + 3 {
            continue;
        }
        let mut root = base.clone();
        root.push(exec_name);
        root.push(id);
        root.push("root");
        return Some(JailRoot {
            base: base.clone(),
            exec_name: exec_name.to_owned(),
            id: id.to_owned(),
            root,
        });
    }
    None
}

fn valid_jail_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_JAIL_ID_BYTES
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Everything the identity layer reads about one process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecContext {
    pub exe: String,
    pub argv: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    pub cgroup: String,
    pub mnt_ns: u32,
    pub pid_ns: u32,
    pub net_ns: u32,
    pub start_time: u64,
    pub parent_comm: Option<String>,
    pub parent_exe: Option<String>,
    pub host_mnt_ns: u32,
}

/// A recognised jailed VMM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailIdentity {
    pub id: String,
    pub exec_name: String,
    pub root: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub mnt_ns: u32,
    pub pid_ns: u32,
    pub net_ns: u32,
    pub start_time: u64,
    pub cgroup_path: Option<String>,
    /// uid/gid were dropped to a non-root user (DESIGN §27.2 F10 config).
    pub uid_dropped: bool,
    /// The exec argv carried `--id=` and it agreed with the path.
    pub argv_id_matches: bool,
}

/// Recognise a jailed firecracker from an exec observation (DESIGN §27.1).
///
/// The path shape is authoritative; `--id=`, the cgroup id, uid/gid drop and
/// the non-host mount namespace are corroborating evidence. A mismatched
/// explicit `--id=` is recorded but never overrides the path id: the jailer
/// writes the path, and argv can be replaced by a re-exec. Unknown or
/// incomplete data (uid/gid 0, no namespace inode) degrades to a recognised
/// jail with `uid_dropped: false`, which F10 reports as a configuration
/// weakness instead of hiding the jail.
#[must_use]
pub fn identify(exec: &ExecContext, config: &Firecracker) -> Option<JailIdentity> {
    if !config.enabled {
        return None;
    }
    let root = jail_root_from_exe(&exec.exe, config)?;
    let argv_id = exec
        .argv
        .iter()
        .find_map(|arg| arg.strip_prefix("--id="))
        .map(str::to_owned);
    // `--id=` corroborates the path but is not authoritative: the jailer
    // writes the id into the path, and a helper that re-execs itself may have
    // already replaced argv by the time user space reads /proc.
    let argv_id_matches = argv_id.as_deref() == Some(root.id.as_str());
    let cgroups = parse_cgroup(&exec.cgroup);
    let cgroup_path = cgroup_jail_path(&cgroups).map(|line| line.path.clone());
    if let Some(path) = &cgroup_path {
        if path.contains("/firecracker/") {
            let cgroup_id = path.rsplit('/').next().unwrap_or_default();
            if !cgroup_id.is_empty() && cgroup_id != root.id {
                return None;
            }
        }
    }
    if exec.mnt_ns != 0 && exec.host_mnt_ns != 0 && exec.mnt_ns == exec.host_mnt_ns {
        return None;
    }
    let uid_dropped = exec.uid != 0 || exec.gid != 0;
    Some(JailIdentity {
        id: root.id,
        exec_name: root.exec_name,
        root: root.root,
        uid: exec.uid,
        gid: exec.gid,
        mnt_ns: exec.mnt_ns,
        pid_ns: exec.pid_ns,
        net_ns: exec.net_ns,
        start_time: exec.start_time,
        cgroup_path,
        uid_dropped,
        argv_id_matches,
    })
}

/// One tracked jail (DESIGN §27.1). Per-thread seccomp modes are kept sorted
/// by tid so `list` and `/readyz` are deterministic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailRecord {
    pub id: String,
    pub tgid: u32,
    pub root: PathBuf,
    pub root_dev: u64,
    pub root_ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_path: Option<String>,
    /// Kernel cgroup id from an event header, when known.
    pub cgroup_id: Option<u64>,
    pub mnt_ns: u32,
    pub pid_ns: u32,
    pub net_ns: u32,
    pub start_time: u64,
    /// tid → `Seccomp:` value.
    pub seccomp: BTreeMap<u32, u8>,
    /// Monotonic insertion order, used for eviction.
    pub seq: u64,
}

impl JailRecord {
    /// All threads filter (seccomp mode 2), or no thread was inspected yet.
    #[must_use]
    pub fn seccomp_filtered(&self) -> bool {
        self.seccomp.values().all(|mode| *mode == 2)
    }

    /// The first thread whose seccomp mode is not 2.
    #[must_use]
    pub fn seccomp_weak_thread(&self) -> Option<(u32, u8)> {
        self.seccomp
            .iter()
            .find(|(_, mode)| **mode != 2)
            .map(|(tid, mode)| (*tid, *mode))
    }

    /// Build a record for `tgid` from a recognised jail identity.
    ///
    /// Seccomp modes, cgroup id, and root device/inode start empty.
    #[must_use]
    pub fn from_identity(identity: &JailIdentity, tgid: u32, seq: u64) -> Self {
        Self {
            id: identity.id.clone(),
            tgid,
            root: identity.root.clone(),
            root_dev: 0,
            root_ino: 0,
            uid: identity.uid,
            gid: identity.gid,
            cgroup_path: identity.cgroup_path.clone(),
            cgroup_id: None,
            mnt_ns: identity.mnt_ns,
            pid_ns: identity.pid_ns,
            net_ns: identity.net_ns,
            start_time: identity.start_time,
            seccomp: BTreeMap::new(),
            seq,
        }
    }
}

/// Bounded table of live jails (DESIGN §27.1). Lookup is linear over at most
/// `capacity` records; there are typically one or two jails per node.
#[derive(Debug, Clone)]
pub struct JailTable {
    capacity: usize,
    next_seq: u64,
    entries: Vec<JailRecord>,
    evicted: u64,
}

impl Default for JailTable {
    fn default() -> Self {
        Self::with_capacity(JAIL_TABLE_CAPACITY)
    }
}

impl JailTable {
    /// Create an empty table holding at most `capacity` jails (minimum one).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 0,
            entries: Vec::new(),
            evicted: 0,
        }
    }

    /// Number of jail records currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no jail is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of records evicted so far to stay within capacity.
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// All tracked records.
    #[must_use]
    pub fn entries(&self) -> &[JailRecord] {
        &self.entries
    }

    /// Insert or replace the record for `tgid`. A pid reuse (different start
    /// time) replaces the old entry instead of merging two processes.
    pub fn upsert(&mut self, mut record: JailRecord) -> &JailRecord {
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.tgid == record.tgid)
        {
            let existing = &mut self.entries[index];
            if existing.start_time == record.start_time && record.start_time != 0 {
                existing.seccomp = record.seccomp;
                existing.mnt_ns = record.mnt_ns;
                existing.pid_ns = record.pid_ns;
                existing.net_ns = record.net_ns;
                existing.cgroup_id = record.cgroup_id;
                existing.cgroup_path = record.cgroup_path;
                existing.root_dev = record.root_dev;
                existing.root_ino = record.root_ino;
                existing.uid = record.uid;
                existing.gid = record.gid;
                return &self.entries[index];
            }
            // A different start time means the pid was reused: replace the
            // old process instead of merging two identities.
            record.seq = self.next_seq;
            self.next_seq += 1;
            *existing = record;
            return &self.entries[index];
        }
        record.seq = self.next_seq;
        self.next_seq += 1;
        if self.entries.len() >= self.capacity {
            if let Some((index, _)) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.seq)
            {
                self.entries.remove(index);
                self.evicted += 1;
            }
        }
        self.entries.push(record);
        self.entries.last().expect("just pushed")
    }

    /// Remove by process id (tgid). Returns the removed record.
    pub fn remove(&mut self, tgid: u32) -> Option<JailRecord> {
        let index = self.entries.iter().position(|entry| entry.tgid == tgid)?;
        Some(self.entries.remove(index))
    }

    /// Look up a jailed process by its thread-group id.
    #[must_use]
    pub fn by_tgid(&self, tgid: u32) -> Option<&JailRecord> {
        self.entries.iter().find(|entry| entry.tgid == tgid)
    }

    /// Mutable lookup by thread-group id, for updating a live record.
    #[must_use]
    pub fn get_mut(&mut self, tgid: u32) -> Option<&mut JailRecord> {
        self.entries.iter_mut().find(|entry| entry.tgid == tgid)
    }

    /// Look up a tracked jail by its jail id.
    #[must_use]
    pub fn by_id(&self, id: &str) -> Option<&JailRecord> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// True when `tgid` or one of its ancestors (up to 32 hops) is jailed.
    #[must_use]
    pub fn is_jailed_lineage<'a, I>(&self, tgid: u32, mut parents: I) -> bool
    where
        I: Iterator<Item = (u32, u32)> + 'a,
    {
        if self.by_tgid(tgid).is_some() {
            return true;
        }
        let mut current = tgid;
        for _ in 0..32 {
            let Some((_, ppid)) = parents.find(|(pid, _)| *pid == current) else {
                return false;
            };
            if ppid == 0 || ppid == current {
                return false;
            }
            if self.by_tgid(ppid).is_some() {
                return true;
            }
            current = ppid;
        }
        false
    }

    /// Total weak threads (seccomp mode not 2) across the table.
    #[must_use]
    pub fn seccomp_weak(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| entry.seccomp.values().filter(|mode| **mode != 2).count())
            .sum()
    }
}

/// One file operation seen by the detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileObservation<'a> {
    pub path: Option<&'a str>,
    pub dev: u64,
    pub ino: u64,
    /// `open`, `exec`, `mmap`, `unlink`, ...
    pub op: &'a str,
    /// `Some(false)` means the kernel dentry walk proved the file is outside
    /// the jail root. `None` means the caller could not resolve it.
    pub inside_jail_root: Option<bool>,
    pub is_char_device: bool,
}

/// Everything the pure detector may look at for one activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity<'a> {
    /// An exec event. `member` is true for a jailed tgid or a descendant.
    Exec {
        member: bool,
        descendant: bool,
        filename: &'a str,
    },
    /// A fork/clone syscall. `creates_process` is `None` when the flags could
    /// not be decoded; unknown never alerts.
    Fork {
        creates_process: Option<bool>,
    },
    File(FileObservation<'a>),
    Syscall {
        name: &'a str,
        /// `socket(domain, ...)` domain, already decoded.
        net_family: Option<u16>,
        /// `--no-seccomp` was part of the jailed VMM's argv.
        no_seccomp_arg: bool,
    },
    Seccomp {
        mode: Option<u8>,
        no_seccomp_arg: bool,
    },
    Signal {
        signo: i32,
    },
    State {
        cgroup_path: &'a str,
        cgroup_id: Option<u64>,
        mnt_ns: u32,
        pid_ns: u32,
        net_ns: u32,
    },
    HostTamper {
        action: &'a str,
        target_jailed: bool,
    },
    JailerArgs {
        uid_dropped: bool,
        new_pid_ns: bool,
    },
}

/// A positive detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub signal: Signal,
    pub detail: String,
}

impl Finding {
    /// Stable rule id for this finding's signal.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        self.signal.rule()
    }

    /// Severity of this finding's signal (DESIGN §27.2).
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.signal.severity()
    }

    /// What the kernel ladder can do for this finding's signal.
    #[must_use]
    pub const fn enforcement(&self) -> Enforcement {
        self.signal.enforcement()
    }
}

/// Namespace-family syscalls (F5) a VMM never issues after start.
const NAMESPACE_SYSCALLS: &[&str] = &[
    "setns",
    "unshare",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "move_mount",
    "open_tree",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
];

/// Credential-changing syscalls (F4).
const CREDENTIAL_SYSCALLS: &[&str] = &[
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "setfsuid",
    "setfsgid",
    "capset",
];

/// Syscalls a VMM never needs (F6).
const DANGEROUS_SYSCALLS: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "bpf",
    "perf_event_open",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "keyctl",
    "add_key",
    "request_key",
    "io_uring_setup",
    "userfaultfd",
];

/// Socket families a VMM never needs (F8); AF_UNIX (1) is the API/vsock path.
const NETWORK_FAMILIES: &[u16] = &[
    2,  /* AF_INET */
    10, /* AF_INET6 */
    16, /* AF_NETLINK */
    17, /* AF_PACKET */
];

fn finding(signal: Signal, detail: String) -> Finding {
    let detail = if detail.chars().count() > MAX_DETAIL_CHARS {
        detail.chars().take(MAX_DETAIL_CHARS).collect()
    } else {
        detail
    };
    Finding { signal, detail }
}

/// Decide whether one activity is a firecracker escape signal.
///
/// `record` is the jail the task belongs to; `None` means the activity is not
/// attributable to a jail and every signal except `JailerArgs`/`HostTamper`
/// is ignored. First match wins. Unknown state → `None` (fail open).
#[must_use]
pub fn detect(
    record: Option<&JailRecord>,
    activity: &Activity<'_>,
    config: &Firecracker,
) -> Option<Finding> {
    if !config.enabled {
        return None;
    }
    if let Activity::HostTamper {
        action,
        target_jailed,
    } = activity
    {
        if !target_jailed {
            return None;
        }
        return Some(finding(
            Signal::HostTamper,
            format!("host task {action} on a jailed VMM"),
        ));
    }
    if let Activity::JailerArgs {
        uid_dropped,
        new_pid_ns,
    } = activity
    {
        if !*uid_dropped {
            return Some(finding(
                Signal::JailerConfig,
                "jailer did not drop uid/gid; the VMM runs privileged".to_owned(),
            ));
        }
        if !*new_pid_ns {
            return Some(finding(
                Signal::JailerConfig,
                "jailer did not use --new-pid-ns".to_owned(),
            ));
        }
        return None;
    }
    let record = record?;
    match activity {
        Activity::Exec {
            member,
            descendant,
            filename,
        } => {
            if !member {
                return None;
            }
            Some(finding(
                Signal::Exec,
                format!(
                    "exec {filename:?} by {} in jail {}",
                    if *descendant {
                        "a descendant of a jailed task"
                    } else {
                        "a jailed VMM"
                    },
                    record.id
                ),
            ))
        }
        Activity::Fork { creates_process } => {
            if *creates_process != Some(true) {
                return None;
            }
            Some(finding(
                Signal::Fork,
                format!("jailed VMM {} forked a new process", record.id),
            ))
        }
        Activity::File(file) => {
            if !matches!(file.op, "open" | "exec" | "mmap") {
                return None;
            }
            if file.inside_jail_root == Some(true) {
                return None;
            }
            if file.inside_jail_root.is_none() && file.path.is_none() {
                // Unknown state: observe only (the caller did not resolve it).
                return None;
            }
            if let Some(path) = file.path {
                if config.is_allowed_device(path) || config.is_allowed_path(path) {
                    return None;
                }
                if path_within(record.root.to_str().unwrap_or_default(), path) {
                    return None;
                }
            }
            // No blanket character-device exemption: a host tty, /dev/mem or
            // any other leaked device fd is a cross-root open. The configured
            // allowed-device paths cover the KVM/tun nodes a VMM needs
            // (DESIGN §27.2 F3).
            let evidence = file.path.map_or_else(
                || format!("dev {} ino {} outside the jail root", file.dev, file.ino),
                |path| format!("{path:?} outside the jail root {}", record.root.display()),
            );
            Some(finding(Signal::FileEscape, evidence))
        }
        Activity::Syscall {
            name,
            net_family,
            no_seccomp_arg,
        } => {
            if *no_seccomp_arg && config.require_seccomp {
                return Some(finding(
                    Signal::Seccomp,
                    "--no-seccomp in the jailed VMM argv".to_owned(),
                ));
            }
            if CREDENTIAL_SYSCALLS.contains(name) {
                return Some(finding(
                    Signal::CredentialChange,
                    format!("jailed VMM {} called {name}", record.id),
                ));
            }
            if NAMESPACE_SYSCALLS.contains(name) {
                return Some(finding(
                    Signal::NamespaceChange,
                    format!("jailed VMM {} called {name}", record.id),
                ));
            }
            if *name == "userfaultfd" && config.allow_userfaultfd {
                return None;
            }
            if DANGEROUS_SYSCALLS.contains(name) {
                return Some(finding(
                    Signal::DangerousSyscall,
                    format!("jailed VMM {} called {name}", record.id),
                ));
            }
            if matches!(*name, "socket" | "connect" | "socketpair")
                && net_family.is_some_and(|family| NETWORK_FAMILIES.contains(&family))
            {
                return Some(finding(
                    Signal::Network,
                    format!(
                        "jailed VMM {} used an IPv4/IPv6/packet/netlink socket (family {})",
                        record.id,
                        net_family.unwrap_or_default()
                    ),
                ));
            }
            None
        }
        Activity::Seccomp {
            mode,
            no_seccomp_arg,
        } => {
            if *no_seccomp_arg && config.require_seccomp {
                return Some(finding(
                    Signal::Seccomp,
                    "--no-seccomp in the jailed VMM argv".to_owned(),
                ));
            }
            match mode {
                Some(2) => None,
                Some(mode) => Some(finding(
                    Signal::Seccomp,
                    format!("jailed thread seccomp mode {mode} (expected 2)"),
                )),
                None => None,
            }
        }
        Activity::Signal { signo } => {
            if *signo == 31 {
                Some(finding(
                    Signal::Seccomp,
                    format!(
                        "SIGSYS delivered to jailed VMM {} (blocked syscall attempt)",
                        record.id
                    ),
                ))
            } else {
                None
            }
        }
        Activity::State {
            cgroup_path,
            cgroup_id,
            mnt_ns,
            pid_ns,
            net_ns,
        } => {
            let cgroup_drift = record
                .cgroup_path
                .as_deref()
                .is_some_and(|expected| expected != *cgroup_path);
            let id_drift = match (record.cgroup_id, cgroup_id) {
                (Some(expected), Some(current)) => expected != *current,
                _ => false,
            };
            let ns_drift = [
                (record.mnt_ns, *mnt_ns),
                (record.pid_ns, *pid_ns),
                (record.net_ns, *net_ns),
            ]
            .into_iter()
            .any(|(expected, current)| expected != 0 && current != 0 && expected != current);
            if cgroup_drift || id_drift || ns_drift {
                Some(finding(
                    Signal::Drift,
                    format!(
                        "jail {} changed cgroup/namespace (cgroup {:?} -> {:?}, mnt {} -> {mnt_ns}, pid {} -> {pid_ns}, net {} -> {net_ns})",
                        record.id, record.cgroup_path, cgroup_path, record.mnt_ns, record.pid_ns, record.net_ns
                    ),
                ))
            } else {
                None
            }
        }
        Activity::HostTamper { .. } | Activity::JailerArgs { .. } => None,
    }
}

/// Whether `path` is equal to or below `root`, component-wise. Both are
/// absolute paths from the same root view.
#[must_use]
pub fn path_within(root: &str, path: &str) -> bool {
    if root.is_empty() || path.is_empty() {
        return false;
    }
    let root = root.trim_end_matches('/');
    if path == root {
        return true;
    }
    path.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Decode the `clone` flags into "creates a process" (DESIGN §27.2 F2).
/// `CLONE_THREAD` (0x10000) makes it a thread. Returns `None` when the flag
/// word is not available (clone3), which the detector treats as unknown.
#[must_use]
pub fn clone_creates_process(name: &str, flags: Option<u64>) -> Option<bool> {
    match name {
        "fork" | "vfork" => Some(true),
        "clone" => flags.map(|flags| flags & 0x1_0000 == 0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Firecracker {
        Firecracker::default()
    }

    fn exec(exe: &str) -> ExecContext {
        ExecContext {
            exe: exe.to_owned(),
            argv: vec![exe.to_owned(), "--id=vm1".to_owned()],
            uid: 12345,
            gid: 12345,
            cgroup: "0::/firecracker/vm1\n".to_owned(),
            mnt_ns: 400,
            pid_ns: 401,
            net_ns: 402,
            start_time: 99,
            parent_comm: Some("jailer".to_owned()),
            parent_exe: Some("/usr/local/bin/jailer".to_owned()),
            host_mnt_ns: 1,
        }
    }

    fn record() -> JailRecord {
        let identity = identify(
            &exec("/srv/jailer/firecracker/vm1/root/firecracker"),
            &config(),
        )
        .unwrap();
        let mut record = JailRecord::from_identity(&identity, 700, 0);
        record.cgroup_id = Some(88);
        record.seccomp.insert(700, 2);
        record
    }

    #[test]
    fn recognises_default_jail_layout() {
        let identity = identify(
            &exec("/srv/jailer/firecracker/vm1/root/firecracker"),
            &config(),
        )
        .expect("identity");
        assert_eq!(identity.id, "vm1");
        assert_eq!(identity.root, Path::new("/srv/jailer/firecracker/vm1/root"));
        assert!(identity.uid_dropped);
        assert!(identity.argv_id_matches);
        assert_eq!(identity.cgroup_path.as_deref(), Some("/firecracker/vm1"));
    }

    #[test]
    fn recognises_nested_chroot_base_and_lib_directory() {
        let mut config = config();
        config.chroot_base_dirs = vec![PathBuf::from("/var/lib/fc/jailer")];
        config.exec_names.push("fc-vmm".to_owned());
        let mut exec = exec("/var/lib/fc/jailer/fc-vmm/vm-2/root/usr/bin/firecracker");
        exec.argv = vec!["firecracker".to_owned(), "--id=vm-2".to_owned()];
        exec.cgroup = "12:pids:/firecracker/vm-2\n".to_owned();
        let identity = identify(&exec, &config).expect("identity");
        assert_eq!(identity.id, "vm-2");
        assert_eq!(
            identity.root,
            Path::new("/var/lib/fc/jailer/fc-vmm/vm-2/root")
        );
    }

    #[test]
    fn mismatched_argv_id_is_recorded_but_not_authoritative() {
        let mut context = exec("/srv/jailer/firecracker/vm1/root/firecracker");
        context.argv = vec!["firecracker".to_owned(), "--id=other".to_owned()];
        let identity = identify(&context, &config()).expect("path id wins");
        assert!(!identity.argv_id_matches);
        context.argv = vec!["firecracker".to_owned(), "--id=vm1".to_owned()];
        assert!(identify(&context, &config()).unwrap().argv_id_matches);
        assert!(identify(&exec_with_exe("/usr/local/bin/firecracker"), &config()).is_none());
        assert!(identify(
            &exec_with_exe("/srv/jailer/not-firecracker/vm1/root/firecracker"),
            &config()
        )
        .is_none());
        assert!(identify(
            &exec_with_exe("/srv/jailer/firecracker/../root/firecracker"),
            &config()
        )
        .is_none());
    }

    fn exec_with_exe(exe: &str) -> ExecContext {
        let mut value = exec(exe);
        value.exe = exe.to_owned();
        value
    }

    #[test]
    fn status_and_namespace_parsers() {
        let status = parse_status(
            "Name:\tfirecracker\nTgid:\t700\nPid:\t701\nUid:\t12345\t12345\t12345\t12345\nGid:\t12345\t12345\t12345\t12345\nSeccomp:\t2\n",
        );
        assert_eq!(status.tgid, Some(700));
        assert_eq!(status.pid, Some(701));
        assert_eq!(status.uid, Some(12345));
        assert_eq!(status.seccomp, Some(2));
        assert_eq!(parse_ns_inode("mnt:[4026531840]"), Some(4026531840));
        assert_eq!(parse_ns_inode("bad"), None);
    }

    #[test]
    fn cgroup_v1_and_v2_are_recognised() {
        let v1 = parse_cgroup("11:memory:/firecracker/vm1\n1:name=systemd:/\n");
        assert_eq!(
            cgroup_jail_path(&v1).map(|line| line.path.as_str()),
            Some("/firecracker/vm1")
        );
        let v2 = parse_cgroup("0::/user.slice/firecracker/vm1\n");
        assert_eq!(
            cgroup_jail_path(&v2).map(|line| line.path.as_str()),
            Some("/user.slice/firecracker/vm1")
        );
        assert!(cgroup_jail_path(&parse_cgroup("0::/user.slice\n")).is_none());
    }

    #[test]
    fn table_is_bounded_and_handles_pid_reuse() {
        let mut table = JailTable::with_capacity(2);
        for (index, tgid) in [10, 20, 30].into_iter().enumerate() {
            let mut entry = record();
            entry.tgid = tgid;
            entry.start_time = index as u64;
            table.upsert(entry);
        }
        assert_eq!(table.len(), 2);
        assert_eq!(table.evicted(), 1);
        assert!(table.by_tgid(10).is_none());
        assert!(table.by_tgid(30).is_some());

        let mut replacement = record();
        replacement.tgid = 30;
        replacement.start_time = 1000;
        table.upsert(replacement);
        assert_eq!(table.by_tgid(30).unwrap().start_time, 1000);
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn lineage_walks_to_a_jailed_ancestor() {
        let mut table = JailTable::default();
        table.upsert(record());
        let parent = [(600, 690), (690, 700), (700, 1)];
        assert!(table.is_jailed_lineage(600, parent.into_iter()));
        assert!(!table.is_jailed_lineage(500, parent.into_iter()));
    }

    #[test]
    fn f1_exec_and_f2_fork() {
        let record = record();
        let config = config();
        let exec = Activity::Exec {
            member: true,
            descendant: false,
            filename: "/bin/sh",
        };
        assert_eq!(
            detect(Some(&record), &exec, &config).unwrap().signal,
            Signal::Exec
        );
        assert!(detect(
            Some(&record),
            &Activity::Exec {
                member: false,
                descendant: false,
                filename: "/bin/sh"
            },
            &config
        )
        .is_none());
        let fork = Activity::Fork {
            creates_process: Some(true),
        };
        assert_eq!(
            detect(Some(&record), &fork, &config).unwrap().signal,
            Signal::Fork
        );
        assert!(detect(
            Some(&record),
            &Activity::Fork {
                creates_process: Some(false)
            },
            &config
        )
        .is_none());
        assert!(detect(
            Some(&record),
            &Activity::Fork {
                creates_process: None
            },
            &config
        )
        .is_none());
    }

    #[test]
    fn f3_file_escape_respects_root_and_allow_lists() {
        let record = record();
        let mut config = config();
        let outside = FileObservation {
            path: Some("/etc/shadow"),
            dev: 1,
            ino: 2,
            op: "open",
            inside_jail_root: Some(false),
            is_char_device: false,
        };
        assert_eq!(
            detect(Some(&record), &Activity::File(outside), &config)
                .unwrap()
                .signal,
            Signal::FileEscape
        );
        let inside = FileObservation {
            path: Some("/srv/jailer/firecracker/vm1/root/etc/hostname"),
            inside_jail_root: None,
            ..outside
        };
        assert!(detect(Some(&record), &Activity::File(inside), &config).is_none());
        let device = FileObservation {
            path: Some("/dev/kvm"),
            is_char_device: true,
            ..outside
        };
        assert!(detect(Some(&record), &Activity::File(device), &config).is_none());
        // A character device is not allowed by type: only the configured
        // device nodes are. A host tty (or /dev/null) is an escape.
        let host_tty = FileObservation {
            path: Some("/dev/null"),
            is_char_device: true,
            ..outside
        };
        assert_eq!(
            detect(Some(&record), &Activity::File(host_tty), &config)
                .unwrap()
                .signal,
            Signal::FileEscape
        );
        config.allow_paths.push(PathBuf::from("/var/run/vsock"));
        let allowed = FileObservation {
            path: Some("/var/run/vsock"),
            ..outside
        };
        assert!(detect(Some(&record), &Activity::File(allowed), &config).is_none());
        let unknown = FileObservation {
            path: None,
            inside_jail_root: None,
            ..outside
        };
        assert!(detect(Some(&record), &Activity::File(unknown), &config).is_none());
    }

    #[test]
    fn f4_to_f8_syscall_signals() {
        let record = record();
        let mut config = config();
        let syscall = |name| Activity::Syscall {
            name,
            net_family: None,
            no_seccomp_arg: false,
        };
        assert_eq!(
            detect(Some(&record), &syscall("setresuid"), &config)
                .unwrap()
                .signal,
            Signal::CredentialChange
        );
        assert_eq!(
            detect(Some(&record), &syscall("pivot_root"), &config)
                .unwrap()
                .signal,
            Signal::NamespaceChange
        );
        assert_eq!(
            detect(Some(&record), &syscall("bpf"), &config)
                .unwrap()
                .signal,
            Signal::DangerousSyscall
        );
        assert_eq!(
            detect(
                Some(&record),
                &Activity::Syscall {
                    name: "socket",
                    net_family: Some(2),
                    no_seccomp_arg: false
                },
                &config
            )
            .unwrap()
            .signal,
            Signal::Network
        );
        assert!(detect(
            Some(&record),
            &Activity::Syscall {
                name: "socket",
                net_family: Some(1),
                no_seccomp_arg: false
            },
            &config
        )
        .is_none());
        assert_eq!(
            detect(Some(&record), &syscall("userfaultfd"), &config)
                .unwrap()
                .signal,
            Signal::DangerousSyscall
        );
        config.allow_userfaultfd = true;
        assert!(detect(Some(&record), &syscall("userfaultfd"), &config).is_none());
    }

    #[test]
    fn f7_seccomp_and_sigsys() {
        let record = record();
        let config = config();
        assert!(detect(
            Some(&record),
            &Activity::Seccomp {
                mode: Some(2),
                no_seccomp_arg: false
            },
            &config
        )
        .is_none());
        assert_eq!(
            detect(
                Some(&record),
                &Activity::Seccomp {
                    mode: Some(0),
                    no_seccomp_arg: false
                },
                &config
            )
            .unwrap()
            .signal,
            Signal::Seccomp
        );
        assert_eq!(
            detect(
                Some(&record),
                &Activity::Seccomp {
                    mode: Some(2),
                    no_seccomp_arg: true
                },
                &config
            )
            .unwrap()
            .signal,
            Signal::Seccomp
        );
        assert_eq!(
            detect(Some(&record), &Activity::Signal { signo: 31 }, &config)
                .unwrap()
                .signal,
            Signal::Seccomp
        );
        assert!(detect(Some(&record), &Activity::Signal { signo: 15 }, &config).is_none());
    }

    #[test]
    fn f9_state_drift() {
        let record = record();
        let config = config();
        let state = Activity::State {
            cgroup_path: "/firecracker/vm1",
            cgroup_id: Some(88),
            mnt_ns: 400,
            pid_ns: 401,
            net_ns: 402,
        };
        assert!(detect(Some(&record), &state, &config).is_none());
        let moved = Activity::State {
            cgroup_path: "/firecracker/vm1",
            cgroup_id: Some(99),
            mnt_ns: 400,
            pid_ns: 401,
            net_ns: 402,
        };
        assert_eq!(
            detect(Some(&record), &moved, &config).unwrap().signal,
            Signal::Drift
        );
        let ns = Activity::State {
            cgroup_path: "/firecracker/vm1",
            cgroup_id: Some(88),
            mnt_ns: 999,
            pid_ns: 401,
            net_ns: 402,
        };
        assert_eq!(
            detect(Some(&record), &ns, &config).unwrap().signal,
            Signal::Drift
        );
    }

    #[test]
    fn f10_host_tamper_and_jailer_config() {
        let config = config();
        assert_eq!(
            detect(
                None,
                &Activity::HostTamper {
                    action: "ptrace",
                    target_jailed: true
                },
                &config
            )
            .unwrap()
            .signal,
            Signal::HostTamper
        );
        assert!(detect(
            None,
            &Activity::HostTamper {
                action: "ptrace",
                target_jailed: false
            },
            &config
        )
        .is_none());
        assert_eq!(
            detect(
                None,
                &Activity::JailerArgs {
                    uid_dropped: false,
                    new_pid_ns: true
                },
                &config
            )
            .unwrap()
            .signal,
            Signal::JailerConfig
        );
    }

    #[test]
    fn clone_flags_classify_processes() {
        assert_eq!(clone_creates_process("fork", None), Some(true));
        assert_eq!(clone_creates_process("clone", Some(0x10000)), Some(false));
        assert_eq!(clone_creates_process("clone", Some(0)), Some(true));
        assert_eq!(clone_creates_process("clone3", None), None);
    }

    #[test]
    fn config_validation_rejects_bad_paths() {
        let mut config = config();
        assert!(config.validate().is_ok());
        config.chroot_base_dirs = vec![PathBuf::from("relative")];
        assert!(config.validate().is_err());
        config.chroot_base_dirs = vec![PathBuf::from("/srv/../jailer")];
        assert!(config.validate().is_err());
        config = Firecracker::default();
        config.exec_names = vec!["a/b".to_owned()];
        assert!(config.validate().is_err());
        config = Firecracker::default();
        config.allowed_devices = vec![PathBuf::from("dev/kvm")];
        assert!(config.validate().is_err());
    }
}
