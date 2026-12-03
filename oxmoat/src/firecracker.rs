//! Firecracker jailer escape detection runtime (DESIGN §27).
//!
//! Pure identity and decisions live in `oxmoat_core::firecracker`; this module
//! reads `/proc`, maintains the bounded jail table, and turns event activity
//! into findings. It never allocates on the kernel hot path and never blocks.
//! Unknown jail state produces no finding.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oxmoat_common::firecracker_signal;
use oxmoat_core::event::{Event, EventKind, Process};
use oxmoat_core::firecracker::{
    self as fc, Activity, ExecContext, FileObservation, Finding as CoreFinding, Firecracker,
    JailRecord, JailTable,
};

/// A finding plus the jail snapshot needed to render the event.
#[derive(Debug, Clone)]
pub struct Finding {
    pub finding: CoreFinding,
    pub jail: JailRecord,
    /// The source event already recorded a kernel denial/kill.
    pub blocked: bool,
}

/// Runtime state for the detectors.
pub struct State {
    config: Firecracker,
    table: JailTable,
    host_mnt_ns: u32,
    host_pid_ns: u32,
    /// Once per (jail, signal): repeated VMM activity must not flood.
    seen: HashSet<(String, String)>,
    findings: u64,
    seccomp_disabled: u64,
    last_scan: Instant,
    last_scan_us: u64,
    /// When each jail was first seen. Seccomp filters are installed just
    /// after exec, so the first few seconds do not produce F7.
    first_seen: std::collections::HashMap<u32, Instant>,
}

impl State {
    /// `table` is the startup `/proc` scan: jails that started before this
    /// agent (DESIGN §27.1). They are already settled, so their seccomp mode
    /// is reported on the first rescan instead of after the exec grace.
    #[must_use]
    pub fn new(
        config: Firecracker,
        host_mnt_ns: u32,
        host_pid_ns: u32,
        table: JailTable,
        scan_us: u64,
    ) -> Self {
        let settled = Instant::now() - Duration::from_secs(60);
        let first_seen = table
            .entries()
            .iter()
            .map(|record| (record.tgid, settled))
            .collect();
        Self {
            config,
            table,
            host_mnt_ns,
            host_pid_ns,
            seen: HashSet::new(),
            findings: 0,
            seccomp_disabled: 0,
            last_scan: Instant::now() - Duration::from_secs(60),
            last_scan_us: scan_us,
            first_seen,
        }
    }

    #[must_use]
    pub fn table(&self) -> &JailTable {
        &self.table
    }

    #[must_use]
    pub fn seccomp_disabled(&self) -> u64 {
        self.seccomp_disabled
    }

    #[must_use]
    pub fn last_scan_us(&self) -> u64 {
        self.last_scan_us
    }

    pub fn remove(&mut self, tgid: u32) {
        self.table.remove(tgid);
        self.first_seen.remove(&tgid);
    }

    /// Periodically refresh seccomp modes and namespace/cgroup state. The
    /// interval is 2 s; the scan is bounded by the jail table (≤256) and each
    /// jail's threads.
    pub fn maybe_rescan(&mut self) -> Vec<Finding> {
        if !self.config.enabled || self.last_scan.elapsed() < Duration::from_secs(2) {
            return Vec::new();
        }
        let started = Instant::now();
        self.last_scan = started;
        let mut out = Vec::new();
        let tgids: Vec<u32> = self
            .table
            .entries()
            .iter()
            .map(|entry| entry.tgid)
            .collect();
        for tgid in tgids {
            let Some(record) = self.table.by_tgid(tgid).cloned() else {
                continue;
            };
            if read_status(tgid).is_none() {
                // Process is gone (or unreadable): remove it. A pid reuse is
                // detected by a different start time.
                self.table.remove(tgid);
                self.first_seen.remove(&tgid);
                continue;
            }
            let start_time = read_start_time(tgid).unwrap_or(0);
            if start_time != 0 && record.start_time != 0 && start_time != record.start_time {
                self.table.remove(tgid);
                self.first_seen.remove(&tgid);
                continue;
            }
            let mut threads = std::collections::BTreeMap::new();
            if let Ok(entries) = std::fs::read_dir(format!("/proc/{tgid}/task")) {
                for entry in entries.flatten() {
                    let Some(tid) = entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse::<u32>().ok())
                    else {
                        continue;
                    };
                    if let Ok(text) =
                        std::fs::read_to_string(format!("/proc/{tgid}/task/{tid}/status"))
                    {
                        if let Some(mode) = fc::parse_status(&text).seccomp {
                            threads.insert(tid, mode);
                        }
                    }
                }
            }
            let cgroup =
                std::fs::read_to_string(format!("/proc/{tgid}/cgroup")).unwrap_or_default();
            let cgroup_path = fc::cgroup_jail_path(&fc::parse_cgroup(&cgroup))
                .map(|line| line.path.clone())
                .unwrap_or_default();
            let mnt_ns = ns_inode(tgid, "mnt");
            let pid_ns = ns_inode(tgid, "pid");
            let net_ns = ns_inode(tgid, "net");
            if let Some(entry) = self.table.get_mut(tgid) {
                entry.seccomp = threads;
                if !cgroup_path.is_empty() {
                    entry.cgroup_path = Some(cgroup_path.clone());
                }
                if mnt_ns != 0 {
                    entry.mnt_ns = mnt_ns;
                }
                if pid_ns != 0 {
                    entry.pid_ns = pid_ns;
                }
                if net_ns != 0 {
                    entry.net_ns = net_ns;
                }
            }
            let Some(record) = self.table.by_tgid(tgid).cloned() else {
                continue;
            };
            let settled = self
                .first_seen
                .get(&tgid)
                .is_none_or(|seen| seen.elapsed() >= Duration::from_secs(3));
            if settled {
                if let Some((tid, mode)) = record.seccomp_weak_thread() {
                    self.seccomp_disabled = self.seccomp_disabled.saturating_add(1);
                    if let Some(finding) = self.push_finding(
                        &record,
                        fc::Activity::Seccomp {
                            mode: Some(mode),
                            no_seccomp_arg: false,
                        },
                        false,
                    ) {
                        let mut finding = finding;
                        finding.finding.detail = format!(
                            "jailed thread {tid} has seccomp mode {mode} (expected 2); jail {}",
                            record.id
                        );
                        out.push(finding);
                    }
                }
            }
            if let Some(finding) = self.push_finding(
                &record,
                fc::Activity::State {
                    cgroup_path: &cgroup_path,
                    cgroup_id: record.cgroup_id,
                    mnt_ns,
                    pid_ns,
                    net_ns,
                },
                false,
            ) {
                out.push(finding);
            }
        }
        self.last_scan_us = started.elapsed().as_micros() as u64;
        out
    }

    /// Observe an exec. Registers a recognised jail, or reports F1 for a
    /// jailed tgid/descendant.
    pub fn observe_exec(&mut self, event: &Event, blocked: bool) -> Vec<Finding> {
        if !self.config.enabled {
            return Vec::new();
        }
        let pid = event.process.pid;
        let member = self.table.by_tgid(pid).is_some();
        let exe = event
            .exec
            .as_ref()
            .map(|exec| exec.filename.clone())
            .or_else(|| event.process.exe.clone())
            .unwrap_or_default();
        let argv = event
            .exec
            .as_ref()
            .map(|exec| exec.argv.clone())
            .unwrap_or_default();
        let rooted_exe = rooted_path(pid, &exe, &self.config);
        let context = ExecContext {
            exe: rooted_exe,
            argv: argv.clone(),
            uid: event.process.uid.unwrap_or(0),
            gid: event.process.gid.unwrap_or(0),
            cgroup: std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default(),
            mnt_ns: event
                .process
                .mnt_ns
                .or_else(|| Some(ns_inode(pid, "mnt")))
                .unwrap_or(0),
            pid_ns: event
                .process
                .pid_ns
                .or_else(|| Some(ns_inode(pid, "pid")))
                .unwrap_or(0),
            net_ns: ns_inode(pid, "net"),
            start_time: read_start_time(pid).unwrap_or(0),
            parent_comm: event.parent.as_ref().map(|parent| parent.comm.clone()),
            parent_exe: event.parent.as_ref().and_then(|parent| parent.exe.clone()),
            host_mnt_ns: self.host_mnt_ns,
        };
        let identity = fc::identify(&context, &self.config);
        let mut out = Vec::new();
        if identity.is_none() && member {
            if let Some(record) = self.table.by_tgid(pid).cloned() {
                if let Some(finding) = self.push_finding(
                    &record,
                    Activity::Exec {
                        member: true,
                        descendant: false,
                        filename: &exe,
                    },
                    blocked,
                ) {
                    out.push(finding);
                }
            }
            return out;
        }
        if identity.is_none() && self.lineage_jailed(pid) {
            if let Some(record) = self.lineage_record(pid).cloned() {
                if let Some(finding) = self.push_finding(
                    &record,
                    Activity::Exec {
                        member: true,
                        descendant: true,
                        filename: &exe,
                    },
                    blocked,
                ) {
                    out.push(finding);
                }
            }
            return out;
        }
        let Some(identity) = identity else {
            return out;
        };
        let needs_rescan = {
            let mut record = JailRecord::from_identity(&identity, pid, 0);
            record.seccomp = read_threads(pid);
            record.cgroup_id = event.process.cgroup_id;
            record.root_dev = inode_of(&identity.root).map_or(0, |(dev, _)| dev);
            record.root_ino = inode_of(&identity.root).map_or(0, |(_, ino)| ino);
            let previous = self.table.by_tgid(pid).is_some();
            self.table.upsert(record);
            self.first_seen.entry(pid).or_insert_with(Instant::now);
            previous
        };
        let record = self.table.by_tgid(pid).cloned().expect("just inserted");
        if needs_rescan {
            // Re-exec of the same jailed tgid: that is F1.
            if let Some(finding) = self.push_finding(
                &record,
                Activity::Exec {
                    member: true,
                    descendant: false,
                    filename: &exe,
                },
                blocked,
            ) {
                out.push(finding);
            }
            return out;
        }
        // F7 `--no-seccomp` is visible in the VMM argv from the first exec.
        let no_seccomp = argv.iter().any(|arg| arg == "--no-seccomp");
        if let Some(finding) = self.push_finding(
            &record,
            Activity::Seccomp {
                mode: None,
                no_seccomp_arg: no_seccomp,
            },
            false,
        ) {
            out.push(finding);
        }
        // F10 configuration: the jailer's own args are on the parent.
        let parent_pid = event.process.ppid;
        let parent_cmdline =
            std::fs::read(format!("/proc/{parent_pid}/cmdline")).unwrap_or_default();
        let parent_args: Vec<&[u8]> = parent_cmdline.split(|byte| *byte == 0).collect();
        let has_new_pid_ns = parent_args.iter().any(|arg| *arg == b"--new-pid-ns");
        let uid_dropped = identity.uid_dropped;
        if let Some(finding) = self.push_finding(
            &record,
            Activity::JailerArgs {
                uid_dropped,
                new_pid_ns: has_new_pid_ns || identity.pid_ns != self.host_pid_ns,
            },
            false,
        ) {
            out.push(finding);
        }
        out
    }

    /// Observe a fork tracepoint. Threads are ignored; a new tgid is F2.
    pub fn observe_fork(&mut self, parent_tgid: u32, child_pid: u32) -> Option<Finding> {
        if !self.config.enabled {
            return None;
        }
        let record = self.table.by_tgid(parent_tgid)?.clone();
        let creates_process = read_status(child_pid).map(|status| match status.tgid {
            Some(tgid) => tgid != parent_tgid,
            None => false,
        });
        if creates_process != Some(true) {
            return None;
        }
        self.push_finding(
            &record,
            Activity::Fork {
                creates_process: Some(true),
            },
            false,
        )
    }

    /// Observe a syscall from any task. Only jailed tasks produce F4–F8; F10
    /// is the host-side attempt against a jailed pid.
    pub fn observe_syscall(&mut self, event: &Event, blocked: bool) -> Option<Finding> {
        if !self.config.enabled {
            return None;
        }
        let name = event.syscall.as_deref()?;
        let pid = event.process.pid;
        let record = self.table.by_tgid(pid).cloned();
        if let Some(record) = record {
            if matches!(name, "fork" | "vfork" | "clone" | "clone3") {
                let flags = match name {
                    "clone" => event.args.map(|args| args[0]),
                    _ => None,
                };
                if fc::clone_creates_process(name, flags) == Some(true) {
                    return self.push_finding(
                        &record,
                        Activity::Fork {
                            creates_process: Some(true),
                        },
                        blocked,
                    );
                }
            }
            if let Some(finding) = self.push_finding(
                &record,
                Activity::State {
                    cgroup_path: record.cgroup_path.as_deref().unwrap_or_default(),
                    cgroup_id: event.process.cgroup_id,
                    mnt_ns: event.process.mnt_ns.unwrap_or(0),
                    pid_ns: event.process.pid_ns.unwrap_or(0),
                    net_ns: ns_inode(pid, "net"),
                },
                false,
            ) {
                return Some(finding);
            }
            let net_family = match name {
                "socket" | "socketpair" => event.args.map(|args| args[0] as u16),
                _ => None,
            };
            return self.push_finding(
                &record,
                Activity::Syscall {
                    name,
                    net_family,
                    no_seccomp_arg: false,
                },
                blocked,
            );
        }
        // F10: a host task ptracing or reading a jailed process's memory.
        if matches!(name, "ptrace" | "process_vm_readv" | "process_vm_writev") {
            let target = event.args.map(|args| {
                if name == "ptrace" {
                    args[1] as u32
                } else {
                    args[0] as u32
                }
            })?;
            let record = self.table.by_tgid(target)?.clone();
            return self.push_finding(
                &record,
                Activity::HostTamper {
                    action: name,
                    target_jailed: true,
                },
                blocked,
            );
        }
        None
    }

    /// Observe a kernel `firecracker_escape` record (F3 from `file_open`).
    pub fn observe_kernel(
        &mut self,
        event: &Event,
        signal: u32,
        dev: u64,
        ino: u64,
        blocked: bool,
    ) -> Option<Finding> {
        if !self.config.enabled {
            return None;
        }
        let record = self.table.by_tgid(event.process.pid)?.clone();
        let activity = match signal {
            firecracker_signal::FILE_ESCAPE => Activity::File(FileObservation {
                path: None,
                dev,
                ino,
                op: "open",
                inside_jail_root: Some(false),
                is_char_device: false,
            }),
            firecracker_signal::SECCOMP => Activity::Signal { signo: 31 },
            _ => return None,
        };
        self.push_finding(&record, activity, blocked)
    }

    /// Record a finding unless this (jail, signal) was already reported.
    fn push_finding(
        &mut self,
        record: &JailRecord,
        activity: Activity<'_>,
        blocked: bool,
    ) -> Option<Finding> {
        let finding = fc::detect(Some(record), &activity, &self.config)?;
        let key = (record.id.clone(), finding.signal.as_str().to_owned());
        if !self.seen.insert(key) {
            return None;
        }
        self.findings = self.findings.saturating_add(1);
        Some(Finding {
            finding,
            jail: record.clone(),
            blocked,
        })
    }

    fn lineage_record(&self, pid: u32) -> Option<&JailRecord> {
        let mut current = pid;
        for _ in 0..32 {
            let ppid = read_ppid(current)?;
            if ppid == 0 || ppid == current {
                return None;
            }
            if let Some(record) = self.table.by_tgid(ppid) {
                return Some(record);
            }
            current = ppid;
        }
        None
    }

    fn lineage_jailed(&self, pid: u32) -> bool {
        self.lineage_record(pid).is_some()
    }
}

/// Render the jail table for `oxmoat firecracker list`, `/readyz` and events.
#[must_use]
pub fn jail_json(record: &JailRecord) -> serde_json::Value {
    serde_json::json!({
        "jail": record.id,
        "pid": record.tgid,
        "root": record.root,
        "uid": record.uid,
        "gid": record.gid,
        "cgroup": record.cgroup_path,
        "mnt_ns": record.mnt_ns,
        "pid_ns": record.pid_ns,
        "net_ns": record.net_ns,
        "seccomp": record.seccomp.iter().map(|(tid, mode)| serde_json::json!({
            "tid": tid,
            "mode": mode,
        })).collect::<Vec<_>>(),
        "seccomp_filtered": record.seccomp_filtered(),
    })
}

/// Read all thread `Seccomp:` modes for one process.
fn read_threads(tgid: u32) -> std::collections::BTreeMap<u32, u8> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(format!("/proc/{tgid}/task")) else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if let Ok(text) = std::fs::read_to_string(format!("/proc/{tgid}/task/{tid}/status")) {
            if let Some(mode) = fc::parse_status(&text).seccomp {
                out.insert(tid, mode);
            }
        }
    }
    out
}

fn read_status(pid: u32) -> Option<fc::ProcStatus> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    Some(fc::parse_status(&text))
}

fn read_ppid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = text.rsplit_once(')')?.1;
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn read_start_time(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = text.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn ns_inode(pid: u32, kind: &str) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(format!("/proc/{pid}/ns/{kind}"))
        .ok()
        .map(|metadata| metadata.ino() as u32)
        .unwrap_or(0)
}

fn inode_of(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// The task's executable as seen from the host. A chrooted jailer exec makes
/// `/proc/<pid>/exe` and the exec tracepoint filename relative to the jail
/// root; the host path is `<mountinfo root>/<exe>`.
fn rooted_path(pid: u32, exe: &str, config: &Firecracker) -> String {
    let root = jail_root_from_mountinfo(pid, config)
        .or_else(|| {
            std::fs::read_link(format!("/proc/{pid}/root"))
                .ok()
                .map(|path| path.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    if root.is_empty() || root == "/" {
        return exe.to_owned();
    }
    if exe == root || exe.starts_with(&format!("{root}/")) {
        return exe.to_owned();
    }
    if exe.starts_with('/') {
        format!("{root}{exe}")
    } else {
        format!("{root}/{exe}")
    }
}

fn jail_root_from_mountinfo(pid: u32, config: &Firecracker) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).ok()?;
    let first = text.lines().next()?;
    let root = first.split_whitespace().nth(3)?;
    let probe = format!("{root}/firecracker");
    fc::jail_root_from_exe(&probe, config).map(|_| root.to_owned())
}

/// Bounded startup scan for jails that predate this agent (DESIGN §27.1).
/// Returns the table and how long the scan took, in microseconds.
#[must_use]
pub fn scan(config: &Firecracker, host_mnt_ns: u32) -> (JailTable, u64) {
    let started = Instant::now();
    let table = discover(config, host_mnt_ns);
    (table, started.elapsed().as_micros() as u64)
}

/// `/proc/<pid>/stat` field 22 (start time in clock ticks) as the kernel's
/// `task_struct.start_boottime` nanoseconds. `nsec_to_clock_t` is a floor
/// division by `NSEC_PER_SEC / USER_HZ`, so this lower bound has the same
/// floor-divided value the kernel compares against (see oxmoat_jail.h).
#[must_use]
pub fn start_ticks_ns(start_time: u64) -> u64 {
    // SAFETY: sysconf has no preconditions and touches no caller memory.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if ticks > 0 { ticks as u64 } else { 100 };
    start_time.saturating_mul(1_000_000_000 / hz)
}

/// Scan `/proc` for live jails (agent startup and `firecracker list`).
fn discover(config: &Firecracker, host_mnt_ns: u32) -> JailTable {
    let mut table = JailTable::default();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return table;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(status) = read_status(pid) else {
            continue;
        };
        let Some(tgid) = status.tgid else { continue };
        if tgid != pid {
            continue;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_else(|_| {
            PathBuf::from(format!("/{}", status.name.clone().unwrap_or_default()))
        });
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let context = ExecContext {
            exe: rooted_path(pid, &exe.to_string_lossy(), config),
            argv: read_cmdline(pid),
            uid: status.uid.unwrap_or(0),
            gid: status.gid.unwrap_or(0),
            cgroup,
            mnt_ns: ns_inode(pid, "mnt"),
            pid_ns: ns_inode(pid, "pid"),
            net_ns: ns_inode(pid, "net"),
            start_time: read_start_time(pid).unwrap_or(0),
            parent_comm: None,
            parent_exe: None,
            host_mnt_ns,
        };
        let Some(identity) = fc::identify(&context, config) else {
            continue;
        };
        let mut jail = JailRecord::from_identity(&identity, pid, 0);
        jail.seccomp = read_threads(pid);
        jail.root_dev = inode_of(&identity.root).map_or(0, |(dev, _)| dev);
        jail.root_ino = inode_of(&identity.root).map_or(0, |(_, ino)| ino);
        table.upsert(jail);
    }
    table
}

/// `oxmoat firecracker list`: scan `/proc` for jails without an agent running.
#[must_use]
pub fn list(config: &Firecracker) -> Vec<serde_json::Value> {
    discover(config, ns_inode(1, "mnt"))
        .entries()
        .iter()
        .map(jail_json)
        .collect()
}

fn read_cmdline(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| {
            bytes
                .split(|byte| *byte == 0)
                .filter(|arg| !arg.is_empty())
                .map(|arg| String::from_utf8_lossy(arg).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Render a handler event for one finding (DESIGN §27.2).
#[must_use]
pub fn event_for(
    host: &str,
    process: Process,
    finding: &Finding,
    mode: oxmoat_core::policy::Mode,
) -> Event {
    let mut event = Event::new(EventKind::FirecrackerEscape, host, process);
    event.mode = Some(mode);
    event.severity = Some(finding.finding.severity());
    event.rule = Some(finding.finding.rule().to_owned());
    event.signal = Some(finding.finding.signal.as_str().to_owned());
    event.detail = Some(finding.finding.detail.clone());
    event.policy = Some("builtin".to_owned());
    event.enforce_method = Some(
        match finding.finding.enforcement() {
            fc::Enforcement::DenyExec => "lsm",
            fc::Enforcement::DenyFile => "lsm",
            fc::Enforcement::Kill => "kill",
            fc::Enforcement::Observe => "audit",
        }
        .to_owned(),
    );
    if finding.finding.enforcement() != fc::Enforcement::Observe {
        event.would_block = !finding.blocked;
    }
    if finding.blocked {
        event.action = oxmoat_core::event::Action::Blocked;
    }
    event.firecracker = Some(oxmoat_core::event::FirecrackerInfo {
        jail: finding.jail.id.clone(),
        root: finding.jail.root.to_string_lossy().into_owned(),
        uid: finding.jail.uid,
        gid: finding.jail.gid,
        cgroup: finding.jail.cgroup_path.clone(),
        seccomp: Some(match finding.jail.seccomp_weak_thread() {
            Some((_, mode)) => format!("mode {mode}"),
            None if finding.jail.seccomp_filtered() => "filter".to_owned(),
            None => "unknown".to_owned(),
        }),
        mnt_ns: Some(finding.jail.mnt_ns).filter(|ns| *ns != 0),
        pid_ns: Some(finding.jail.pid_ns).filter(|ns| *ns != 0),
        net_ns: Some(finding.jail.net_ns).filter(|ns| *ns != 0),
    });
    event
}
