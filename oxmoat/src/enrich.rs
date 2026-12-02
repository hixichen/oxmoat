//! `/proc` enrichment: process identity, pid-namespace attribution, and
//! container lookup. All syscall hot-path lookups are cached per pid;
//! `sched_process_exit` evicts the entry.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;

use oxmoat_common::EventHeader;
use oxmoat_core::container::{parse_cgroup_file, ContainerRef};
use oxmoat_core::event::Process;
use procfs::process::Process as ProcFsProcess;

const CACHE_LIMIT: usize = 10_000;

#[derive(Debug, Clone)]
struct ProcInfo {
    ppid: u32,
    comm: String,
    exe: Option<String>,
    uid: u32,
    gid: u32,
    cmdline: Option<String>,
    argv: Vec<String>,
    vpid: u32,
    pid_ns: Option<u32>,
}

pub struct Enricher {
    cache: HashMap<u32, ProcInfo>,
    host: String,
    host_pid_ns: Option<u32>,
}

impl Enricher {
    pub fn new() -> Self {
        let host = fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|value| value.trim().to_owned())
            .unwrap_or_else(|_| "unknown".to_owned());
        Self {
            cache: HashMap::new(),
            host,
            host_pid_ns: pid_namespace(1),
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn host_pid_ns(&self) -> u32 {
        self.host_pid_ns.unwrap_or(0)
    }

    pub fn forget(&mut self, pid: u32) {
        self.cache.remove(&pid);
    }

    /// Number of cached `/proc` entries (bounded by `CACHE_LIMIT`).
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Process record for an event. Kernel-attributed fields (ppid) win; the
    /// `/proc` cache fills in fields the kernel cannot provide (exe, cmdline).
    #[tracing::instrument(level = "trace", skip_all, fields(pid = header.pid))]
    pub fn process(&mut self, header: &EventHeader) -> Process {
        let mut process = Process::from_header(header);
        if let Some(info) = self.info(header.pid) {
            if process.ppid == 0 {
                process.ppid = info.ppid;
            }
            // The kernel's comm (bpf_get_current_comm at the hook) is authoritative; /proc is a
            // later, possibly stale snapshot of the same pid (e.g. taken before an exec).
            if process.comm.is_empty() {
                process.comm = info.comm.clone();
            }
            process.exe = info.exe.clone();
            process.uid = Some(info.uid);
            process.gid = Some(info.gid);
            process.cmdline = info.cmdline.clone();
        }
        process
    }

    #[tracing::instrument(level = "trace", skip_all, fields(pid))]
    pub fn comm(&mut self, pid: u32) -> String {
        self.info(pid)
            .map(|info| info.comm.clone())
            .unwrap_or_default()
    }

    #[tracing::instrument(level = "trace", skip_all, fields(pid))]
    pub fn exe(&mut self, pid: u32) -> Option<String> {
        self.info(pid).and_then(|info| info.exe.clone())
    }

    #[tracing::instrument(level = "trace", skip_all, fields(pid))]
    pub fn argv(&mut self, pid: u32) -> Vec<String> {
        self.info(pid)
            .map(|info| info.argv.clone())
            .unwrap_or_default()
    }

    /// `(vpid, pid_ns_inode)`; both zero when unavailable.
    #[tracing::instrument(level = "trace", skip_all, fields(pid))]
    pub fn namespaces(&mut self, pid: u32) -> (u32, u32) {
        self.info(pid)
            .map(|info| (info.vpid, info.pid_ns.unwrap_or(0)))
            .unwrap_or((0, 0))
    }

    #[tracing::instrument(level = "trace", skip_all, fields(pid))]
    pub fn container(&self, pid: u32) -> Option<ContainerRef> {
        let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        parse_cgroup_file(&text)
    }

    fn info(&mut self, pid: u32) -> Option<&ProcInfo> {
        if !self.cache.contains_key(&pid) {
            let info = read_proc_info(pid)?;
            if self.cache.len() >= CACHE_LIMIT {
                self.cache.clear();
            }
            self.cache.insert(pid, info);
        }
        self.cache.get(&pid)
    }
}

fn pid_namespace(pid: u32) -> Option<u32> {
    let process = ProcFsProcess::new(pid as i32).ok()?;
    let namespaces = process.namespaces().ok()?;
    namespaces
        .0
        .get(OsStr::new("pid"))
        .map(|namespace| namespace.identifier as u32)
}

fn read_proc_info(pid: u32) -> Option<ProcInfo> {
    let process = ProcFsProcess::new(pid as i32).ok()?;
    let status = process.status().ok()?;
    let argv = process.cmdline().ok().unwrap_or_default();
    let cmdline = if argv.is_empty() {
        None
    } else {
        Some(argv.join(" "))
    };
    let exe = process
        .exe()
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let vpid = status
        .nspid
        .as_ref()
        .and_then(|values| values.last())
        .copied()
        .unwrap_or(status.pid) as u32;

    Some(ProcInfo {
        ppid: status.ppid.max(0) as u32,
        comm: status.name,
        exe,
        uid: status.euid,
        gid: status.egid,
        cmdline,
        argv,
        vpid,
        pid_ns: pid_namespace(pid),
    })
}
