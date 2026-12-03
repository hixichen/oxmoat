//! G5: libpam uprobe attach and sshd correlation (DESIGN §5.6).
//!
//! Kernel side only reports `(pid, pam_func, retval)`. This module finds
//! `libpam.so.0`, attaches the entry/return probes, and correlates the
//! sshd process to its login user (OpenSSH proctitle) and TCP peer
//! (`/proc/<pid>/net/tcp{,6}` matched by socket inode).

use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use aya::programs::uprobe::{UProbeAttachLocation, UProbeScope};
use aya::programs::UProbe;
use aya::Ebpf;
use oxmoat_common::ssh_func;
use oxmoat_core::ssh::{
    is_sshd_comm, libpam_from_maps, parse_net_tcp, peer_for_inode, remote_host, socket_inode,
    sshd_login_user, LIBPAM_CANDIDATES,
};

/// Correlated sshd identity for one event.
#[derive(Debug, Default, Clone)]
pub struct Identity {
    pub user: Option<String>,
    pub rhost: Option<String>,
}

/// `libpam.so.0` currently mapped by an sshd process, else a standard path.
#[must_use]
pub fn libpam_path() -> Option<PathBuf> {
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            if !is_sshd_comm(comm.trim()) {
                continue;
            }
            let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
                continue;
            };
            if let Some(path) = libpam_from_maps(&maps) {
                let path = PathBuf::from(path);
                if path.is_file() {
                    return Some(path);
                }
            }
        }
    }
    LIBPAM_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

/// Attach the two entry probes and the shared return probe to libpam.
/// Returns the number of attached programs.
///
/// # Errors
/// libpam is absent, or a program cannot be loaded/attached.
pub fn attach(ebpf: &mut Ebpf) -> Result<usize> {
    let path = libpam_path().ok_or_else(|| anyhow!("libpam.so.0 not found"))?;
    for (program, symbol) in [
        ("pam_authenticate_entry", "pam_authenticate"),
        ("pam_acct_mgmt_entry", "pam_acct_mgmt"),
    ] {
        let probe: &mut UProbe = ebpf
            .program_mut(program)
            .ok_or_else(|| anyhow!("eBPF program {program:?} is missing"))?
            .try_into()
            .with_context(|| format!("{program:?} is not a uprobe program"))?;
        probe
            .load()
            .with_context(|| format!("loading {program:?}"))?;
        probe
            .attach(
                [UProbeAttachLocation::Symbol(symbol)],
                &path,
                UProbeScope::AllProcesses,
            )
            .with_context(|| format!("attaching {program:?} to {symbol}"))?;
    }
    let ret: &mut UProbe = ebpf
        .program_mut("pam_return")
        .ok_or_else(|| anyhow!("eBPF program \"pam_return\" is missing"))?
        .try_into()
        .context("pam_return is not a uretprobe program")?;
    ret.load().context("loading pam_return")?;
    ret.attach(
        [
            UProbeAttachLocation::Symbol("pam_authenticate"),
            UProbeAttachLocation::Symbol("pam_acct_mgmt"),
        ],
        &path,
        UProbeScope::AllProcesses,
    )
    .context("attaching pam_return")?;
    tracing::info!(libpam = %path.display(), "libpam uprobes attached");
    Ok(3)
}

/// `pam_authenticate` / `pam_acct_mgmt` name for the kernel func id.
#[must_use]
pub fn pam_func_name(func: u32) -> &'static str {
    match func {
        ssh_func::AUTHENTICATE => "pam_authenticate",
        ssh_func::ACCT_MGMT => "pam_acct_mgmt",
        _ => "unknown",
    }
}

/// Correlate an sshd pid (or its ancestor chain) to login user and peer.
///
/// `with_peer` gates the expensive TCP-table lookup (see
/// `oxmoat_core::ssh::PeerLookupLimiter`); without it `rhost` is `None`.
#[must_use]
pub fn identify(pid: u32, with_peer: bool) -> Identity {
    let chain = ancestors(pid);
    let user = chain.iter().find_map(|pid| {
        sshd_login_user(
            &std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default(),
        )
    });
    let rhost = if with_peer { peer_of(&chain) } else { None };
    Identity { user, rhost }
}

/// `pid` followed by its ancestors, at most 8 deep.
fn ancestors(pid: u32) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut current = pid;
    for _ in 0..8 {
        if current == 0 || chain.contains(&current) {
            break;
        }
        chain.push(current);
        let status = std::fs::read_to_string(format!("/proc/{current}/status")).unwrap_or_default();
        let Some(ppid) = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|value| value.trim().parse::<u32>().ok())
        else {
            break;
        };
        if ppid == current {
            break;
        }
        current = ppid;
    }
    chain
}

/// First connected TCP peer among the socket inodes of `pids`.
fn peer_of(pids: &[u32]) -> Option<String> {
    for pid in pids {
        let inodes = socket_inodes(*pid);
        if inodes.is_empty() {
            continue;
        }
        for table in ["tcp", "tcp6"] {
            let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
                continue;
            };
            let peers = parse_net_tcp(&text);
            if let Some(remote) = peer_for_inode(&peers, &inodes) {
                return Some(remote_host(&remote).to_owned());
            }
        }
    }
    None
}

fn socket_inodes(pid: u32) -> Vec<u64> {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let link = std::fs::read_link(entry.path()).ok()?;
            socket_inode(link.to_str()?)
        })
        .collect()
}
