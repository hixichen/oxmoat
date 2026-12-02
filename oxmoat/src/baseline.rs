//! Capture a process baseline from `/proc` (DESIGN §20).
//!
//! The pure data model, YAML format, drift rules and dedup live in
//! `oxmoat_core::baseline`; this module only reads `/proc` on Linux.

use std::path::Path;

use anyhow::{Context, Result};
use oxmoat_core::baseline::{Baseline, ProcessIdentity, ScopeKind};

/// Walk the host pid namespace and write a reviewable YAML baseline.
pub fn capture_to_file(path: &Path, json: bool) -> Result<()> {
    let baseline = capture();
    if json {
        baseline
            .to_json_file(path)
            .with_context(|| format!("writing baseline {}", path.display()))?;
    } else {
        baseline
            .to_yaml_file(path)
            .with_context(|| format!("writing baseline {}", path.display()))?;
    }
    println!(
        "captured {} process identities to {}",
        baseline.entries.len(),
        path.display()
    );
    Ok(())
}

/// Build a baseline from the current process table.
#[must_use]
pub fn capture() -> Baseline {
    let mut baseline = Baseline::new();
    let host_mnt_ns = inode("/proc/1/ns/mnt");
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return baseline;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(identity) = identity(pid, host_mnt_ns) else {
            continue;
        };
        baseline.learn(&identity);
    }
    baseline
}

/// Build one identity for `pid`. Returns `None` for kernel threads and
/// processes without an executable image.
#[must_use]
pub fn identity(pid: u32, host_mnt_ns: Option<u64>) -> Option<ProcessIdentity> {
    use std::os::unix::fs::MetadataExt;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .to_string_lossy()
        .into_owned();
    // Deleted binaries keep a " (deleted)" suffix; they are exactly what
    // drift detection cares about, so only empty paths are skipped.
    if exe.is_empty() {
        return None;
    }
    let metadata = std::fs::metadata(format!("/proc/{pid}/exe")).ok();
    let (exe_dev, exe_ino) = metadata
        .map(|meta| (Some(meta.dev()), Some(meta.ino())))
        .unwrap_or((None, None));
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok();
    let user = status.as_deref().and_then(parse_uid);
    let parent = status.as_deref().and_then(parse_ppid);
    let parent_exe = parent
        .and_then(|ppid| std::fs::read_link(format!("/proc/{ppid}/exe")).ok())
        .map(|path| path.to_string_lossy().into_owned());
    let process_mnt_ns = inode(&format!("/proc/{pid}/ns/mnt"));
    let scope = match (host_mnt_ns, process_mnt_ns) {
        (Some(host), Some(current)) if host != current => ScopeKind::Container,
        _ => ScopeKind::Host,
    };
    Some(ProcessIdentity {
        scope,
        exe,
        exe_dev,
        exe_ino,
        parent_exe,
        user,
        container: None,
    })
}

fn inode(path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|meta| meta.ino())
}

fn parse_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        line.strip_prefix("Uid:")
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|uid| uid.parse().ok())
    })
}

fn parse_ppid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        line.strip_prefix("PPid:")
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|ppid| ppid.parse().ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_fields() {
        let status = "Name:\tcat\nPPid:\t42\nUid:\t0\t0\t0\t0\n";
        assert_eq!(parse_uid(status), Some(0));
        assert_eq!(parse_ppid(status), Some(42));
        assert_eq!(parse_uid(""), None);
    }
}
