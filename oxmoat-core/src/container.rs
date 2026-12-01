//! Map a process's cgroup path to a container id and runtime.
//!
//! Supports the cgroup v1 and v2 path shapes used by containerd, CRI-O, and
//! Docker (including the Kubernetes `kubepods` hierarchy). Input is the raw
//! text of `/proc/<pid>/cgroup`; nothing here touches the filesystem.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Container runtime inferred from the cgroup path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Runtime {
    #[serde(rename = "containerd")]
    Containerd,
    #[serde(rename = "crio")]
    CriO,
    #[serde(rename = "docker")]
    Docker,
    #[serde(rename = "unknown")]
    Unknown,
}

impl fmt::Display for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Containerd => "containerd",
            Self::CriO => "crio",
            Self::Docker => "docker",
            Self::Unknown => "unknown",
        })
    }
}

/// A container id resolved from a cgroup path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRef {
    pub id: String,
    pub runtime: Runtime,
}

/// Parse the whole `/proc/<pid>/cgroup` file, returning the first line that
/// names a container. cgroup v1 has one line per hierarchy; the container id is
/// repeated, so the first match wins.
#[must_use]
pub fn parse_cgroup_file(text: &str) -> Option<ContainerRef> {
    text.lines().find_map(|line| {
        // "hierarchy-id:controllers:path"; the path itself may contain ':'
        // only in pathological names, so split from the left twice.
        let mut fields = line.splitn(3, ':');
        let _hierarchy = fields.next()?;
        let _controllers = fields.next()?;
        let path = fields.next()?;
        parse_cgroup_path(path)
    })
}

/// Parse a single cgroup path (v1 or v2) to a container id.
#[must_use]
pub fn parse_cgroup_path(path: &str) -> Option<ContainerRef> {
    let hint = runtime_hint(path);
    for segment in path.rsplit('/') {
        if let Some(found) = parse_segment(segment, hint) {
            return Some(found);
        }
    }
    None
}

fn runtime_hint(path: &str) -> Runtime {
    if path.contains("cri-containerd-") {
        Runtime::Containerd
    } else if path.contains("crio-") {
        Runtime::CriO
    } else if path.contains("docker-") || path.contains("/docker/") {
        Runtime::Docker
    } else {
        Runtime::Unknown
    }
}

fn parse_segment(segment: &str, hint: Runtime) -> Option<ContainerRef> {
    let (id, runtime) = if let Some(rest) = segment.strip_prefix("cri-containerd-") {
        (rest, Runtime::Containerd)
    } else if let Some(rest) = segment.strip_prefix("crio-") {
        (rest, Runtime::CriO)
    } else if let Some(rest) = segment.strip_prefix("docker-") {
        (rest, Runtime::Docker)
    } else {
        (segment, hint)
    };

    let id = id.strip_suffix(".scope").unwrap_or(id);
    if is_container_id(id) {
        Some(ContainerRef {
            id: id.to_owned(),
            runtime,
        })
    } else {
        None
    }
}

/// Container ids are full 64-character hex digests in every runtime cgroup
/// path. Rejecting anything else avoids mistaking pod UIDs (`-` separated) or
/// slice names for ids.
#[must_use]
pub fn is_container_id(candidate: &str) -> bool {
    candidate.len() == 64 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "3f1c0a2b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

    fn id() -> String {
        ID.to_owned()
    }

    #[test]
    fn docker_v2_scope() {
        let text = format!("0::/system.slice/docker-{ID}.scope\n");
        let found = parse_cgroup_file(&text).unwrap();
        assert_eq!(found.id, id());
        assert_eq!(found.runtime, Runtime::Docker);
    }

    #[test]
    fn containerd_v2_scope_under_kubepods() {
        let text = format!(
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice/cri-containerd-{ID}.scope\n"
        );
        let found = parse_cgroup_file(&text).unwrap();
        assert_eq!(found.id, id());
        assert_eq!(found.runtime, Runtime::Containerd);
    }

    #[test]
    fn crio_v2_scope() {
        let path = format!("/kubepods.slice/crio-{ID}.scope");
        let found = parse_cgroup_path(&path).unwrap();
        assert_eq!(found.id, id());
        assert_eq!(found.runtime, Runtime::CriO);
    }

    #[test]
    fn cgroup_v1_docker_path() {
        let text = format!("12:cpu,cpuacct:/docker/{ID}\n11:memory:/docker/{ID}\n");
        let found = parse_cgroup_file(&text).unwrap();
        assert_eq!(found.id, id());
        assert_eq!(found.runtime, Runtime::Docker);
    }

    #[test]
    fn cgroup_v1_kubepods_bare_id() {
        let text = format!("11:memory:/kubepods/burstable/pod1234/{ID}\n");
        let found = parse_cgroup_file(&text).unwrap();
        assert_eq!(found.id, id());
        assert_eq!(found.runtime, Runtime::Unknown);
    }

    #[test]
    fn host_process_is_not_a_container() {
        assert_eq!(
            parse_cgroup_file("0::/user.slice/user-1000.slice/session-1.scope\n"),
            None
        );
        assert_eq!(parse_cgroup_path("/init.scope"), None);
        assert_eq!(parse_cgroup_path(""), None);
    }

    #[test]
    fn malformed_ids_are_rejected() {
        // Too short, non-hex, and empty.
        assert_eq!(parse_cgroup_path("/docker/abc"), None);
        assert_eq!(
            parse_cgroup_path(
                "/docker/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            ),
            None
        );
        assert_eq!(parse_cgroup_path("/docker/"), None);
    }

    #[test]
    fn pod_uid_is_not_an_id() {
        assert_eq!(
            parse_cgroup_path("/kubepods/burstable/pod5c2c0d1e-1234-4a5b-8c9d-0123456789ab"),
            None
        );
    }
}
