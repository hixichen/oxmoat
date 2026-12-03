//! `oxmoat gvisor config`: generate the sandbox-side pod-init JSON (DESIGN §26).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use thiserror::Error;

/// Default socket path (the agent's listener).
pub const DEFAULT_SOCKET: &str = "/run/oxmoat/gvisor.sock";
/// Session name gVisor accepts for the pod-init session.
pub const SESSION_NAME: &str = "Default";

/// Context fields every point sends. These are the fields the event mapper
/// reads (`gvisor.common.ContextData`), so they are not optional.
pub const CONTEXT_FIELDS: &[&str] = &[
    "time",
    "thread_id",
    "task_start_time",
    "group_id",
    "thread_group_start_time",
    "container_id",
    "credentials",
    "cwd",
    "process_name",
    "parent_thread_group_id",
    "is_exec_session",
];

/// Points whose message carries `fd_path` as an optional field.
const FD_PATH_POINTS: &[&str] = &[
    "syscall/open/enter",
    "syscall/openat/enter",
    "syscall/connect/enter",
    "syscall/bind/enter",
    "syscall/listen/enter",
    "syscall/accept/enter",
    "syscall/mmap/enter",
];

/// Points needed to cover everything the event mapper understands.
const DEFAULT_POINTS: &[&str] = &[
    "container/start",
    "sentry/clone",
    "sentry/execve",
    "sentry/exit_notify_parent",
    "sentry/task_exit",
    "sentry/mmap",
    "syscall/openat/enter",
    "syscall/execve/enter",
    "syscall/connect/enter",
    "syscall/bind/enter",
    "syscall/listen/enter",
    "syscall/accept/enter",
    "syscall/socket/enter",
    "syscall/ptrace/enter",
    "syscall/chroot/enter",
    "syscall/prlimit64/enter",
    "syscall/mmap/enter",
    "syscall/clone/enter",
];

/// Additional points that the mapper decodes but the default set omits
/// because they are high volume.
const EXTRA_POINTS: &[&str] = &[
    "syscall/close/enter",
    "syscall/read/enter",
    "syscall/write/enter",
    "syscall/chdir/enter",
    "syscall/fcntl/enter",
    "syscall/dup/enter",
    "syscall/socketpair/enter",
];

/// A point selection error.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("reading point list {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing point list {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("point selection cannot be empty")]
    Empty,
    #[error("invalid point name {0:?}")]
    InvalidPoint(String),
    #[error("socket path {0:?} must be absolute")]
    RelativeSocket(PathBuf),
}

/// Which points to enable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Points {
    Default,
    All,
    Names(Vec<String>),
}

impl Points {
    /// Parse the CLI value `default|all|<file>`.
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        match value {
            "default" => Ok(Self::Default),
            "all" => Ok(Self::All),
            path => {
                let path = PathBuf::from(path);
                let text = fs::read_to_string(&path).map_err(|source| ConfigError::Read {
                    path: path.clone(),
                    source,
                })?;
                let value: Value =
                    serde_json::from_str(&text).map_err(|source| ConfigError::Json {
                        path: path.clone(),
                        source,
                    })?;
                let names = match value {
                    Value::Array(values) => values,
                    Value::Object(mut map) => match map.remove("points") {
                        Some(Value::Array(values)) => values,
                        _ => {
                            return Err(ConfigError::InvalidPoint(
                                "missing points array".to_owned(),
                            ))
                        }
                    },
                    _ => {
                        return Err(ConfigError::InvalidPoint(
                            "expected a JSON array or {\"points\": [...]}".to_owned(),
                        ))
                    }
                };
                let names = names
                    .into_iter()
                    .map(|value| match value {
                        Value::String(name) => Ok(name),
                        _ => Err(ConfigError::InvalidPoint(
                            "point names must be strings".to_owned(),
                        )),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                validate(&names)?;
                Ok(Self::Names(names))
            }
        }
    }

    fn names(&self) -> Vec<String> {
        let names: Vec<String> = match self {
            Self::Default => DEFAULT_POINTS
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            Self::All => DEFAULT_POINTS
                .iter()
                .chain(EXTRA_POINTS.iter())
                .map(|name| (*name).to_owned())
                .collect(),
            Self::Names(names) => names.clone(),
        };
        let mut unique = Vec::with_capacity(names.len());
        for name in names {
            if !unique.contains(&name) {
                unique.push(name);
            }
        }
        unique
    }
}

fn validate(names: &[String]) -> Result<(), ConfigError> {
    if names.is_empty() {
        return Err(ConfigError::Empty);
    }
    for name in names {
        let mut parts = name.split('/');
        let component = parts.next().unwrap_or_default();
        let known = matches!(
            component,
            "container" | "sentry" | "syscall" | "socket" | "pipe" | "timerfd" | "inotify"
        );
        if !known || parts.next().is_none() {
            return Err(ConfigError::InvalidPoint(name.clone()));
        }
    }
    Ok(())
}

/// Render the pod-init JSON for `socket`.
pub fn render(socket: &Path, points: &Points) -> Result<String, ConfigError> {
    if !socket.is_absolute() {
        return Err(ConfigError::RelativeSocket(socket.to_path_buf()));
    }
    let mut point_values = Vec::new();
    for name in points.names() {
        let mut point = Map::new();
        point.insert("name".to_owned(), json!(name));
        point.insert("context_fields".to_owned(), json!(CONTEXT_FIELDS));
        if name == "container/start" {
            point.insert("optional_fields".to_owned(), json!(["env"]));
        } else if FD_PATH_POINTS.contains(&name.as_str()) {
            point.insert("optional_fields".to_owned(), json!(["fd_path"]));
        }
        point_values.push(Value::Object(point));
    }
    let document = json!({
        "trace_session": {
            "name": SESSION_NAME,
            "ignore_missing": true,
            "points": point_values,
            "sinks": [{
                "name": "remote",
                "config": { "endpoint": socket.to_string_lossy() },
                "ignore_setup_error": true
            }]
        }
    });
    serde_json::to_string_pretty(&document).map_err(|source| ConfigError::Json {
        path: PathBuf::from("<generated>"),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gvisor::wire::message_type_for_point;

    #[test]
    fn default_document_has_every_required_field() {
        let text = render(Path::new("/run/oxmoat/gvisor.sock"), &Points::Default).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        let session = &value["trace_session"];
        assert_eq!(session["name"], "Default");
        assert_eq!(session["ignore_missing"], true);
        assert_eq!(session["sinks"][0]["name"], "remote");
        assert_eq!(
            session["sinks"][0]["config"]["endpoint"],
            "/run/oxmoat/gvisor.sock"
        );
        assert_eq!(session["sinks"][0]["ignore_setup_error"], true);
        let points = session["points"].as_array().unwrap();
        assert!(points
            .iter()
            .any(|point| point["name"] == "container/start"));
        assert!(points.iter().any(|point| point["name"] == "sentry/execve"));
        assert!(points
            .iter()
            .any(|point| point["name"] == "syscall/openat/enter"));
        for point in points {
            assert_eq!(point["context_fields"], json!(CONTEXT_FIELDS));
        }
        let openat = points
            .iter()
            .find(|point| point["name"] == "syscall/openat/enter")
            .unwrap();
        assert_eq!(openat["optional_fields"], json!(["fd_path"]));
    }

    #[test]
    fn every_generated_point_has_a_wire_schema() {
        for points in [Points::Default, Points::All] {
            for name in points.names() {
                let message = if name.starts_with("syscall/") {
                    let base = name.rsplit_once('/').unwrap().0;
                    match base {
                        "syscall/openat" | "syscall/creat" => "syscall/open",
                        other => other,
                    }
                } else {
                    name.as_str()
                };
                assert!(
                    message_type_for_point(message).is_some(),
                    "{name} has no MessageType"
                );
            }
        }
    }

    #[test]
    fn all_adds_the_high_volume_points() {
        let default = Points::Default.names();
        let all = Points::All.names();
        assert!(all.len() > default.len());
        assert!(all.iter().any(|name| name == "syscall/read/enter"));
        assert!(!default.iter().any(|name| name == "syscall/read/enter"));
    }

    #[test]
    fn socket_must_be_absolute() {
        assert!(matches!(
            render(Path::new("relative.sock"), &Points::Default),
            Err(ConfigError::RelativeSocket(_))
        ));
    }

    #[test]
    fn point_files_accept_arrays_and_wrappers() {
        let dir = tempfile::tempdir().unwrap();
        let array = dir.path().join("array.json");
        std::fs::write(&array, r#"["container/start", "sentry/execve"]"#).unwrap();
        assert_eq!(
            Points::parse(array.to_str().unwrap()).unwrap(),
            Points::Names(vec![
                "container/start".to_owned(),
                "sentry/execve".to_owned()
            ])
        );
        let wrapped = dir.path().join("wrapped.json");
        std::fs::write(
            &wrapped,
            r#"{"points":["syscall/fchmod/enter", "syscall/open/enter"]}"#,
        )
        .unwrap();
        assert_eq!(
            Points::parse(wrapped.to_str().unwrap()).unwrap(),
            Points::Names(vec![
                "syscall/fchmod/enter".to_owned(),
                "syscall/open/enter".to_owned()
            ])
        );
        let empty = dir.path().join("empty.json");
        std::fs::write(&empty, "[]").unwrap();
        assert!(matches!(
            Points::parse(empty.to_str().unwrap()),
            Err(ConfigError::Empty)
        ));
        let invalid = dir.path().join("invalid.json");
        std::fs::write(&invalid, r#"["nonsense"]"#).unwrap();
        assert!(matches!(
            Points::parse(invalid.to_str().unwrap()),
            Err(ConfigError::InvalidPoint(_))
        ));
    }

    #[test]
    fn names_deduplicate() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("points.json");
        std::fs::write(
            &file,
            r#"["sentry/execve", "sentry/execve", "container/start"]"#,
        )
        .unwrap();
        assert_eq!(
            Points::parse(file.to_str().unwrap()).unwrap().names(),
            vec!["sentry/execve".to_owned(), "container/start".to_owned()]
        );
    }
}
