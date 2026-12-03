//! Agent configuration (`kind: AgentConfig`, DESIGN §15.1).
//!
//! Rule policies (native `Policy` or Tetragon `TracingPolicy`) describe what to
//! watch and enforce. This document carries node/agent settings that have no
//! rule meaning: mode, sinks, listen address, limits, event format, the policy
//! directory, and the Oxmoat-only detectors.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cgroup::{Devices, Egress};
use crate::detect::container_escape::ContainerEscape;
use crate::firecracker::Firecracker;
use crate::policy::{ContainerExec, Mode, Output, Ssh};

/// The only accepted `apiVersion`.
pub const API_VERSION: &str = "oxmoat.dev/v1alpha1";
/// The only accepted `kind`.
pub const KIND: &str = "AgentConfig";

/// Error reading or validating an agent configuration document.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid agent config YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// JSON event format written to the sinks.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum EventFormat {
    /// Native Oxmoat schema (DESIGN §8).
    #[default]
    Oxmoat,
    /// Tetragon-compatible subset (DESIGN §15.4).
    Tetragon,
}

impl std::fmt::Display for EventFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Oxmoat => "oxmoat",
            Self::Tetragon => "tetragon",
        })
    }
}

/// Oxmoat-only detectors. `None` means "not configured here": the merged rule
/// policies keep their value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Detectors {
    #[serde(default)]
    pub container_exec: Option<ContainerExec>,
    #[serde(default)]
    pub ssh: Option<Ssh>,
    /// Container-escape signals (DESIGN §21). Enabled by default, observe.
    #[serde(default)]
    pub container_escape: Option<ContainerEscape>,
}

/// Listening-port policy (DESIGN §22).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Ports {
    #[serde(default)]
    pub allow: Vec<PortAllow>,
}

/// One allowed wildcard listener. Omitted fields match anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PortAllow {
    pub port: u16,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub exe: Option<String>,
    #[serde(default)]
    pub addr: Option<String>,
}

/// gVisor seccheck remote-sink listener (DESIGN §26). Off by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Gvisor {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_gvisor_socket")]
    pub socket: PathBuf,
    /// Peer uid accepted at `SO_PEERCRED` (default root).
    #[serde(default)]
    pub allowed_uid: u32,
    /// Group owner of the socket file.
    #[serde(default)]
    pub socket_gid: u32,
    /// Bound on concurrent sandbox connections.
    #[serde(default = "default_gvisor_max_connections")]
    pub max_connections: u32,
}

impl Default for Gvisor {
    fn default() -> Self {
        Self {
            enabled: false,
            socket: default_gvisor_socket(),
            allowed_uid: 0,
            socket_gid: 0,
            max_connections: default_gvisor_max_connections(),
        }
    }
}

fn default_gvisor_socket() -> PathBuf {
    PathBuf::from("/run/oxmoat/gvisor.sock")
}

const fn default_gvisor_max_connections() -> u32 {
    256
}

/// The parsed agent configuration document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AgentConfig {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub output: Option<Vec<Output>>,
    /// Health/metrics listen address (`off` disables it).
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub stats_interval: Option<u64>,
    #[serde(default)]
    pub ringbuf_size: Option<u32>,
    #[serde(default)]
    pub event_format: EventFormat,
    /// Directory scanned for `*.yaml` / `*.yml` rule policies.
    #[serde(default)]
    pub policies_dir: Option<PathBuf>,
    #[serde(default)]
    pub require_enforcement: bool,
    #[serde(default)]
    pub detectors: Detectors,
    #[serde(default)]
    pub ports: Ports,
    /// Per-cgroup egress rules (DESIGN §24.3).
    #[serde(default)]
    pub egress: Egress,
    /// Per-cgroup device rules (DESIGN §24.3).
    #[serde(default)]
    pub devices: Devices,
    /// gVisor seccheck remote sink (DESIGN §26).
    #[serde(default)]
    pub gvisor: Gvisor,
    /// Firecracker jailer escape detection (DESIGN §27).
    #[serde(default)]
    pub firecracker: Firecracker,
}

impl AgentConfig {
    /// Read, parse, and validate an agent config file.
    #[tracing::instrument(skip_all, fields(path = %path.display()))]
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_yaml_str(&text)
    }

    /// Parse and validate a document.
    #[tracing::instrument(skip_all, fields(bytes = text.len()))]
    pub fn from_yaml_str(text: &str) -> Result<Self, ConfigError> {
        let config: Self = serde_yaml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Validate cross-field invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.api_version != API_VERSION {
            return Err(invalid(format!(
                "unsupported apiVersion {:?} (expected {API_VERSION:?})",
                self.api_version
            )));
        }
        if self.kind != KIND {
            return Err(invalid(format!(
                "unsupported kind {:?} (expected {KIND:?})",
                self.kind
            )));
        }
        if let Some(output) = &self.output {
            if output.is_empty() {
                return Err(invalid("output must list at least one sink when set"));
            }
            for sink in output {
                if let Output::File(file) = sink {
                    if !file.file.to_string_lossy().starts_with('/') {
                        return Err(invalid(format!(
                            "output.file: path {:?} must be absolute",
                            file.file.display()
                        )));
                    }
                }
            }
        }
        if let Some(listen) = &self.listen {
            if listen.trim().is_empty() {
                return Err(invalid("listen must not be empty (use \"off\")"));
            }
        }
        if let Some(interval) = self.stats_interval {
            if interval == 0 {
                return Err(invalid("statsInterval must be at least 1 second"));
            }
        }
        if let Some(size) = self.ringbuf_size {
            if size < 4096 || !size.is_power_of_two() {
                return Err(invalid(format!(
                    "ringbufSize {size} must be a power of two of at least 4096 bytes"
                )));
            }
        }
        for (index, entry) in self.ports.allow.iter().enumerate() {
            if let Some(proto) = &entry.proto {
                if proto != "tcp" && proto != "udp" {
                    return Err(invalid(format!(
                        "ports.allow[{index}].proto must be tcp or udp"
                    )));
                }
            }
            if entry
                .exe
                .as_deref()
                .is_some_and(|exe| !exe.starts_with('/'))
            {
                return Err(invalid(format!(
                    "ports.allow[{index}].exe must be an absolute path"
                )));
            }
        }
        // Compile validates CIDRs, ports, device specs and requires an
        // explicit absolute cgroup directory for any non-empty rule set.
        crate::cgroup::compile(&self.egress, &self.devices)
            .map_err(|err| ConfigError::Invalid(err.to_string()))?;
        if self.gvisor.enabled {
            if !self.gvisor.socket.is_absolute() {
                return Err(invalid(format!(
                    "gvisor.socket {:?} must be an absolute path",
                    self.gvisor.socket.display()
                )));
            }
            if !(1..=4096).contains(&self.gvisor.max_connections) {
                return Err(invalid(format!(
                    "gvisor.maxConnections {} must be between 1 and 4096",
                    self.gvisor.max_connections
                )));
            }
        }
        self.firecracker
            .validate()
            .map_err(|err| invalid(err.to_string()))?;
        if let Some(dir) = &self.policies_dir {
            if dir.as_os_str().is_empty() || !dir.to_string_lossy().starts_with('/') {
                return Err(invalid(format!(
                    "policiesDir {:?} must be an absolute path",
                    dir.display()
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "apiVersion: oxmoat.dev/v1alpha1\nkind: AgentConfig\n";

    fn parse(extra: &str) -> AgentConfig {
        AgentConfig::from_yaml_str(&format!("{BASE}{extra}")).unwrap()
    }

    #[test]
    fn defaults_are_safe() {
        let config = parse("");
        assert_eq!(config.mode, Mode::Audit);
        assert_eq!(config.event_format, EventFormat::Oxmoat);
        assert!(config.output.is_none());
        assert!(!config.require_enforcement);
        assert!(config.detectors.container_exec.is_none());
        assert!(config.detectors.ssh.is_none());
        assert!(config.detectors.container_escape.is_none());
        assert!(config.ports.allow.is_empty());
        assert!(!config.gvisor.enabled);
        assert_eq!(config.gvisor.socket, Path::new("/run/oxmoat/gvisor.sock"));
        assert_eq!(config.gvisor.allowed_uid, 0);
        assert_eq!(config.gvisor.max_connections, 256);
        assert!(config.firecracker.enabled);
        assert_eq!(
            config.firecracker.chroot_base_dirs,
            vec![PathBuf::from("/srv/jailer")]
        );
    }

    #[test]
    fn full_config_parses() {
        let config = parse(
            r#"
mode: enforce
listen: 0.0.0.0:9464
statsInterval: 30
ringbufSize: 1048576
eventFormat: tetragon
policiesDir: /etc/oxmoat/policies.d
requireEnforcement: true
output: [stdout]
detectors:
  containerExec:
    action: block
  ssh:
    config: true
    auth: true
  containerEscape:
    enabled: true
ports:
  allow:
    - port: 22
      proto: tcp
"#,
        );
        assert_eq!(config.mode, Mode::Enforce);
        assert_eq!(config.stats_interval, Some(30));
        assert_eq!(config.ringbuf_size, Some(1_048_576));
        assert_eq!(config.event_format, EventFormat::Tetragon);
        assert_eq!(
            config.policies_dir.as_deref(),
            Some(Path::new("/etc/oxmoat/policies.d"))
        );
        assert!(config.require_enforcement);
        assert_eq!(
            config.detectors.container_exec.unwrap().action,
            crate::policy::RuleAction::Block
        );
        assert!(config.detectors.container_escape.unwrap().enabled);
        assert_eq!(config.ports.allow[0].port, 22);
    }

    #[test]
    fn invalid_values_are_rejected() {
        assert!(
            AgentConfig::from_yaml_str("apiVersion: v1\nkind: AgentConfig\n")
                .unwrap_err()
                .to_string()
                .contains("apiVersion")
        );
        assert!(AgentConfig::from_yaml_str(&format!("{BASE}kind: Policy\n"))
            .unwrap_err()
            .to_string()
            .contains("kind"));
        assert!(
            AgentConfig::from_yaml_str(&format!("{BASE}ringbufSize: 4097\n"))
                .unwrap_err()
                .to_string()
                .contains("power of two")
        );
        assert!(
            AgentConfig::from_yaml_str(&format!("{BASE}policiesDir: relative\n"))
                .unwrap_err()
                .to_string()
                .contains("absolute")
        );
        assert!(AgentConfig::from_yaml_str(&format!("{BASE}bogus: 1\n"))
            .unwrap_err()
            .to_string()
            .contains("unknown field"));
    }
    #[test]
    fn cgroup_sections_parse_and_validate() {
        let config = parse(
            r#"
egress:
  cgroup: /sys/fs/cgroup/oxmoat-test.slice
  rules:
    - cidr: 10.0.0.0/8
      port: 53
      proto: udp
      action: block
devices:
  cgroup: /sys/fs/cgroup/oxmoat-test.slice
  rules:
    - kind: char
      major: "1"
      minor: "*"
      access: rw
      action: block
"#,
        );
        let compiled = crate::cgroup::compile(&config.egress, &config.devices).unwrap();
        assert_eq!(compiled.egress.len(), 1);
        assert_eq!(compiled.devices.len(), 1);
        assert_eq!(compiled.egress[0].port_min, 53);
        assert_eq!(compiled.devices[0].kind, oxmoat_common::device_kind::CHAR);
    }

    #[test]
    fn gvisor_section_validates() {
        let config = parse(
            r#"
gvisor:
  enabled: true
  socket: /run/oxmoat/gvisor.sock
  allowedUid: 1000
  socketGid: 1000
  maxConnections: 32
firecracker:
  enabled: true
  chrootBaseDirs: [/var/lib/fc]
  execNames: [firecracker, fc-vmm]
  allowedDevices: [/dev/kvm, /dev/net/tun]
  allowPaths: [/var/run/vsock]
  allowUserfaultfd: true
  requireSeccomp: false
"#,
        );
        assert_eq!(
            config.firecracker.chroot_base_dirs,
            vec![PathBuf::from("/var/lib/fc")]
        );
        assert!(config.firecracker.allow_userfaultfd);
        assert!(!config.firecracker.require_seccomp);
        assert!(config.gvisor.enabled);
        assert_eq!(config.gvisor.allowed_uid, 1000);
        assert_eq!(config.gvisor.max_connections, 32);
        let relative = format!("{BASE}gvisor:\n  enabled: true\n  socket: relative\n");
        assert!(AgentConfig::from_yaml_str(&relative)
            .unwrap_err()
            .to_string()
            .contains("absolute"));
        let zero = format!("{BASE}gvisor:\n  enabled: true\n  maxConnections: 0\n");
        assert!(AgentConfig::from_yaml_str(&zero)
            .unwrap_err()
            .to_string()
            .contains("maxConnections"));
        assert!(AgentConfig::from_yaml_str(&format!("{BASE}gvisor:\n  bogus: 1\n")).is_err());
    }

    #[test]
    fn cgroup_rules_require_an_absolute_cgroup() {
        let missing =
            format!("{BASE}egress:\n  rules:\n    - cidr: 10.0.0.0/8\n      action: block\n");
        assert!(AgentConfig::from_yaml_str(&missing)
            .unwrap_err()
            .to_string()
            .contains("egress.cgroup"));
        let relative =
            format!("{BASE}egress:\n  cgroup: relative\n  rules:\n    - cidr: 10.0.0.0/8\n");
        assert!(AgentConfig::from_yaml_str(&relative)
            .unwrap_err()
            .to_string()
            .contains("absolute"));
        let bad_cidr =
            format!("{BASE}egress:\n  cgroup: /sys/fs/cgroup/x\n  rules:\n    - cidr: nope\n");
        assert!(AgentConfig::from_yaml_str(&bad_cidr).is_err());
        let unknown = format!("{BASE}egress:\n  bogus: 1\n");
        assert!(AgentConfig::from_yaml_str(&unknown).is_err());
    }
}
