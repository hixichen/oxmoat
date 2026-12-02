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

use crate::detect::container_escape::ContainerEscape;
use crate::policy::{ContainerExec, Mode, Output, Ssh};

/// The only accepted `apiVersion`.
pub const API_VERSION: &str = "oxmoat.dev/v1alpha1";
/// The only accepted `kind`.
pub const KIND: &str = "AgentConfig";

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
}
