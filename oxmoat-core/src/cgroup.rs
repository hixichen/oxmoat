//! Cgroup egress and device rules (DESIGN §24.3), compiled from `AgentConfig`.
//!
//! Pure parsing and compilation only; attaching the BPF programs and writing
//! the maps lives in the `oxmoat` binary (Linux only). Every rule is scoped to
//! one explicit cgroup directory: there is no "apply to the whole host"
//! default, because a config typo must not deny the node's own traffic.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::policy::RuleAction;

/// Error parsing or compiling a cgroup egress or device rule.
#[derive(Debug, Error)]
pub enum CgroupError {
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> CgroupError {
    CgroupError::Invalid(message.into())
}

/// `egress:` section (DESIGN §24.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Egress {
    /// Cgroup v2 directory the programs attach to. Required when `rules` is
    /// non-empty.
    #[serde(default)]
    pub cgroup: Option<PathBuf>,
    #[serde(default)]
    pub rules: Vec<EgressRuleConfig>,
}

/// One destination rule. `cidr` is required; `ports` (or the single `port`)
/// defaults to all ports; `proto` defaults to any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EgressRuleConfig {
    pub cidr: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub proto: Option<String>,
    /// `observe` (default, counter + sampled events) or `block`.
    #[serde(default)]
    pub action: RuleAction,
}

/// `devices:` section (DESIGN §24.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Devices {
    #[serde(default)]
    pub cgroup: Option<PathBuf>,
    #[serde(default)]
    pub rules: Vec<DeviceRuleConfig>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
/// Device class a cgroup device rule matches.
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    #[default]
    Any,
    Char,
    Block,
}

impl fmt::Display for DeviceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Any => "any",
            Self::Char => "char",
            Self::Block => "block",
        })
    }
}

/// One `char`/`block` device rule. `major` and `minor` accept a number or
/// `"*"`; `access` is a `rwm` string (`"r"`, `"rw"`, `"rwm"`, ...), empty
/// meaning any access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceRuleConfig {
    #[serde(default)]
    pub kind: DeviceKind,
    #[serde(default = "any_major")]
    pub major: String,
    #[serde(default = "any_major")]
    pub minor: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub action: RuleAction,
}

fn any_major() -> String {
    "*".to_owned()
}

/// A validated `egress:`/`devices:` pair, ready for the loader.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompiledCgroup {
    pub egress_cgroup: Option<PathBuf>,
    pub egress: Vec<oxmoat_common::EgressRule>,
    pub device_cgroup: Option<PathBuf>,
    pub devices: Vec<oxmoat_common::DeviceRule>,
}

impl CompiledCgroup {
    /// True when no egress or device rule was compiled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.egress.is_empty() && self.devices.is_empty()
    }
}

/// Parse `a.b.c.d/len` or `[v6]/len` (a bare address means a host route).
pub fn parse_cidr(text: &str) -> Result<(u8, [u8; 16], u8), CgroupError> {
    let (addr, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (text, None),
    };
    let addr = addr.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .map_err(|_| invalid(format!("cidr {text:?}: bad IPv4 prefix")))?,
            None => 32,
        };
        if prefix > 32 {
            return Err(invalid(format!("cidr {text:?}: IPv4 prefix exceeds 32")));
        }
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&v4.octets());
        return Ok((4, bytes, prefix));
    }
    let v6 = addr
        .parse::<std::net::Ipv6Addr>()
        .map_err(|_| invalid(format!("cidr {text:?}: not an IPv4/IPv6 address")))?;
    let prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .map_err(|_| invalid(format!("cidr {text:?}: bad IPv6 prefix")))?,
        None => 128,
    };
    if prefix > 128 {
        return Err(invalid(format!("cidr {text:?}: IPv6 prefix exceeds 128")));
    }
    Ok((6, v6.octets(), prefix))
}

fn parse_number_or_any(text: &str, field: &str) -> Result<u32, CgroupError> {
    if text.trim() == "*" {
        return Ok(u32::MAX);
    }
    text.trim()
        .parse::<u32>()
        .map_err(|_| invalid(format!("{field} {text:?} must be a number or \"*\"")))
}

fn parse_proto(text: Option<&str>) -> Result<u8, CgroupError> {
    match text.unwrap_or("any") {
        "any" => Ok(oxmoat_common::egress_proto::ANY),
        "tcp" => Ok(oxmoat_common::egress_proto::TCP),
        "udp" => Ok(oxmoat_common::egress_proto::UDP),
        other => Err(invalid(format!(
            "egress proto {other:?} must be any, tcp or udp"
        ))),
    }
}

fn rule_action(action: RuleAction) -> u8 {
    match action {
        RuleAction::Observe => 0,
        RuleAction::Block | RuleAction::Kill => 1,
    }
}

/// Compile and validate the `egress:`/`devices:` sections.
pub fn compile(egress: &Egress, devices: &Devices) -> Result<CompiledCgroup, CgroupError> {
    if !egress.rules.is_empty() {
        let cgroup = egress
            .cgroup
            .as_ref()
            .ok_or_else(|| invalid("egress.cgroup is required when egress.rules is not empty"))?;
        require_absolute(cgroup, "egress.cgroup")?;
    }
    if !devices.rules.is_empty() {
        let cgroup = devices
            .cgroup
            .as_ref()
            .ok_or_else(|| invalid("devices.cgroup is required when devices.rules is not empty"))?;
        require_absolute(cgroup, "devices.cgroup")?;
    }
    let mut compiled = CompiledCgroup {
        egress_cgroup: egress.cgroup.clone(),
        device_cgroup: devices.cgroup.clone(),
        ..CompiledCgroup::default()
    };
    if egress.rules.len() > oxmoat_common::consts::EGRESS_RULES_MAX as usize {
        return Err(invalid(format!(
            "egress.rules has {} entries (limit {})",
            egress.rules.len(),
            oxmoat_common::consts::EGRESS_RULES_MAX
        )));
    }
    for (index, rule) in egress.rules.iter().enumerate() {
        let (family, addr, prefix) = parse_cidr(&rule.cidr)
            .map_err(|err| invalid(format!("egress.rules[{index}].cidr: {err}")))?;
        let proto = parse_proto(rule.proto.as_deref())
            .map_err(|err| invalid(format!("egress.rules[{index}]: {err}")))?;
        if rule.action == RuleAction::Kill {
            return Err(invalid(format!(
                "egress.rules[{index}].action: kill is not supported for egress (use block)"
            )));
        }
        let mut ports = rule.ports.clone();
        if let Some(port) = rule.port {
            ports.push(port);
        }
        ports.sort_unstable();
        ports.dedup();
        if ports.contains(&0) {
            return Err(invalid(format!(
                "egress.rules[{index}]: port 0 is not a valid destination"
            )));
        }
        if ports.is_empty() {
            compiled.egress.push(oxmoat_common::EgressRule {
                addr,
                port_min: 0,
                port_max: 0,
                prefix,
                family,
                action: rule_action(rule.action),
                proto,
                _pad: [0; 8],
            });
        } else {
            for port in ports {
                compiled.egress.push(oxmoat_common::EgressRule {
                    addr,
                    port_min: port,
                    port_max: port,
                    prefix,
                    family,
                    action: rule_action(rule.action),
                    proto,
                    _pad: [0; 8],
                });
            }
        }
        if compiled.egress.len() > oxmoat_common::consts::EGRESS_RULES_MAX as usize {
            return Err(invalid(format!(
                "egress rules expand to more than {} entries",
                oxmoat_common::consts::EGRESS_RULES_MAX
            )));
        }
    }
    if devices.rules.len() > oxmoat_common::consts::DEVICE_RULES_MAX as usize {
        return Err(invalid(format!(
            "devices.rules has {} entries (limit {})",
            devices.rules.len(),
            oxmoat_common::consts::DEVICE_RULES_MAX
        )));
    }
    for (index, rule) in devices.rules.iter().enumerate() {
        if rule.action == RuleAction::Kill {
            return Err(invalid(format!(
                "devices.rules[{index}].action: kill is not supported (use block)"
            )));
        }
        let mut access = 0u32;
        for ch in rule.access.chars() {
            access |= match ch {
                'r' => 2,
                'w' => 4,
                'm' => 1,
                other => {
                    return Err(invalid(format!(
                        "devices.rules[{index}].access: unknown access {other:?} (use rwm)"
                    )))
                }
            };
        }
        compiled.devices.push(oxmoat_common::DeviceRule {
            kind: match rule.kind {
                DeviceKind::Any => oxmoat_common::device_kind::ANY,
                DeviceKind::Char => oxmoat_common::device_kind::CHAR,
                DeviceKind::Block => oxmoat_common::device_kind::BLOCK,
            },
            action: rule_action(rule.action),
            _pad: 0,
            major: parse_number_or_any(&rule.major, "major")
                .map_err(|err| invalid(format!("devices.rules[{index}]: {err}")))?,
            minor: parse_number_or_any(&rule.minor, "minor")
                .map_err(|err| invalid(format!("devices.rules[{index}]: {err}")))?,
            access,
            _pad2: [0; 4],
        });
    }
    Ok(compiled)
}

fn require_absolute(path: &Path, field: &str) -> Result<(), CgroupError> {
    if !path.is_absolute() {
        return Err(invalid(format!("{field} {:?} must be absolute", path)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_cidrs() {
        assert_eq!(
            parse_cidr("10.0.0.0/8").unwrap(),
            (4, [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8)
        );
        assert_eq!(parse_cidr("127.0.0.1").unwrap().2, 32);
        let (family, addr, prefix) = parse_cidr("::1/128").unwrap();
        assert_eq!(family, 6);
        assert_eq!(prefix, 128);
        assert_eq!(addr[15], 1);
        assert!(parse_cidr("10.0.0.0/33").is_err());
        assert!(parse_cidr("::1/129").is_err());
        assert!(parse_cidr("not-an-ip/8").is_err());
    }

    #[test]
    fn compiles_port_and_proto_rules() {
        let egress = Egress {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/test")),
            rules: vec![EgressRuleConfig {
                cidr: "127.0.0.1/32".to_owned(),
                ports: vec![8080, 8080],
                port: Some(9090),
                proto: Some("tcp".to_owned()),
                action: RuleAction::Block,
            }],
        };
        let compiled = compile(&egress, &Devices::default()).unwrap();
        assert_eq!(compiled.egress.len(), 2);
        assert_eq!(compiled.egress[0].port_min, 8080);
        assert_eq!(compiled.egress[1].port_min, 9090);
        assert_eq!(compiled.egress[0].family, 4);
        assert_eq!(compiled.egress[0].action, 1);
    }

    #[test]
    fn rejects_unsafe_or_invalid_sections() {
        let no_cgroup = Egress {
            cgroup: None,
            rules: vec![EgressRuleConfig {
                cidr: "10.0.0.0/8".to_owned(),
                ports: Vec::new(),
                port: None,
                proto: None,
                action: RuleAction::Observe,
            }],
        };
        assert!(compile(&no_cgroup, &Devices::default()).is_err());
        let relative = Egress {
            cgroup: Some(PathBuf::from("relative")),
            rules: no_cgroup.rules.clone(),
        };
        assert!(compile(&relative, &Devices::default()).is_err());
        let boot_port = Egress {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/x")),
            rules: vec![EgressRuleConfig {
                cidr: "10.0.0.0/8".to_owned(),
                ports: vec![0],
                port: None,
                proto: None,
                action: RuleAction::Observe,
            }],
        };
        assert!(compile(&boot_port, &Devices::default()).is_err());
        let devices = Devices {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/x")),
            rules: vec![DeviceRuleConfig {
                kind: DeviceKind::Char,
                major: "1".to_owned(),
                minor: "3".to_owned(),
                access: "rx".to_owned(),
                action: RuleAction::Block,
            }],
        };
        assert!(compile(&Egress::default(), &devices).is_err());
    }

    #[test]
    fn compiles_device_rules() {
        let devices = Devices {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/x")),
            rules: vec![DeviceRuleConfig {
                kind: DeviceKind::Char,
                major: "1".to_owned(),
                minor: "*".to_owned(),
                access: "rw".to_owned(),
                action: RuleAction::Block,
            }],
        };
        let compiled = compile(&Egress::default(), &devices).unwrap();
        assert_eq!(compiled.devices.len(), 1);
        assert_eq!(compiled.devices[0].major, 1);
        assert_eq!(compiled.devices[0].minor, u32::MAX);
        assert_eq!(compiled.devices[0].access, 2 | 4);
        assert_eq!(compiled.devices[0].kind, oxmoat_common::device_kind::CHAR);
    }

    fn rule(cidr: &str, ports: Vec<u16>, action: RuleAction) -> EgressRuleConfig {
        EgressRuleConfig {
            cidr: cidr.to_owned(),
            ports,
            port: None,
            proto: None,
            action,
        }
    }

    fn egress(rules: Vec<EgressRuleConfig>) -> Egress {
        Egress {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/x")),
            rules,
        }
    }

    fn device(kind: DeviceKind, action: RuleAction) -> DeviceRuleConfig {
        DeviceRuleConfig {
            kind,
            major: "1".to_owned(),
            minor: "3".to_owned(),
            access: "r".to_owned(),
            action,
        }
    }

    #[test]
    fn a_rule_without_ports_matches_every_port() {
        let compiled = compile(
            &egress(vec![rule("10.0.0.0/8", Vec::new(), RuleAction::Block)]),
            &Devices::default(),
        )
        .unwrap();
        assert_eq!(compiled.egress.len(), 1);
        assert_eq!(
            (compiled.egress[0].port_min, compiled.egress[0].port_max),
            (0, 0)
        );
        assert_eq!(compiled.egress[0].prefix, 8);
    }

    #[test]
    fn port_lists_cannot_overflow_the_kernel_map() {
        let max = oxmoat_common::consts::EGRESS_RULES_MAX as u16;
        let fits = egress(vec![rule(
            "10.0.0.0/8",
            (1..=max).collect(),
            RuleAction::Block,
        )]);
        assert_eq!(
            compile(&fits, &Devices::default()).unwrap().egress.len(),
            max as usize
        );
        let overflows = egress(vec![rule(
            "10.0.0.0/8",
            (1..=max + 1).collect(),
            RuleAction::Block,
        )]);
        let err = compile(&overflows, &Devices::default()).unwrap_err();
        assert!(err.to_string().contains("more than"), "{err}");
    }

    #[test]
    fn device_rules_reject_kill_and_overflow() {
        let section = |rules| Devices {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/x")),
            rules,
        };
        // A device access cannot be "killed": the hook can only deny it.
        let err = compile(
            &Egress::default(),
            &section(vec![device(DeviceKind::Char, RuleAction::Kill)]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("kill is not supported"), "{err}");
        let max = oxmoat_common::consts::DEVICE_RULES_MAX as usize;
        let fits = section(vec![device(DeviceKind::Block, RuleAction::Block); max]);
        assert_eq!(
            compile(&Egress::default(), &fits).unwrap().devices.len(),
            max
        );
        let overflows = section(vec![device(DeviceKind::Block, RuleAction::Block); max + 1]);
        let err = compile(&Egress::default(), &overflows).unwrap_err();
        assert!(err.to_string().contains("limit"), "{err}");
    }

    #[test]
    fn device_kinds_render_as_their_config_names() {
        assert_eq!(DeviceKind::Any.to_string(), "any");
        assert_eq!(DeviceKind::Char.to_string(), "char");
        assert_eq!(DeviceKind::Block.to_string(), "block");
    }
}
