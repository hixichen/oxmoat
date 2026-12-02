//! Control-socket protocol for `oxmoat mode get|set` (DESIGN §16.1).
//!
//! The socket is a root-only Unix socket (`SO_PEERCRED` uid 0, mode 0600). One
//! request per connection, one JSON line back. The parser is pure and fuzzed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::policy::Mode;

/// One parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Return agent, policy and rule modes.
    Get,
    /// Change the agent level (`policy == None`) or one policy level.
    Set {
        mode: Mode,
        policy: Option<String>,
        /// `true` when the request used `--policy`; recorded for the audit
        /// event so an operator can distinguish a global switch.
        scoped: bool,
    },
}

/// Parse errors are shown to the client; they never include the request text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ControlError {
    #[error("empty request")]
    Empty,
    #[error("unknown command (expected `get` or `set <audit|enforce> [--policy <name>]`)")]
    Unknown,
    #[error("invalid mode (expected audit or enforce)")]
    Mode,
    #[error("missing policy name after --policy")]
    MissingPolicy,
    #[error("too many arguments")]
    TooManyArguments,
}

/// Parse one line from the control socket. Case-insensitive command and mode.
///
/// # Errors
/// See [`ControlError`].
pub fn parse_request(line: &str) -> Result<Request, ControlError> {
    let mut words = line.split_whitespace();
    let Some(command) = words.next() else {
        return Err(ControlError::Empty);
    };
    match command.to_ascii_lowercase().as_str() {
        "get" => {
            if words.next().is_some() {
                return Err(ControlError::TooManyArguments);
            }
            Ok(Request::Get)
        }
        "set" => {
            let mut mode = None;
            let mut policy = None;
            let mut scoped = false;
            while let Some(word) = words.next() {
                if let Some(name) = word.strip_prefix("--policy=") {
                    if name.is_empty() {
                        return Err(ControlError::MissingPolicy);
                    }
                    policy = Some(name.to_owned());
                    scoped = true;
                    continue;
                }
                if word == "--policy" || word == "policy=" {
                    let Some(name) = words.next() else {
                        return Err(ControlError::MissingPolicy);
                    };
                    if name.is_empty() || name.starts_with("--") {
                        return Err(ControlError::MissingPolicy);
                    }
                    policy = Some(name.to_owned());
                    scoped = true;
                    continue;
                }
                if let Some(name) = word.strip_prefix("policy=") {
                    if name.is_empty() {
                        return Err(ControlError::MissingPolicy);
                    }
                    policy = Some(name.to_owned());
                    scoped = true;
                    continue;
                }
                if mode.is_some() {
                    return Err(ControlError::TooManyArguments);
                }
                mode = Some(match word.to_ascii_lowercase().as_str() {
                    "audit" => Mode::Audit,
                    "enforce" => Mode::Enforce,
                    _ => return Err(ControlError::Mode),
                });
            }
            let mode = mode.ok_or(ControlError::Mode)?;
            Ok(Request::Set {
                mode,
                policy,
                scoped,
            })
        }
        _ => Err(ControlError::Unknown),
    }
}

/// JSON body returned by `get` and `set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub agent: Mode,
    pub policies: BTreeMap<String, Mode>,
    pub rules: BTreeMap<String, Mode>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_get_and_case_insensitively() {
        assert_eq!(parse_request("get").unwrap(), Request::Get);
        assert_eq!(parse_request("GET\n").unwrap(), Request::Get);
        assert_eq!(
            parse_request("get now").unwrap_err(),
            ControlError::TooManyArguments
        );
    }

    #[test]
    fn parses_global_and_scoped_set() {
        assert_eq!(
            parse_request("set enforce").unwrap(),
            Request::Set {
                mode: Mode::Enforce,
                policy: None,
                scoped: false
            }
        );
        assert_eq!(
            parse_request("set audit --policy pki").unwrap(),
            Request::Set {
                mode: Mode::Audit,
                policy: Some("pki".to_owned()),
                scoped: true
            }
        );
        assert_eq!(
            parse_request("set --policy=pki enforce").unwrap(),
            Request::Set {
                mode: Mode::Enforce,
                policy: Some("pki".to_owned()),
                scoped: true
            }
        );
    }

    #[test]
    fn rejects_bad_requests() {
        assert_eq!(parse_request("").unwrap_err(), ControlError::Empty);
        assert_eq!(parse_request("drop").unwrap_err(), ControlError::Unknown);
        assert_eq!(parse_request("set").unwrap_err(), ControlError::Mode);
        assert_eq!(parse_request("set loud").unwrap_err(), ControlError::Mode);
        assert_eq!(
            parse_request("set audit --policy").unwrap_err(),
            ControlError::MissingPolicy
        );
        assert_eq!(
            parse_request("set audit extra").unwrap_err(),
            ControlError::TooManyArguments
        );
    }
}
