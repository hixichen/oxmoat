//! Promotion report from an audit event log (DESIGN §16.1).
//!
//! `oxmoat audit report --events <file>` summarizes what a rule would have
//! blocked so an operator can promote it to enforce with evidence.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use thiserror::Error;

use crate::event::Event;

/// Error returned when an audit event log line cannot be parsed.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("invalid JSON on line {line}: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
}

/// Per-rule evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleReport {
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub would_block: u64,
    pub blocked: u64,
    pub distinct_exes: Vec<String>,
    pub distinct_containers: Vec<String>,
    pub samples: Vec<String>,
    /// No hit at all in the window: safe to promote, or the rule is dead.
    pub candidate_for_enforce: bool,
    /// Hits that look accidental (many distinct executables) need tuning.
    pub needs_tuning: bool,
}

/// Whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub events: u64,
    pub rules: Vec<RuleReport>,
}

impl Report {
    /// Human-readable table.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "audit report: {} events, {} rules\n",
            self.events,
            self.rules.len()
        ));
        for rule in &self.rules {
            out.push_str(&format!(
                "  {:<32} would_block={:<6} blocked={:<6} exes={:<4} containers={:<3} {}{}\n",
                rule.rule,
                rule.would_block,
                rule.blocked,
                rule.distinct_exes.len(),
                rule.distinct_containers.len(),
                if rule.candidate_for_enforce {
                    "candidate-for-enforce"
                } else {
                    ""
                },
                if rule.needs_tuning {
                    " needs-tuning"
                } else {
                    ""
                }
            ));
            for sample in &rule.samples {
                out.push_str(&format!("      sample: {sample}\n"));
            }
        }
        out
    }
}

/// Aggregate a JSON Lines event log.
///
/// # Errors
/// A malformed line. Blank lines are ignored.
pub fn report(text: &str) -> Result<Report, AuditError> {
    #[derive(Default)]
    struct Acc {
        rule: String,
        policy: Option<String>,
        would_block: u64,
        blocked: u64,
        exes: BTreeSet<String>,
        containers: BTreeSet<String>,
        samples: Vec<String>,
    }
    let mut events = 0u64;
    let mut by_rule = BTreeMap::<String, Acc>::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let event: Event = serde_json::from_str(line).map_err(|source| AuditError::Json {
            line: index + 1,
            source,
        })?;
        events += 1;
        let Some(rule) = event.rule.clone() else {
            continue;
        };
        let entry = by_rule.entry(rule.clone()).or_default();
        entry.rule = rule;
        if entry.policy.is_none() {
            entry.policy.clone_from(&event.policy);
        }
        if event.would_block {
            entry.would_block += 1;
        }
        if matches!(
            event.action,
            crate::event::Action::Blocked | crate::event::Action::Killed
        ) {
            entry.blocked += 1;
        }
        if !event.would_block && event.action == crate::event::Action::Observed {
            continue;
        }
        if let Some(exe) = event
            .process
            .exe
            .clone()
            .or_else(|| Some(event.process.comm.clone()))
        {
            entry.exes.insert(exe);
        }
        if let Some(container) = &event.container {
            entry.containers.insert(container.id.clone());
        }
        if entry.samples.len() < 5 {
            let path = event.path.unwrap_or_default();
            let exe = event
                .process
                .exe
                .clone()
                .unwrap_or_else(|| event.process.comm.clone());
            entry.samples.push(format!(
                "{} {} {}",
                exe,
                event
                    .op
                    .unwrap_or_else(|| event.syscall.unwrap_or_default()),
                path
            ));
        }
    }
    let rules = by_rule
        .into_values()
        .map(|acc| {
            let needs_tuning = acc.exes.len() > 8 || acc.containers.len() > 3;
            RuleReport {
                rule: acc.rule,
                policy: acc.policy,
                would_block: acc.would_block,
                blocked: acc.blocked,
                distinct_exes: acc.exes.into_iter().collect(),
                distinct_containers: acc.containers.into_iter().collect(),
                samples: acc.samples,
                candidate_for_enforce: acc.would_block + acc.blocked == 0,
                needs_tuning,
            }
        })
        .collect();
    Ok(Report { events, rules })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(rule: &str, would_block: bool, exe: &str) -> String {
        format!(
            r#"{{"v":1,"ts":"2026-01-01T00:00:00.000Z","kind":"file","action":"observed","rule":"{rule}","would_block":{would_block},"path":"/etc/x","op":"write","process":{{"pid":1,"ppid":0,"comm":"sh","exe":"{exe}"}},"container":null,"host":"h"}}"#
        )
    }

    #[test]
    fn aggregates_per_rule_and_exe() {
        let text = format!(
            "{}\n{}\n{}\n",
            event("a", true, "/bin/a"),
            event("a", true, "/bin/b"),
            event("b", false, "/bin/a")
        );
        let report = report(&text).unwrap();
        assert_eq!(report.events, 3);
        assert_eq!(report.rules.len(), 2);
        let first = report.rules.iter().find(|rule| rule.rule == "a").unwrap();
        assert_eq!(first.would_block, 2);
        assert_eq!(first.distinct_exes.len(), 2);
        assert!(!first.candidate_for_enforce);
        let second = report.rules.iter().find(|rule| rule.rule == "b").unwrap();
        assert!(second.candidate_for_enforce);
    }

    #[test]
    fn empty_log_is_an_empty_report() {
        let report = report("").unwrap();
        assert_eq!(report.events, 0);
        assert!(report.rules.is_empty());
    }

    #[test]
    fn bad_json_names_the_line() {
        let err = report("not json").unwrap_err();
        assert!(err.to_string().contains("line 1"));
    }

    #[test]
    fn rendered_report_names_every_rule_and_flag() {
        let mut text = String::new();
        for exe in [
            "/bin/a", "/bin/b", "/bin/c", "/bin/d", "/bin/e", "/bin/f", "/bin/g",
        ] {
            text.push_str(&event("noisy", true, exe));
            text.push('\n');
        }
        text.push_str(&event("quiet", false, "/bin/a"));
        text.push('\n');
        let report = report(&text).unwrap();
        let rendered = report.render();
        assert!(rendered.starts_with("audit report: 8 events, 2 rules\n"));
        let noisy = rendered
            .lines()
            .find(|line| line.trim_start().starts_with("noisy"))
            .expect("noisy rule line");
        assert!(noisy.contains("would_block=7"));
        assert!(noisy.contains("exes=7"));
        let quiet = rendered
            .lines()
            .find(|line| line.trim_start().starts_with("quiet"))
            .expect("quiet rule line");
        assert!(quiet.contains("candidate-for-enforce"));
        // Samples are capped so the report stays readable.
        let samples = rendered
            .lines()
            .filter(|line| line.contains("sample:"))
            .count();
        assert!(samples <= 5 * report.rules.len(), "{samples} sample lines");
        let flagged = report
            .rules
            .iter()
            .find(|rule| rule.rule == "noisy")
            .unwrap();
        assert_eq!(
            noisy.contains("needs-tuning"),
            flagged.needs_tuning,
            "the table and the JSON must agree"
        );
    }
}
