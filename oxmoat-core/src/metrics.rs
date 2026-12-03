//! Prometheus text exposition (0.0.4) for the agent's `/metrics` endpoint
//! (DESIGN §17).
//!
//! The registry is built per request from a bounded snapshot: metric names are
//! compile-time constants, label values come from enums (event kind/action/
//! source/severity, attach methods, rule names from the policy) and never from
//! event data such as pids or paths. Rendering follows the exposition format's
//! escaping rules and sorts series for deterministic output.

use std::collections::BTreeMap;

/// One metric's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    Counter,
    Gauge,
}

impl MetricKind {
    /// Prometheus type name for this metric kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

#[derive(Debug, Clone)]
struct Sample {
    labels: Vec<(String, String)>,
    value: f64,
}

#[derive(Debug, Clone)]
struct Metric {
    name: &'static str,
    help: &'static str,
    kind: MetricKind,
    samples: Vec<Sample>,
}

/// A rendered metric set. Build one per scrape; it is cheap and never shared.
#[derive(Debug, Default, Clone)]
pub struct Registry {
    metrics: BTreeMap<&'static str, Metric>,
}

impl Registry {
    /// Empty registry; one is built per scrape.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a counter sample. Repeated calls for the same metric add series.
    ///
    /// # Panics
    /// Panics in debug builds when `name` is not a valid Prometheus metric name;
    /// all call sites use constants.
    pub fn counter(
        &mut self,
        name: &'static str,
        help: &'static str,
        labels: &[(&str, &str)],
        value: u64,
    ) {
        debug_assert!(is_valid_name(name), "invalid metric name {name:?}");
        self.sample(name, help, MetricKind::Counter, labels, value as f64);
    }

    /// Add a gauge sample.
    ///
    /// # Panics
    /// Panics in debug builds when `name` is not a valid Prometheus metric name.
    pub fn gauge(
        &mut self,
        name: &'static str,
        help: &'static str,
        labels: &[(&str, &str)],
        value: f64,
    ) {
        debug_assert!(is_valid_name(name), "invalid metric name {name:?}");
        self.sample(name, help, MetricKind::Gauge, labels, value);
    }

    fn sample(
        &mut self,
        name: &'static str,
        help: &'static str,
        kind: MetricKind,
        labels: &[(&str, &str)],
        value: f64,
    ) {
        let mut labels: Vec<(String, String)> = labels
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        labels.sort_by(|a, b| a.0.cmp(&b.0));
        let metric = self.metrics.entry(name).or_insert_with(|| Metric {
            name,
            help,
            kind,
            samples: Vec::new(),
        });
        debug_assert_eq!(metric.kind, kind, "metric {name} changed type");
        // A (name, labelset) pair is one series. Repeating it must update the
        // value, never emit duplicate lines (Prometheus rejects the scrape).
        if let Some(existing) = metric
            .samples
            .iter_mut()
            .find(|sample| sample.labels == labels)
        {
            existing.value = value;
        } else {
            metric.samples.push(Sample { labels, value });
        }
    }

    /// Render the exposition text. Metric names sort lexicographically and
    /// series sort by their rendered label set.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for metric in self.metrics.values() {
            out.push_str("# HELP ");
            out.push_str(metric.name);
            out.push(' ');
            out.push_str(&escape_help(metric.help));
            out.push('\n');
            out.push_str("# TYPE ");
            out.push_str(metric.name);
            out.push(' ');
            out.push_str(metric.kind.as_str());
            out.push('\n');
            let mut samples = metric.samples.clone();
            samples.sort_by(|a, b| a.labels.cmp(&b.labels));
            for sample in samples {
                out.push_str(metric.name);
                if !sample.labels.is_empty() {
                    out.push('{');
                    for (index, (key, value)) in sample.labels.iter().enumerate() {
                        if index != 0 {
                            out.push(',');
                        }
                        out.push_str(key);
                        out.push_str("=\"");
                        out.push_str(&escape_label(value));
                        out.push('"');
                    }
                    out.push('}');
                }
                out.push(' ');
                out.push_str(&format_value(sample.value));
                out.push('\n');
            }
        }
        out
    }
}

/// Escape a label value per the exposition format (`\`, `"`, newline).
#[must_use]
pub fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Escape help text (`\` and newline).
#[must_use]
pub fn escape_help(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Prometheus metric names: `[a-zA-Z_:][a-zA-Z0-9_:]*`.
#[must_use]
pub fn is_valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b':')
}

/// Validate a rendered exposition: unique HELP/TYPE per name, valid metric
/// names, and exactly one sample per (name, labelset).
///
/// # Errors
/// A human-readable description of the first violation.
pub fn validate_exposition(text: &str) -> Result<(), String> {
    let mut help_seen = std::collections::BTreeSet::new();
    let mut type_seen = std::collections::BTreeSet::new();
    let mut series = std::collections::BTreeSet::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split_whitespace().next().unwrap_or_default();
            if !is_valid_name(name) {
                return Err(format!("line {}: invalid HELP name {name:?}", number + 1));
            }
            if !help_seen.insert(name.to_owned()) {
                return Err(format!("line {}: duplicate HELP for {name}", number + 1));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts.next().unwrap_or_default();
            let kind = parts.next().unwrap_or_default();
            if !is_valid_name(name) {
                return Err(format!("line {}: invalid TYPE name {name:?}", number + 1));
            }
            if !matches!(kind, "counter" | "gauge" | "histogram" | "summary") {
                return Err(format!("line {}: invalid metric type {kind:?}", number + 1));
            }
            if !type_seen.insert(name.to_owned()) {
                return Err(format!("line {}: duplicate TYPE for {name}", number + 1));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((head, _value)) = line.rsplit_once(' ') else {
            return Err(format!("line {}: missing sample value", number + 1));
        };
        let (name, labels) = match head.split_once('{') {
            Some((name, rest)) => {
                if !rest.ends_with('}') {
                    return Err(format!("line {}: malformed label set", number + 1));
                }
                (name, &rest[..rest.len() - 1])
            }
            None => (head, ""),
        };
        if !is_valid_name(name) {
            return Err(format!("line {}: invalid metric name {name:?}", number + 1));
        }
        let key = format!("{name}{{{labels}}}");
        if !series.insert(key.clone()) {
            return Err(format!("line {}: duplicate series {key}", number + 1));
        }
    }
    Ok(())
}

fn format_value(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 9.0e15 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_help_type_and_sorted_series() {
        let mut registry = Registry::new();
        registry.counter(
            "oxmoat_events_total",
            "Events.\nLine two.",
            &[("kind", "exec")],
            3,
        );
        registry.counter(
            "oxmoat_events_total",
            "Events.\nLine two.",
            &[("kind", "file")],
            1,
        );
        registry.gauge("oxmoat_break_glass", "Break glass.", &[], 0.0);
        assert_eq!(
            registry.render(),
            "# HELP oxmoat_break_glass Break glass.\n\
             # TYPE oxmoat_break_glass gauge\n\
             oxmoat_break_glass 0\n\
             # HELP oxmoat_events_total Events.\\nLine two.\n\
             # TYPE oxmoat_events_total counter\n\
             oxmoat_events_total{kind=\"exec\"} 3\n\
             oxmoat_events_total{kind=\"file\"} 1\n"
        );
    }

    #[test]
    fn escapes_labels_and_sorts_them() {
        let mut registry = Registry::new();
        registry.counter(
            "oxmoat_test_total",
            "Test.",
            &[("z", "a\"b\\c\nd"), ("a", "1")],
            1,
        );
        let text = registry.render();
        assert!(text.contains("oxmoat_test_total{a=\"1\",z=\"a\\\"b\\\\c\\nd\"} 1"));
    }

    #[test]
    fn helper_functions_follow_the_exposition_format() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(escape_help("a\\b\nc"), "a\\\\b\\nc");
        assert!(is_valid_name("oxmoat_events_total"));
        assert!(is_valid_name("_x:y"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("1x"));
        assert!(!is_valid_name("a-b"));
    }

    #[test]
    fn repeated_series_updates_instead_of_duplicating() {
        let mut registry = Registry::new();
        registry.counter("oxmoat_x_total", "X.", &[("a", "1")], 1);
        registry.counter("oxmoat_x_total", "X.", &[("a", "1")], 5);
        let text = registry.render();
        assert_eq!(text.matches("oxmoat_x_total{a=\"1\"}").count(), 1);
        assert!(text.contains("oxmoat_x_total{a=\"1\"} 5"));
        assert!(validate_exposition(&text).is_ok());
    }

    #[test]
    fn validation_rejects_duplicate_series_and_help() {
        let valid = "# HELP oxmoat_x X.\n# TYPE oxmoat_x gauge\noxmoat_x{a=\"1\"} 1\n";
        assert!(validate_exposition(valid).is_ok());
        assert!(validate_exposition(
            "# HELP oxmoat_x X.\n# TYPE oxmoat_x gauge\noxmoat_x{a=\"1\"} 1\noxmoat_x{a=\"1\"} 2\n"
        )
        .is_err());
        assert!(validate_exposition(
            "# HELP oxmoat_x X.\n# HELP oxmoat_x X.\n# TYPE oxmoat_x gauge\noxmoat_x 1\n"
        )
        .is_err());
        assert!(validate_exposition("# TYPE oxmoat_x gauge\nbad-name 1\n").is_err());
    }

    #[test]
    fn integer_values_have_no_decimal_point() {
        let mut registry = Registry::new();
        registry.gauge("oxmoat_x", "X.", &[], 1_700_000_000.0);
        assert!(registry.render().ends_with("oxmoat_x 1700000000\n"));
    }
}
