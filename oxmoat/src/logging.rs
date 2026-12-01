//! Log setup: `RUST_LOG` / `--log-level`, text or JSON, always on stderr.
//! Events (JSON Lines) go to stdout or the policy's sinks instead.

use std::io;
use std::io::IsTerminal;

use anyhow::{Context, Result};
use clap::ValueEnum;
use tracing_subscriber::EnvFilter;

/// Log record format selected by `--log-format`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lower")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// EnvFilter specification. `RUST_LOG` wins; otherwise `--log-level` applies to
/// oxmoat only; the default is `oxmoat=info`.
#[must_use]
pub fn filter_spec(rust_log: Option<&str>, log_level: Option<&str>) -> String {
    match rust_log.filter(|value| !value.trim().is_empty()) {
        Some(value) => value.trim().to_owned(),
        None => match log_level.filter(|value| !value.trim().is_empty()) {
            Some(level) => format!("oxmoat={}", level.trim()),
            None => "oxmoat=info".to_owned(),
        },
    }
}

/// ANSI color is only safe on an interactive terminal, and JSON logs must stay
/// byte-for-byte parseable.
#[must_use]
pub const fn ansi_enabled(format: LogFormat, stderr_is_tty: bool) -> bool {
    matches!(format, LogFormat::Text) && stderr_is_tty
}

/// Install the global tracing subscriber.
pub fn init(format: LogFormat, log_level: Option<&str>) -> Result<()> {
    let rust_log = std::env::var("RUST_LOG").ok();
    let spec = filter_spec(rust_log.as_deref(), log_level);
    let filter = EnvFilter::try_new(&spec)
        .with_context(|| format!("invalid log filter {spec:?} (from RUST_LOG or --log-level)"))?;
    let ansi = ansi_enabled(format, io::stderr().is_terminal());
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr);
    match format {
        LogFormat::Text => builder.with_ansi(ansi).try_init(),
        LogFormat::Json => builder.json().try_init(),
    }
    .map_err(|err| anyhow::anyhow!("installing the tracing subscriber: {err}"))
}

/// Forwards aya-log records (kernel `aya_log_ebpf::*`) into tracing.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct EbpfLogSink;

#[cfg(target_os = "linux")]
impl log::Log for EbpfLogSink {
    fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
        // The kernel gates emission on `CONFIG.debug`; tracing filters here.
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        match record.level() {
            log::Level::Error => tracing::error!(target: "oxmoat::ebpf", "{}", record.args()),
            log::Level::Warn => tracing::warn!(target: "oxmoat::ebpf", "{}", record.args()),
            log::Level::Info => tracing::info!(target: "oxmoat::ebpf", "{}", record.args()),
            log::Level::Debug => tracing::debug!(target: "oxmoat::ebpf", "{}", record.args()),
            log::Level::Trace => tracing::trace!(target: "oxmoat::ebpf", "{}", record.args()),
        }
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_defaults_to_oxmoat_info() {
        assert_eq!(filter_spec(None, None), "oxmoat=info");
        assert_eq!(filter_spec(Some("  "), None), "oxmoat=info");
    }

    #[test]
    fn rust_log_overrides_level_flag() {
        assert_eq!(
            filter_spec(Some("oxmoat=debug,aya=warn"), Some("trace")),
            "oxmoat=debug,aya=warn"
        );
    }

    #[test]
    fn level_flag_scopes_to_oxmoat() {
        assert_eq!(filter_spec(None, Some("debug")), "oxmoat=debug");
        assert!(EnvFilter::try_new(filter_spec(None, Some("debug"))).is_ok());
        assert!(EnvFilter::try_new(filter_spec(None, Some("not-a-level"))).is_err());
    }

    #[test]
    fn ansi_only_for_text_on_a_terminal() {
        assert!(ansi_enabled(LogFormat::Text, true));
        assert!(!ansi_enabled(LogFormat::Text, false));
        assert!(!ansi_enabled(LogFormat::Json, true));
        assert!(!ansi_enabled(LogFormat::Json, false));
    }

    #[test]
    fn log_format_selection() {
        assert_eq!(LogFormat::from_str("text", true).unwrap(), LogFormat::Text);
        assert_eq!(LogFormat::from_str("json", true).unwrap(), LogFormat::Json);
        assert!(LogFormat::from_str("xml", true).is_err());
        assert_eq!(LogFormat::default(), LogFormat::Text);
    }
}
