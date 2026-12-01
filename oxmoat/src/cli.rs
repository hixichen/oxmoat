//! CLI surface (DESIGN §9). Deserialization and policy work are platform
//! independent; `run` and `doctor` are no-ops-with-an-error on non-Linux.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(target_os = "linux")]
use oxmoat_core::config::AgentConfig;
use oxmoat_core::config::EventFormat;
use oxmoat_core::policy::{self, Mode};
use oxmoat_core::syscalls::Arch;

use crate::logging::{self, LogFormat};

#[derive(Debug, Parser)]
#[command(
    name = "oxmoat",
    version,
    about = "Rust + eBPF runtime security agent for Linux and Kubernetes nodes",
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the agent (Linux only).
    Run(RunArgs),
    /// Check kernel features required by oxmoat (Linux only).
    Doctor {
        /// Policy whose attach plan is printed (defaults to an empty policy).
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
        /// Load every eBPF program variant without attaching it and report
        /// verifier statistics (DESIGN §19).
        #[arg(long)]
        load_all: bool,
        /// Emit the load report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Validate or compile policy files (works on any OS).
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Print the version.
    Version,
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    /// Policy file to load (repeatable; native Policy or Tetragon TracingPolicy).
    #[arg(long, value_name = "FILE", action = clap::ArgAction::Append)]
    policy: Vec<PathBuf>,
    /// Directory of `*.yaml`/`*.yml` rule policies.
    #[arg(long, value_name = "DIR")]
    policy_dir: Option<PathBuf>,
    /// Agent configuration (`kind: AgentConfig`).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Event JSON format written to the sinks.
    #[arg(long, value_enum)]
    event_format: Option<EventFormatArg>,
    /// Override the policy's mode.
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,
    /// Log level for oxmoat (ignored when RUST_LOG is set).
    #[arg(long, value_name = "LEVEL")]
    log_level: Option<String>,
    /// Log record format on stderr (default: JSON when stderr is not a TTY).
    #[arg(long, value_enum)]
    log_format: Option<LogFormat>,
    /// Enable aya-log debug output from the kernel programs.
    #[arg(long)]
    ebpf_debug: bool,
    /// Force attach methods, e.g. `files=kprobe,exec=tp` (DESIGN §14.2).
    #[arg(long, value_name = "SPEC")]
    attach_override: Option<String>,
    /// Refuse to start when a `block`/`kill` rule cannot be enforced.
    #[arg(long)]
    require_enforcement: bool,
    /// Health/metrics listen address (`off` disables the endpoint).
    #[arg(long, value_name = "ADDR")]
    listen: Option<String>,
    /// Period of the `stats` INFO log line, in seconds.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    stats_interval: Option<u64>,
    /// Event ring-buffer size in bytes (power of two, at least one page).
    #[arg(long, value_name = "BYTES")]
    ringbuf_size: Option<u32>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EventFormatArg {
    Oxmoat,
    Tetragon,
}

impl From<EventFormatArg> for EventFormat {
    fn from(value: EventFormatArg) -> Self {
        match value {
            EventFormatArg::Oxmoat => Self::Oxmoat,
            EventFormatArg::Tetragon => Self::Tetragon,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Audit,
    Enforce,
}

impl From<ModeArg> for Mode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Audit => Self::Audit,
            ModeArg::Enforce => Self::Enforce,
        }
    }
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Parse, validate, and summarize a policy.
    Check {
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
    /// Print the Tetragon translation report.
    Translate {
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Emit the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print compiled map entries as JSON.
    Compile {
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Target architecture (defaults to this machine's).
        #[arg(long, value_enum)]
        arch: Option<ArchArg>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ArchArg {
    #[value(name = "x86_64")]
    X86_64,
    #[value(name = "aarch64")]
    Aarch64,
}

impl From<ArchArg> for Arch {
    fn from(value: ArchArg) -> Self {
        match value {
            ArchArg::X86_64 => Self::X86_64,
            ArchArg::Aarch64 => Self::Aarch64,
        }
    }
}

/// Execute the parsed command.
pub fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Run(args) => run_agent(args),
        Command::Doctor {
            policy,
            load_all,
            json,
        } => doctor(policy, load_all, json),
        Command::Policy { command } => policy_command(command),
        Command::Version => {
            println!("oxmoat {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

fn run_agent(args: RunArgs) -> Result<()> {
    logging::init(
        logging::resolve_format(args.log_format),
        args.log_level.as_deref(),
    )?;
    logging::log_startup();
    #[cfg(target_os = "linux")]
    {
        let (compiled, settings) = build_run(&args)?;
        crate::loader::run(
            compiled,
            args.ebpf_debug,
            args.attach_override.as_deref(),
            args.require_enforcement,
            &settings,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            &args.policy,
            &args.policy_dir,
            &args.config,
            args.event_format,
            args.mode,
            args.ebpf_debug,
            &args.attach_override,
            args.require_enforcement,
            &args.listen,
            args.stats_interval,
            args.ringbuf_size,
        );
        anyhow::bail!(
            "`oxmoat run` requires Linux; this build targets {}",
            std::env::consts::OS
        )
    }
}

/// Resolved runtime settings shared with the loader.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct RunSettings {
    pub event_format: EventFormat,
    pub listen: String,
    pub stats_interval: std::time::Duration,
    pub ringbuf_size: u32,
}

#[cfg(target_os = "linux")]
fn load_documents(
    files: &[PathBuf],
    policy_dir: Option<&PathBuf>,
) -> Result<Vec<policy::PolicyDocument>> {
    let mut documents = Vec::new();
    for file in files {
        let mut parsed = policy::load_path(file)
            .with_context(|| format!("loading policy {}", file.display()))?;
        documents.append(&mut parsed);
    }
    if let Some(dir) = policy_dir {
        let mut parsed = policy::load_path(dir)
            .with_context(|| format!("loading policy directory {}", dir.display()))?;
        documents.append(&mut parsed);
    }
    if documents.is_empty() {
        anyhow::bail!("no policy given: pass --policy <file> or --policy-dir <dir>");
    }
    Ok(documents)
}

#[cfg(target_os = "linux")]
fn build_run(args: &RunArgs) -> Result<(oxmoat_core::policy::CompiledPolicy, RunSettings)> {
    let config = args
        .config
        .as_ref()
        .map(|path| {
            AgentConfig::load(path)
                .with_context(|| format!("loading agent config {}", path.display()))
        })
        .transpose()?;
    let policy_dir = args.policy_dir.as_ref().or_else(|| {
        config
            .as_ref()
            .and_then(|config| config.policies_dir.as_ref())
    });
    let documents = load_documents(&args.policy, policy_dir)?;
    let mut loaded = policy::merge_documents(&documents)?;
    for report in &loaded.reports {
        tracing::info!(
            policy = %report.policy,
            selectors = report.selectors.len(),
            "translated Tetragon policy"
        );
    }
    if let Some(config) = &config {
        if let Some(container_exec) = &config.detectors.container_exec {
            loaded.policy.container_exec = container_exec.clone();
        }
        if let Some(ssh) = config.detectors.ssh {
            loaded.policy.ssh = ssh;
        }
        if let Some(output) = &config.output {
            loaded.policy.output = output.clone();
        }
        loaded.policy.require_enforcement |= config.require_enforcement;
    }
    // DESIGN §16.1: the most conservative level wins. A CLI/config `enforce`
    // cannot override a policy that asks for audit.
    let requested = args
        .mode
        .map(Into::into)
        .or_else(|| config.as_ref().map(|config| config.mode))
        .unwrap_or(loaded.policy.mode);
    let effective = requested.min(loaded.policy.mode);
    loaded.policy.mode = effective;
    let compiled = loaded
        .policy
        .compile(Arch::host())
        .context("compiling the merged policy")?;
    let event_format = args
        .event_format
        .map(Into::into)
        .or_else(|| config.as_ref().map(|config| config.event_format))
        .unwrap_or_default();
    let settings = RunSettings {
        event_format,
        listen: args
            .listen
            .clone()
            .or_else(|| config.as_ref().and_then(|config| config.listen.clone()))
            .unwrap_or_else(|| "127.0.0.1:9464".to_owned()),
        stats_interval: std::time::Duration::from_secs(
            args.stats_interval
                .or_else(|| config.as_ref().and_then(|config| config.stats_interval))
                .unwrap_or(60),
        ),
        ringbuf_size: args
            .ringbuf_size
            .or_else(|| config.as_ref().and_then(|config| config.ringbuf_size))
            .unwrap_or(oxmoat_core::limits::DEFAULT_RINGBUF_BYTES),
    };
    tracing::info!(
        event_format = %settings.event_format,
        mode = %compiled.mode,
        policies = documents.len(),
        "agent configuration resolved"
    );
    Ok((compiled, settings))
}

fn doctor(policy: Option<PathBuf>, load_all: bool, json: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let compiled = match policy {
            Some(path) => {
                let documents = policy::load_path(&path)
                    .with_context(|| format!("loading policy {}", path.display()))?;
                let loaded = policy::merge_documents(&documents)?;
                Some(
                    loaded
                        .policy
                        .compile(Arch::host())
                        .with_context(|| format!("compiling policy {}", path.display()))?,
                )
            }
            None => None,
        };
        crate::probe::doctor(compiled, load_all, json)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (policy, load_all, json);
        anyhow::bail!(
            "`oxmoat doctor` requires Linux; this build targets {}",
            std::env::consts::OS
        )
    }
}

fn policy_command(command: PolicyCommand) -> Result<()> {
    match command {
        PolicyCommand::Check { file } => policy_check(&file),
        PolicyCommand::Translate { file, json } => policy_translate(&file, json),
        PolicyCommand::Compile { file, arch } => policy_compile(&file, arch.map(Into::into)),
    }
}

fn policy_check(file: &std::path::Path) -> Result<()> {
    let documents =
        policy::load_path(file).with_context(|| format!("loading policy {}", file.display()))?;
    let loaded = policy::merge_documents(&documents)?;
    println!("{}: valid", file.display());
    println!("  apiVersion: {}", loaded.policy.api_version);
    println!("  kind: {}", loaded.policy.kind);
    println!("  documents: {}", documents.len());
    println!(
        "  mode: {}  scope: {}  requireEnforcement: {}",
        loaded.policy.mode, loaded.policy.scope, loaded.policy.require_enforcement
    );
    println!("  outputs: {}", loaded.policy.output.len());
    for report in &loaded.reports {
        print_translation(report);
    }
    for arch in Arch::ALL {
        let compiled = loaded
            .policy
            .compile(arch)
            .with_context(|| format!("compiling for {arch}"))?;
        let rules = compiled.syscall_rules.len();
        println!(
            "  {arch}: {} syscall filter entries, {rules} syscall rule{}, {} file rules, {} container path rules",
            compiled.syscall_filter.len(),
            if rules == 1 { "" } else { "s" },
            compiled.file_rules.len(),
            compiled.container_path_rules.len()
        );
    }
    Ok(())
}

fn policy_translate(file: &std::path::Path, json: bool) -> Result<()> {
    let documents =
        policy::load_path(file).with_context(|| format!("loading policy {}", file.display()))?;
    let reports: Vec<_> = documents
        .iter()
        .filter_map(|document| match document {
            policy::PolicyDocument::Tetragon(translation) => Some(&translation.report),
            policy::PolicyDocument::Native(_) => None,
        })
        .collect();
    if reports.is_empty() {
        anyhow::bail!(
            "{} contains no Tetragon TracingPolicy documents",
            file.display()
        );
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        for report in reports {
            print_translation(report);
        }
    }
    Ok(())
}

fn print_translation(report: &policy::tetragon::TranslationReport) {
    println!(
        "  policy {} (mode {}): {} selector{}",
        report.policy,
        report.mode,
        report.selectors.len(),
        if report.selectors.len() == 1 { "" } else { "s" }
    );
    for selector in &report.selectors {
        println!(
            "    {}/selector {} -> {} [{} {} scope {}] ladder: {}",
            selector.hook,
            selector.selector,
            selector.rule,
            selector.action,
            selector.target,
            selector.scope,
            selector.ladder
        );
        for note in &selector.notes {
            println!("      note: {note}");
        }
    }
    for warning in &report.warnings {
        println!("    warning: {warning}");
    }
}

fn policy_compile(file: &std::path::Path, arch: Option<Arch>) -> Result<()> {
    let documents =
        policy::load_path(file).with_context(|| format!("loading policy {}", file.display()))?;
    let loaded = policy::merge_documents(&documents)?;
    let arch = arch.unwrap_or_else(Arch::host);
    let compiled = loaded
        .policy
        .compile(arch)
        .with_context(|| format!("compiling policy for {arch}"))?;
    println!("{}", serde_json::to_string_pretty(&compiled)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn log_flags_parse() {
        let cli = Cli::try_parse_from([
            "oxmoat",
            "run",
            "--policy",
            "policies/default.yaml",
            "--log-level",
            "debug",
            "--log-format",
            "json",
            "--ebpf-debug",
        ])
        .unwrap();
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.log_level.as_deref(), Some("debug"));
                assert_eq!(args.log_format, Some(LogFormat::Json));
                assert!(args.ebpf_debug);
                assert_eq!(args.listen, None);
                assert_eq!(args.stats_interval, None);
            }
            _ => panic!("expected run"),
        }
    }

    #[test]
    fn log_format_is_resolved_from_the_environment_by_default() {
        let cli = Cli::try_parse_from(["oxmoat", "run", "--policy", "p"]).unwrap();
        match cli.command {
            Command::Run(args) => assert_eq!(args.log_format, None),
            _ => panic!("expected run"),
        }
    }

    #[test]
    fn doctor_load_all_flags_parse() {
        let cli = Cli::try_parse_from(["oxmoat", "doctor", "--load-all", "--json"]).unwrap();
        match cli.command {
            Command::Doctor {
                load_all,
                json,
                policy,
            } => {
                assert!(load_all);
                assert!(json);
                assert!(policy.is_none());
            }
            _ => panic!("expected doctor"),
        }
    }
}
