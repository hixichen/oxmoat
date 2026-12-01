//! CLI surface (DESIGN §9). Deserialization and policy work are platform
//! independent; `run` and `doctor` are no-ops-with-an-error on non-Linux.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use oxmoat_core::policy::{Mode, Policy};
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
    /// Policy file to load.
    #[arg(long, value_name = "FILE")]
    policy: PathBuf,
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
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:9464")]
    listen: String,
    /// Period of the `stats` INFO log line, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    stats_interval: u64,
    /// Event ring-buffer size in bytes (power of two, at least one page).
    #[arg(long, value_name = "BYTES", default_value_t = oxmoat_core::limits::DEFAULT_RINGBUF_BYTES)]
    ringbuf_size: u32,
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
        let policy = Policy::load(&args.policy)
            .with_context(|| format!("loading policy {}", args.policy.display()))?;
        let mut compiled = policy
            .compile(Arch::host())
            .with_context(|| format!("compiling policy {}", args.policy.display()))?;
        if let Some(mode) = args.mode {
            compiled.mode = mode.into();
        }
        crate::loader::run(
            compiled,
            args.ebpf_debug,
            args.attach_override.as_deref(),
            args.require_enforcement,
            &args.listen,
            std::time::Duration::from_secs(args.stats_interval),
            args.ringbuf_size,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            &args.policy,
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

fn doctor(policy: Option<PathBuf>, load_all: bool, json: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let compiled = match policy {
            Some(path) => {
                let parsed = Policy::load(&path)
                    .with_context(|| format!("loading policy {}", path.display()))?;
                Some(
                    parsed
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
        PolicyCommand::Compile { file, arch } => policy_compile(&file, arch.map(Into::into)),
    }
}

fn policy_check(file: &std::path::Path) -> Result<()> {
    let policy =
        Policy::load(file).with_context(|| format!("loading policy {}", file.display()))?;
    println!("{}: valid", file.display());
    println!("  apiVersion: {}", policy.api_version);
    println!("  kind: {}", policy.kind);
    println!("  mode: {}  scope: {}", policy.mode, policy.scope);
    println!("  outputs: {}", policy.output.len());
    for arch in Arch::ALL {
        let compiled = policy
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

fn policy_compile(file: &std::path::Path, arch: Option<Arch>) -> Result<()> {
    let policy =
        Policy::load(file).with_context(|| format!("loading policy {}", file.display()))?;
    let arch = arch.unwrap_or_else(Arch::host);
    let compiled = policy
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
                assert_eq!(args.listen, "127.0.0.1:9464");
                assert_eq!(args.stats_interval, 60);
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
