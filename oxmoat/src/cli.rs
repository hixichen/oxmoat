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
    Run(Box<RunArgs>),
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
    /// Inspect or switch the runtime enforcement mode (Linux only).
    Mode {
        #[command(subcommand)]
        command: ModeCommand,
    },
    /// Capture a process baseline for drift detection (Linux only).
    Snapshot {
        /// Output file (YAML by default).
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
        /// Write JSON instead of YAML.
        #[arg(long)]
        json: bool,
    },
    /// Print the listening-port inventory (Linux only).
    Ports {
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Firecracker jail inspection (Linux only, DESIGN §27).
    Firecracker {
        #[command(subcommand)]
        command: FirecrackerCommand,
    },
    /// Audit-evidence helpers.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Run kernel-side self-tests (Linux only).
    Selftest {
        #[command(subcommand)]
        command: SelftestCommand,
    },
    /// gVisor seccheck helpers (DESIGN §26).
    Gvisor {
        #[command(subcommand)]
        command: GvisorCommand,
    },
    /// Print the version.
    Version,
}

#[derive(Debug, Subcommand)]
enum FirecrackerCommand {
    /// List Firecracker jails visible in /proc.
    List {
        /// Emit JSON.
        #[arg(long)]
        json: bool,
        /// Agent config supplying non-default chroot bases/exec names.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum GvisorCommand {
    /// Print the sandbox-side pod-init JSON for the remote sink.
    Config {
        /// Oxmoat listener socket.
        #[arg(long, value_name = "PATH", default_value = "/run/oxmoat/gvisor.sock")]
        socket: PathBuf,
        /// `default`, `all`, or a JSON file with a points array.
        #[arg(long, value_name = "SELECTION", default_value = "default")]
        points: String,
    },
}

#[derive(Debug, Subcommand)]
enum SelftestCommand {
    /// Load the CO-RE object and drive `sys_enter_raw` through
    /// `BPF_PROG_TEST_RUN` (DESIGN §19).
    Bpf,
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
    /// Root-only Unix socket for runtime mode switches (`off` disables it).
    #[arg(long, value_name = "PATH")]
    mode_socket: Option<PathBuf>,
    /// Keep every rule in audit until the attach plan has been healthy for
    /// this many seconds (DESIGN §16.1).
    #[arg(long, value_name = "SECONDS")]
    enforce_grace: Option<u64>,
    /// Listening-port inventory interval in seconds (`0` disables it).
    #[arg(long, value_name = "SECONDS")]
    ports_interval: Option<u64>,
    /// Process baseline: `detect=<file>` or `learn=<file>` (DESIGN §20).
    #[arg(long, value_name = "MODE=FILE")]
    baseline: Option<String>,
    /// Learning window for `--baseline learn=...` (e.g. `24h`, `30m`).
    #[arg(long, value_name = "DURATION")]
    learn_for: Option<String>,
    /// External kernel BTF file used for CO-RE relocations and offset
    /// resolution instead of `/sys/kernel/btf/vmlinux` (BTFHub layout).
    #[arg(long, value_name = "FILE")]
    btf: Option<PathBuf>,
    /// Listen for gVisor sandboxes on this SOCK_SEQPACKET socket (DESIGN §26).
    /// Presence enables the source; `off` disables a configured listener.
    #[arg(long, value_name = "PATH")]
    gvisor_socket: Option<PathBuf>,
    /// Only accept this peer uid on the gVisor socket (default 0).
    #[arg(long, value_name = "UID")]
    gvisor_uid: Option<u32>,
    /// Group owner of the gVisor socket.
    #[arg(long, value_name = "GID")]
    gvisor_gid: Option<u32>,
    /// Maximum concurrent gVisor sandbox connections.
    #[arg(long, value_name = "N")]
    gvisor_max_connections: Option<u32>,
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

#[derive(Debug, Subcommand)]
enum ModeCommand {
    /// Print the effective agent, policy and rule modes.
    Get {
        #[arg(long, value_name = "PATH", default_value = "/run/oxmoat.sock")]
        socket: PathBuf,
    },
    /// Change the agent level or one policy level.
    Set {
        #[arg(value_enum)]
        mode: ModeArg,
        /// Only this policy document.
        #[arg(long, value_name = "NAME")]
        policy: Option<String>,
        #[arg(long, value_name = "PATH", default_value = "/run/oxmoat.sock")]
        socket: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Report what would have been blocked, per rule, from an event log.
    Report {
        /// JSON Lines event file (the agent's output).
        #[arg(long, value_name = "FILE")]
        events: PathBuf,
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
        Command::Mode { command } => mode_command(command),
        Command::Snapshot { output, json } => snapshot_command(&output, json),
        Command::Ports { json } => ports_command(json),
        Command::Firecracker { command } => match command {
            FirecrackerCommand::List { json, config } => {
                firecracker_command(json, config.as_deref())
            }
        },
        Command::Audit { command } => audit_command(command),
        Command::Selftest { command } => selftest_command(command),
        Command::Gvisor { command } => gvisor_command(command),
        Command::Version => {
            println!("oxmoat {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

fn run_agent(args: Box<RunArgs>) -> Result<()> {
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
            &args.gvisor_socket,
            args.gvisor_uid,
            args.gvisor_gid,
            args.gvisor_max_connections,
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
    pub mode_socket: String,
    pub enforce_grace: Option<std::time::Duration>,
    pub ports_interval: u64,
    pub ports_allow: Vec<oxmoat_core::config::PortAllow>,
    pub escape: oxmoat_core::detect::container_escape::ContainerEscape,
    pub baseline: Option<BaselineSetting>,
    /// External kernel BTF (`--btf`) for CO-RE relocations and offsets.
    pub btf: Option<PathBuf>,
    /// Cgroup egress/device rules (DESIGN §24.3).
    pub cgroup: oxmoat_core::cgroup::CompiledCgroup,
    /// gVisor remote-sink listener (DESIGN §26); `None` = source disabled.
    pub gvisor: Option<crate::gvisor::GvisorConfig>,
    /// Firecracker jailer escape detection (DESIGN §27).
    pub firecracker: oxmoat_core::firecracker::Firecracker,
}

/// Baseline detect/learn configuration resolved from the CLI.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct BaselineSetting {
    pub baseline: oxmoat_core::baseline::Baseline,
    pub learn: bool,
    pub learn_for: Option<std::time::Duration>,
    pub output: Option<std::path::PathBuf>,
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
    // DESIGN §16.1: the agent level caps every policy level and defaults to
    // audit. Without `--mode`/config mode nothing enforces even if a policy
    // says `enforce`; `--mode enforce` then resolves per policy/selector, which
    // is what lets one audit and one enforce policy coexist in one run.
    let requested = args
        .mode
        .map(Into::into)
        .or_else(|| config.as_ref().map(|config| config.mode))
        .unwrap_or(Mode::Audit);
    loaded.policy.mode = requested;
    let mut compiled = loaded
        .policy
        .compile(Arch::host())
        .context("compiling the merged policy")?;
    compiled.set_agent_mode(requested);
    for info in &compiled.policies {
        let mut counts = std::collections::BTreeMap::<String, u64>::new();
        for rule in &info.rules {
            if let Some(mode) = compiled.rule_modes.get(rule) {
                *counts.entry(mode.to_string()).or_insert(0) += 1;
            }
        }
        tracing::info!(
            policy = %info.name,
            source = %info.source.as_ref().map_or_else(|| "-".to_owned(), |path| path.display().to_string()),
            format = %info.format,
            mode = %info.mode,
            effective_rules = ?counts,
            rules = ?info.rule_counts,
            sha256 = %info.sha256,
            "policy loaded"
        );
        if requested == Mode::Enforce && info.mode == Mode::Audit {
            let blockers = info
                .rules
                .iter()
                .filter(|rule| compiled.rule_modes.get(*rule).copied() == Some(Mode::Audit))
                .count();
            if blockers > 0 {
                tracing::warn!(
                    policy = %info.name,
                    rules = blockers,
                    "policy-level audit downgraded enforcement; this policy's rules only report would_block"
                );
            }
        }
    }
    if requested == Mode::Enforce
        && !compiled
            .rule_modes
            .values()
            .any(|mode| *mode == Mode::Enforce)
    {
        tracing::warn!("enforcement was requested but no rule resolves to enforce");
    }
    let event_format = args
        .event_format
        .map(Into::into)
        .or_else(|| config.as_ref().map(|config| config.event_format))
        .unwrap_or_default();
    let cgroup = config
        .as_ref()
        .map(|config| oxmoat_core::cgroup::compile(&config.egress, &config.devices))
        .transpose()?
        .unwrap_or_default();
    let mut gvisor = config
        .as_ref()
        .map(|config| config.gvisor.clone())
        .unwrap_or_default();
    if let Some(path) = &args.gvisor_socket {
        if path.as_os_str() == "off" {
            gvisor.enabled = false;
        } else {
            gvisor.enabled = true;
            gvisor.socket = path.clone();
        }
    }
    if let Some(uid) = args.gvisor_uid {
        gvisor.allowed_uid = uid;
    }
    if let Some(gid) = args.gvisor_gid {
        gvisor.socket_gid = gid;
    }
    if let Some(max) = args.gvisor_max_connections {
        gvisor.max_connections = max;
    }
    if gvisor.enabled {
        if !gvisor.socket.is_absolute() {
            anyhow::bail!("the gVisor socket path must be absolute");
        }
        if !(1..=4096).contains(&gvisor.max_connections) {
            anyhow::bail!("--gvisor-max-connections must be between 1 and 4096");
        }
    }
    let firecracker = config
        .as_ref()
        .map(|config| config.firecracker.clone())
        .unwrap_or_default();
    compiled.firecracker_enabled = firecracker.enabled;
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
        mode_socket: args.mode_socket.as_ref().map_or_else(
            || "/run/oxmoat.sock".to_owned(),
            |path| path.display().to_string(),
        ),
        enforce_grace: args.enforce_grace.map(std::time::Duration::from_secs),
        ports_interval: args.ports_interval.unwrap_or(60),
        ports_allow: config
            .as_ref()
            .map_or_else(Vec::new, |config| config.ports.allow.clone()),
        escape: config
            .as_ref()
            .and_then(|config| config.detectors.container_escape)
            .unwrap_or_default(),
        baseline: match &args.baseline {
            Some(spec) => Some(parse_baseline(spec, args.learn_for.as_deref())?),
            None => None,
        },
        btf: args.btf.clone(),
        cgroup,
        gvisor: gvisor.enabled.then(|| crate::gvisor::GvisorConfig {
            socket: gvisor.socket.clone(),
            allowed_uid: gvisor.allowed_uid,
            socket_gid: gvisor.socket_gid,
            max_connections: gvisor.max_connections as usize,
        }),
        firecracker,
    };
    tracing::info!(
        event_format = %settings.event_format,
        mode = %compiled.mode,
        policies = documents.len(),
        "agent configuration resolved"
    );
    Ok((compiled, settings))
}

#[cfg(target_os = "linux")]
fn parse_duration(text: &str) -> Result<std::time::Duration> {
    let text = text.trim();
    let (number, unit) = text.split_at(
        text.find(|character: char| !character.is_ascii_digit())
            .unwrap_or(text.len()),
    );
    let value: u64 = number
        .parse()
        .with_context(|| format!("invalid duration {text:?} (expected e.g. 24h, 30m, 7d)"))?;
    let seconds = match unit {
        "" | "s" => value,
        "m" => value.saturating_mul(60),
        "h" => value.saturating_mul(3_600),
        "d" => value.saturating_mul(86_400),
        other => anyhow::bail!("invalid duration unit {other:?} (expected s, m, h, or d)"),
    };
    Ok(std::time::Duration::from_secs(seconds))
}

#[cfg(target_os = "linux")]
fn parse_baseline(spec: &str, learn_for: Option<&str>) -> Result<BaselineSetting> {
    let (mode, path) = spec.split_once('=').with_context(|| {
        format!("invalid --baseline {spec:?} (expected detect=<file> or learn=<file>)")
    })?;
    let path = PathBuf::from(path);
    let baseline = if path.exists() {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading baseline {}", path.display()))?;
        if path.extension().and_then(std::ffi::OsStr::to_str) == Some("json") {
            oxmoat_core::baseline::Baseline::from_json_str(&text)
                .with_context(|| format!("parsing baseline {}", path.display()))?
        } else {
            oxmoat_core::baseline::Baseline::from_yaml_str(&text)
                .with_context(|| format!("parsing baseline {}", path.display()))?
        }
    } else {
        oxmoat_core::baseline::Baseline::new()
    };
    match mode {
        "detect" => Ok(BaselineSetting {
            baseline,
            learn: false,
            learn_for: None,
            output: None,
        }),
        "learn" => {
            let duration = match learn_for {
                Some(text) => parse_duration(text)?,
                None => std::time::Duration::from_secs(86_400),
            };
            Ok(BaselineSetting {
                baseline,
                learn: true,
                learn_for: Some(duration),
                output: Some(path),
            })
        }
        other => anyhow::bail!("invalid --baseline mode {other:?} (expected detect or learn)"),
    }
}

fn selftest_command(command: SelftestCommand) -> Result<()> {
    let SelftestCommand::Bpf = command;
    #[cfg(target_os = "linux")]
    {
        let failures = crate::selftest::run()?;
        if failures > 0 {
            anyhow::bail!("{failures} bpf selftest case(s) failed");
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!(
            "`oxmoat selftest` requires Linux; this build targets {}",
            std::env::consts::OS
        )
    }
}

fn gvisor_command(command: GvisorCommand) -> Result<()> {
    match command {
        GvisorCommand::Config { socket, points } => {
            let points = oxmoat_core::gvisor::config::Points::parse(&points)
                .map_err(|err| anyhow::anyhow!(err))?;
            let document = oxmoat_core::gvisor::config::render(&socket, &points)
                .map_err(|err| anyhow::anyhow!(err))?;
            println!("{document}");
            Ok(())
        }
    }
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

fn mode_command(command: ModeCommand) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let (socket, line) = match command {
            ModeCommand::Get { socket } => (socket, "get".to_owned()),
            ModeCommand::Set {
                mode,
                policy,
                socket,
            } => {
                let mode = match mode {
                    ModeArg::Audit => "audit",
                    ModeArg::Enforce => "enforce",
                };
                let line = match policy {
                    Some(policy) => format!("set {mode} --policy {policy}"),
                    None => format!("set {mode}"),
                };
                (socket, line)
            }
        };
        let mut stream = UnixStream::connect(&socket).with_context(|| {
            format!(
                "connecting to the oxmoat mode socket {} (is the agent running?)",
                socket.display()
            )
        })?;
        writeln!(stream, "{line}").context("writing the mode request")?;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .context("reading the mode response")?;
        print!("{response}");
        if response.contains("\"error\"") {
            anyhow::bail!("mode request failed");
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        anyhow::bail!(
            "`oxmoat mode` requires Linux; this build targets {}",
            std::env::consts::OS
        )
    }
}

fn snapshot_command(output: &std::path::Path, json: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::baseline::capture_to_file(output, json)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (output, json);
        anyhow::bail!(
            "`oxmoat snapshot` requires Linux; this build targets {}",
            std::env::consts::OS
        )
    }
}

fn firecracker_command(json: bool, config: Option<&std::path::Path>) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let firecracker = match config {
            Some(path) => {
                AgentConfig::load(path)
                    .with_context(|| format!("loading agent config {}", path.display()))?
                    .firecracker
            }
            None => oxmoat_core::firecracker::Firecracker::default(),
        };
        let entries = crate::firecracker::list(&firecracker);
        if json {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        } else if entries.is_empty() {
            println!("no firecracker jails found");
        } else {
            println!(
                "{:<28} {:>8} {:>6} {:>6} {:<10} CGROUP",
                "JAIL", "PID", "UID", "GID", "SECCOMP"
            );
            for entry in &entries {
                println!(
                    "{:<28} {:>8} {:>6} {:>6} {:<10} {}",
                    entry["jail"].as_str().unwrap_or("-"),
                    entry["pid"].as_u64().unwrap_or(0),
                    entry["uid"].as_u64().unwrap_or(0),
                    entry["gid"].as_u64().unwrap_or(0),
                    if entry["seccomp_filtered"].as_bool().unwrap_or(false) {
                        "filter"
                    } else {
                        "weak"
                    },
                    entry["cgroup"].as_str().unwrap_or("-"),
                );
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (json, config);
        anyhow::bail!("`oxmoat firecracker list` requires Linux")
    }
}

fn ports_command(json: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::ports::print_inventory(json)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = json;
        anyhow::bail!(
            "`oxmoat ports` requires Linux; this build targets {}",
            std::env::consts::OS
        )
    }
}

fn audit_command(command: AuditCommand) -> Result<()> {
    match command {
        AuditCommand::Report { events } => {
            let text = std::fs::read_to_string(&events)
                .with_context(|| format!("reading event log {}", events.display()))?;
            let report = oxmoat_core::audit::report(&text)?;
            print!("{}", report.render());
            Ok(())
        }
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
