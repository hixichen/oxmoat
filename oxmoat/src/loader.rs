//! Load the embedded eBPF object, populate maps, attach the programs in the
//! plan, and pump events from the selected transport.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use aya::maps::perf::{PerfEvent, PerfEventArray, PerfEventArrayBuffer};
use aya::maps::{Array, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::{FEntry, KProbe, Lsm, RawTracePoint, TracePoint};
use aya::util::online_cpus;
use aya::{Btf, Ebpf, EbpfLoader};
use oxmoat_common::{
    arch_kind, consts, jail_flags, lsm_class, rule_action, stats, ArgMatch, Config, JailedTask,
    KernelOffsets, PathRule, TpOffsets,
};
use oxmoat_core::btf;
use oxmoat_core::caps::{self, AttachPlan, Capabilities, Enforcement, Method, Transport};
use oxmoat_core::control;
use oxmoat_core::event::{Event, EventKind, Process, Severity};
use oxmoat_core::modes::{ModeState, RuleSlot};
use oxmoat_core::policy::{CompiledPolicy, Mode, RuleAction};
use oxmoat_core::syscalls::Arch;
use oxmoat_core::tracepoint::{self, Format};

use crate::events::{Handler, KernelStats};
use crate::fswatch::FileWatch;
use crate::logging::EbpfLogSink;
use crate::sinks::Sink;
use crate::telemetry::{Facts, Telemetry};

struct ProgramSpec {
    name: &'static str,
    category: &'static str,
    event: &'static str,
}

/// Process lifecycle tracepoints handled by the Rust object. `sched_process_exec`
/// moved to the CO-RE C object (`oxmoat-ebpf-c`, DESIGN §25); fork/exit only
/// read tracepoint fields and small headers, so they stay here.
const TRACEPOINTS: &[ProgramSpec] = &[
    ProgramSpec {
        name: "on_fork",
        category: "sched",
        event: "sched_process_fork",
    },
    ProgramSpec {
        name: "on_exit",
        category: "sched",
        event: "sched_process_exit",
    },
];

/// One file hook and its three program variants (DESIGN §14.3).
struct FileHook {
    hook: &'static str,
    lsm: &'static str,
    fentry: &'static str,
    kprobe: &'static str,
    /// Variants for kernels whose `inode_setattr` signature gained a leading
    /// `struct mnt_idmap *`; empty for every other hook.
    lsm_idmap: &'static str,
    fentry_idmap: &'static str,
    kprobe_idmap: &'static str,
}

const FILE_HOOKS: &[FileHook] = &[
    FileHook {
        hook: "file_open",
        lsm: "file_open_lsm",
        fentry: "file_open_fentry",
        kprobe: "file_open_kprobe",
        lsm_idmap: "",
        fentry_idmap: "",
        kprobe_idmap: "",
    },
    FileHook {
        hook: "inode_unlink",
        lsm: "inode_unlink_lsm",
        fentry: "inode_unlink_fentry",
        kprobe: "inode_unlink_kprobe",
        lsm_idmap: "",
        fentry_idmap: "",
        kprobe_idmap: "",
    },
    FileHook {
        hook: "inode_rename",
        lsm: "inode_rename_lsm",
        fentry: "inode_rename_fentry",
        kprobe: "inode_rename_kprobe",
        lsm_idmap: "",
        fentry_idmap: "",
        kprobe_idmap: "",
    },
    FileHook {
        hook: "path_chmod",
        lsm: "path_chmod_lsm",
        fentry: "path_chmod_fentry",
        kprobe: "path_chmod_kprobe",
        lsm_idmap: "",
        fentry_idmap: "",
        kprobe_idmap: "",
    },
    FileHook {
        hook: "inode_setattr",
        lsm: "inode_setattr_lsm",
        fentry: "inode_setattr_fentry",
        kprobe: "inode_setattr_kprobe",
        lsm_idmap: "inode_setattr_lsm_idmap",
        fentry_idmap: "inode_setattr_fentry_idmap",
        kprobe_idmap: "inode_setattr_kprobe_idmap",
    },
    FileHook {
        hook: "inode_create",
        lsm: "inode_create_lsm",
        fentry: "inode_create_fentry",
        kprobe: "inode_create_kprobe",
        lsm_idmap: "",
        fentry_idmap: "",
        kprobe_idmap: "",
    },
];

/// `bprm_check_security` exec variants in the CO-RE C object (DESIGN §25).
const EXEC_BPRM_FUNCTION: &str = "security_bprm_check";
const EXEC_BPRM_PROGRAMS: &[(Method, &str)] = &[
    (Method::Lsm, "oxmoat_exec_lsm"),
    (Method::Fentry, "oxmoat_exec_fentry"),
    (Method::Kprobe, "oxmoat_exec_kprobe"),
];

#[tracing::instrument(
    skip_all,
    fields(mode = %compiled.mode, scope = %compiled.scope, ebpf_debug)
)]
pub fn run(
    mut compiled: CompiledPolicy,
    ebpf_debug: bool,
    attach_override: Option<&str>,
    cli_require_enforcement: bool,
    settings: &crate::cli::RunSettings,
) -> Result<()> {
    // Authoritative: the agent config decides whether the jail fast paths and
    // the SIGSYS hook are attached. `build_run` also sets this on the compiled
    // policy; doing it here keeps the loader self-contained.
    compiled.firecracker_enabled = settings.firecracker.enabled;
    let listen = settings.listen.as_str();
    let stats_interval = settings.stats_interval;
    let ringbuf_bytes = settings.ringbuf_size;
    let capabilities = crate::probe::capabilities();
    for line in capabilities.lines() {
        tracing::info!(
            capability = %line.name,
            supported = line.supported,
            detail = %line.detail,
            "kernel capability"
        );
    }

    let mut plan = caps::plan(&capabilities, &compiled);
    if let Some(spec) = attach_override {
        let overrides = caps::parse_attach_override(spec).map_err(|err| anyhow!(err))?;
        caps::apply_override(&mut plan, &overrides, &capabilities, &compiled)
            .map_err(|err| anyhow!(err))?;
    }
    let min_methods: std::collections::BTreeMap<String, String> = plan
        .enforce_methods
        .iter()
        .map(|entry| (entry.rule.clone(), entry.method.as_str().to_owned()))
        .collect();
    let min_downgraded = compiled.apply_min_enforcement(&min_methods);
    for rule in &min_downgraded {
        tracing::warn!(
            rule = %rule,
            "rule cannot meet its min-enforcement rung on this kernel; running in audit"
        );
    }
    if !min_downgraded.is_empty() {
        for rule in &min_downgraded {
            if !compiled.downgraded_rules.contains(rule) {
                compiled.downgraded_rules.push(rule.clone());
            }
        }
        compiled.downgraded_rules.sort();
        compiled.downgraded_rules.dedup();
    }
    tracing::info!(
        requested = %compiled.mode,
        policies = ?compiled
            .policy_modes
            .iter()
            .map(|(policy, mode)| (policy.clone(), mode.to_string()))
            .collect::<std::collections::BTreeMap<_, _>>(),
        rules = ?compiled
            .rule_modes
            .iter()
            .map(|(rule, mode)| (rule.clone(), mode.to_string()))
            .collect::<std::collections::BTreeMap<_, _>>(),
        "mode resolution"
    );
    let require_enforcement = cli_require_enforcement || compiled.require_enforcement;
    if require_enforcement && !plan.downgraded_rules.is_empty() {
        let mut blockers = plan.downgraded_rules.clone();
        blockers.extend(min_downgraded.iter().cloned());
        blockers.sort();
        blockers.dedup();
        bail!(
            "enforcement required, but these rules cannot be enforced with the available attach methods: {}",
            blockers.join(", ")
        );
    }
    for rule in &plan.downgraded_rules {
        tracing::warn!(
            rule = %rule,
            "rule downgraded to observe; its events carry would_block=true (DESIGN §14.2)"
        );
    }
    compiled.downgraded_rules = plan.downgraded_rules.clone();
    plan.mode = compiled.mode.to_string();
    plan.rule_modes = compiled
        .rule_modes
        .iter()
        .map(|(rule, mode)| (rule.clone(), mode.to_string()))
        .collect();
    plan.policy_modes = compiled
        .policy_modes
        .iter()
        .map(|(policy, mode)| (policy.clone(), mode.to_string()))
        .collect();
    compiled.enforce_methods = plan
        .enforce_methods
        .iter()
        .map(|entry| (entry.rule.clone(), entry.method.as_str().to_owned()))
        .collect();
    tracing::info!(
        plan = %caps::summary(&plan),
        exec = plan.exec.method.as_str(),
        files = plan.files.method.as_str(),
        syscalls = plan.syscalls.method.as_str(),
        transport = ?plan.transport,
        "attach plan"
    );

    validate_ringbuf(ringbuf_bytes)?;
    if plan.transport == Transport::PerfEventArray {
        // The ring buffer is the only transport this build delivers: the
        // PerfEventArray reader exists, but `bpf_perf_event_output` fails on
        // the kernels we support (no rb for the CPU) and the object is not
        // rewritten for pre-5.8 kernels (DESIGN §14.3 deviation). Refuse
        // rather than run blind.
        bail!(
            "the BPF ring buffer is unavailable; the PerfEventArray fallback is not supported by this build (DESIGN §14.3)"
        );
    }
    // One statically linked object holds the Rust programs and the CO-RE C
    // programs (DESIGN §25.3).
    let mut ebpf = load_ebpf(&plan, ringbuf_bytes, settings.btf.as_deref())?;
    // The parsed kernel BTF (6.8 MB on the test host) was dropped by
    // `load_ebpf`, but glibc keeps freed arena pages. Return them (DESIGN §24.1).
    trim_allocator();

    let mut config = build_config(&compiled, ebpf_debug, &plan, settings.btf.as_deref());
    trim_allocator();
    // Keep the map handles alive until the programs are loaded: map
    // relocations store the map file descriptors in the program instructions,
    // so closing a map before `program.load()` makes the verifier see a bad fd.
    let mut config_map = write_config(&mut ebpf, &config)?;
    let _filter_map = write_syscall_filter(&mut ebpf, &compiled)?;
    let tp_map = match write_tp_offsets(&mut ebpf) {
        Ok((offsets, map)) => {
            tracing::info!(
                fork_child_pid = offsets.fork_child_pid,
                fork_child_comm_loc = offsets.fork_child_comm_loc,
                "tracepoint offsets resolved"
            );
            Some(map)
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "tracepoint format files unavailable; tracepoint programs will not be attached"
            );
            None
        }
    };
    let tracepoints_ready = tp_map.is_some();

    // ENFORCE / LSM_ENFORCE map handles must stay alive until the programs
    // that reference them are loaded (map fd relocations).
    let mut enforcement_maps = write_enforcement(&mut ebpf, &compiled)?;
    let _compat_guard = write_compat_guard(&mut ebpf, &compiled)?;
    let initial_mask = if settings.enforce_grace.is_some() && compiled.mode == Mode::Enforce {
        0
    } else {
        compiled.policy_mask
    };
    let policy_mask_map = write_policy_mask(&mut ebpf, initial_mask)?;
    let _arg_maps = write_arg_matches(&mut ebpf, &compiled)?;
    let mut container_paths = write_container_paths(&mut ebpf, &compiled)?;

    let mut file_watch = FileWatch::new(&mut ebpf, &compiled)?;
    tracing::info!(
        watched = file_watch.watched_inodes(),
        "initial inode watch set"
    );

    let attached = attach_planned(
        &mut ebpf,
        &mut plan,
        &config,
        tracepoints_ready,
        &capabilities,
        &compiled,
        &mut enforcement_maps,
        settings.btf.as_deref(),
    );
    // Membership eviction rides on `sched_process_exit`. Without it a stale
    // entry can outlive its tgid; the per-lookup start-time check makes that
    // harmless, but the DESIGN §27.1 contract is stronger: enforcement is
    // disabled and the degradation is visible in `/readyz` and `doctor`.
    let mut firecracker_degraded = false;
    if compiled.firecracker_enabled && !attached.on_exit {
        tracing::warn!(
            "sched_process_exit is not attached; Firecracker enforcement (exec deny, file deny, namespace kill) is disabled"
        );
        config.firecracker_block_exec = 0;
        config.firecracker_block_file = 0;
        config.firecracker_kill_syscall = 0;
        plan.attach_failures.push((
            "firecracker_enforcement".to_owned(),
            "no on_exit hook".to_owned(),
        ));
        firecracker_degraded = true;
    }
    // F1 and F3 deny from the CO-RE LSM programs only; the fmod_ret shells are
    // the Rust file/exec cores and carry no jail logic. Never advertise a
    // block that no attached program performs (a silent no-op enforcement).
    if compiled.firecracker_enabled {
        let exec_lsm = attached.on_exit && plan.exec.method == Method::Lsm && attached.exec > 0;
        let files_lsm = attached.on_exit && plan.files.method == Method::Lsm && attached.files > 0;
        let exec = u8::from(exec_lsm && plan.exec_enforcement.can_block());
        let files = u8::from(files_lsm && plan.files_enforcement.can_block());
        if config.firecracker_block_exec != exec || config.firecracker_block_file != files {
            if attached.on_exit && (!exec_lsm || !files_lsm) {
                tracing::warn!(
                    exec_lsm,
                    files_lsm,
                    "no CO-RE LSM exec/file hook; F1/F3 stay observe-only (the built-in block rules cannot deny)"
                );
                plan.attach_failures.push((
                    "firecracker_f1_f3".to_owned(),
                    "no CO-RE LSM hook".to_owned(),
                ));
            }
            config.firecracker_block_exec = exec;
            config.firecracker_block_file = files;
            firecracker_degraded = true;
        }
    }
    if attached.path_chmod {
        // Exactly one `chmod` event: `inode_setattr` now skips mode-only
        // changes and leaves them to `path_chmod`.
        config.dedupe_chmod = 1;
    }
    if !compiled.syscall_enforcement.is_empty()
        && attached.syscall_enforce_method != config.syscall_enforce_method
    {
        tracing::warn!(
            planned = config.syscall_enforce_method,
            actual = attached.syscall_enforce_method,
            "syscall enforcement method changed after attach"
        );
        config.syscall_enforce_method = attached.syscall_enforce_method;
        if config.syscall_enforce_method == 0 {
            compile_downgrade(&mut compiled, "syscall enforcement hooks failed to attach");
        }
    }
    // The head of the guard is `sys_enter`: in enforce mode it sends SIGKILL
    // on the first compat syscall, whatever the other hooks are. The LSM /
    // fmod_ret shells additionally deny the current operation; the native
    // override rung can never see a compat task. No deny hook -> the task is
    // still killed, but the current syscall may complete.
    config.compat_enforce_path = u8::from(attached.syscall_enforce_method == 1);
    let guard_method = match (config.compat_enforce_path, plan.syscalls_enforcement) {
        (1, Enforcement::FmodRet) => "fmod_ret",
        (1, _) => "lsm",
        _ => "kill",
    };
    let guard_rule = compiled.compat_guard.rule.clone();
    compiled
        .enforce_methods
        .insert(guard_rule.clone(), guard_method.to_owned());
    if config.compat_enforce_path == 0 && compiled.compat_guard.mode == Mode::Enforce {
        tracing::warn!(
            rule = %guard_rule,
            "no syscall LSM/fmod_ret hook is attached; 32-bit compat tasks are killed from sys_enter, but the current syscall may complete"
        );
    }
    if !attached.syscall_downgraded.is_empty() {
        append_downgraded(&mut compiled, &attached.syscall_downgraded);
    }
    if !attached.file_downgraded.is_empty() {
        for rule in &attached.file_downgraded {
            tracing::warn!(
                rule = %rule,
                "file enforcement hook failed to attach; rule downgraded to observe"
            );
        }
        if require_enforcement {
            bail!(
                "enforcement required, but these file rules lost their enforcement hook: {}",
                attached.file_downgraded.join(", ")
            );
        }
        file_watch.downgrade_rules(&attached.file_downgraded)?;
        append_downgraded(&mut compiled, &attached.file_downgraded);
    }
    if !attached.container_downgraded.is_empty() {
        for rule in &attached.container_downgraded {
            tracing::warn!(
                rule = %rule,
                "file enforcement hook failed to attach; container path rule downgraded to observe"
            );
        }
        if require_enforcement {
            bail!(
                "enforcement required, but these container path rules lost their enforcement hook: {}",
                attached.container_downgraded.join(", ")
            );
        }
        downgrade_container_entries(
            &mut container_paths,
            &compiled,
            &attached.container_downgraded,
        )?;
        append_downgraded(&mut compiled, &attached.container_downgraded);
    }
    if attached.path_chmod
        || firecracker_degraded
        || attached.syscall_enforce_method != plan_method(&plan)
        || config.compat_enforce_path != 0
    {
        config_map.set(0, &config, 0).context("updating CONFIG")?;
    }
    let (cgroup_egress, cgroup_devices) =
        crate::cgroup_attach::attach(&mut ebpf, &settings.cgroup)?;
    tracing::info!(
        egress_programs = cgroup_egress,
        device_programs = cgroup_devices,
        "cgroup enforcement attached"
    );
    tracing::info!(
        tracepoints = attached.tracepoints,
        exec = attached.exec,
        files = attached.files,
        syscalls = attached.syscalls,
        path_chmod = attached.path_chmod,
        syscall_enforcement = attached.syscall_enforce_method,
        ssh_uprobes = attached.ssh,
        "programs attached"
    );
    for (feature, planned, count) in [
        ("exec", &plan.exec, attached.exec),
        ("files", &plan.files, attached.files),
        ("syscalls", &plan.syscalls, attached.syscalls),
        ("ssh_auth", &plan.ssh_auth, attached.ssh),
    ] {
        if feature == "ssh_auth" && !compiled.ssh.auth {
            continue;
        }
        if feature == "syscalls"
            && compiled.syscall_filter.is_empty()
            && !compiled.firecracker_enabled
        {
            continue;
        }
        if count == 0 {
            tracing::warn!(
                feature,
                method = planned.method.as_str(),
                degraded = planned.degraded,
                "feature has no attached programs"
            );
        } else {
            tracing::info!(
                feature,
                method = planned.method.as_str(),
                degraded = planned.degraded,
                programs = count,
                "feature attached"
            );
        }
    }

    plan.mode = compiled.mode.to_string();
    plan.rule_modes = compiled
        .rule_modes
        .iter()
        .map(|(rule, mode)| (rule.clone(), mode.to_string()))
        .collect();
    plan.policy_modes = compiled
        .policy_modes
        .iter()
        .map(|(policy, mode)| (policy.clone(), mode.to_string()))
        .collect();
    // Jails that started before this agent are invisible to the exec hook and
    // the map starts empty on every start (DESIGN §27.1). Scan /proc once and
    // seed both the user-space table and the kernel `JAILED` map so F1/F3/F5
    // stay armed for them.
    let (firecracker_table, firecracker_scan_us) = if settings.firecracker.enabled {
        let (table, scan_us) = crate::firecracker::scan(&settings.firecracker, config.host_mnt_ns);
        match seed_jailed_map(&mut ebpf, &table) {
            Ok(seeded) => tracing::info!(
                jails = table.len(),
                seeded,
                scan_ms = scan_us as f64 / 1000.0,
                "firecracker startup scan"
            ),
            Err(err) => tracing::warn!(
                error = %format!("{err:#}"),
                jails = table.len(),
                "cannot register pre-existing jails in the kernel map"
            ),
        }
        (table, scan_us)
    } else {
        (oxmoat_core::firecracker::JailTable::default(), 0)
    };
    let logger = init_ebpf_logger(&mut ebpf);
    let stats_map: PerCpuArray<MapData, u64> = ebpf
        .take_map(consts::MAP_STATS)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_STATS))?
        .try_into()
        .context("opening STATS")?;
    let stream = open_event_stream(&mut ebpf, &plan)?;
    let telemetry = Arc::new(Telemetry::new(build_facts(
        &compiled,
        &plan,
        &attached,
        &capabilities,
    )?));
    telemetry.set_firecracker_enabled(settings.firecracker.enabled);
    telemetry.set_watched_inodes(file_watch.watched_inodes() as u64);
    let mode_slots: Vec<RuleSlot> = compiled
        .rule_modes
        .keys()
        .map(|rule| RuleSlot {
            rule: rule.clone(),
            policy: compiled
                .rule_policies
                .get(rule)
                .cloned()
                .unwrap_or_else(|| {
                    // Built-in rules are not owned by a policy document; give the
                    // metric a stable non-empty label (OBSERVABILITY.md).
                    if rule == "ssh-config" || rule == "container-exec" {
                        "builtin".to_owned()
                    } else {
                        String::new()
                    }
                }),
            bits: compiled.rule_bits(rule),
        })
        .collect();
    let mode_state = Arc::new(Mutex::new(ModeState::new(
        compiled.mode,
        &compiled
            .policies
            .iter()
            .map(|info| (info.name.clone(), info.mode))
            .collect::<Vec<_>>(),
        &mode_slots,
    )));
    if settings.enforce_grace.is_some() && compiled.mode == Mode::Enforce {
        mode_state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .set_agent(Mode::Audit);
        tracing::info!(
            grace = ?settings.enforce_grace.map(|value| value.as_secs()),
            "enforcement grace: all rules start in audit"
        );
    }
    telemetry.set_modes(
        &mode_state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()),
    );
    let sink = Arc::new(Mutex::new(Sink::new(
        &compiled.output,
        settings.event_format,
    )?));
    if settings.ports_interval > 0 {
        crate::ports::spawn_monitor(
            Arc::clone(&sink),
            Arc::clone(&telemetry),
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|name| name.trim().to_owned())
                .unwrap_or_else(|_| "unknown".to_owned()),
            Duration::from_secs(settings.ports_interval),
            settings.ports_allow.clone(),
        );
    }
    let drift = settings
        .baseline
        .as_ref()
        .map(|setting| crate::events::DriftState {
            baseline: setting.baseline.clone(),
            dedup: oxmoat_core::baseline::DriftDedup::default(),
            learn: setting.learn,
            until: setting
                .learn_for
                .map(|duration| std::time::Instant::now() + duration),
            output: setting.output.clone(),
            last_write: None,
        });
    if let Some(setting) = &settings.baseline {
        tracing::info!(
            entries = setting.baseline.entries.len(),
            learn = setting.learn,
            learn_for = ?setting.learn_for,
            file = ?setting.output,
            "baseline drift mode configured"
        );
    }
    let mut handler = Handler::new(
        &compiled,
        config.host_pid_ns,
        config.host_mnt_ns,
        crate::events::HandlerSetup {
            telemetry: Arc::clone(&telemetry),
            event_format: settings.event_format,
            modes: Arc::clone(&mode_state),
            sink: Arc::clone(&sink),
            escape: settings.escape,
            drift,
            firecracker: settings.firecracker.clone(),
            firecracker_table,
            firecracker_scan_us,
        },
    )?;
    handler.capabilities(&capabilities, &plan)?;
    handler.started(&compiled.policies, compiled.mode)?;
    let compiled = Arc::new(compiled);
    if plan.unavailable.is_empty() {
        telemetry.ready();
    } else {
        // Never report ready while a feature the policy needs is blind
        // (DESIGN §14.1; the Debian 12 arm64 bug this fixes).
        let reason = format!(
            "features with no attached programs: {}",
            plan.unavailable.join(", ")
        );
        tracing::error!(reason, "agent is not ready");
        telemetry.fail(reason);
        if require_enforcement {
            bail!(
                "enforcement required, but these features are unavailable: {}",
                plan.unavailable.join(", ")
            );
        }
    }

    let listen_addr = parse_listen(listen)?;
    let result_telemetry = Arc::clone(&telemetry);
    // The reader, fswatch, HTTP server and sinks are I/O-bound; a
    // current-thread runtime saves the multi-thread pool's stacks (DESIGN §24.1).
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("creating the tokio runtime")?;
    let result = runtime.block_on(async move {
        let _ebpf = ebpf;
        let mut config_map = config_map;
        let mut policy_mask_map = policy_mask_map;
        let mut config = config;
        let (mut mode_rx, mode_tx) = if settings.mode_socket.trim().eq_ignore_ascii_case("off") {
            tracing::info!("runtime mode socket disabled");
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            (None, Some(tx))
        } else {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            crate::mode_socket::spawn(Path::new(&settings.mode_socket), tx.clone())?;
            tracing::info!(socket = %settings.mode_socket, "runtime mode socket listening (root only)");
            (Some(rx), Some(tx))
        };
        if let (Some(grace), Some(tx)) = (settings.enforce_grace, mode_tx) {
            tokio::spawn(async move {
                tokio::time::sleep(grace).await;
                let (reply, _receiver) = std::sync::mpsc::channel();
                let _ = tx.send(crate::mode_socket::Request {
                    line: "set enforce".to_owned(),
                    peer_pid: std::process::id(),
                    peer_uid: 0,
                    reply,
                });
            });
        }
        let server = match listen_addr {
            Some(addr) => {
                let handle = crate::server::spawn(addr, Arc::clone(&telemetry))?;
                tracing::info!(address = %addr, "health and metrics endpoint listening");
                Some(handle)
            }
            None => {
                tracing::info!("health and metrics endpoint disabled (--listen off)");
                None
            }
        };
        let gvisor = match &settings.gvisor {
            Some(config) => {
                let drift = settings.baseline.as_ref().map(|setting| {
                    crate::gvisor::DriftParts {
                        baseline: setting.baseline.clone(),
                        learn: setting.learn,
                    }
                });
                Some(crate::gvisor::spawn(
                    config,
                    crate::gvisor::RuntimeParts {
                        telemetry: Arc::clone(&telemetry),
                        sink: Arc::clone(&sink),
                        compiled: Arc::clone(&compiled),
                        escape: settings.escape,
                        drift,
                    },
                )?)
            }
            None => None,
        };
        tracing::info!(
            mode = %compiled.mode,
            scope = %compiled.scope,
            file_rules = compiled.file_rules.len(),
            syscall_rules = compiled.syscall_rules.len(),
            container_path_rules = compiled.container_path_rules.len(),
            lsm_programs = attached.files,
            exec_programs = attached.exec,
            gvisor = settings.gvisor.is_some(),
            "oxmoat started"
        );
        let break_glass_flag = Arc::new(AtomicBool::new(false));
        let pump_break_glass = Arc::clone(&break_glass_flag);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let pump_shutdown = Arc::clone(&shutdown_flag);
        let pump_started = Instant::now();
        let pump_telemetry = Arc::clone(&telemetry);
        let mut pump = tokio::task::spawn_blocking(move || {
            run_pump(
                stream,
                handler,
                file_watch,
                stats_map,
                logger,
                compiled,
                PumpOptions {
                    break_glass: pump_break_glass,
                    shutdown: pump_shutdown,
                    started: pump_started,
                    telemetry: pump_telemetry,
                    stats_interval,
                },
            )
        });
        let mut break_glass =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()).ok();
        let started = Instant::now();
        let mut break_glass_seen = false;

        let result = loop {
            tokio::select! {
                result = &mut pump => {
                    let (events, drops, would_block) = telemetry.summary();
                    tracing::info!(
                        uptime_secs = started.elapsed().as_secs(),
                        exit_reason = "event pump stopped",
                        kernel_events = events,
                        drops,
                        would_block,
                        programs_detached = true,
                        "shutdown summary"
                    );
                    break match result {
                        Ok(inner) => inner,
                        Err(join) => Err(anyhow!("event pump stopped: {join}")),
                    };
                }
                request = async {
                    match mode_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<crate::mode_socket::Request>>().await,
                    }
                } => {
                    if let Some(request) = request {
                        let reply = request.reply.clone();
                        let response = handle_mode_request(
                            request,
                            &mode_state,
                            &mut config,
                            &mut config_map,
                            &mut policy_mask_map,
                            &telemetry,
                            &sink,
                        );
                        let _ = reply.send(response);
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    // Instant break-glass before the programs detach.
                    config.break_glass = 1;
                    let _ = config_map.set(0, &config, 0);
                    // Let the pump emit the final `stopped` event; bounded so a
                    // wedged stream cannot hold shutdown open.
                    shutdown_flag.store(true, Ordering::SeqCst);
                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut pump).await;
                    let (events, drops, would_block) = telemetry.summary();
                    tracing::info!(
                        uptime_secs = started.elapsed().as_secs(),
                        exit_reason = "SIGINT",
                        kernel_events = events,
                        drops,
                        would_block,
                        programs_detached = true,
                        "shutdown summary"
                    );
                    break Ok(());
                }
                _ = async {
                    match break_glass.as_mut() {
                        Some(signal) => {
                            signal.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if break_glass_seen {
                        tracing::warn!(
                            signal = "SIGUSR1",
                            state = "already engaged",
                            "break glass already engaged; enforcement stays off until restart"
                        );
                    } else {
                        tracing::warn!(
                            signal = "SIGUSR1",
                            state = "engaged",
                            "break glass engaged; enforcement disabled until restart"
                        );
                        break_glass_seen = true;
                        telemetry.record_mode_switch("break_glass");
                    }
                    break_glass_flag.store(true, Ordering::SeqCst);
                    telemetry.set_break_glass(true);
                    config.break_glass = 1;
                    if let Err(err) = config_map.set(0, &config, 0) {
                        tracing::error!(
                            error = %err,
                            "failed to write CONFIG.break_glass"
                        );
                    }
                }
            }
        };
        if let Some(handle) = &gvisor {
            handle.shutdown();
        }
        if let Some(server) = server {
            server.abort();
        }
        if !settings.mode_socket.trim().eq_ignore_ascii_case("off") {
            let _ = std::fs::remove_file(&settings.mode_socket);
        }
        result
    });
    // The pump thread never returns on its own; do not wait for it forever.
    runtime.shutdown_timeout(Duration::from_millis(200));
    if result.is_err() {
        result_telemetry.fail("event pump stopped");
    }
    result
}

/// Apply one control-socket request and return the JSON reply.
fn handle_mode_request(
    request: crate::mode_socket::Request,
    state: &Arc<Mutex<ModeState>>,
    config: &mut Config,
    config_map: &mut Array<MapData, Config>,
    policy_mask: &mut Array<MapData, u64>,
    telemetry: &Telemetry,
    sink: &Arc<Mutex<Sink>>,
) -> String {
    let parsed = match control::parse_request(&request.line) {
        Ok(parsed) => parsed,
        Err(err) => return serde_json::json!({ "error": err.to_string() }).to_string(),
    };
    let mut state = state.lock().unwrap_or_else(|poison| poison.into_inner());
    match parsed {
        control::Request::Get => serde_json::to_string(&control::Snapshot {
            agent: state.agent,
            policies: state.policies.clone(),
            rules: state.rule_modes.clone(),
        })
        .unwrap_or_else(|_| "{\"error\":\"serialization failed\"}".to_owned()),
        control::Request::Set {
            mode,
            policy,
            scoped,
        } => {
            let previous = if let Some(policy) = &policy {
                match state.set_policy(policy, mode) {
                    Some(previous) => previous,
                    None => {
                        return serde_json::json!({
                            "error": format!("unknown policy {policy:?}"),
                        })
                        .to_string()
                    }
                }
            } else {
                state.set_agent(mode)
            };
            if !scoped {
                config.mode = state.agent.to_common() as u8;
                if let Err(err) = config_map.set(0, config, 0) {
                    tracing::error!(error = %err, "failed to update CONFIG.mode");
                }
            }
            if let Err(err) = policy_mask.set(0, &state.mask, 0) {
                tracing::error!(error = %err, "failed to update POLICY_MASK");
            }
            let snapshot = control::Snapshot {
                agent: state.agent,
                policies: state.policies.clone(),
                rules: state.rule_modes.clone(),
            };
            let message = serde_json::json!({
                "scope": if scoped { "policy" } else { "agent" },
                "policy": policy,
                "old": previous.to_string(),
                "new": mode.to_string(),
                "mask": state.mask,
                "peer_pid": request.peer_pid,
                "peer_uid": request.peer_uid,
            })
            .to_string();
            tracing::info!(
                scope = if scoped { "policy" } else { "agent" },
                policy = policy.as_deref().unwrap_or("-"),
                old = %previous,
                new = %mode,
                peer_pid = request.peer_pid,
                peer_uid = request.peer_uid,
                "enforcement mode changed"
            );
            telemetry.set_modes(&state);
            telemetry.record_mode_switch("agent");
            let process = Process {
                pid: std::process::id(),
                ppid: 0,
                tid: None,
                comm: "oxmoat".to_owned(),
                exe: std::env::current_exe()
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned()),
                uid: Some(0),
                gid: Some(0),
                cmdline: None,
                cgroup_id: None,
                pid_ns: None,
                mnt_ns: None,
            };
            let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|name| name.trim().to_owned())
                .unwrap_or_else(|_| "unknown".to_owned());
            let mut event = Event::new(EventKind::Agent, &host, process);
            event.mode = Some(state.agent);
            event.severity = Some(Severity::Info);
            event.rule = Some("mode_switch".to_owned());
            event.message = Some(message);
            telemetry.record_event(&event);
            if let Err(err) = sink
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .write(&event)
            {
                tracing::error!(error = %err, "failed to write the mode-switch event");
            }
            serde_json::to_string(&snapshot)
                .unwrap_or_else(|_| "{\"error\":\"serialization failed\"}".to_owned())
        }
    }
}

pub(crate) fn host_page_size() -> u32 {
    page_size()
}

fn page_size() -> u32 {
    // SAFETY: `sysconf` has no preconditions; a failure returns -1.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u32::try_from(value).unwrap_or(4096).max(4096)
}

fn validate_ringbuf(bytes: u32) -> Result<()> {
    oxmoat_core::limits::validate_ringbuf_size(bytes, page_size())
        .map_err(|err| anyhow!("invalid --ringbuf-size {bytes}: {err}"))
}

/// Return freed heap pages to the OS (glibc; musl unmaps large blocks itself).
#[cfg(target_env = "gnu")]
fn trim_allocator() {
    unsafe extern "C" {
        fn malloc_trim(pad: usize) -> libc::c_int;
    }
    // SAFETY: `malloc_trim` only releases free pages; no allocator state is
    // read by the caller.
    unsafe {
        malloc_trim(0);
    }
}

#[cfg(not(target_env = "gnu"))]
fn trim_allocator() {}

fn parse_listen(spec: &str) -> Result<Option<SocketAddr>> {
    if spec.trim() == "off" {
        return Ok(None);
    }
    let addr: SocketAddr = spec
        .trim()
        .parse()
        .with_context(|| format!("invalid --listen address {spec:?} (expected IP:PORT or off)"))?;
    Ok(Some(addr))
}

/// Build the immutable metrics facts for the health/metrics endpoint.
fn build_facts(
    compiled: &CompiledPolicy,
    plan: &AttachPlan,
    attached: &Attached,
    capabilities: &Capabilities,
) -> Result<Facts> {
    let mut policy_rules = std::collections::BTreeMap::<String, u64>::new();
    let mut count = |action: RuleAction| {
        *policy_rules.entry(action.to_string()).or_insert(0) += 1;
    };
    for rule in &compiled.file_rules {
        count(rule.action);
    }
    for rule in &compiled.container_path_rules {
        count(rule.action);
    }
    for rule in &compiled.syscall_rules {
        count(rule.action);
    }
    if compiled.container_exec.action != RuleAction::Observe {
        count(compiled.container_exec.action);
    }

    let mut enforce_methods = std::collections::BTreeMap::<String, String>::new();
    let mut record = |rule: &str, action: RuleAction, method: &str| {
        if action == RuleAction::Observe {
            return;
        }
        let method = if compiled.downgraded_rules.iter().any(|name| name == rule) {
            "none"
        } else if action == RuleAction::Kill {
            "kill"
        } else {
            method
        };
        enforce_methods.insert(rule.to_owned(), method.to_owned());
    };
    let file_method = match plan.files_enforcement {
        Enforcement::FmodRet => "fmod_ret",
        Enforcement::Strong => "lsm",
        _ => plan.files.method.as_str(),
    };
    for rule in &compiled.file_rules {
        record(&rule.name, rule.action, file_method);
    }
    for rule in &compiled.container_path_rules {
        record(&rule.name, rule.action, file_method);
    }
    let syscall_method = match plan.syscalls_enforcement {
        Enforcement::Strong => "lsm",
        Enforcement::FmodRet => "fmod_ret",
        Enforcement::Weak => "kprobe_override",
        Enforcement::None => "none",
    };
    for rule in &compiled.syscall_rules {
        record(&rule.rule, rule.action, syscall_method);
    }
    let exec_method = match plan.exec_enforcement {
        Enforcement::FmodRet => "fmod_ret",
        Enforcement::Strong => "lsm",
        _ => plan.exec.method.as_str(),
    };
    record(
        "container-exec",
        compiled.container_exec.action,
        exec_method,
    );

    Ok(Facts {
        build: crate::logging::build_info(),
        kernel_release: capabilities
            .version
            .map_or_else(|| "unknown".to_owned(), |version| version.to_string()),
        arch: compiled.arch.to_string(),
        requested_mode: compiled.mode.to_string(),
        policies_loaded: compiled.policies.len() as u64,
        policy_load_errors: 0,
        rule_modes: compiled
            .rule_modes
            .iter()
            .map(|(rule, mode)| {
                (
                    compiled
                        .rule_policies
                        .get(rule)
                        .cloned()
                        .unwrap_or_default(),
                    rule.clone(),
                    mode.to_string(),
                )
            })
            .collect(),
        requested_modes: compiled
            .policies
            .iter()
            .map(|info| (info.name.clone(), info.mode.to_string()))
            .collect(),
        feature_available: vec![
            (
                "exec".to_owned(),
                !plan.unavailable.iter().any(|f| f == "exec"),
            ),
            (
                "files".to_owned(),
                !plan.unavailable.iter().any(|f| f == "files"),
            ),
            (
                "syscalls".to_owned(),
                !plan.unavailable.iter().any(|f| f == "syscalls"),
            ),
            (
                "ssh_auth".to_owned(),
                !plan.unavailable.iter().any(|f| f == "ssh_auth"),
            ),
        ],
        attach_failures: {
            let mut failures: Vec<(String, String)> = plan
                .unavailable
                .iter()
                .map(|feature| {
                    let method = match feature.as_str() {
                        "exec" => plan.exec.method,
                        "files" => plan.files.method,
                        "syscalls" => plan.syscalls.method,
                        _ => plan.ssh_auth.method,
                    };
                    (feature.clone(), method.as_str().to_owned())
                })
                .collect();
            failures.extend(plan.attach_failures.iter().cloned());
            failures
        },
        programs_attached: {
            // `on_exec` is counted in `tracepoints` when the tracepoint is the
            // exec method; fmod shells are counted once through `fmod`.
            let mut total = attached.tracepoints + attached.syscalls + attached.ssh;
            if plan.exec.method != Method::Tracepoint {
                total += attached.exec;
            }
            if !plan.files_fmod {
                total += attached.files;
            }
            total += attached.fmod.programs.len();
            total as u64
        },
        feature_programs: plan
            .attached
            .iter()
            .map(|(feature, count)| (feature.clone(), *count))
            .collect(),
        policy_rules: policy_rules.into_iter().collect(),
        attach_methods: vec![
            (
                "exec".to_owned(),
                plan.exec.method.as_str().to_owned(),
                plan.exec.degraded,
            ),
            (
                "files".to_owned(),
                plan.files.method.as_str().to_owned(),
                plan.files.degraded,
            ),
            (
                "syscalls".to_owned(),
                plan.syscalls.method.as_str().to_owned(),
                plan.syscalls.degraded,
            ),
            (
                "ssh_auth".to_owned(),
                plan.ssh_auth.method.as_str().to_owned(),
                plan.ssh_auth.degraded,
            ),
        ],
        enforce_methods: enforce_methods.into_iter().collect(),
        plan_json: serde_json::to_string(plan).context("serializing the attach plan")?,
        start_time_seconds: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    })
}

/// Load the embedded object with the target BTF the operator selected.
///
/// `--btf <file>` feeds aya's CO-RE relocation step (the same blob user space
/// uses for the remaining `KernelOffsets`); the default is the running
/// kernel's `/sys/kernel/btf/vmlinux`.
#[tracing::instrument(skip_all)]
fn load_ebpf(plan: &AttachPlan, ringbuf_bytes: u32, btf_path: Option<&Path>) -> Result<Ebpf> {
    let mut loader = EbpfLoader::new();
    let limits = oxmoat_core::limits::Limits::default();
    loader
        .map_max_entries(consts::MAP_WATCH_INODES, limits.watched_inodes)
        .map_max_entries(consts::MAP_CGROUP_SCOPE, limits.cgroups)
        .map_max_entries(consts::MAP_RATE, limits.rate_buckets)
        .map_max_entries(consts::MAP_EVENTS, ringbuf_bytes);
    if plan.transport == Transport::PerfEventArray {
        let cpus = online_cpus().map_err(|(_, err)| err)?;
        let entries = cpus.iter().copied().max().unwrap_or(0) + 1;
        loader.map_max_entries(consts::MAP_PERF_EVENTS, entries);
    }
    let target_btf = match btf_path {
        Some(path) => Some(
            Btf::parse_file(path, object::Endianness::Little)
                .with_context(|| format!("parsing --btf {}", path.display()))?,
        ),
        None => None,
    };
    if let Some(btf) = &target_btf {
        loader.btf(btf);
        tracing::info!(path = %btf_path.map_or_else(String::new, |p| p.display().to_string()), "using external BTF");
    }
    // One object: the Rust programs and the CO-RE C programs were statically
    // linked at build time (`bpftool gen object`, DESIGN §25.3), so both halves
    // share the same maps without a bpffs pin.
    loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/oxmoat-ebpf-merged"
        )))
        .context("loading the embedded eBPF object")
}

enum EventStream {
    Ring(RingBuf<MapData>),
    Perf(Vec<PerfEventArrayBuffer>),
}

#[tracing::instrument(skip_all, fields(transport = ?plan.transport))]
fn open_event_stream(ebpf: &mut Ebpf, plan: &AttachPlan) -> Result<EventStream> {
    match plan.transport {
        Transport::RingBuf => {
            let events: RingBuf<MapData> = ebpf
                .take_map(consts::MAP_EVENTS)
                .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_EVENTS))?
                .try_into()
                .context("opening the EVENTS ring buffer")?;
            Ok(EventStream::Ring(events))
        }
        Transport::PerfEventArray => {
            let mut perf: PerfEventArray<MapData> = ebpf
                .take_map(consts::MAP_PERF_EVENTS)
                .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_PERF_EVENTS))?
                .try_into()
                .context("opening the PERF_EVENTS map")?;
            let mut buffers = Vec::new();
            for cpu in online_cpus().map_err(|(_, err)| err)? {
                let buffer = PerfEventArrayBuffer::open(cpu, 2)
                    .with_context(|| format!("opening the perf buffer for CPU {cpu}"))?;
                perf.set(cpu, &buffer)
                    .with_context(|| format!("registering the perf buffer for CPU {cpu}"))?;
                buffers.push(buffer);
            }
            tracing::info!(buffers = buffers.len(), "PerfEventArray transport ready");
            Ok(EventStream::Perf(buffers))
        }
    }
}

struct PumpOptions {
    break_glass: Arc<AtomicBool>,
    /// Set by the SIGINT path; the pump emits the final `stopped` event and
    /// returns instead of blocking on the stream forever.
    shutdown: Arc<AtomicBool>,
    started: Instant,
    telemetry: Arc<Telemetry>,
    stats_interval: Duration,
}

#[tracing::instrument(skip_all)]
fn run_pump(
    mut stream: EventStream,
    mut handler: Handler,
    mut watch: FileWatch,
    stats_map: PerCpuArray<MapData, u64>,
    mut logger: Option<aya_log::EbpfLogger<EbpfLogSink>>,
    compiled: Arc<CompiledPolicy>,
    options: PumpOptions,
) -> Result<()> {
    // First agent stats event after ~1s so short-lived test runs still see the
    // counters; later reports keep the 10s cadence from DESIGN §11.
    let mut last_stats = Instant::now()
        .checked_sub(Duration::from_secs(9))
        .unwrap_or_else(Instant::now);
    let mut last_kernel = Instant::now();
    let mut last_log = Instant::now();
    let mut break_glass_announced = false;
    let PumpOptions {
        break_glass,
        shutdown,
        started,
        telemetry,
        stats_interval,
    } = options;
    loop {
        // Read the flag before draining: everything the kernel emitted before
        // SIGINT is handled by this pass, then the pump stops. Returning
        // before the drain lost the last records, e.g. the kill record of a
        // task that died just before the agent was stopped.
        let stopping = shutdown.load(Ordering::SeqCst);
        telemetry.tick();
        // SIGUSR1 flips the flag; report exactly one WARN + agent event. The
        // per-record `break_glass` marker comes from the kernel header flag.
        if !break_glass_announced && break_glass.load(Ordering::SeqCst) {
            handler.break_glass_engaged()?;
            break_glass_announced = true;
        }
        if let Some(logger) = logger.as_mut() {
            logger.flush();
        }
        let mut idle = true;
        match &mut stream {
            EventStream::Ring(events) => {
                while let Some(item) = events.next() {
                    idle = false;
                    handler.handle(&item, &compiled, &mut watch)?;
                    if handler.take_dirty() {
                        watch.tick(true)?;
                    }
                    watch.tick(false)?;
                }
            }
            EventStream::Perf(buffers) => {
                let mut error = None;
                for buffer in buffers.iter_mut() {
                    buffer.for_each(|event| {
                        if error.is_some() {
                            return;
                        }
                        match event {
                            PerfEvent::Sample { head, tail } => {
                                let result = if tail.is_empty() {
                                    handler.handle(head, &compiled, &mut watch)
                                } else {
                                    let mut record = Vec::with_capacity(head.len() + tail.len());
                                    record.extend_from_slice(head);
                                    record.extend_from_slice(tail);
                                    handler.handle(&record, &compiled, &mut watch)
                                };
                                match result {
                                    Ok(()) => {
                                        idle = false;
                                        if handler.take_dirty() {
                                            let _ = watch.tick(true);
                                        }
                                        watch.tick(false).ok();
                                    }
                                    Err(err) => error = Some(err),
                                }
                            }
                            PerfEvent::Lost { count } => {
                                tracing::warn!(count, "perf event buffer lost records");
                            }
                        }
                    });
                }
                if let Some(err) = error {
                    return Err(err);
                }
            }
        }
        if stopping {
            // Final counters: a run shorter than the first stats interval
            // still reports them.
            handler.report_stats(read_stats(&stats_map))?;
            let (events, drops, would_block) = telemetry.summary();
            handler.stopped(
                started.elapsed().as_secs(),
                "SIGINT",
                events,
                drops,
                would_block,
            )?;
            return Ok(());
        }
        if last_kernel.elapsed() >= Duration::from_secs(1) {
            handler.publish_stats(read_stats(&stats_map));
            last_kernel = Instant::now();
        }
        if last_stats.elapsed() >= Duration::from_secs(10) {
            handler.report_stats(read_stats(&stats_map))?;
            last_stats = Instant::now();
        }
        if last_log.elapsed() >= stats_interval {
            let stats = read_stats(&stats_map);
            tracing::info!(
                events_read = handler.events_read(),
                kernel_events = stats.events,
                kernel_drops = stats.dropped,
                watch_matches = stats.matched,
                syscall_rate_limited = stats.syscall_rate_limited,
                blocked = stats.blocked,
                killed = stats.killed,
                path_truncated = stats.path_truncated,
                process_cache_entries = handler.cache_entries(),
                "stats"
            );
            last_log = Instant::now();
        }
        if idle {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn read_stats(map: &PerCpuArray<MapData, u64>) -> KernelStats {
    KernelStats {
        events: counter(map, stats::EVENTS),
        dropped: counter(map, stats::EVENTS_DROPPED),
        matched: counter(map, stats::FILE_MATCH),
        syscall_rate_limited: counter(map, stats::SYSCALL_RATE_LIMITED),
        blocked: counter(map, stats::BLOCKED),
        killed: counter(map, stats::KILLED),
        cgroup_egress: counter(map, stats::CGROUP_EGRESS),
        cgroup_device: counter(map, stats::CGROUP_DEVICE),
        cgroup_denied: counter(map, stats::CGROUP_DENIED),
        path_truncated: counter(map, stats::PATH_TRUNCATED),
        firecracker_walk_unknown: counter(map, stats::FIRECRACKER_WALK_UNKNOWN),
    }
}

fn counter(map: &PerCpuArray<MapData, u64>, index: u32) -> u64 {
    map.get(&index, 0)
        .map(|values| values.iter().copied().sum())
        .unwrap_or(0)
}

fn init_ebpf_logger(ebpf: &mut Ebpf) -> Option<aya_log::EbpfLogger<EbpfLogSink>> {
    match aya_log::EbpfLogger::init_with_logger(ebpf, EbpfLogSink) {
        Ok(logger) => Some(logger),
        Err(err) => {
            tracing::warn!(error = %err, "kernel aya-log unavailable");
            None
        }
    }
}

struct Attached {
    tracepoints: usize,
    /// `sched_process_exit` attached: required to evict a jailed tgid.
    on_exit: bool,
    exec: usize,
    files: usize,
    syscalls: usize,
    path_chmod: bool,
    /// 0 none, 1 LSM hooks, 2 kprobe override; the value written to CONFIG.
    syscall_enforce_method: u8,
    /// Rules whose specific enforcement hook could not be attached.
    syscall_downgraded: Vec<String>,
    /// File rules downgraded because a planned file hook failed to attach.
    file_downgraded: Vec<String>,
    /// Container path rules downgraded for the same reason.
    container_downgraded: Vec<String>,
    /// libpam uprobe programs attached (0 when ssh auth is off/unavailable).
    ssh: usize,
    /// fmod_ret programs and their raw-tracepoint links. Dropping them
    /// detaches enforcement exactly like the main object's links.
    fmod: AttachedFmod,
}

/// Handles for the fmod_ret programs and their raw-tracepoint links.
#[derive(Default)]
pub struct AttachedFmod {
    pub programs: Vec<std::os::fd::OwnedFd>,
    pub links: Vec<std::os::fd::OwnedFd>,
    pub attached: Vec<String>,
    pub reason: Option<String>,
}

/// Attach only the programs in `plan` (DESIGN §14.3). Each failure degrades
/// that hook with a warning; the agent keeps running.
#[tracing::instrument(skip_all)]
#[allow(clippy::too_many_arguments)]
fn attach_planned(
    ebpf: &mut Ebpf,
    plan: &mut AttachPlan,
    config: &Config,
    tracepoints_ready: bool,
    capabilities: &Capabilities,
    compiled: &CompiledPolicy,
    maps: &mut EnforcementMaps,
    btf_path: Option<&Path>,
) -> Attached {
    let mut attached = Attached {
        tracepoints: 0,
        on_exit: false,
        exec: 0,
        files: 0,
        syscalls: 0,
        path_chmod: false,
        syscall_enforce_method: 0,
        syscall_downgraded: Vec::new(),
        file_downgraded: Vec::new(),
        container_downgraded: Vec::new(),
        ssh: 0,
        fmod: AttachedFmod::default(),
    };
    if tracepoints_ready {
        for spec in TRACEPOINTS {
            match attach_tracepoint(ebpf, spec) {
                Ok(()) => {
                    attached.tracepoints += 1;
                    if spec.name == "on_exit" {
                        attached.on_exit = true;
                    }
                }
                Err(err) => tracing::warn!(
                    program = spec.name,
                    error = %format!("{err:#}"),
                    "tracepoint unavailable; skipping"
                ),
            }
        }
    }
    // `sched_process_exec` lives in the CO-RE C object (DESIGN §25). It reads
    // the filename from the tracepoint record with a BTF relocation, so it
    // does not need `TP_OFFSETS`.
    if plan.exec.method == Method::Tracepoint {
        const EXEC_TP: ProgramSpec = ProgramSpec {
            name: "oxmoat_exec_tp",
            category: "sched",
            event: "sched_process_exec",
        };
        match attach_tracepoint(ebpf, &EXEC_TP) {
            Ok(()) => {
                attached.tracepoints += 1;
                attached.exec += 1;
            }
            Err(err) => tracing::warn!(
                error = %format!("{err:#}"),
                "CO-RE exec tracepoint unavailable"
            ),
        }
    }

    let needs_btf = matches!(plan.files.method, Method::Lsm | Method::Fentry)
        || matches!(plan.exec.method, Method::Lsm | Method::Fentry)
        || plan.syscalls_enforcement == Enforcement::Strong
        || plan.files_fmod
        || plan.exec_fmod
        || plan.syscalls_fmod;
    let btf = if needs_btf {
        let parsed = match btf_path {
            Some(path) => Btf::parse_file(path, object::Endianness::Little)
                .with_context(|| format!("parsing --btf {}", path.display())),
            None => Btf::from_sys_fs().map_err(Into::into),
        };
        match parsed {
            Ok(btf) => Some(btf),
            Err(err) => {
                tracing::warn!(error = %err, "kernel BTF unavailable; BTF-based hooks disabled");
                None
            }
        }
    } else {
        None
    };

    // With fmod_ret as the file rung, a policy made only of block rules does
    // not need the observe hooks too: the fmod shells emit the blocked event.
    let files_need_observe = compiled
        .file_rules
        .iter()
        .any(|rule| rule.action == RuleAction::Observe)
        || compiled
            .container_path_rules
            .iter()
            .any(|rule| rule.action == RuleAction::Observe);
    let files_need_block = compiled
        .file_rules
        .iter()
        .any(|rule| rule.action != RuleAction::Observe)
        || compiled
            .container_path_rules
            .iter()
            .any(|rule| rule.action != RuleAction::Observe);
    let exec_need_block = compiled.container_exec.action != RuleAction::Observe;
    let mut attached_hooks = Vec::new();
    // The planned observe method is a prediction; a failed attach falls back
    // down the ladder here (lsm → fentry → kprobe). This is the runtime half
    // of DESIGN §14.1/§14.2: a load proves nothing.
    let planned_files = plan.files.method;
    let observe_method = if planned_files == Method::FmodRet {
        caps::first_available(capabilities, &[Method::Kprobe, Method::Fentry])
    } else {
        planned_files
    };
    if (!plan.files_fmod || files_need_observe)
        && (btf.is_some() || observe_method == Method::Kprobe)
    {
        let (files, path_chmod, hooks, method) =
            attach_files_with_fallback(ebpf, observe_method, config, btf.as_ref(), capabilities);
        attached.files = files;
        attached.path_chmod = path_chmod;
        attached_hooks = hooks;
        if method != planned_files && planned_files != Method::FmodRet {
            tracing::warn!(
                planned = planned_files.as_str(),
                actual = method.as_str(),
                "file hook fell back after attach failure"
            );
            plan.files = oxmoat_core::caps::FeaturePlan::degraded(
                method,
                format!(
                    "planned {} hook failed to attach; fell back to {}",
                    planned_files.as_str(),
                    method.as_str()
                ),
            );
        }
    }
    // A hook that failed to attach cannot veto its operations: downgrade the
    // rules it covered so their events carry `would_block` and the agent can
    // honour `--require-enforcement` (DESIGN §14.2).
    if !compiled.container_path_rules.is_empty() && attached_hooks.is_empty() {
        tracing::warn!(
            "containerPaths rules are configured but no file hooks attached; container path monitoring disabled"
        );
    }
    // Losing every LSM file hook also loses the file verdict rung: try
    // fmod_ret before declaring blocking unavailable.
    if files_need_block && plan.files_enforcement == Enforcement::Strong && attached.files == 0 {
        if capabilities.fmod_ret {
            tracing::warn!("LSM file hooks did not attach; file blocking falls back to fmod_ret");
            plan.files_enforcement = Enforcement::FmodRet;
            plan.files_fmod = true;
        } else {
            tracing::warn!("no file enforcement rung attached; file block rules are downgraded");
            plan.files_enforcement = Enforcement::None;
            plan.files_fmod = false;
        }
    }

    // The exec tracepoint is the observe rung; if it failed to attach, use a
    // BTF hook so exec lifecycle events keep flowing.
    if plan.exec.method == Method::Tracepoint && attached.exec == 0 {
        let observe =
            caps::first_available(capabilities, &[Method::Lsm, Method::Fentry, Method::Kprobe]);
        if observe.is_available() {
            let (count, method) =
                attach_exec_with_fallback(ebpf, observe, btf.as_ref(), capabilities);
            if count > 0 {
                attached.exec = count;
                tracing::warn!(
                    method = method.as_str(),
                    "sched_process_exec tracepoint failed; using a security hook for exec"
                );
                plan.exec = oxmoat_core::caps::FeaturePlan::degraded(
                    method,
                    "sched_process_exec tracepoint failed to attach",
                );
            }
        }
    }

    if plan.exec.method != Method::Tracepoint {
        let planned_exec = plan.exec.method;
        let (count, method) =
            attach_exec_with_fallback(ebpf, planned_exec, btf.as_ref(), capabilities);
        attached.exec = count;
        if method != planned_exec {
            tracing::warn!(
                planned = planned_exec.as_str(),
                actual = method.as_str(),
                "exec hook fell back after attach failure"
            );
            plan.exec = oxmoat_core::caps::FeaturePlan::degraded(
                method,
                format!(
                    "planned {} hook failed to attach; fell back to {}",
                    planned_exec.as_str(),
                    method.as_str()
                ),
            );
        }
        if exec_need_block && plan.exec_enforcement == Enforcement::Strong && count == 0 {
            if capabilities.fmod_ret {
                tracing::warn!(
                    "LSM exec hook did not attach; exec blocking falls back to fmod_ret"
                );
                plan.exec_enforcement = Enforcement::FmodRet;
                plan.exec_fmod = true;
            } else {
                tracing::warn!("no exec enforcement rung attached; container-exec is downgraded");
                plan.exec_enforcement = Enforcement::None;
                plan.exec_fmod = false;
            }
        }
    } else if exec_need_block && plan.exec_enforcement == Enforcement::Strong && attached.exec == 0
    {
        plan.exec_enforcement = Enforcement::None;
        plan.exec_fmod = false;
    }

    // fmod_ret shells need BTF and the main object's maps, both ready here.
    if plan.files_fmod || plan.exec_fmod || plan.syscalls_fmod {
        if let Some(btf) = btf.as_ref() {
            attached.fmod = crate::fmod::attach(
                btf,
                capabilities,
                plan.files_fmod,
                plan.exec_fmod,
                plan.syscalls_fmod,
                config.setattr_probe_base != 0,
            );
        } else {
            attached.fmod.reason = Some("kernel BTF unavailable".to_owned());
        }
        if let Some(reason) = &attached.fmod.reason {
            tracing::warn!(reason = %reason, "fmod_ret enforcement degraded");
        }
    }
    // The try-load+attach is the authority: if an fmod shell did not attach,
    // the rung it represented is gone. Fall back to the next rung before the
    // downgrade lists and the syscall enforcement method are computed.
    if plan.files_fmod && !crate::fmod::active(&attached.fmod, "files") {
        tracing::warn!("fmod_ret file shells unavailable; file block rules downgraded");
        plan.files_enforcement = Enforcement::None;
        plan.files_fmod = false;
        // Block-only policies skipped the observe hooks because the fmod
        // shells were expected to emit the blocked event. With fmod gone,
        // attach an observe hook so the downgraded rules still produce
        // `would_block` records instead of nothing (fail-open + visible).
        if attached_hooks.is_empty() {
            let observe =
                caps::first_available(capabilities, &[Method::Kprobe, Method::Fentry, Method::Lsm]);
            if observe.is_available() {
                let (files, path_chmod, hooks, method) =
                    attach_files_with_fallback(ebpf, observe, config, btf.as_ref(), capabilities);
                attached.files = files;
                attached.path_chmod |= path_chmod;
                attached_hooks = hooks;
                plan.files = oxmoat_core::caps::FeaturePlan::degraded(
                    method,
                    "fmod_ret file shells failed; downgraded rules observe through this hook",
                );
            }
        }
    }
    if plan.files_enforcement == Enforcement::None && files_need_block {
        attached.file_downgraded = all_file_block_rules(compiled);
        attached.container_downgraded = all_container_block_rules(compiled);
    } else if plan.files_enforcement == Enforcement::Strong {
        attached.file_downgraded = caps::downgraded_file_rules(compiled, &attached_hooks);
        attached.container_downgraded =
            caps::downgraded_container_path_rules(compiled, &attached_hooks);
    }
    if plan.exec_fmod && !crate::fmod::active(&attached.fmod, "exec") {
        tracing::warn!("fmod_ret exec shell unavailable; container-exec downgraded");
        plan.exec_enforcement = Enforcement::None;
        plan.exec_fmod = false;
    }
    if exec_need_block
        && plan.exec_enforcement == Enforcement::None
        && !attached
            .file_downgraded
            .iter()
            .any(|rule| rule == "container-exec")
    {
        attached.file_downgraded.push("container-exec".to_owned());
    }
    if plan.syscalls_fmod && !crate::fmod::active(&attached.fmod, "syscalls") {
        tracing::warn!(
            override_return = capabilities.override_return,
            "fmod_ret syscall shells unavailable; falling back"
        );
        plan.syscalls_enforcement = if capabilities.kprobe && capabilities.override_return {
            Enforcement::Weak
        } else {
            Enforcement::None
        };
        plan.syscalls_fmod = false;
    }
    caps::refresh_methods(plan, compiled, capabilities);

    if plan.files_fmod && !files_need_observe {
        attached.files = crate::fmod::count(&attached.fmod, "files");
        attached.path_chmod = true;
    }
    // The 32-bit guard alerts in audit mode too, so `sys_enter` is needed
    // whenever it can detect anything: the kernel accepts compat syscalls and
    // BTF resolved the arch's marker field (DESIGN §23.2).
    let compat_detectable = capabilities.compat_syscalls && capabilities.compat_guard;
    attached.syscalls = attach_syscall(ebpf, plan, compiled, compat_detectable);
    if compiled.firecracker_enabled && attach_firecracker_signal(ebpf) {
        attached.tracepoints += 1;
    }
    attached.ssh = attach_ssh_auth(ebpf, plan, compiled);
    let (method, downgraded) =
        attach_syscall_enforcement(ebpf, plan, capabilities, compiled, btf.as_ref(), maps);
    attached.syscall_enforce_method = method;
    attached.syscall_downgraded = downgraded;

    // Record what actually attached, per feature, and which required features
    // ended up with no program at all. `/readyz`, `doctor` and the metrics
    // expose this; nothing may report healthy while a needed feature is blind.
    plan.attached
        .insert("exec".to_owned(), attached.exec as u64);
    plan.attached
        .insert("files".to_owned(), attached.files as u64);
    plan.attached
        .insert("syscalls".to_owned(), attached.syscalls as u64);
    plan.attached
        .insert("ssh_auth".to_owned(), attached.ssh as u64);
    let needs_files = !compiled.file_rules.is_empty() || !compiled.container_path_rules.is_empty();
    let needs_syscalls = !compiled.syscall_rules.is_empty() || compiled.firecracker_enabled;
    for (feature, needed, count) in [
        ("exec", true, attached.exec),
        ("files", needs_files, attached.files),
        ("syscalls", needs_syscalls, attached.syscalls),
    ] {
        if needed && count == 0 {
            tracing::error!(
                feature,
                method = attached_method(plan, feature),
                "feature has no attached programs; it is unavailable"
            );
            plan.unavailable.push(feature.to_owned());
        }
    }
    // ssh auth is monitoring-only and best-effort (DESIGN §5.6): a missing
    // libpam in a scratch container disables it with a WARN, it does not make
    // the enforcement features unavailable.
    attached
}

fn attached_method(plan: &AttachPlan, feature: &str) -> &'static str {
    match feature {
        "exec" => plan.exec.method.as_str(),
        "files" => plan.files.method.as_str(),
        "syscalls" => plan.syscalls.method.as_str(),
        "ssh_auth" => plan.ssh_auth.method.as_str(),
        _ => "none",
    }
}

fn all_file_block_rules(compiled: &CompiledPolicy) -> Vec<String> {
    let mut rules: Vec<String> = compiled
        .file_rules
        .iter()
        .filter(|rule| rule.action != RuleAction::Observe)
        .map(|rule| rule.name.clone())
        .collect();
    rules.sort();
    rules.dedup();
    rules
}

fn all_container_block_rules(compiled: &CompiledPolicy) -> Vec<String> {
    let mut rules: Vec<String> = compiled
        .container_path_rules
        .iter()
        .filter(|rule| rule.action != RuleAction::Observe)
        .map(|rule| rule.name.clone())
        .collect();
    rules.sort();
    rules.dedup();
    rules
}

/// Attach the syscall-rule enforcement programs (DESIGN §5.3, §14.2):
/// LSM hooks when the plan says strong, else `bpf_override_return` kprobes for
/// the syscalls the kernel allows to be overridden. Returns the CONFIG method
/// value (0 none, 1 LSM, 2 kprobe).
fn lsm_covered(compiled: &CompiledPolicy, nr: u16) -> bool {
    ["ptrace", "bpf", "mount"]
        .iter()
        .any(|name| compiled.arch.nr(name) == Some(nr))
}

fn syscall_class_names(class: u32) -> &'static [&'static str] {
    match class {
        lsm_class::PTRACE => &["ptrace"],
        lsm_class::BPF => &["bpf"],
        lsm_class::MOUNT => &["mount"],
        _ => &[],
    }
}

/// Disable a failed enforcement class and report the rules it covered.
fn disable_class(maps: &mut EnforcementMaps, compiled: &CompiledPolicy, class: u32) -> Vec<String> {
    let _ = maps.lsm.set(class, &0u64, 0);
    let mut rules = Vec::new();
    for name in syscall_class_names(class) {
        let Some(nr) = compiled.arch.nr(name) else {
            continue;
        };
        let _ = maps.enforce.set(u32::from(nr), &0u64, 0);
        for rule in &compiled.syscall_rules {
            if rule.nr == nr && rule.action == RuleAction::Block {
                rules.push(rule.rule.clone());
            }
        }
    }
    rules
}

fn attach_syscall_enforcement(
    ebpf: &mut Ebpf,
    plan: &AttachPlan,
    capabilities: &Capabilities,
    compiled: &CompiledPolicy,
    btf: Option<&Btf>,
    maps: &mut EnforcementMaps,
) -> (u8, Vec<String>) {
    // Even with no user syscall block rules, the LSM/fmod shells are attached
    // because the built-in `builtin-no-32bit` guard is enforced through them.
    let mut downgraded = Vec::new();
    match plan.syscalls_enforcement {
        Enforcement::Strong => {
            let Some(btf) = btf else {
                tracing::warn!("BTF unavailable; syscall LSM enforcement disabled");
                return (0, Vec::new());
            };
            let mut attached = 0;
            for (program, hook, class) in [
                (
                    "ptrace_access_check_lsm",
                    "ptrace_access_check",
                    lsm_class::PTRACE,
                ),
                ("bpf_lsm", "bpf", lsm_class::BPF),
                ("sb_mount_lsm", "sb_mount", lsm_class::MOUNT),
            ] {
                match attach_lsm(ebpf, btf, program, hook) {
                    Ok(()) => attached += 1,
                    Err(err) => {
                        tracing::warn!(
                            program,
                            hook,
                            error = %format!("{err:#}"),
                            "syscall LSM hook unavailable; its rules are downgraded"
                        );
                        downgraded.extend(disable_class(maps, compiled, class));
                    }
                }
            }
            // LSM hooks exist only for ptrace/bpf/mount in this milestone.
            // Block rules for other syscalls cannot be enforced here, so clear
            // their ENFORCE entries (no false "blocked" verdicts) and report
            // them as downgraded.
            for entry in &compiled.syscall_enforcement {
                if entry.action != RuleAction::Block || lsm_covered(compiled, entry.nr) {
                    continue;
                }
                let _ = maps.enforce.set(u32::from(entry.nr), &0u64, 0);
                for rule in &compiled.syscall_rules {
                    if rule.nr == entry.nr && rule.action == RuleAction::Block {
                        downgraded.push(rule.rule.clone());
                    }
                }
            }
            if attached == 0 {
                (0, downgraded)
            } else {
                (1, downgraded)
            }
        }
        Enforcement::FmodRet => {
            // The fmod_ret shells are attached by `attach_planned`; sys_enter
            // reports their verdicts through method 1 (LSM-like).
            let mut downgraded = Vec::new();
            for entry in &compiled.syscall_enforcement {
                if entry.action != RuleAction::Block || lsm_covered(compiled, entry.nr) {
                    continue;
                }
                let _ = maps.enforce.set(u32::from(entry.nr), &0u64, 0);
                for rule in &compiled.syscall_rules {
                    if rule.nr == entry.nr && rule.action == RuleAction::Block {
                        downgraded.push(rule.rule.clone());
                    }
                }
            }
            (1, downgraded)
        }
        Enforcement::Weak => {
            if !capabilities.override_return {
                return (0, Vec::new());
            }
            let allowed = std::fs::read_to_string("/sys/kernel/debug/error_injection/list")
                .unwrap_or_default();
            let program: Result<&mut KProbe> = ebpf
                .program_mut("syscall_block_kprobe")
                .ok_or_else(|| anyhow!("eBPF program \"syscall_block_kprobe\" is missing"))
                .and_then(|program| {
                    program
                        .try_into()
                        .context("syscall_block_kprobe is not a kprobe program")
                });
            let Ok(program) = program else {
                tracing::warn!("syscall_block_kprobe variant unavailable");
                return (0, Vec::new());
            };
            if let Err(err) = program.load() {
                tracing::warn!(error = %format!("{err:#}"), "loading syscall_block_kprobe");
                return (0, Vec::new());
            }
            let mut attached = 0;
            for entry in &compiled.syscall_enforcement {
                if entry.action != RuleAction::Block {
                    continue;
                }
                let Some(name) = compiled.arch.name(entry.nr) else {
                    continue;
                };
                let Some(entry_prefix) = capabilities.syscall_prefix else {
                    tracing::warn!(nr = entry.nr, "no syscall wrapper prefix; rule downgraded");
                    let _ = maps.enforce.set(u32::from(entry.nr), &0u64, 0);
                    for rule in &compiled.syscall_rules {
                        if rule.nr == entry.nr && rule.action == RuleAction::Block {
                            downgraded.push(rule.rule.clone());
                        }
                    }
                    continue;
                };
                let symbol = format!("{entry_prefix}{name}");
                let override_allowed = caps::error_injection_has(&allowed, &symbol);
                let ok = if override_allowed {
                    match program.attach(&symbol, 0) {
                        Ok(_) => true,
                        Err(err) => {
                            tracing::warn!(
                                symbol,
                                error = %format!("{err:#}"),
                                "attaching the syscall override kprobe failed"
                            );
                            false
                        }
                    }
                } else {
                    tracing::warn!(symbol, "syscall wrapper is not in error_injection/list");
                    false
                };
                if ok {
                    attached += 1;
                } else {
                    tracing::warn!(
                        symbol,
                        rule.nr = entry.nr,
                        "syscall wrapper cannot be overridden; rule downgraded"
                    );
                    let _ = maps.enforce.set(u32::from(entry.nr), &0u64, 0);
                    for rule in &compiled.syscall_rules {
                        if rule.nr == entry.nr && rule.action == RuleAction::Block {
                            downgraded.push(rule.rule.clone());
                        }
                    }
                }
            }
            if attached == 0 {
                (0, downgraded)
            } else {
                (2, downgraded)
            }
        }
        Enforcement::None => (0, Vec::new()),
    }
}

/// Attach the file hooks with the first method whose hooks actually attach.
///
/// A planned method that loads but cannot attach (arm64 6.1, 6.3) falls down
/// the ladder; the caller records the change in the plan.
fn attach_files_with_fallback(
    ebpf: &mut Ebpf,
    first: Method,
    config: &Config,
    btf: Option<&Btf>,
    capabilities: &Capabilities,
) -> (usize, bool, Vec<&'static str>, Method) {
    let ladder = [Method::Lsm, Method::Fentry, Method::Kprobe];
    let start = ladder
        .iter()
        .position(|method| *method == first)
        .unwrap_or(0);
    let mut chosen = first;
    for method in ladder.iter().copied().skip(start) {
        if method != first && !caps::supports(capabilities, method) {
            continue;
        }
        chosen = method;
        let (attached, path_chmod, hooks) = attach_file_hooks(ebpf, method, config, btf);
        if attached > 0 {
            return (attached, path_chmod, hooks, method);
        }
    }
    (0, false, Vec::new(), chosen)
}

fn attach_file_hooks(
    ebpf: &mut Ebpf,
    method: Method,
    config: &Config,
    btf: Option<&Btf>,
) -> (usize, bool, Vec<&'static str>) {
    let mut attached = 0;
    let mut path_chmod = false;
    let mut hooks = Vec::new();
    for hook in FILE_HOOKS {
        let base = match method {
            Method::Lsm => config.setattr_lsm_base,
            _ => config.setattr_probe_base,
        };
        let program = hook.variant(method, base);
        let result = match method {
            Method::Lsm => btf
                .ok_or_else(|| anyhow!("BTF unavailable"))
                .and_then(|btf| attach_lsm(ebpf, btf, program, hook.hook)),
            Method::Fentry => btf
                .ok_or_else(|| anyhow!("BTF unavailable"))
                .and_then(|btf| attach_fentry(ebpf, btf, program, hook.hook_symbol())),
            Method::Kprobe => attach_kprobe(ebpf, program, hook.hook_symbol()),
            _ => return (attached, path_chmod, hooks),
        };
        match result {
            Ok(()) => {
                attached += 1;
                hooks.push(hook.hook);
                if hook.hook == "path_chmod" {
                    path_chmod = true;
                }
                if hook.hook == "inode_setattr" {
                    // The `mnt_idmap` arity is a kernel property; report the
                    // variant that actually attached so the test bed can
                    // assert the right signature was chosen (DESIGN §5.4).
                    tracing::info!(
                        variant = program,
                        base,
                        method = method.as_str(),
                        "inode_setattr variant attached"
                    );
                }
            }
            Err(err) => tracing::warn!(
                program,
                hook = hook.hook,
                method = method.as_str(),
                error = %format!("{err:#}"),
                "file hook unavailable; skipping"
            ),
        }
    }
    (attached, path_chmod, hooks)
}

/// Attach the exec bprm hook with the first method that attaches.
fn attach_exec_with_fallback(
    ebpf: &mut Ebpf,
    first: Method,
    btf: Option<&Btf>,
    capabilities: &Capabilities,
) -> (usize, Method) {
    let ladder = [Method::Lsm, Method::Fentry, Method::Kprobe];
    let start = ladder
        .iter()
        .position(|method| *method == first)
        .unwrap_or(0);
    let mut chosen = first;
    for method in ladder.iter().copied().skip(start) {
        if method != first && !caps::supports(capabilities, method) {
            continue;
        }
        chosen = method;
        if attach_exec_hook(ebpf, method, btf) > 0 {
            return (1, method);
        }
    }
    (0, chosen)
}

/// G5: attach libpam uprobes when the policy asks for ssh auth and the plan
/// chose uprobes. A missing libpam disables only this feature (DESIGN §5.6).
fn attach_ssh_auth(ebpf: &mut Ebpf, plan: &AttachPlan, compiled: &CompiledPolicy) -> usize {
    if !compiled.ssh.auth {
        return 0;
    }
    if plan.ssh_auth.method != Method::Uprobe {
        tracing::warn!(
            method = plan.ssh_auth.method.as_str(),
            "ssh auth requested but uprobes are unavailable; ssh authentication monitoring disabled"
        );
        return 0;
    }
    match crate::ssh::attach(ebpf) {
        Ok(count) => count,
        Err(err) => {
            tracing::warn!(
                error = %format!("{err:#}"),
                "ssh authentication uprobes unavailable; ssh auth monitoring disabled"
            );
            0
        }
    }
}

/// Attach the planned syscall program: raw tracepoint first, tracepoint
/// fallback (DESIGN §14.2). Failure degrades syscall monitoring with a warning.
fn attach_syscall(
    ebpf: &mut Ebpf,
    plan: &AttachPlan,
    compiled: &CompiledPolicy,
    compat_detectable: bool,
) -> usize {
    // The built-in 32-bit guard alerts in audit mode as well as killing in
    // enforce mode, so `sys_enter` is also attached whenever compat syscalls
    // are detectable; a kernel without CONFIG_COMPAT keeps the zero-cost path.
    // No syscall rule and no observe entry: attaching `sys_enter` would add a
    // program invocation to every syscall for nothing. This was 36 ns/syscall
    // in the M12 benchmark. The one exception is the built-in 32-bit guard in
    // enforce mode: it kills from `sys_enter` where compat is detected, so
    // that tracepoint is required even with no user syscall rules.
    let compat_kills = compiled.compat_guard.mode == Mode::Enforce
        && compiled.compat_guard.action != RuleAction::Observe;
    if compiled.syscall_filter.is_empty()
        && !compat_kills
        && !compat_detectable
        && !compiled.firecracker_enabled
    {
        return 0;
    }
    let result = match plan.syscalls.method {
        Method::RawTracepoint => match attach_raw_sys_enter(ebpf) {
            Ok(()) => Ok(()),
            Err(err) => {
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "raw_tp/sys_enter attach failed; falling back to the sys_enter tracepoint"
                );
                attach_tp_sys_enter(ebpf)
            }
        },
        Method::Tracepoint => attach_tp_sys_enter(ebpf),
        _ => {
            tracing::warn!(
                method = plan.syscalls.method.as_str(),
                "no syscall program variant for the planned method"
            );
            return 0;
        }
    };
    match result {
        Ok(()) => 1,
        Err(err) => {
            tracing::warn!(
                method = plan.syscalls.method.as_str(),
                error = %format!("{err:#}"),
                "syscall program unavailable; syscall monitoring disabled"
            );
            0
        }
    }
}

/// F7 SIGSYS hook. Attached only when Firecracker detection is enabled; a
/// failure degrades the SIGSYS signal with a WARN and never stops the agent.
fn attach_firecracker_signal(ebpf: &mut Ebpf) -> bool {
    let Some(program) = ebpf.program_mut("firecracker_signal") else {
        tracing::warn!("firecracker signal program is missing; SIGSYS detection is unavailable");
        return false;
    };
    let program: &mut RawTracePoint = match program.try_into() {
        Ok(program) => program,
        Err(err) => {
            tracing::warn!(error = %err, "firecracker signal program has the wrong type");
            return false;
        }
    };
    if let Err(err) = program.load() {
        tracing::warn!(error = %format!("{err:#}"), "loading firecracker_signal failed");
        return false;
    }
    if let Err(err) = program.attach("signal_generate") {
        tracing::warn!(error = %format!("{err:#}"), "attaching raw_tp/signal_generate failed");
        return false;
    }
    tracing::info!("firecracker SIGSYS hook attached");
    true
}

fn attach_raw_sys_enter(ebpf: &mut Ebpf) -> Result<()> {
    let program: &mut RawTracePoint = ebpf
        .program_mut("sys_enter_raw")
        .ok_or_else(|| anyhow!("eBPF program \"sys_enter_raw\" is missing"))?
        .try_into()
        .context("sys_enter_raw is not a raw tracepoint program")?;
    program.load().context("loading sys_enter_raw")?;
    program
        .attach("sys_enter")
        .context("attaching raw_tp/sys_enter")?;
    Ok(())
}

fn attach_tp_sys_enter(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(
        ebpf,
        &ProgramSpec {
            name: "sys_enter_tp",
            category: "raw_syscalls",
            event: "sys_enter",
        },
    )
}

impl FileHook {
    /// Program variant matching the kernel's `inode_setattr` argument layout.
    fn variant(&self, method: Method, base: u8) -> &'static str {
        match (method, base) {
            (Method::Lsm, 1) if !self.lsm_idmap.is_empty() => self.lsm_idmap,
            (Method::Fentry, 1) if !self.fentry_idmap.is_empty() => self.fentry_idmap,
            (Method::Kprobe, 1) if !self.kprobe_idmap.is_empty() => self.kprobe_idmap,
            (Method::Lsm, _) => self.lsm,
            (Method::Fentry, _) => self.fentry,
            (Method::Kprobe, _) => self.kprobe,
            _ => self.lsm,
        }
    }

    /// `security_*` symbol shared by fentry and kprobe variants.
    fn hook_symbol(&self) -> &'static str {
        match self.hook {
            "file_open" => "security_file_open",
            "inode_unlink" => "security_inode_unlink",
            "inode_rename" => "security_inode_rename",
            "path_chmod" => "security_path_chmod",
            "inode_setattr" => "security_inode_setattr",
            "inode_create" => "security_inode_create",
            _ => "",
        }
    }
}

fn attach_exec_hook(object: &mut Ebpf, method: Method, btf: Option<&Btf>) -> usize {
    let Some((_, program)) = EXEC_BPRM_PROGRAMS
        .iter()
        .find(|(planned, _)| *planned == method)
    else {
        tracing::warn!(
            method = method.as_str(),
            "no exec program variant for the planned method"
        );
        return 0;
    };
    let result = match method {
        Method::Lsm => btf
            .ok_or_else(|| anyhow!("BTF unavailable"))
            .and_then(|btf| attach_lsm(object, btf, program, "bprm_check_security")),
        Method::Fentry => btf
            .ok_or_else(|| anyhow!("BTF unavailable"))
            .and_then(|btf| attach_fentry(object, btf, program, EXEC_BPRM_FUNCTION)),
        Method::Kprobe => attach_kprobe(object, program, EXEC_BPRM_FUNCTION),
        _ => Err(anyhow!("no exec variant for {}", method.as_str())),
    };
    match result {
        Ok(()) => 1,
        Err(err) => {
            tracing::warn!(
                method = method.as_str(),
                error = %format!("{err:#}"),
                "exec hook unavailable"
            );
            0
        }
    }
}

#[tracing::instrument(skip_all, fields(program = spec.name, category = spec.category, event = spec.event))]
fn attach_tracepoint(ebpf: &mut Ebpf, spec: &ProgramSpec) -> Result<()> {
    let program: &mut TracePoint = ebpf
        .program_mut(spec.name)
        .ok_or_else(|| anyhow!("eBPF program {:?} is missing", spec.name))?
        .try_into()
        .with_context(|| format!("{:?} is not a tracepoint program", spec.name))?;
    program
        .load()
        .with_context(|| format!("loading {:?}", spec.name))?;
    program.attach(spec.category, spec.event).with_context(|| {
        format!(
            "attaching {:?} to {}/{}",
            spec.name, spec.category, spec.event
        )
    })?;
    tracing::debug!("attached tracepoint");
    Ok(())
}

#[tracing::instrument(skip_all, fields(program = program_name, hook))]
fn attach_lsm(ebpf: &mut Ebpf, btf: &Btf, program_name: &str, hook: &str) -> Result<()> {
    let program: &mut Lsm = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("eBPF program {program_name:?} is missing"))?
        .try_into()
        .with_context(|| format!("{program_name:?} is not an LSM program"))?;
    program
        .load(hook, btf)
        .with_context(|| format!("loading LSM hook {hook}"))?;
    program
        .attach()
        .with_context(|| format!("attaching LSM hook {hook}"))?;
    tracing::debug!("attached LSM hook");
    Ok(())
}

#[tracing::instrument(skip_all, fields(program = program_name, function))]
fn attach_fentry(ebpf: &mut Ebpf, btf: &Btf, program_name: &str, function: &str) -> Result<()> {
    let program: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("eBPF program {program_name:?} is missing"))?
        .try_into()
        .with_context(|| format!("{program_name:?} is not an fentry program"))?;
    program
        .load(function, btf)
        .with_context(|| format!("loading fentry for {function}"))?;
    program
        .attach()
        .with_context(|| format!("attaching fentry to {function}"))?;
    tracing::debug!("attached fentry");
    Ok(())
}

#[tracing::instrument(skip_all, fields(program = program_name, function))]
fn attach_kprobe(ebpf: &mut Ebpf, program_name: &str, function: &str) -> Result<()> {
    let program: &mut KProbe = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("eBPF program {program_name:?} is missing"))?
        .try_into()
        .with_context(|| format!("{program_name:?} is not a kprobe program"))?;
    program
        .load()
        .with_context(|| format!("loading {program_name:?}"))?;
    program
        .attach(function, 0)
        .with_context(|| format!("attaching kprobe to {function}"))?;
    tracing::debug!("attached kprobe");
    Ok(())
}

/// Insert a user-space `/proc` scan into the kernel `JAILED` map, so a VMM
/// that started before the agent is still enforced (DESIGN §27.1). The value
/// carries the jail root `(dev, ino)` and the group leader's start time, so
/// the kernel can reject a stale entry after pid reuse. Records whose root
/// could not be resolved are skipped: unknown never blocks.
fn seed_jailed_map(ebpf: &mut Ebpf, table: &oxmoat_core::firecracker::JailTable) -> Result<usize> {
    let entries = table.entries();
    if entries.is_empty() {
        return Ok(0);
    }
    let mut map: HashMap<MapData, u32, JailedTask> = ebpf
        .take_map(consts::MAP_JAILED)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_JAILED))?
        .try_into()
        .context("opening JAILED")?;
    let mut inserted = 0;
    for record in entries {
        if record.root_dev == 0 || record.root_ino == 0 {
            tracing::debug!(
                jail = %record.id,
                "startup scan could not resolve the jail root; not registered"
            );
            continue;
        }
        let mut flags = jail_flags::REGISTERED;
        if record.uid != 0 || record.gid != 0 {
            flags |= jail_flags::UID_DROPPED;
        }
        let value = JailedTask {
            root_dev: record.root_dev,
            root_ino: record.root_ino,
            start_boottime: crate::firecracker::start_ticks_ns(record.start_time),
            flags,
            uid: record.uid,
            gid: record.gid,
            _pad: 0,
        };
        map.insert(&record.tgid, &value, 0)
            .with_context(|| format!("registering pre-existing jail {}", record.id))?;
        inserted += 1;
    }
    Ok(inserted)
}

#[tracing::instrument(skip_all, fields(ebpf_debug))]
fn build_config(
    compiled: &CompiledPolicy,
    ebpf_debug: bool,
    plan: &AttachPlan,
    btf_path: Option<&Path>,
) -> Config {
    let kernel_btf = btf_path.unwrap_or_else(|| Path::new("/sys/kernel/btf/vmlinux"));
    let (offsets, setattr_lsm_base, setattr_probe_base, syscall_nr_offset) =
        match btf::resolve_file(kernel_btf) {
            Ok(resolution) => {
                if !resolution.missing.is_empty() {
                    tracing::warn!(
                        missing = ?resolution.missing,
                        "kernel struct fields missing from BTF; using /proc fallback for them"
                    );
                }
                (
                    resolution.offsets,
                    resolution.setattr_lsm_base,
                    resolution.setattr_probe_base,
                    resolution.syscall_nr_offset,
                )
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "kernel BTF unavailable; using /proc attribution fallback"
                );
                (KernelOffsets::unresolved(), 0, 0, KernelOffsets::MISSING)
            }
        };
    let host_mnt_ns = ns_inode("/proc/1/ns/mnt");
    let host_pid_ns = ns_inode("/proc/1/ns/pid");
    tracing::info!(
        setattr_lsm_base,
        setattr_probe_base,
        "inode_setattr argument layout"
    );
    tracing::info!(
        host_mnt_ns = host_mnt_ns.unwrap_or(0),
        host_pid_ns = host_pid_ns.unwrap_or(0),
        agent_tgid = std::process::id(),
        "process attribution configured"
    );
    Config {
        host_mnt_ns: host_mnt_ns.unwrap_or(0),
        host_pid_ns: host_pid_ns.unwrap_or(0),
        agent_tgid: std::process::id(),
        mode: compiled.mode.to_common() as u8,
        scope: compiled.scope.to_common() as u8,
        break_glass: 0,
        capture_exit: 1,
        debug: u8::from(ebpf_debug),
        transport: match plan.transport {
            Transport::RingBuf => oxmoat_common::transport::RINGBUF,
            Transport::PerfEventArray => oxmoat_common::transport::PERF_EVENT_ARRAY,
        },
        dedupe_chmod: 0,
        cgroup_scope: 0,
        arch: match compiled.arch {
            Arch::X86_64 => arch_kind::X86_64,
            Arch::Aarch64 => arch_kind::AARCH64,
        },
        setattr_lsm_base,
        setattr_probe_base,
        container_exec_action: compiled.container_exec.action.to_common() as u8,
        container_exec_policy_bits: compiled.container_exec.policy_bits,
        syscall_enforce_method: match plan.syscalls_enforcement {
            Enforcement::Strong | Enforcement::FmodRet => 1,
            Enforcement::Weak => 2,
            Enforcement::None => 0,
        },
        compat_enforce_path: 0,
        has_container_rules: u8::from(!compiled.container_path_rules.is_empty()),
        // The guard is built in: detect compat tasks whenever BTF gives us the
        // arch's field (x86 `thread_info.status`, aarch64 `thread_info.flags`).
        // A missing field disables detection here and the doctor reports it;
        // there is no fallback to another bit (x86 flags bit 17 is
        // TIF_NOTIFY_SIGNAL, not TIF_IA32).
        compat_flag: {
            let offset = match compiled.arch.compat_field() {
                oxmoat_core::syscalls::CompatField::Status => offsets.task_thread_info_status,
                oxmoat_core::syscalls::CompatField::Flags => offsets.task_thread_info_flags,
            };
            if KernelOffsets::is_present(offset) {
                compiled.arch.compat_bit()
            } else {
                tracing::warn!(
                    arch = %compiled.arch,
                    field = ?compiled.arch.compat_field(),
                    "compat syscall detection unavailable: BTF is missing the thread_info field; the 32-bit guard is disabled"
                );
                0
            }
        },
        syscall_nr_offset: if syscall_nr_offset == KernelOffsets::MISSING {
            0
        } else {
            syscall_nr_offset
        },
        offsets,
        firecracker_enabled: u8::from(compiled.firecracker_enabled),
        firecracker_block_exec: u8::from(plan.exec_enforcement.can_block()),
        firecracker_block_file: u8::from(plan.files_enforcement.can_block()),
        firecracker_kill_syscall: u8::from(plan.syscalls.method != Method::None),
        firecracker_exec_bits: compiled.firecracker_guard.exec.policy_bits,
        firecracker_file_bits: compiled.firecracker_guard.file.policy_bits,
        firecracker_syscall_bits: compiled.firecracker_guard.syscall.policy_bits,
        host_root_dev: std::fs::metadata("/")
            .map(|meta| {
                use std::os::unix::fs::MetadataExt;
                meta.dev()
            })
            .unwrap_or(0),
        host_root_ino: std::fs::metadata("/")
            .map(|meta| {
                use std::os::unix::fs::MetadataExt;
                meta.ino()
            })
            .unwrap_or(0),
    }
}

fn ns_inode(path: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let inode = std::fs::metadata(path).ok()?.ino();
        u32::try_from(inode).ok()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[tracing::instrument(skip_all, fields(map = consts::MAP_CONFIG))]
fn write_config(ebpf: &mut Ebpf, config: &Config) -> Result<Array<MapData, Config>> {
    let map = ebpf
        .take_map(consts::MAP_CONFIG)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_CONFIG))?;
    let mut array: Array<MapData, Config> = map.try_into().context("opening CONFIG")?;
    array.set(0, config, 0).context("writing CONFIG")?;
    Ok(array)
}

/// ENFORCE / LSM_ENFORCE handles, kept alive until programs are loaded.
struct EnforcementMaps {
    enforce: Array<MapData, u64>,
    lsm: Array<MapData, u64>,
}

fn plan_method(plan: &AttachPlan) -> u8 {
    match plan.syscalls_enforcement {
        // fmod_ret shells mirror the LSM hooks and read LSM_ENFORCE, so
        // sys_enter reports a blocked record exactly as for LSM.
        Enforcement::Strong | Enforcement::FmodRet => 1,
        Enforcement::Weak => 2,
        Enforcement::None => 0,
    }
}

/// Record syscall rules whose enforcement hooks failed to attach so their
/// events carry `would_block: true` (DESIGN §14.2).
fn append_downgraded(compiled: &mut CompiledPolicy, rules: &[String]) {
    let mut zeroed = false;
    for rule in rules {
        if !compiled.downgraded_rules.contains(rule) {
            compiled.downgraded_rules.push(rule.clone());
        }
        // A downgraded rule carries no enforce bits: its mode is audit in
        // `/readyz`, and a later policy switch cannot promote it back.
        for candidate in &mut compiled.file_rules {
            if candidate.name == *rule {
                candidate.policy_bits = 0;
                zeroed = true;
            }
        }
        for candidate in &mut compiled.container_path_rules {
            if candidate.name == *rule {
                candidate.policy_bits = 0;
                zeroed = true;
            }
        }
        for candidate in &mut compiled.syscall_rules {
            if candidate.rule == *rule {
                candidate.policy_bits = 0;
                zeroed = true;
            }
        }
        if *rule == "container-exec" {
            compiled.container_exec.policy_bits = 0;
            zeroed = true;
        }
        if *rule == compiled.compat_guard.rule {
            compiled.compat_guard.policy_bits = 0;
            zeroed = true;
        }
    }
    compiled.downgraded_rules.sort();
    compiled.downgraded_rules.dedup();
    if zeroed {
        compiled.refresh_modes();
    }
}

fn compile_downgrade(compiled: &mut CompiledPolicy, reason: &str) {
    let names: Vec<String> = compiled
        .syscall_enforcement
        .iter()
        .flat_map(|entry| {
            compiled
                .syscall_rules
                .iter()
                .filter(move |rule| rule.nr == entry.nr && rule.action == RuleAction::Block)
                .map(|rule| rule.rule.clone())
        })
        .collect();
    let before = compiled.downgraded_rules.len();
    append_downgraded(compiled, &names);
    if compiled.downgraded_rules.len() != before {
        tracing::warn!(
            rules = ?compiled.downgraded_rules,
            reason,
            "syscall rules downgraded to observe"
        );
    }
}

/// Write the single `COMPAT_ENFORCE` entry. The guard is one packed decision,
/// not a per-number table; the loader leaves it in place and the kernel only
/// consults it when `CONFIG.compat_enforce_path` says a hook can deny.
#[tracing::instrument(skip_all, fields(map = consts::MAP_COMPAT_ENFORCE))]
fn write_compat_guard(ebpf: &mut Ebpf, compiled: &CompiledPolicy) -> Result<Array<MapData, u64>> {
    let map = ebpf
        .take_map(consts::MAP_COMPAT_ENFORCE)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_COMPAT_ENFORCE))?;
    let mut array: Array<MapData, u64> = map.try_into().context("opening COMPAT_ENFORCE")?;
    let guard = &compiled.compat_guard;
    let packed = oxmoat_common::pack_enforcement(
        guard.action.to_common(),
        guard.scope.to_common() as u8,
        guard.policy_bits,
    );
    array.set(0, &packed, 0).context("writing COMPAT_ENFORCE")?;
    Ok(array)
}

#[tracing::instrument(skip_all, fields(map = consts::MAP_ENFORCE))]
fn write_enforcement(ebpf: &mut Ebpf, compiled: &CompiledPolicy) -> Result<EnforcementMaps> {
    let map = ebpf
        .take_map(consts::MAP_ENFORCE)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_ENFORCE))?;
    let mut enforce: Array<MapData, u64> = map.try_into().context("opening ENFORCE")?;
    for entry in &compiled.syscall_enforcement {
        enforce
            .set(u32::from(entry.nr), &entry.packed, 0)
            .with_context(|| format!("writing ENFORCE[{}]", entry.nr))?;
    }

    let map = ebpf
        .take_map(consts::MAP_LSM_ENFORCE)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_LSM_ENFORCE))?;
    let mut lsm: Array<MapData, u64> = map.try_into().context("opening LSM_ENFORCE")?;
    for (name, class) in [
        ("ptrace", lsm_class::PTRACE),
        ("bpf", lsm_class::BPF),
        ("mount", lsm_class::MOUNT),
    ] {
        let Some(nr) = compiled.arch.nr(name) else {
            continue;
        };
        // A rule with an argument condition cannot be decided by these LSM
        // hooks (they do not receive the syscall arguments); that rule uses
        // the kprobe override rung instead (DESIGN §15.2, §16).
        if compiled.enforce_arg_matches.iter().any(|arg| arg.nr == nr) {
            continue;
        }
        if let Some(entry) = compiled
            .syscall_enforcement
            .iter()
            .find(|entry| entry.nr == nr)
        {
            lsm.set(class, &entry.packed, 0)
                .with_context(|| format!("writing LSM_ENFORCE[{class}]"))?;
        }
    }
    Ok(EnforcementMaps { enforce, lsm })
}

/// Write the integer syscall argument filters.
#[tracing::instrument(skip_all, fields(map = consts::MAP_POLICY_MASK))]
fn write_policy_mask(ebpf: &mut Ebpf, mask: u64) -> Result<Array<MapData, u64>> {
    let map = ebpf
        .take_map(consts::MAP_POLICY_MASK)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_POLICY_MASK))?;
    let mut array: Array<MapData, u64> = map.try_into().context("opening POLICY_MASK")?;
    array.set(0, &mask, 0).context("writing POLICY_MASK")?;
    Ok(array)
}

#[tracing::instrument(skip_all, fields(map = consts::MAP_SYSCALL_ARG_MATCH))]
fn write_arg_matches(
    ebpf: &mut Ebpf,
    compiled: &CompiledPolicy,
) -> Result<(Array<MapData, ArgMatch>, Array<MapData, ArgMatch>)> {
    let map = ebpf
        .take_map(consts::MAP_SYSCALL_ARG_MATCH)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_SYSCALL_ARG_MATCH))?;
    let mut observe: Array<MapData, ArgMatch> =
        map.try_into().context("opening SYSCALL_ARG_MATCH")?;
    let map = ebpf
        .take_map(consts::MAP_ENFORCE_ARG_MATCH)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_ENFORCE_ARG_MATCH))?;
    let mut enforce: Array<MapData, ArgMatch> =
        map.try_into().context("opening ENFORCE_ARG_MATCH")?;
    let write = |map: &mut Array<MapData, ArgMatch>, nr: u16, entry| -> Result<()> {
        map.set(u32::from(nr), &entry, 0)
            .with_context(|| format!("writing argument filter for syscall {nr}"))
    };
    for entry in &compiled.syscall_arg_matches {
        let value = ArgMatch {
            enabled: 1,
            op: entry.operator.common(),
            index: entry.index,
            _pad: 0,
            value: entry.value,
        };
        write(&mut observe, entry.nr, value)?;
    }
    for entry in &compiled.enforce_arg_matches {
        let value = ArgMatch {
            enabled: 1,
            op: entry.operator.common(),
            index: entry.index,
            _pad: 0,
            value: entry.value,
        };
        write(&mut enforce, entry.nr, value)?;
    }
    Ok((observe, enforce))
}

#[tracing::instrument(skip_all, fields(map = consts::MAP_CONTAINER_PATH_RULES))]
fn write_container_paths(
    ebpf: &mut Ebpf,
    compiled: &CompiledPolicy,
) -> Result<Array<MapData, PathRule>> {
    let map = ebpf
        .take_map(consts::MAP_CONTAINER_PATH_RULES)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_CONTAINER_PATH_RULES))?;
    let mut array: Array<MapData, PathRule> =
        map.try_into().context("opening CONTAINER_PATH_RULES")?;
    for rule in &compiled.container_path_rules {
        array
            .set(u32::from(rule.index), &rule.map_entry(), 0)
            .with_context(|| format!("writing CONTAINER_PATH_RULES[{}]", rule.index))?;
    }
    Ok(array)
}

/// Change the map action of downgraded container path rules to observe so the
/// LSM hooks stop denying them (they still emit events).
fn downgrade_container_entries(
    map: &mut Array<MapData, PathRule>,
    compiled: &CompiledPolicy,
    names: &[String],
) -> Result<()> {
    for rule in &compiled.container_path_rules {
        if !names.contains(&rule.name) {
            continue;
        }
        let mut entry = rule.map_entry();
        entry.action = rule_action::OBSERVE as u8;
        map.set(u32::from(rule.index), &entry, 0)
            .with_context(|| format!("downgrading CONTAINER_PATH_RULES[{}]", rule.index))?;
    }
    Ok(())
}

#[tracing::instrument(skip_all, fields(map = consts::MAP_SYSCALL_FILTER))]
fn write_syscall_filter(ebpf: &mut Ebpf, compiled: &CompiledPolicy) -> Result<Array<MapData, u8>> {
    let map = ebpf
        .take_map(consts::MAP_SYSCALL_FILTER)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_SYSCALL_FILTER))?;
    let mut array: Array<MapData, u8> = map.try_into().context("opening SYSCALL_FILTER")?;
    for entry in &compiled.syscall_filter {
        array
            .set(u32::from(entry.nr), &entry.action, 0)
            .with_context(|| format!("writing SYSCALL_FILTER[{}]", entry.nr))?;
    }
    Ok(array)
}

#[tracing::instrument(skip_all, fields(map = consts::MAP_TP_OFFSETS))]
fn write_tp_offsets(ebpf: &mut Ebpf) -> Result<(TpOffsets, Array<MapData, TpOffsets>)> {
    let events = tracefs_events().ok_or_else(|| anyhow!("tracefs is not mounted"))?;
    let exec = read_format(&events, "sched", "sched_process_exec")?;
    let fork = read_format(&events, "sched", "sched_process_fork")?;
    let offsets = tracepoint::tp_offsets(&exec, &fork)?;
    let map = ebpf
        .take_map(consts::MAP_TP_OFFSETS)
        .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_TP_OFFSETS))?;
    let mut array: Array<MapData, TpOffsets> = map.try_into().context("opening TP_OFFSETS")?;
    array.set(0, &offsets, 0).context("writing TP_OFFSETS")?;
    Ok((offsets, array))
}

fn tracefs_events() -> Option<PathBuf> {
    [
        "/sys/kernel/tracing/events",
        "/sys/kernel/debug/tracing/events",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_dir())
}

fn read_format(events: &Path, category: &str, name: &str) -> Result<Format> {
    let path = events.join(category).join(name).join("format");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    tracepoint::parse_format(&text).with_context(|| format!("parsing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_spec_accepts_off_and_socket_addresses() {
        assert_eq!(parse_listen("off").unwrap(), None);
        assert_eq!(
            parse_listen("127.0.0.1:9464").unwrap(),
            Some("127.0.0.1:9464".parse().unwrap())
        );
        assert_eq!(
            parse_listen("0.0.0.0:9464").unwrap(),
            Some("0.0.0.0:9464".parse().unwrap())
        );
        assert!(parse_listen("not-an-address").is_err());
    }
}
