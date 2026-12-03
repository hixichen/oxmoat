//! Kernel capability probing for `oxmoat doctor` and agent startup (DESIGN §14.1).
//!
//! Every probe is best-effort: a missing file or a permission error disables
//! the capability (with a warning) but never aborts the agent. The pure text
//! parsers live in `oxmoat_core::caps`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use oxmoat_core::btf;
use oxmoat_core::caps::{
    self, config_flag, detect_compat_syscalls, detect_syscall_prefix, lsm_has_bpf, Capabilities,
    KernelVersion, PathSource, TaskSource, Transport,
};
use oxmoat_core::policy::{CompiledPolicy, Policy};
use oxmoat_core::syscalls::Arch;

const EMPTY_POLICY: &str = "apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\n";

const TRACEFS_EVENTS: &[&str] = &[
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
];
const KPROBE_EVENTS: &[&str] = &[
    "/sys/kernel/tracing/kprobe_events",
    "/sys/kernel/debug/tracing/kprobe_events",
];
const ERROR_INJECTION: &str = "/sys/kernel/debug/error_injection/list";

/// Fill [`Capabilities`] from the running kernel.
#[tracing::instrument]
pub fn capabilities() -> Capabilities {
    let release = kernel_release();
    let version = release.as_deref().and_then(caps::parse_uname_release);
    let config = config_text(release.as_deref());
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let kallsyms = fs::read_to_string("/proc/kallsyms").unwrap_or_default();
    let btf_resolution = btf::resolve_file(Path::new("/sys/kernel/btf/vmlinux")).ok();
    let btf = btf_resolution.is_some();
    // The 32-bit guard needs the field this architecture uses: x86
    // `thread_info.status` (TS_COMPAT), aarch64 `thread_info.flags`
    // (TIF_32BIT). Missing => disabled, never a guess (DESIGN §23.2).
    let compat_guard = btf_resolution.as_ref().is_some_and(|resolution| {
        use oxmoat_core::syscalls::CompatField;
        let offset = match Arch::host().compat_field() {
            CompatField::Status => resolution.offsets.task_thread_info_status,
            CompatField::Flags => resolution.offsets.task_thread_info_flags,
        };
        oxmoat_common::KernelOffsets::is_present(offset)
    });
    let tracefs = tracefs_events().is_some();
    let has_version = |major, minor| version.is_some_and(|value| value.at_least(major, minor));
    // Kernel 6.3 introduced CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS; BPF
    // trampoline attach on an ftrace-managed function returned ENOTSUPP until
    // 6.4 (register_fentry: `!tr->fops`). The 6.3 matrix kernel therefore
    // loads every LSM/fentry program but cannot attach it.
    let call_ops = config_flag(&config, "CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS");
    let trampolines = fentry_supported(version)
        && !(call_ops && !version.is_some_and(|value| value.at_least(6, 4)));

    let syscall_prefix = detect_syscall_prefix(&kallsyms);
    // `compat_syscalls` is a doctor note, not a model: on a 64-bit kernel with
    // CONFIG_COMPAT, 32-bit syscalls are anomalous (DESIGN §23.2).
    let compat_syscalls = detect_compat_syscalls(&kallsyms)
        || config_flag(&config, "CONFIG_COMPAT")
        || config_flag(&config, "CONFIG_IA32_EMULATION");
    let mut result = Capabilities {
        version,
        btf,
        // `lsm=bpf` is necessary but not sufficient: arm64 kernels before 6.0
        // have no BPF trampolines, so no LSM program can attach even though it
        // may load. Predict that here so the plan never selects LSM there.
        bpf_lsm_active: lsm_has_bpf(&lsm) && trampolines,
        bpf_lsm_compiled: config_flag(&config, "CONFIG_BPF_LSM"),
        trampolines,
        // The symbol table can be hidden from a sandboxed unit
        // (`kernel.kptr_restrict`, systemd ProtectKernelTunables). The attach
        // probe below is the authority for fentry/fmod_ret; kprobe attach
        // failures are handled by the loader's runtime fallback.
        fentry: btf && trampolines,
        fmod_ret: btf && trampolines,
        kprobe: kprobe_events().is_some(),
        // arm64 < 6.0 has no BPF trampolines and the kprobe override path on
        // its syscall wrappers deadlocks the VM in the 5.15 matrix (the agent
        // stops making progress at attach). Treat the rung as unavailable
        // there; the plan degrades and the scenario SKIPs with that reason.
        override_return: config_flag(&config, "CONFIG_BPF_KPROBE_OVERRIDE")
            && Path::new(ERROR_INJECTION).exists()
            && trampolines,
        syscall_prefix,
        compat_syscalls,
        compat_guard,
        page_size: crate::loader::host_page_size(),
        cgroup_v2: Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
        ring_buffer: btf && has_version(5, 8),
        d_path: has_version(5, 10),
        current_task_btf: has_version(5, 11),
        send_signal: has_version(5, 3),
        ktime_boot_ns: has_version(5, 8),
        tracepoints: tracefs && tracepoint_id("sched/sched_process_exec").is_some(),
        raw_tracepoint: has_version(4, 17)
            && tracefs
            && tracepoint_id("raw_syscalls/sys_enter").is_some(),
        uprobes: Path::new("/sys/bus/event_source/devices/uprobe").exists(),
        tracefs,
        ..Default::default()
    };
    // A ring buffer needs BTF in this build (all programs use BTF maps), but the
    // pair is otherwise independent; keep the flag honest.
    result.ring_buffer &= btf;

    // Test-only capability simulator (`OXMOAT_FORCE_CAPS=btf=off,ringbuf=off`)
    // used by the L8 fault-injection scenarios; it can only disable features.
    apply_forced_caps(&mut result);

    // A load proves nothing about attach: arm64 6.1/6.3 load LSM and fentry
    // programs but fail `bpf_raw_tracepoint_open` with ENOTSUPP. Probe each
    // trampoline rung with a real load+attach+detach and let the result, not
    // the version table, decide (DESIGN §14.1).
    if result.btf {
        probe_trampolines(&mut result);
    } else {
        result.bpf_lsm_active = false;
        result.fentry = false;
        result.fmod_ret = false;
    }
    result
}

/// Disable probed capabilities on request (fault injection; DESIGN §12.1 L8).
fn apply_forced_caps(capabilities: &mut Capabilities) {
    let Ok(spec) = std::env::var("OXMOAT_FORCE_CAPS") else {
        return;
    };
    for entry in spec
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let name = entry.strip_suffix("=off").unwrap_or(entry);
        match name {
            "btf" => {
                capabilities.btf = false;
                capabilities.ring_buffer = false;
                capabilities.d_path = false;
                capabilities.current_task_btf = false;
                capabilities.bpf_lsm_active = false;
                capabilities.fentry = false;
                capabilities.fmod_ret = false;
            }
            "lsm" => capabilities.bpf_lsm_active = false,
            "ringbuf" | "ring_buffer" => capabilities.ring_buffer = false,
            "uprobes" => capabilities.uprobes = false,
            other => tracing::warn!(capability = other, "unknown OXMOAT_FORCE_CAPS entry"),
        }
    }
    tracing::warn!(forced = %spec, "capabilities were disabled by OXMOAT_FORCE_CAPS");
}

fn probe_trampolines(capabilities: &mut Capabilities) {
    let btf = match aya::Btf::from_sys_fs() {
        Ok(btf) => btf,
        Err(err) => {
            let detail = format!("kernel BTF unavailable: {err}");
            capabilities.lsm_attach = Some(caps::AttachAttempt::failed(detail.clone()));
            capabilities.fentry_attach = Some(caps::AttachAttempt::failed(detail.clone()));
            capabilities.fmod_attach = Some(caps::AttachAttempt::failed(detail));
            capabilities.bpf_lsm_active = false;
            capabilities.fentry = false;
            capabilities.fmod_ret = false;
            return;
        }
    };
    let probed = crate::attach_probe::probe(&btf);
    let hint = if capabilities.trampolines {
        ""
    } else {
        " (version gate: arm64 < 6.0 trampolines, or the 6.3 call-ops build)"
    };
    let explain = |attempt: caps::AttachAttempt| {
        if attempt.ok {
            attempt
        } else {
            caps::AttachAttempt::failed(format!("{}{hint}", attempt.detail))
        }
    };
    let lsm = explain(probed.lsm);
    let fentry = explain(probed.fentry);
    let fmod = explain(probed.fmod);
    if !lsm.ok {
        capabilities.bpf_lsm_active = false;
    }
    if !fentry.ok {
        capabilities.fentry = false;
    }
    if !fmod.ok {
        capabilities.fmod_ret = false;
    }
    capabilities.lsm_attach = Some(lsm);
    capabilities.fentry_attach = Some(fentry);
    capabilities.fmod_attach = Some(fmod);
}

fn fentry_supported(version: Option<KernelVersion>) -> bool {
    let Some(version) = version else {
        return false;
    };
    #[cfg(target_arch = "x86_64")]
    {
        version.at_least(5, 5)
    }
    #[cfg(target_arch = "aarch64")]
    {
        version.at_least(6, 0)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = version;
        false
    }
}

fn kernel_release() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let text = fs::read_to_string("/proc/version").ok()?;
            text.split_whitespace().nth(2).map(str::to_owned)
        })
}

fn config_text(release: Option<&str>) -> String {
    let Some(release) = release else {
        return String::new();
    };
    fs::read_to_string(format!("/boot/config-{release}")).unwrap_or_default()
}

fn tracefs_events() -> Option<PathBuf> {
    TRACEFS_EVENTS
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_dir())
}

fn kprobe_events() -> Option<&'static Path> {
    KPROBE_EVENTS
        .iter()
        .map(Path::new)
        .find(|path| path.exists())
}

fn tracepoint_id(relative: &str) -> Option<u32> {
    let events = tracefs_events()?;
    let text = fs::read_to_string(events.join(relative).join("id")).ok()?;
    caps::parse_tracepoint_id(&text)
}

/// `oxmoat doctor`: probe, print the capability table and the attach plan,
/// optionally loading every program variant for verifier statistics.
pub fn doctor(policy: Option<CompiledPolicy>, load_all: bool, json: bool) -> Result<()> {
    let capabilities = capabilities();
    if json && load_all {
        return crate::loadall::report(&capabilities, true);
    }
    for line in capabilities.lines() {
        let status = if line.supported { "[ok]  " } else { "[warn]" };
        println!("{status} {:<20} {}", line.name, line.detail);
    }
    {
        use std::os::unix::fs::FileTypeExt;
        let socket = oxmoat_core::gvisor::config::DEFAULT_SOCKET;
        let detail = match fs::symlink_metadata(socket) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                format!("listener socket present at {socket}")
            }
            Ok(_) => format!("{socket} exists but is not a Unix socket"),
            Err(_) => {
                format!("remote sink v1; no listener at {socket} (start with --gvisor-socket)")
            }
        };
        println!("[ok]   {:<20} {detail}", "gvisor");
    }

    let compiled = match policy {
        Some(policy) => policy,
        None => Policy::from_yaml_str(EMPTY_POLICY)?.compile(Arch::host())?,
    };
    let plan = caps::plan(&capabilities, &compiled);
    println!();
    println!("attach plan: {}", caps::summary(&plan));
    for (feature, planned) in [
        ("exec", &plan.exec),
        ("files", &plan.files),
        ("syscalls", &plan.syscalls),
        ("ssh_auth", &plan.ssh_auth),
    ] {
        let reason = planned
            .reason
            .as_deref()
            .map_or_else(String::new, |reason| format!(" ({reason})"));
        println!(
            "  {:<8} {:<10} degraded={}{reason}",
            feature,
            planned.method.as_str(),
            planned.degraded,
        );
    }
    println!(
        "  transport {} / task {} / paths {}",
        match plan.transport {
            Transport::RingBuf => "ringbuf",
            Transport::PerfEventArray => "PerfEventArray",
        },
        match plan.task_source {
            TaskSource::CurrentTaskBtf => "current_task_btf",
            TaskSource::ProbeRead => "probe_read",
        },
        match plan.path_source {
            PathSource::DPath => "bpf_d_path",
            PathSource::InodeOnly => "inode-only",
        },
    );
    if !plan.enforce_methods.is_empty() {
        println!("  enforcement rung per rule:");
        for entry in &plan.enforce_methods {
            println!("    {:<32} {}", entry.rule, entry.method.as_str());
        }
    }
    if !plan.downgraded_rules.is_empty() {
        println!(
            "  rules that cannot be enforced: {}",
            plan.downgraded_rules.join(", ")
        );
    }

    let required_ok = capabilities.btf && capabilities.tracepoints;
    if !capabilities.btf {
        println!("[fail] BTF is required");
    }
    if !capabilities.tracepoints {
        println!("[fail] sched tracepoints are required");
    }
    if !capabilities.ring_buffer {
        println!("[warn] no BPF ring buffer; the PerfEventArray transport will be used");
    }
    if !capabilities.bpf_lsm_active {
        if capabilities.fmod_ret {
            println!(
                "[warn] BPF LSM is not active; file/exec enforcement uses fmod_ret (trampolines)"
            );
        } else {
            println!(
                "[warn] BPF LSM is not active and fmod_ret is unavailable; enforcement degrades to observe/kill"
            );
        }
    }
    if !required_ok {
        bail!("required kernel features are missing");
    }
    if load_all {
        println!();
        crate::loadall::report(&capabilities, false)?;
    }
    Ok(())
}
