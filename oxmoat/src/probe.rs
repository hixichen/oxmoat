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
    self, config_flag, detect_syscall_prefix, has_symbol, lsm_has_bpf, Capabilities, KernelVersion,
    PathSource, TaskSource, Transport,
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
    let available_functions = tracefs_events()
        .and_then(|events| fs::read_to_string(events.join("available_filter_functions")).ok())
        .unwrap_or_default();
    let symbol = |name: &str| has_symbol(&kallsyms, name) || has_symbol(&available_functions, name);

    let btf = btf::resolve_file(Path::new("/sys/kernel/btf/vmlinux")).is_ok();
    let tracefs = tracefs_events().is_some();
    let has_version = |major, minor| version.is_some_and(|value| value.at_least(major, minor));

    let syscall_prefix = detect_syscall_prefix(&kallsyms);
    let mut result = Capabilities {
        version,
        btf,
        bpf_lsm_active: lsm_has_bpf(&lsm),
        bpf_lsm_compiled: config_flag(&config, "CONFIG_BPF_LSM"),
        fentry: btf && fentry_supported(version) && symbol("security_file_open"),
        kprobe: kprobe_events().is_some() && symbol("security_file_open"),
        override_return: config_flag(&config, "CONFIG_BPF_KPROBE_OVERRIDE")
            && Path::new(ERROR_INJECTION).exists(),
        syscall_prefix,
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
    };
    // A ring buffer needs BTF in this build (all programs use BTF maps), but the
    // pair is otherwise independent; keep the flag honest.
    result.ring_buffer &= btf;
    result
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
        println!("[warn] BPF LSM is not active; enforcement needs `lsm=...,bpf`");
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
