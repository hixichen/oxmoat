//! `oxmoat doctor --load-all`: load every eBPF program variant without
//! attaching it, report verifier statistics, and unload before exit.
//! (DESIGN §19, SAFETY §3.)

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use aya::programs::Program;
use aya::{Btf, Ebpf, EbpfLoader, VerifierLogLevel};
use oxmoat_core::caps::Capabilities;
use oxmoat_core::verifier::{
    max_stack_bytes, parse_verifier_stats, verifier_log_tail, ProgramReport, INSN_LIMIT,
};
use serde::Serialize;

/// The statically linked Rust + CO-RE C object (DESIGN §25.3).
const OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/oxmoat-ebpf-merged"));

/// How many trailing verifier-log lines a failed load reports.
const VERIFIER_LOG_LINES: usize = 15;

/// Load every program variant the probe says the kernel supports.
///
/// # Errors
/// Fails only when the object cannot be loaded or a program the kernel should
/// support is rejected by the verifier (so a genuine regression is non-zero).
pub fn report(capabilities: &Capabilities, json: bool) -> Result<()> {
    let sections = object_sections(OBJECT);
    let mut loader = EbpfLoader::new();
    // Debug + stats, not `VERBOSE`: the per-instruction log of the large file
    // hooks exceeds the kernel's maximum log buffer on 5.15, and a full log
    // that does not fit turns the real failure into ENOSPC. The concise log
    // carries the failing check, its line and the processed count.
    loader.verifier_log_level(VerifierLogLevel::DEBUG | VerifierLogLevel::STATS);
    let mut ebpf = loader
        .load(OBJECT)
        .context("loading the embedded eBPF object")?;

    let btf = if capabilities.btf {
        match Btf::from_sys_fs() {
            Ok(btf) => Some(btf),
            Err(err) => {
                tracing::warn!(error = %err, "kernel BTF unavailable; BTF-based variants will be skipped");
                None
            }
        }
    } else {
        None
    };

    let mut names: Vec<String> = ebpf.programs().map(|(name, _)| name.to_owned()).collect();
    names.sort();

    let mut reports = Vec::with_capacity(names.len());
    for name in names {
        // C exec programs keep the `c:` prefix in the report so the origin of
        // each CO-RE variant stays visible (DESIGN §25).
        let report_name = if name.starts_with("oxmoat_exec_") {
            format!("c:{name}")
        } else {
            name.clone()
        };
        let kind = program_kind(&ebpf, &name);
        let target = attach_target(&name);
        let stack = sections.get(&name).and_then(|bytes| max_stack_bytes(bytes));
        let Some(requirement) = requirement(kind) else {
            reports.push(ProgramReport::skipped(
                &report_name,
                kind,
                target,
                "program type is not loaded by the agent",
            ));
            continue;
        };
        if let Some(reason) = unsupported(capabilities, btf.is_some(), requirement) {
            reports.push(ProgramReport::skipped(&report_name, kind, target, reason));
            continue;
        }
        // `bpf_override_return` is helper-level: on a kernel without
        // CONFIG_BPF_KPROBE_OVERRIDE the verifier rejects the program even
        // though kprobes themselves work (Debian 12 cloud kernel).
        if name == "syscall_block_kprobe" && !capabilities.override_return {
            reports.push(ProgramReport::skipped(
                &report_name,
                kind,
                target,
                "bpf_override_return is unavailable (no CONFIG_BPF_KPROBE_OVERRIDE or trampolines)",
            ));
            continue;
        }
        match load_one(&mut ebpf, &name, kind, target.as_deref(), btf.as_ref()) {
            Ok(info) => {
                reports.push(ProgramReport {
                    name: report_name,
                    kind: kind.to_owned(),
                    attach: target,
                    status: "loaded".to_owned(),
                    reason: None,
                    processed_insns: info.processed,
                    limit_insns: info.limit,
                    stack_bytes: info.stack.or(stack),
                    jited_bytes: info.jited,
                    xlated_bytes: info.xlated,
                    verifier_log: Vec::new(),
                });
            }
            Err(err) => {
                let text = format!("{err:#}");
                let stats = parse_verifier_stats(&text);
                reports.push(ProgramReport {
                    name: report_name,
                    kind: kind.to_owned(),
                    attach: target,
                    status: "failed".to_owned(),
                    reason: Some(first_line(&text)),
                    processed_insns: stats.map(|stats| stats.processed_insns),
                    limit_insns: stats.map(|stats| stats.limit_insns),
                    stack_bytes: stats.and_then(|stats| stats.stack_depth).or(stack),
                    jited_bytes: None,
                    xlated_bytes: None,
                    verifier_log: verifier_log_tail(&text, VERIFIER_LOG_LINES),
                });
            }
        }
    }

    if let Some(btf) = btf.as_ref() {
        for report in crate::fmod::verify(btf, capabilities) {
            reports.push(ProgramReport {
                name: format!("fmod:{}", report.name),
                kind: "fmod_ret".to_owned(),
                attach: None,
                status: report.status.to_owned(),
                reason: report.reason,
                processed_insns: report.processed_insns,
                limit_insns: report.processed_insns.map(|_| INSN_LIMIT),
                stack_bytes: None,
                jited_bytes: None,
                xlated_bytes: None,
                verifier_log: Vec::new(),
            });
        }
    }

    emit(&reports, capabilities, json)?;

    // Explicit unload: every loaded program is freed before the process exits
    // (dropping `ebpf` would do it too, but the report is evidence).
    for (_, program) in ebpf.programs_mut() {
        unload(program);
    }
    drop(ebpf);
    let failed = reports
        .iter()
        .filter(|report| report.status == "failed")
        .count();
    if failed > 0 {
        bail!("{failed} program variant(s) failed to load");
    }
    Ok(())
}

#[derive(Debug)]
struct LoadedInfo {
    processed: Option<u32>,
    limit: Option<u32>,
    stack: Option<u32>,
    jited: Option<u32>,
    xlated: Option<u32>,
}

fn load_one(
    ebpf: &mut Ebpf,
    name: &str,
    kind: &str,
    target: Option<&str>,
    btf: Option<&Btf>,
) -> Result<LoadedInfo> {
    let Some(program) = ebpf.program_mut(name) else {
        return Err(anyhow!("program {name} is missing from the object"));
    };
    let mut info = LoadedInfo {
        processed: None,
        limit: Some(INSN_LIMIT),
        stack: None,
        jited: None,
        xlated: None,
    };
    let loaded = match program {
        Program::Lsm(program) => {
            let hook = target.ok_or_else(|| anyhow!("no LSM hook for {name}"))?;
            let btf = btf.ok_or_else(|| anyhow!("BTF unavailable"))?;
            program
                .load(hook, btf)
                .with_context(|| format!("loading LSM {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::FEntry(program) => {
            let function = target.ok_or_else(|| anyhow!("no fentry target for {name}"))?;
            let btf = btf.ok_or_else(|| anyhow!("BTF unavailable"))?;
            program
                .load(function, btf)
                .with_context(|| format!("loading fentry {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::KProbe(program) => {
            program
                .load()
                .with_context(|| format!("loading kprobe {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::TracePoint(program) => {
            program
                .load()
                .with_context(|| format!("loading tracepoint {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::RawTracePoint(program) => {
            program
                .load()
                .with_context(|| format!("loading raw tracepoint {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::UProbe(program) => {
            program
                .load()
                .with_context(|| format!("loading uprobe {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::CgroupSockAddr(program) => {
            program
                .load()
                .with_context(|| format!("loading cgroup/sock_addr {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        Program::CgroupDevice(program) => {
            program
                .load()
                .with_context(|| format!("loading cgroup/dev {name}"))?;
            let result = collect(program.info(), &mut info);
            let _ = program.unload();
            result
        }
        other => Err(anyhow!(
            "{name}: program type {kind} is not one this report loads (found {other:?})"
        )),
    };
    loaded?;
    Ok(info)
}

fn collect(
    info: Result<aya::programs::ProgramInfo, aya::programs::ProgramError>,
    out: &mut LoadedInfo,
) -> Result<()> {
    let info = info.context("reading bpf_prog_info")?;
    out.processed = info.verified_instruction_count();
    out.jited = Some(info.size_jitted()).filter(|size| *size > 0);
    out.xlated = info.size_translated();
    Ok(())
}

fn unload(program: &mut Program) {
    match program {
        Program::Lsm(program) => drop(program.unload()),
        Program::FEntry(program) => drop(program.unload()),
        Program::KProbe(program) => drop(program.unload()),
        Program::TracePoint(program) => drop(program.unload()),
        Program::RawTracePoint(program) => drop(program.unload()),
        Program::UProbe(program) => drop(program.unload()),
        Program::CgroupSockAddr(program) => drop(program.unload()),
        Program::CgroupDevice(program) => drop(program.unload()),
        _ => {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requirement {
    Lsm,
    Fentry,
    Kprobe,
    Tracepoint,
    RawTracepoint,
    Uprobe,
    Cgroup,
}

fn requirement(kind: &str) -> Option<Requirement> {
    match kind {
        "lsm" => Some(Requirement::Lsm),
        "fentry" => Some(Requirement::Fentry),
        "kprobe" => Some(Requirement::Kprobe),
        "tracepoint" => Some(Requirement::Tracepoint),
        "raw_tp" => Some(Requirement::RawTracepoint),
        "uprobe" => Some(Requirement::Uprobe),
        "cgroup_sock_addr" | "cgroup_dev" => Some(Requirement::Cgroup),
        _ => None,
    }
}

fn unsupported(
    capabilities: &Capabilities,
    btf: bool,
    requirement: Requirement,
) -> Option<&'static str> {
    match requirement {
        Requirement::Lsm if !capabilities.bpf_lsm_active => {
            Some("BPF LSM is not active (add 'bpf' to lsm=)")
        }
        Requirement::Lsm if !btf => Some("BTF unavailable"),
        Requirement::Fentry if !capabilities.fentry => Some("fentry trampolines are not available"),
        Requirement::Fentry if !btf => Some("BTF unavailable"),
        Requirement::Kprobe if !capabilities.kprobe => Some("kprobe_events is not mounted"),
        Requirement::Tracepoint if !capabilities.tracepoints => {
            Some("sched tracepoints are not available")
        }
        Requirement::RawTracepoint if !capabilities.raw_tracepoint => {
            Some("raw_tp/sys_enter is not available")
        }
        Requirement::Uprobe if !capabilities.uprobes => Some("uprobes are not available"),
        Requirement::Cgroup if !capabilities.cgroup_v2 => Some("cgroup v2 is not mounted"),
        _ => None,
    }
}

fn program_kind(ebpf: &Ebpf, name: &str) -> &'static str {
    match ebpf.program(name) {
        Some(Program::Lsm(_)) => "lsm",
        Some(Program::FEntry(_)) => "fentry",
        Some(Program::KProbe(_)) => "kprobe",
        Some(Program::TracePoint(_)) => "tracepoint",
        Some(Program::RawTracePoint(_)) => "raw_tp",
        Some(Program::UProbe(_)) => "uprobe",
        Some(Program::CgroupSockAddr(_)) => "cgroup_sock_addr",
        Some(Program::CgroupDevice(_)) => "cgroup_dev",
        _ => "other",
    }
}

/// Human-visible attach target for a program name.
fn attach_target(name: &str) -> Option<String> {
    let target = match name {
        "on_exec" => "sched/sched_process_exec",
        "on_fork" => "sched/sched_process_fork",
        "on_exit" => "sched/sched_process_exit",
        "oxmoat_exec_tp" => "sched/sched_process_exec",
        "oxmoat_exec_lsm" => "bprm_check_security",
        "oxmoat_exec_fentry" => "security_bprm_check",
        "oxmoat_exec_kprobe" => "security_bprm_check",
        "egress_connect4" => "cgroup/connect4",
        "egress_connect6" => "cgroup/connect6",
        "egress_sendmsg4" => "cgroup/sendmsg4",
        "egress_sendmsg6" => "cgroup/sendmsg6",
        "device_filter" => "cgroup/dev",
        "sys_enter_raw" => "sys_enter",
        "sys_enter_tp" => "raw_syscalls/sys_enter",
        "syscall_block_kprobe" => "sys_<name> (chosen by policy)",
        "pam_authenticate_entry" => "pam_authenticate",
        "pam_acct_mgmt_entry" => "pam_acct_mgmt",
        "pam_return" => "pam_* return (uretprobe)",
        _ => {
            if let Some(stem) = name
                .strip_suffix("_lsm_idmap")
                .or_else(|| name.strip_suffix("_lsm"))
            {
                match stem {
                    "bprm_check" => "bprm_check_security",
                    "bpf" => "bpf",
                    other => other,
                }
            } else if let Some(stem) = name
                .strip_suffix("_fentry_idmap")
                .or_else(|| name.strip_suffix("_fentry"))
            {
                match stem {
                    "bprm_check" => "security_bprm_check",
                    "file_open" => "security_file_open",
                    "inode_unlink" => "security_inode_unlink",
                    "inode_rename" => "security_inode_rename",
                    "path_chmod" => "security_path_chmod",
                    "inode_setattr" => "security_inode_setattr",
                    "inode_create" => "security_inode_create",
                    _ => return None,
                }
            } else {
                let stem = name
                    .strip_suffix("_kprobe_idmap")
                    .or_else(|| name.strip_suffix("_kprobe"))?;
                match stem {
                    "bprm_check" => "security_bprm_check",
                    "file_open" => "security_file_open",
                    "inode_unlink" => "security_inode_unlink",
                    "inode_rename" => "security_inode_rename",
                    "path_chmod" => "security_path_chmod",
                    "inode_setattr" => "security_inode_setattr",
                    "inode_create" => "security_inode_create",
                    _ => return None,
                }
            }
        }
    };
    Some(target.to_owned())
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or(text).to_owned()
}

#[derive(Serialize)]
struct Summary {
    total: usize,
    loaded: usize,
    skipped: usize,
    failed: usize,
    max_processed_insns: u32,
    insn_limit: u32,
    max_stack_bytes: u32,
    max_jited_bytes: u32,
    max_xlated_bytes: u32,
}

#[derive(Serialize)]
struct Report<'a> {
    kernel_release: String,
    arch: String,
    generated_at: String,
    programs: &'a [ProgramReport],
    summary: Summary,
}

fn emit(reports: &[ProgramReport], capabilities: &Capabilities, json: bool) -> Result<()> {
    let summary = Summary {
        total: reports.len(),
        loaded: reports
            .iter()
            .filter(|report| report.status == "loaded")
            .count(),
        skipped: reports
            .iter()
            .filter(|report| report.status == "skipped")
            .count(),
        failed: reports
            .iter()
            .filter(|report| report.status == "failed")
            .count(),
        max_processed_insns: reports
            .iter()
            .filter_map(|report| report.processed_insns)
            .max()
            .unwrap_or(0),
        insn_limit: INSN_LIMIT,
        max_stack_bytes: reports
            .iter()
            .filter_map(|report| report.stack_bytes)
            .max()
            .unwrap_or(0),
        max_jited_bytes: reports
            .iter()
            .filter_map(|report| report.jited_bytes)
            .max()
            .unwrap_or(0),
        max_xlated_bytes: reports
            .iter()
            .filter_map(|report| report.xlated_bytes)
            .max()
            .unwrap_or(0),
    };
    if json {
        let generated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let report = Report {
            kernel_release: capabilities
                .version
                .map_or_else(|| "unknown".to_owned(), |version| version.to_string()),
            arch: std::env::consts::ARCH.to_owned(),
            generated_at: generated_at.to_string(),
            programs: reports,
            summary,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "{:<28} {:<10} {:<38} {:<7} {:>10} {:>8} {:>8} {:>6}",
        "program", "type", "attach", "result", "processed", "jited", "xlated", "stack"
    );
    for report in reports {
        println!(
            "{:<28} {:<10} {:<38} {:<7} {:>10} {:>8} {:>8} {:>6}",
            report.name,
            report.kind,
            report.attach.as_deref().unwrap_or("-"),
            report.status,
            report
                .processed_insns
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            report
                .jited_bytes
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            report
                .xlated_bytes
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            report
                .stack_bytes
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        );
    }
    for report in reports
        .iter()
        .filter(|report| !report.verifier_log.is_empty())
    {
        println!(
            "\n--- {} ({}) verifier log (last {}) ---",
            report.name,
            report.kind,
            report.verifier_log.len()
        );
        for line in &report.verifier_log {
            println!("  {line}");
        }
    }
    println!(
        "\n{} programs: {} loaded, {} skipped, {} failed; max processed {} / {} insns; max stack {} B",
        summary.total,
        summary.loaded,
        summary.skipped,
        summary.failed,
        summary.max_processed_insns,
        summary.insn_limit,
        summary.max_stack_bytes
    );
    Ok(())
}

/// Map program symbol name -> its section's instruction bytes.
fn object_sections(bytes: &[u8]) -> std::collections::HashMap<String, Vec<u8>> {
    use object::{Object, ObjectSection, ObjectSymbol};
    let mut result = std::collections::HashMap::new();
    let Ok(file) = object::File::parse(bytes) else {
        return result;
    };
    for symbol in file.symbols() {
        if symbol.kind() != object::SymbolKind::Text {
            continue;
        }
        let Ok(Some(section)) = file
            .section_by_index(symbol.section_index().unwrap_or(object::SectionIndex(0)))
            .map(Some)
        else {
            continue;
        };
        let Ok(data) = section.data() else {
            continue;
        };
        if let Ok(name) = symbol.name() {
            result.insert(name.to_owned(), data.to_vec());
        }
    }
    result
}
