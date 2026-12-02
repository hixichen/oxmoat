//! Attach the cgroup egress/device programs and populate their rule maps
//! (DESIGN §24.3). Attached with `BPF_F_ALLOW_MULTI` so they coexist with the
//! container runtime's own cgroup programs; a failure degrades with a WARN and
//! never stops the agent (fail open, SAFETY.md §2).

use std::fs::File;
use std::path::Path;

use anyhow::{Context, Result};
use aya::maps::{Array, MapData};
use aya::programs::{CgroupAttachMode, CgroupDevice, CgroupSockAddr};
use aya::Ebpf;

use oxmoat_common::{consts, DeviceRule, EgressRule};
use oxmoat_core::cgroup::CompiledCgroup;

/// Programs attached for the egress feature.
const EGRESS_PROGRAMS: &[&str] = &[
    "egress_connect4",
    "egress_connect6",
    "egress_sendmsg4",
    "egress_sendmsg6",
];

/// Attach every configured program. Returns the number of programs attached
/// per feature so the caller can log the outcome.
pub fn attach(ebpf: &mut Ebpf, compiled: &CompiledCgroup) -> Result<(usize, usize)> {
    if compiled.is_empty() {
        return Ok((0, 0));
    }
    let egress = if compiled.egress.is_empty() {
        0
    } else {
        let Some(path) = compiled.egress_cgroup.as_deref() else {
            tracing::warn!("egress rules configured without a cgroup; not attached");
            return Ok((0, attach_devices(ebpf, compiled)?));
        };
        write_egress_rules(ebpf, &compiled.egress)?;
        attach_programs(ebpf, path, EGRESS_PROGRAMS, "egress")?
    };
    let devices = attach_devices(ebpf, compiled)?;
    Ok((egress, devices))
}

fn attach_devices(ebpf: &mut Ebpf, compiled: &CompiledCgroup) -> Result<usize> {
    if compiled.devices.is_empty() {
        return Ok(0);
    }
    let Some(path) = compiled.device_cgroup.as_deref() else {
        tracing::warn!("device rules configured without a cgroup; not attached");
        return Ok(0);
    };
    write_device_rules(ebpf, &compiled.devices)?;
    let file = open_cgroup(path)?;
    let program = match ebpf.program_mut("device_filter") {
        Some(program) => program,
        None => {
            tracing::warn!("eBPF program device_filter is missing; device rules are not enforced");
            return Ok(0);
        }
    };
    let program: &mut CgroupDevice = program
        .try_into()
        .context("device_filter is not a cgroup/dev program")?;
    if let Err(err) = program.load() {
        tracing::warn!(error = %format!("{err:#}"), "loading device_filter; device rules are not enforced");
        return Ok(0);
    }
    match program.attach(file, CgroupAttachMode::Single) {
        Ok(_) => {
            tracing::info!(
                cgroup = %path.display(),
                rules = compiled.devices.len(),
                "cgroup device filter attached"
            );
            Ok(1)
        }
        Err(err) => {
            tracing::warn!(
                cgroup = %path.display(),
                error = %format!("{err:#}"),
                "attaching the cgroup device filter failed; device rules are not enforced"
            );
            Ok(0)
        }
    }
}

fn attach_programs(ebpf: &mut Ebpf, path: &Path, names: &[&str], feature: &str) -> Result<usize> {
    let file = open_cgroup(path)?;
    let mut attached = 0;
    for name in names {
        let Some(program) = ebpf.program_mut(name) else {
            tracing::warn!(program = name, "cgroup program missing from the object");
            continue;
        };
        let program: &mut CgroupSockAddr = match program.try_into() {
            Ok(program) => program,
            Err(err) => {
                tracing::warn!(program = name, error = %err, "not a cgroup/sock_addr program");
                continue;
            }
        };
        if let Err(err) = program.load() {
            tracing::warn!(program = name, error = %format!("{err:#}"), "loading the cgroup egress program");
            continue;
        }
        match program.attach(
            file.try_clone().context("cloning the cgroup fd")?,
            // Aya uses `bpf_link_create` (kernel >= 5.7), whose cgroup link
            // path always attaches with multi-program semantics. Passing
            // BPF_F_ALLOW_MULTI to the link API is EINVAL, and the link itself
            // auto-detaches when the agent dies (no pinning, SAFETY §1).
            CgroupAttachMode::Single,
        ) {
            Ok(_) => attached += 1,
            Err(err) => tracing::warn!(
                program = name,
                cgroup = %path.display(),
                error = %format!("{err:#}"),
                "attaching the cgroup egress program failed"
            ),
        }
    }
    if attached == 0 {
        tracing::warn!(
            feature,
            cgroup = %path.display(),
            "no cgroup egress program attached; rules are not enforced"
        );
    } else {
        tracing::info!(
            feature,
            cgroup = %path.display(),
            programs = attached,
            "cgroup egress programs attached"
        );
    }
    Ok(attached)
}

fn open_cgroup(path: &Path) -> Result<File> {
    File::open(path).with_context(|| format!("opening cgroup {}", path.display()))
}

fn write_egress_rules(ebpf: &mut Ebpf, rules: &[EgressRule]) -> Result<()> {
    let map = ebpf
        .map_mut(consts::MAP_EGRESS_RULES)
        .ok_or_else(|| anyhow::anyhow!("eBPF map {} is missing", consts::MAP_EGRESS_RULES))?;
    let mut array: Array<&mut MapData, EgressRule> =
        map.try_into().context("opening EGRESS_RULES")?;
    for (index, rule) in rules.iter().enumerate() {
        array
            .set(index as u32, rule, 0)
            .with_context(|| format!("writing EGRESS_RULES[{index}]"))?;
    }
    Ok(())
}

fn write_device_rules(ebpf: &mut Ebpf, rules: &[DeviceRule]) -> Result<()> {
    let map = ebpf
        .map_mut(consts::MAP_DEVICE_RULES)
        .ok_or_else(|| anyhow::anyhow!("eBPF map {} is missing", consts::MAP_DEVICE_RULES))?;
    let mut array: Array<&mut MapData, DeviceRule> =
        map.try_into().context("opening DEVICE_RULES")?;
    for (index, rule) in rules.iter().enumerate() {
        array
            .set(index as u32, rule, 0)
            .with_context(|| format!("writing DEVICE_RULES[{index}]"))?;
    }
    Ok(())
}
