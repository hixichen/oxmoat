//! Listening-port inventory (DESIGN §22).
//!
//! Pure parsing and diffing live in `oxmoat_core::ports`; this module reads
//! `/proc`, maps socket inodes to processes, and emits `port_listen` /
//! `port_close` events from the periodic monitor.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use oxmoat_core::event::{Event, EventKind, PortInfo, Process};
use oxmoat_core::policy::Mode;
use oxmoat_core::ports::{parse_proc_net, Family, Inventory, PortChangeKind, PortEntry, Proto};

use crate::sinks::Sink;
use crate::telemetry::Telemetry;

/// Read the host netns and every distinct container netns once.
#[must_use]
pub fn inventory() -> Inventory {
    let mut inventory = Inventory::default();
    let host = netns_inode("/proc/1/ns/net");
    let mut seen_netns = BTreeMap::<u64, u32>::new();
    if let Some(inode) = host {
        seen_netns.insert(inode, 1);
    }
    seen_netns.extend(container_netns());
    let owners = socket_owners();
    for (inode, _pid) in seen_netns {
        let label = if Some(inode) == host {
            "host".to_owned()
        } else {
            inode.to_string()
        };
        let dir = process_in_netns(inode).map_or_else(
            || "/proc/1/net".to_owned(),
            |pid| format!("/proc/{pid}/net"),
        );
        let mut net = Inventory::default();
        for (proto, family, file) in [
            (Proto::Tcp, Family::V4, "tcp"),
            (Proto::Tcp, Family::V6, "tcp6"),
            (Proto::Udp, Family::V4, "udp"),
            (Proto::Udp, Family::V6, "udp6"),
        ] {
            let path = format!("{dir}/{file}");
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            match parse_proc_net(&text, proto, family) {
                Ok(rows) => net.merge(Inventory::from_rows(rows, Some(&label))),
                Err(err) => tracing::debug!(path, error = %err, "port table parse failed"),
            }
        }
        for entry in &mut net.entries {
            if let Some(owner) = owners.get(&entry.inode) {
                entry.pid = Some(owner.0);
                entry.comm = Some(owner.1.clone());
                entry.exe = owner.2.clone();
            }
        }
        inventory.merge(net);
    }
    inventory
}

fn netns_inode(path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|metadata| metadata.ino())
}

/// One representative pid per non-host netns inode.
fn container_netns() -> BTreeMap<u64, u32> {
    let host = netns_inode("/proc/1/ns/net");
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(inode) = netns_inode(&format!("/proc/{pid}/ns/net")) else {
            continue;
        };
        if Some(inode) == host {
            continue;
        }
        out.entry(inode).or_insert(pid);
    }
    out
}

fn process_in_netns(inode: u64) -> Option<u32> {
    let mut fallback = None;
    for candidate in container_netns() {
        if candidate.0 == inode {
            fallback = Some(candidate.1);
        }
    }
    fallback
}

/// inode → (pid, comm, exe), from `/proc/<pid>/fd` symlinks.
fn socket_owners() -> BTreeMap<u64, (u32, String, Option<String>)> {
    let mut owners = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return owners;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|text| text.trim().to_owned())
            .unwrap_or_default();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|path| path.to_string_lossy().into_owned());
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            if let Some(rest) = target.strip_prefix("socket:[") {
                if let Some(inode) = rest.strip_suffix(']').and_then(|n| n.parse::<u64>().ok()) {
                    owners
                        .entry(inode)
                        .or_insert((pid, comm.clone(), exe.clone()));
                }
            }
        }
    }
    owners
}

/// One-shot CLI output.
pub fn print_inventory(json: bool) -> Result<()> {
    let inventory = inventory();
    if json {
        println!("{}", serde_json::to_string_pretty(&inventory)?);
        return Ok(());
    }
    for entry in &inventory.entries {
        println!(
            "{}/{} {}:{} {} inode={} pid={} comm={}",
            entry.proto_name(),
            entry.family_name(),
            entry.addr,
            entry.port,
            entry.exposure_name(),
            entry.inode,
            entry
                .pid
                .map_or_else(|| "-".to_owned(), |pid| pid.to_string()),
            entry.comm.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

trait Names {
    fn proto_name(&self) -> &'static str;
    fn family_name(&self) -> &'static str;
    fn exposure_name(&self) -> &'static str;
}

impl Names for PortEntry {
    fn proto_name(&self) -> &'static str {
        match self.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
    fn family_name(&self) -> &'static str {
        match self.family {
            Family::V4 => "v4",
            Family::V6 => "v6",
        }
    }
    fn exposure_name(&self) -> &'static str {
        match self.exposure {
            oxmoat_core::ports::Exposure::Wildcard => "wildcard",
            oxmoat_core::ports::Exposure::Specific => "specific",
            oxmoat_core::ports::Exposure::Loopback => "loopback",
        }
    }
}

/// Start the periodic inventory monitor. The first scan is the baseline (no
/// events); later scans emit one event per change.
pub fn spawn_monitor(
    sink: Arc<Mutex<Sink>>,
    telemetry: Arc<Telemetry>,
    host: String,
    interval: Duration,
    allow: Vec<oxmoat_core::config::PortAllow>,
) {
    let _ = std::thread::Builder::new()
        .name("oxmoat-ports".to_owned())
        .spawn(move || {
            let mut previous = inventory();
            mark_allowed(&mut previous, &allow);
            publish(&telemetry, &previous);
            loop {
                std::thread::sleep(interval);
                let mut next = inventory();
                mark_allowed(&mut next, &allow);
                publish(&telemetry, &next);
                for change in next.changes_from(&previous) {
                    let mut event = Event::new(
                        match change.kind {
                            PortChangeKind::Listen => EventKind::PortListen,
                            PortChangeKind::Close => EventKind::PortClose,
                        },
                        &host,
                        process_for(&change.entry),
                    );
                    event.mode = Some(Mode::Audit);
                    event.severity = Some(
                        if change.entry.exposure == oxmoat_core::ports::Exposure::Wildcard {
                            oxmoat_core::event::Severity::High
                        } else {
                            oxmoat_core::event::Severity::Info
                        },
                    );
                    event.rule = Some("ports".to_owned());
                    event.port = Some(PortInfo {
                        proto: change.entry.proto_name().to_owned(),
                        family: change.entry.family_name().to_owned(),
                        addr: change.entry.addr.clone(),
                        port: change.entry.port,
                        exposure: change.entry.exposure_name().to_owned(),
                        netns: change.entry.netns.clone(),
                        allowed: change.entry.exposure != oxmoat_core::ports::Exposure::Wildcard,
                    });
                    telemetry.record_event(&event);
                    if let Err(err) = sink
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .write(&event)
                    {
                        tracing::error!(error = %err, "writing a port event failed");
                    }
                }
                previous = next;
            }
        })
        .context("spawning the port monitor");
}

/// Mark host wildcard listeners that match no `ports.allow` entry.
fn mark_allowed(inventory: &mut Inventory, allow: &[oxmoat_core::config::PortAllow]) {
    for entry in &mut inventory.entries {
        entry.allowed =
            if allow.is_empty() || entry.exposure != oxmoat_core::ports::Exposure::Wildcard {
                true
            } else {
                allow.iter().any(|rule| {
                    rule.port == entry.port
                        && rule
                            .proto
                            .as_deref()
                            .is_none_or(|proto| proto == entry.proto_name())
                        && rule
                            .exe
                            .as_deref()
                            .is_none_or(|exe| entry.exe.as_deref() == Some(exe))
                        && rule.addr.as_deref().is_none_or(|addr| addr == entry.addr)
                })
            };
    }
}

fn publish(telemetry: &Telemetry, inventory: &Inventory) {
    let unexpected = inventory
        .entries
        .iter()
        .filter(|entry| !entry.allowed && entry.netns.as_deref() == Some("host"))
        .count() as u64;
    telemetry.set_ports(inventory.entries.len() as u64, unexpected);
    let mut counts = BTreeMap::new();
    for entry in &inventory.entries {
        let kind = if entry.netns.as_deref() == Some("host") {
            "host"
        } else {
            "container"
        };
        *counts
            .entry((
                entry.proto_name().to_owned(),
                entry.exposure_name().to_owned(),
                kind.to_owned(),
            ))
            .or_insert(0) += 1;
    }
    telemetry.set_port_counts(counts);
    telemetry.set_ports_json(
        serde_json::to_string(inventory).unwrap_or_else(|_| "{\"entries\":[]}".to_owned()),
    );
}

fn process_for(entry: &PortEntry) -> Process {
    Process {
        pid: entry.pid.unwrap_or(0),
        ppid: 0,
        tid: None,
        comm: entry.comm.clone().unwrap_or_else(|| "unknown".to_owned()),
        exe: entry.exe.clone(),
        uid: None,
        gid: None,
        cmdline: None,
        cgroup_id: None,
        pid_ns: None,
        mnt_ns: None,
    }
}
