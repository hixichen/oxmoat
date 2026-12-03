//! Resolve watched policy globs to inodes and keep `WATCH_INODES` current.
//!
//! Pure expansion/diff lives in `oxmoat_core::fswatch`; this module owns the
//! BPF maps and the 30s / rescan-on-event schedule (DESIGN §5.4).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use aya::maps::{HashMap as BpfHashMap, MapData};
use aya::Ebpf;
use oxmoat_common::{consts, rule_action, watch_flags, InodeKey, WatchRule};
use oxmoat_core::fswatch::{self, Expansion, RecentPaths, WatchDiff};
use oxmoat_core::policy::CompiledPolicy;

const RESCAN_INTERVAL: Duration = Duration::from_secs(30);
/// Removed inodes stay resolvable for this long (cert rotation, unlink events).
const RECENT_CAPACITY: usize = 4096;
const RECENT_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
struct Rule {
    id: u32,
    name: String,
    paths: Vec<String>,
    exclude_paths: Vec<String>,
    ops_mask: u32,
    action: u32,
    allow_exe: Vec<String>,
    match_exe: Vec<String>,
    policy_bits: u64,
}

pub struct FileWatch {
    rules: Vec<Rule>,
    watch: BpfHashMap<MapData, InodeKey, WatchRule>,
    exe_allow: BpfHashMap<MapData, InodeKey, u32>,
    desired: BTreeMap<InodeKey, WatchRule>,
    paths: BTreeMap<InodeKey, PathBuf>,
    recent: RecentPaths,
    exe: BTreeMap<InodeKey, u32>,
    last_scan: Instant,
    /// Duration of the last rescan; bounds event-triggered rescans.
    last_scan_cost: Duration,
}

impl FileWatch {
    #[tracing::instrument(skip_all, fields(rules = compiled.file_rules.len()))]
    pub fn new(ebpf: &mut Ebpf, compiled: &CompiledPolicy) -> Result<Self> {
        let watch = ebpf
            .take_map(consts::MAP_WATCH_INODES)
            .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_WATCH_INODES))?;
        let exe_allow = ebpf
            .take_map(consts::MAP_EXE_ALLOW)
            .ok_or_else(|| anyhow!("eBPF map {} is missing", consts::MAP_EXE_ALLOW))?;
        let mut state = Self {
            rules: compiled
                .file_rules
                .iter()
                .map(|rule| Rule {
                    id: rule.id,
                    name: rule.name.clone(),
                    paths: rule.paths.clone(),
                    exclude_paths: rule.exclude_paths.clone(),
                    ops_mask: rule.ops_mask,
                    action: rule.action.to_common(),
                    allow_exe: rule.allow_exe.clone(),
                    match_exe: rule.match_exe.clone(),
                    policy_bits: rule.policy_bits,
                })
                .collect(),
            watch: watch.try_into().context("opening WATCH_INODES")?,
            exe_allow: exe_allow.try_into().context("opening EXE_ALLOW")?,
            desired: BTreeMap::new(),
            paths: BTreeMap::new(),
            recent: RecentPaths::new(RECENT_CAPACITY, RECENT_TTL),
            exe: BTreeMap::new(),
            last_scan: Instant::now(),
            last_scan_cost: Duration::ZERO,
        };
        state.rescan(true)?;
        Ok(state)
    }

    #[must_use]
    pub fn watched_inodes(&self) -> usize {
        self.desired.len()
    }

    /// Downgrade rules whose enforcement hook failed to attach: later rescans
    /// keep the observe action and already-populated watch entries are updated
    /// in place, so the LSM hooks stop denying their matches.
    pub fn downgrade_rules(&mut self, names: &[String]) -> Result<()> {
        let ids: Vec<u32> = self
            .rules
            .iter()
            .filter(|rule| names.contains(&rule.name))
            .map(|rule| rule.id)
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        for rule in &mut self.rules {
            if ids.contains(&rule.id) {
                rule.action = rule_action::OBSERVE;
            }
        }
        for watch in self.desired.values_mut() {
            if ids.contains(&watch.rule_id) {
                watch.action = rule_action::OBSERVE;
            }
        }
        let entries: Vec<(InodeKey, WatchRule)> = self
            .desired
            .iter()
            .filter(|(_, watch)| ids.contains(&watch.rule_id))
            .map(|(key, watch)| (*key, *watch))
            .collect();
        for (key, watch) in entries {
            self.watch
                .insert(&key, &watch, 0)
                .with_context(|| format!("downgrading watch inode {key:?}"))?;
        }
        Ok(())
    }

    /// Rescan when forced (file event) or when the 30s interval elapsed.
    #[tracing::instrument(level = "trace", skip_all, fields(force = force))]
    pub fn tick(&mut self, force: bool) -> Result<bool> {
        if !force && self.last_scan.elapsed() < RESCAN_INTERVAL {
            return Ok(false);
        }
        self.rescan(force)
    }

    /// Path for a watched inode, used when the kernel could not produce one.
    /// Recently removed inodes keep resolving for `RECENT_TTL` so an unlink
    /// event can still name the deleted file.
    pub fn path_for(&mut self, dev: u64, ino: u64) -> Option<String> {
        let key = InodeKey { dev, ino };
        if let Some(path) = self.paths.get(&key) {
            return Some(path.to_string_lossy().into_owned());
        }
        self.recent
            .get(&key, Instant::now())
            .map(|path| path.to_string_lossy().into_owned())
    }

    /// Path for an event inode; refreshes the watch set once if the inode was
    /// created after the last scan (the file exists by the time an event is
    /// delivered to user space).
    pub fn resolve_path(&mut self, dev: u64, ino: u64) -> Option<String> {
        if let Some(path) = self.path_for(dev, ino) {
            return Some(path);
        }
        if !fswatch::forced_rescan_allowed(self.last_scan.elapsed(), self.last_scan_cost) {
            return None;
        }
        self.rescan(true).ok()?;
        self.path_for(dev, ino)
    }

    fn rescan(&mut self, _force: bool) -> Result<bool> {
        let started = Instant::now();
        self.last_scan = started;
        let mut desired = BTreeMap::new();
        let mut paths = BTreeMap::new();
        for rule in &self.rules {
            let expansion = match fswatch::expand_with_excludes(&rule.paths, &rule.exclude_paths) {
                Ok(expansion) => expansion,
                Err(err) => {
                    tracing::warn!(rule = %rule.id, error = %err, "failed to expand watched paths");
                    continue;
                }
            };
            let Expansion {
                inodes,
                paths: rule_paths,
                ..
            } = expansion;
            paths.extend(rule_paths);
            for key in inodes {
                desired.insert(
                    key,
                    WatchRule {
                        rule_id: rule.id,
                        flags: rule.ops_mask
                            | if rule.match_exe.is_empty() {
                                0
                            } else {
                                watch_flags::REQUIRE_EXE
                            },
                        action: rule.action,
                        _pad: 0,
                        policy_bits: rule.policy_bits,
                    },
                );
            }
        }
        paths.retain(|key, _| desired.contains_key(key));

        let previous: BTreeSet<InodeKey> = self.desired.keys().copied().collect();
        let next: BTreeSet<InodeKey> = desired.keys().copied().collect();
        let WatchDiff { added, removed } = fswatch::diff(&previous, &next);
        let now = Instant::now();
        for key in &removed {
            if let Some(path) = self.paths.get(key) {
                self.recent.remember(*key, path.clone(), now);
            }
        }
        for key in &added {
            self.recent.forget(*key);
        }
        for key in &added {
            if let Some(rule) = desired.get(key) {
                self.watch
                    .insert(key, rule, 0)
                    .with_context(|| format!("inserting watch inode {key:?}"))?;
            }
        }
        for key in &removed {
            let _ = self.watch.remove(key);
        }
        let changed = !added.is_empty() || !removed.is_empty();
        if changed {
            tracing::info!(
                watched = desired.len(),
                added = added.len(),
                removed = removed.len(),
                scan_ms = started.elapsed().as_millis() as u64,
                "watched inodes updated"
            );
        }
        self.desired = desired;
        self.paths = paths;
        self.last_scan_cost = started.elapsed();

        self.refresh_exe_allow()?;
        Ok(changed)
    }

    fn refresh_exe_allow(&mut self) -> Result<()> {
        let mut exe = BTreeMap::new();
        for rule in &self.rules {
            let Some(bit) = rule_bit(rule.id) else {
                continue;
            };
            for path in rule.allow_exe.iter().chain(rule.match_exe.iter()) {
                let mut any = false;
                for key in exe_inodes(path) {
                    any = true;
                    *exe.entry(key).or_insert(0u32) |= bit;
                }
                if !any {
                    tracing::debug!(
                        rule = %rule.id,
                        path = %path,
                        "exe filter path is not present; rule has no entry yet"
                    );
                }
            }
        }
        let previous: BTreeSet<InodeKey> = self.exe.keys().copied().collect();
        let next: BTreeSet<InodeKey> = exe.keys().copied().collect();
        for (key, value) in &exe {
            self.exe_allow
                .insert(key, value, 0)
                .with_context(|| format!("inserting exe allow inode {key:?}"))?;
        }
        for key in previous.difference(&next) {
            let _ = self.exe_allow.remove(key);
        }
        self.exe = exe;
        Ok(())
    }
}

fn rule_bit(rule_id: u32) -> Option<u32> {
    if rule_id == 0 || rule_id > 32 {
        None
    } else {
        Some(1u32 << (rule_id - 1))
    }
}

/// Inodes selected by an executable path or a prefix glob
/// (`/usr/bin/**` from Tetragon `matchBinaries Prefix`).
fn exe_inodes(pattern: &str) -> Vec<InodeKey> {
    if pattern
        .chars()
        .any(|ch| matches!(ch, '*' | '?' | '[' | '{'))
    {
        return fswatch::expand(&[pattern.to_owned()])
            .map(|expansion| expansion.inodes.into_iter().collect())
            .unwrap_or_default();
    }
    path_inode(pattern).into_iter().collect()
}

fn path_inode(path: &str) -> Option<InodeKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(path).ok()?;
        Some(InodeKey {
            dev: fswatch::s_dev(metadata.dev()),
            ino: metadata.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}
