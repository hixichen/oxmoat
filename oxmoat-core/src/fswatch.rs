//! Expand policy path globs to `(device, inode)` watch keys.
//!
//! The kernel matches inodes, not path strings (DESIGN §5.4). This module is
//! pure filesystem logic and runs on macOS and Linux; the agent calls it at
//! startup, every 30s, and after an event under a watched directory (cert
//! rotation replaces files, so their inodes change).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use globset::{Glob, GlobSet, GlobSetBuilder};
use oxmoat_common::InodeKey;
use thiserror::Error;

/// Maximum directory depth walked from a glob's literal prefix.
const MAX_DEPTH: usize = 32;
/// Safety cap on entries visited by one expansion pass.
const MAX_ENTRIES: usize = 100_000;

/// Error expanding a policy glob or walking the filesystem.
#[derive(Debug, Error)]
pub enum WatchError {
    #[error("invalid glob {pattern:?}: {source}")]
    Glob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
    #[error("walking {path}: {source}")]
    Walk {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Inodes selected by a set of globs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expansion {
    /// Matched files and directories. Directories matched by a recursive glob
    /// (for example `dir/**`) are watched, which also catches new entries
    /// created below them; an exact-file pattern watches only that inode.
    pub inodes: BTreeSet<InodeKey>,
    /// Reverse map used by user space to fill `FileEvent.path` (the kernel
    /// path is best-effort and the watched inode set is refreshed on events).
    pub paths: BTreeMap<InodeKey, PathBuf>,
    /// Directory entries examined. Bounded by what the patterns can match: a
    /// literal path is one `lstat`, and a glob walks only below its deepest
    /// existing literal directory, no deeper than the pattern reaches.
    pub visited: usize,
}

/// Difference between two expansions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchDiff {
    pub added: BTreeSet<InodeKey>,
    pub removed: BTreeSet<InodeKey>,
}

impl WatchDiff {
    /// True when nothing was added or removed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// Bounded cache of paths for inodes a rescan dropped.
///
/// A deleted file leaves `WATCH_INODES` and the inode→path index as soon as
/// the filesystem walk no longer sees it, but the unlink event is delivered
/// afterwards. Remembering the path briefly (`ttl`) and under a hard `capacity`
/// lets the agent resolve the event without rescanning and losing it.
pub struct RecentPaths {
    capacity: usize,
    ttl: Duration,
    entries: HashMap<InodeKey, (PathBuf, Instant)>,
    order: VecDeque<(InodeKey, Instant)>,
}

impl RecentPaths {
    /// Empty cache holding at most `capacity` paths for at most `ttl`.
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Remember `path` for `key` until `ttl` after `now`.
    pub fn remember(&mut self, key: InodeKey, path: PathBuf, now: Instant) {
        self.entries.insert(key, (path, now));
        self.order.push_back((key, now));
        self.prune(now);
    }

    /// Drop the remembered path for `key`.
    pub fn forget(&mut self, key: InodeKey) {
        self.entries.remove(&key);
    }

    /// Path still remembered for `key`, after pruning expired entries.
    pub fn get(&mut self, key: &InodeKey, now: Instant) -> Option<&Path> {
        self.prune(now);
        self.entries.get(key).map(|(path, _)| path.as_path())
    }

    /// Number of cached paths.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the cache holds no paths.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(key, at)) = self.order.front() {
            let expired = now.saturating_duration_since(at) > self.ttl;
            let stale = self
                .entries
                .get(&key)
                .is_none_or(|(_, current)| *current != at);
            let over = self.entries.len() > self.capacity;
            if !expired && !stale && !over {
                break;
            }
            self.order.pop_front();
            if stale {
                continue;
            }
            self.entries.remove(&key);
        }
    }
}

/// Compute the map updates needed to move from `previous` to `next`.
#[must_use]
pub fn diff(previous: &BTreeSet<InodeKey>, next: &BTreeSet<InodeKey>) -> WatchDiff {
    WatchDiff {
        added: next.difference(previous).copied().collect(),
        removed: previous.difference(next).copied().collect(),
    }
}

/// Whether `path` matches any of `patterns`.
#[must_use]
pub fn matches(patterns: &[String], path: &Path) -> bool {
    match build_globset(patterns) {
        Ok(set) => set.is_match(path),
        Err(_) => false,
    }
}

/// Expand `patterns` against the live filesystem.
#[tracing::instrument(skip_all, fields(patterns = patterns.len()))]
pub fn expand(patterns: &[String]) -> Result<Expansion, WatchError> {
    expand_with_excludes(patterns, &[])
}

/// Expand `patterns` and drop matches selected by `exclude_paths`
/// (Tetragon `NotEqual` / `NotPrefix` translation).
#[tracing::instrument(skip_all, fields(patterns = patterns.len(), excludes = exclude_paths.len()))]
pub fn expand_with_excludes(
    patterns: &[String],
    exclude_paths: &[String],
) -> Result<Expansion, WatchError> {
    let set = build_globset(patterns)?;
    let excludes = if exclude_paths.is_empty() {
        None
    } else {
        Some(build_globset(exclude_paths)?)
    };
    let mut expansion = Expansion::default();
    let plan = search_plan(patterns);
    for path in &plan.literals {
        expansion.visited += 1;
        let Ok(metadata) = fs::symlink_metadata(path) else {
            continue;
        };
        if !excludes
            .as_ref()
            .is_some_and(|exclude| exclude.is_match(path))
        {
            let key = inode_key(&metadata);
            expansion.inodes.insert(key);
            expansion.paths.insert(key, path.clone());
        }
    }
    for (root, levels) in &plan.roots {
        walk(root, *levels, &set, excludes.as_ref(), &mut expansion);
    }
    Ok(expansion)
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, WatchError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|source| WatchError::Glob {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| WatchError::Glob {
        pattern: patterns.join(","),
        source,
    })
}

/// A forced rescan may run again only after this many times its own cost.
pub const FORCED_RESCAN_COST_FACTOR: u32 = 10;

/// Whether an event-triggered rescan may run now.
///
/// Every event for an inode user space does not know used to force a full
/// rescan, so a slow scan (19 s on a large filesystem) stalled event
/// processing for each such event, and anyone able to create files in a
/// watched directory could keep the agent busy. The bound is relative to the
/// scan's own cost, so forced rescans never take more than about
/// 1/`FORCED_RESCAN_COST_FACTOR` of the event loop. There is deliberately no
/// fixed floor: a cheap scan must stay immediately available, because a file
/// created right after a scan (cert rotation, an sshd drop-in written just
/// after startup) is only named by the rescan its first event triggers. A
/// 250 ms floor made that event carry an empty path. The 30 s periodic
/// rescan is not limited by this.
#[must_use]
pub fn forced_rescan_allowed(since_last: Duration, last_cost: Duration) -> bool {
    since_last >= last_cost * FORCED_RESCAN_COST_FACTOR
}

/// Where each pattern can match, without walking more than it needs.
#[derive(Debug, Default, PartialEq, Eq)]
struct SearchPlan {
    /// Patterns without glob characters: one `lstat` each, no walk.
    literals: BTreeSet<PathBuf>,
    /// Walk roots and how many levels below the root a match can be.
    roots: BTreeMap<PathBuf, usize>,
}

fn is_glob_char(ch: char) -> bool {
    matches!(ch, '*' | '?' | '[' | '{')
}

/// A glob walks from its deepest literal *directory* (the prefix up to the
/// last `/` before the first glob character) and never from a parent: a
/// missing prefix means nothing can match yet, and the periodic rescan picks
/// it up once it exists. Widening to the parent used to walk all of
/// `/var/lib` for `/var/lib/etcd/**` on a node without etcd (19 s on a CI
/// runner with container images), and the whole parent subtree for every
/// exact file path.
fn search_plan(patterns: &[String]) -> SearchPlan {
    let mut plan = SearchPlan::default();
    for pattern in patterns {
        let Some(first_glob) = pattern.find(is_glob_char) else {
            plan.literals.insert(PathBuf::from(pattern));
            continue;
        };
        let Some(slash) = pattern[..first_glob].rfind('/') else {
            continue;
        };
        let root = if slash == 0 {
            PathBuf::from("/")
        } else {
            PathBuf::from(&pattern[..slash])
        };
        let rest = &pattern[slash + 1..];
        let levels = if rest.contains("**") {
            MAX_DEPTH
        } else {
            rest.split('/')
                .filter(|part| !part.is_empty())
                .count()
                .min(MAX_DEPTH)
        };
        let entry = plan.roots.entry(root).or_insert(0);
        *entry = (*entry).max(levels);
    }
    plan
}

/// Walk `root`, examining entries up to `levels` below it.
fn walk(
    root: &Path,
    levels: usize,
    set: &GlobSet,
    excludes: Option<&GlobSet>,
    expansion: &mut Expansion,
) {
    let mut budget = MAX_ENTRIES;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(metadata) = fs::metadata(&dir) else {
            continue;
        };
        let dir_key = inode_key(&metadata);
        // `root/**` matches the root directory as `root/` (with the slash):
        // watching it is what catches files created directly inside it.
        let matched = set.is_match(&dir) || (depth == 0 && set.is_match(dir.join("")));
        if matched && !excludes.is_some_and(|exclude| exclude.is_match(&dir)) {
            expansion.inodes.insert(dir_key);
            expansion.paths.insert(dir_key, dir.clone());
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            if budget == 0 {
                return;
            }
            budget -= 1;
            expansion.visited += 1;
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if set.is_match(&path) && !excludes.is_some_and(|exclude| exclude.is_match(&path)) {
                let key = inode_key(&metadata);
                expansion.inodes.insert(key);
                expansion.paths.insert(key, path.clone());
                // Do not add the parent of a matched file: the LSM fallback
                // would then match every sibling in that directory for
                // read/write (and block unrelated files). Recursive globs
                // already match their directories explicitly.
            }
            // Entries of `dir` sit at level `depth + 1`; descend only while a
            // deeper level can still match.
            if file_type.is_dir() && depth + 1 < levels {
                stack.push((path, depth + 1));
            }
        }
    }
}

fn inode_key(metadata: &fs::Metadata) -> InodeKey {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        InodeKey {
            dev: s_dev(metadata.dev()),
            ino: metadata.ino(),
        }
    }
    #[cfg(not(unix))]
    {
        // oxmoat only targets Unix hosts; keep the crate compilable elsewhere.
        let _ = metadata;
        InodeKey { dev: 0, ino: 0 }
    }
}

/// Convert a user-space `st_dev` (glibc `makedev` layout, as returned by
/// `stat(2)`/`statx` and `MetadataExt::dev()`) to the kernel-internal `dev_t`
/// stored in `super_block.s_dev` (`MKDEV`: `major << 20 | minor`).
///
/// User-space layout (`gnu_dev_major`/`gnu_dev_minor`):
///   major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff)
///   minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff)
/// e.g. `/dev/vda1` 253:1 has `st_dev == 0xfd01` but `s_dev == 0x0fd0_0001`.
///
/// The BPF programs build watch keys from `inode.i_sb->s_dev`; user space must
/// use the same encoding or no lookup ever matches.
#[must_use]
pub fn s_dev(st_dev: u64) -> u64 {
    let major = ((st_dev >> 32) & 0xffff_f000) | ((st_dev >> 8) & 0xfff);
    let minor = ((st_dev >> 12) & 0xffff_ff00) | (st_dev & 0xff);
    ((major & 0xfff) << 20) | (minor & 0xf_ffff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    fn key(path: &Path) -> InodeKey {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(path).unwrap();
            InodeKey {
                dev: s_dev(meta.dev()),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            InodeKey::default()
        }
    }

    fn write(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        File::create(path).unwrap();
    }

    #[test]
    fn exclude_paths_remove_matches() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let keep = root.join("keep");
        let drop = root.join("drop");
        write(&keep.join("a"));
        write(&drop.join("b"));
        let pattern = format!("{}/**", root.display());
        let exclude = format!("{}/**", drop.display());
        let all = expand(std::slice::from_ref(&pattern)).unwrap();
        let filtered = expand_with_excludes(&[pattern], &[exclude]).unwrap();
        assert!(all.inodes.contains(&key(&keep.join("a"))));
        assert!(all.inodes.contains(&key(&drop.join("b"))));
        assert!(filtered.inodes.contains(&key(&keep.join("a"))));
        assert!(!filtered.inodes.contains(&key(&drop.join("b"))));
    }

    #[test]
    fn expands_recursive_globs_with_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let pki = dir.path().join("pki");
        write(&pki.join("a.key"));
        write(&pki.join("sub/b.key"));
        write(&dir.path().join("other.txt"));

        let pattern = format!("{}/pki/**", dir.path().display());
        let expansion = expand(&[pattern]).unwrap();

        assert!(expansion.inodes.contains(&key(&pki.join("a.key"))));
        assert!(expansion.inodes.contains(&key(&pki.join("sub/b.key"))));
        assert!(expansion.inodes.contains(&key(&pki.join("sub"))));
        assert!(expansion.inodes.contains(&key(&pki)));
        assert!(!expansion
            .inodes
            .contains(&key(&dir.path().join("other.txt"))));
    }

    #[test]
    fn exact_file_pattern_does_not_watch_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let auth = dir.path().join("home/alice/.ssh/authorized_keys");
        write(&auth);

        let pattern = format!("{}/home/*/.ssh/authorized_keys", dir.path().display());
        let expansion = expand(&[pattern]).unwrap();
        assert!(expansion.inodes.contains(&key(&auth)));
        assert!(!expansion
            .inodes
            .contains(&key(&dir.path().join("home/alice/.ssh"))));
    }

    #[test]
    fn globbed_names_and_suffixes() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("conf.d/10-default.conf");
        write(&conf);
        write(&dir.path().join("conf.d/README"));

        let patterns = vec![format!("{}/conf.d/*.conf", dir.path().display())];
        let expansion = expand(&patterns).unwrap();
        assert!(expansion.inodes.contains(&key(&conf)));
        assert!(!expansion
            .inodes
            .contains(&key(&dir.path().join("conf.d/README"))));
    }

    #[test]
    fn missing_prefix_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let pattern = format!("{}/does-not-exist/**", dir.path().display());
        let expansion = expand(&[pattern]).unwrap();
        assert!(expansion.inodes.is_empty());
    }

    #[test]
    fn missing_glob_prefix_does_not_walk_the_parent() {
        // Regression: `/var/lib/etcd/**` without etcd walked all of /var/lib.
        let dir = tempfile::tempdir().unwrap();
        for i in 0..50 {
            write(&dir.path().join(format!("big/{i}/{i}/file")));
        }
        let pattern = format!("{}/etcd/**", dir.path().display());
        let expansion = expand(&[pattern]).unwrap();
        assert!(expansion.inodes.is_empty());
        assert_eq!(expansion.visited, 0, "a missing prefix must not be walked");
    }

    #[test]
    fn literal_paths_are_one_lstat_and_never_walk_the_parent() {
        // Regression: an exact file path walked its whole parent subtree.
        let dir = tempfile::tempdir().unwrap();
        let kubelet = dir.path().join("bin/kubelet");
        write(&kubelet);
        for i in 0..50 {
            write(&dir.path().join(format!("bin/sub{i}/deep/file")));
        }
        let missing = dir.path().join("bin/kubeadm");
        let patterns = vec![kubelet.display().to_string(), missing.display().to_string()];
        let expansion = expand(&patterns).unwrap();
        assert_eq!(expansion.inodes.len(), 1);
        assert!(expansion.inodes.contains(&key(&kubelet)));
        assert_eq!(
            expansion.visited, 2,
            "two literal patterns, two lstat calls"
        );
    }

    #[test]
    fn single_level_glob_does_not_descend() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("kubernetes/admin.conf");
        write(&conf);
        for i in 0..50 {
            write(&dir.path().join(format!("kubernetes/sub{i}/deep/x.conf")));
        }
        let pattern = format!("{}/kubernetes/*.conf", dir.path().display());
        let expansion = expand(&[pattern]).unwrap();
        assert_eq!(expansion.inodes.len(), 1);
        assert!(expansion.inodes.contains(&key(&conf)));
        // admin.conf plus the 50 sub-directories at level 1, nothing deeper.
        assert_eq!(expansion.visited, 51);
    }

    #[test]
    fn search_plan_roots_and_levels() {
        let plan = search_plan(&[
            "/etc/kubernetes/pki/**".to_owned(),
            "/etc/kubernetes/*.conf".to_owned(),
            "/home/*/.ssh/authorized_keys".to_owned(),
            "/var/log/kube-*.log".to_owned(),
            "/usr/bin/kubelet".to_owned(),
            "/*.key".to_owned(),
        ]);
        assert_eq!(
            plan.literals,
            BTreeSet::from([PathBuf::from("/usr/bin/kubelet")])
        );
        assert_eq!(
            plan.roots,
            BTreeMap::from([
                (PathBuf::from("/"), 1),
                (PathBuf::from("/etc/kubernetes"), 1),
                (PathBuf::from("/etc/kubernetes/pki"), MAX_DEPTH),
                (PathBuf::from("/home"), 3),
                (PathBuf::from("/var/log"), 1),
            ])
        );
    }

    #[test]
    fn forced_rescans_are_rate_limited_by_their_cost() {
        let ms = Duration::from_millis;
        // Regression: a file created right after a cheap scan must be
        // resolvable at once (an sshd drop-in 0-250 ms after startup).
        assert!(forced_rescan_allowed(ms(5), Duration::from_micros(300)));
        assert!(forced_rescan_allowed(ms(20), ms(2)));
        assert!(!forced_rescan_allowed(ms(10), ms(2)));
        // A 19 s scan may not be forced again for 190 s.
        assert!(!forced_rescan_allowed(ms(60_000), ms(19_000)));
        assert!(forced_rescan_allowed(ms(190_000), ms(19_000)));
    }

    #[test]
    fn diff_reports_added_and_removed_inodes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("pki");
        write(&base.join("old.key"));
        let old_key = key(&base.join("old.key"));
        let pattern = format!("{}/**", base.display());
        let before = expand(std::slice::from_ref(&pattern)).unwrap().inodes;

        // Create the new file while the old one still exists so the filesystem
        // cannot reuse its inode (which would make the diff empty).
        write(&base.join("new.key"));
        fs::remove_file(base.join("old.key")).unwrap();
        let after = expand(&[pattern]).unwrap().inodes;

        let change = diff(&before, &after);
        assert!(change.added.contains(&key(&base.join("new.key"))));
        assert!(change.removed.contains(&old_key));
        assert!(!change.is_empty());
        assert!(diff(&after, &after).is_empty());
    }

    #[test]
    fn stat_dev_matches_super_block_encoding() {
        assert_eq!(s_dev(0), 0);
        // Anonymous devices (tmpfs/overlay/proc): major 0, minor 0x2c.
        assert_eq!(s_dev(0x2c), 0x2c);
        // Real case from the Ubuntu 24.04 VM: /dev/vda1 is 253:1, st_dev 0xfd01.
        assert_eq!(s_dev(0xfd01), (253 << 20) | 1);
        // sda1 (8:1) -> st_dev 0x801.
        assert_eq!(s_dev(0x801), (8 << 20) | 1);
        // Large minor (259:65536, e.g. nvme partitions): glibc puts minor bits
        // above 0xff at bit 20+ (minor >> 8 << 20).
        let st = (259u64 << 8) | (65536u64 << 12);
        assert_eq!(s_dev(st), (259 << 20) | 65536);
    }

    #[test]
    fn matches_is_pure_path_matching() {
        let patterns = vec!["/etc/kubernetes/pki/**".to_owned()];
        assert!(matches(&patterns, Path::new("/etc/kubernetes/pki/ca.key")));
        assert!(!matches(&patterns, Path::new("/etc/passwd")));
        assert!(!matches(&["/etc/[".to_owned()], Path::new("/etc/passwd")));
    }

    #[test]
    fn invalid_globs_are_reported() {
        assert!(matches!(
            expand(&["/etc/[".to_owned()]),
            Err(WatchError::Glob { .. })
        ));
    }

    #[test]
    fn recent_paths_survive_a_rescan_drop() {
        let start = Instant::now();
        let key = InodeKey { dev: 1, ino: 2 };
        let mut recent = RecentPaths::new(4, Duration::from_secs(120));
        recent.remember(key, PathBuf::from("/etc/kubernetes/pki/ca.key"), start);
        assert_eq!(
            recent.get(&key, start + Duration::from_secs(1)),
            Some(Path::new("/etc/kubernetes/pki/ca.key"))
        );
        assert_eq!(recent.len(), 1);
        recent.forget(key);
        assert_eq!(recent.get(&key, start), None);
    }

    #[test]
    fn recent_paths_expire_and_stay_bounded() {
        let start = Instant::now();
        let mut recent = RecentPaths::new(2, Duration::from_secs(120));
        for index in 0..3u64 {
            recent.remember(
                InodeKey { dev: 1, ino: index },
                PathBuf::from(format!("/p/{index}")),
                start + Duration::from_secs(index),
            );
        }
        assert_eq!(recent.len(), 2, "capacity evicts the oldest entry");
        assert_eq!(recent.get(&InodeKey { dev: 1, ino: 0 }, start), None);
        assert!(recent.get(&InodeKey { dev: 1, ino: 2 }, start).is_some());
        assert_eq!(
            recent.get(
                &InodeKey { dev: 1, ino: 2 },
                start + Duration::from_secs(123)
            ),
            None,
            "entries older than the ttl are gone"
        );
    }

    #[test]
    fn recent_paths_refresh_replaces_the_old_value() {
        let start = Instant::now();
        let key = InodeKey { dev: 9, ino: 9 };
        let mut recent = RecentPaths::new(4, Duration::from_secs(120));
        recent.remember(key, PathBuf::from("/old"), start);
        recent.remember(key, PathBuf::from("/new"), start + Duration::from_secs(1));
        assert_eq!(
            recent.get(&key, start + Duration::from_secs(2)),
            Some(Path::new("/new"))
        );
        assert_eq!(recent.len(), 1);
    }
}
