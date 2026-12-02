//! Process snapshot and drift detection (DESIGN §20).
//!
//! A *baseline* is a sorted, reviewable set of process identities that are
//! expected to run on a host or inside a container. Detection compares an
//! observed [`ProcessIdentity`] against the baseline and classifies anything
//! outside it as a [`Drift`]. Learning adds observed identities to a baseline
//! without ever alerting.
//!
//! Everything here is pure and platform independent.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Schema version of the baseline file. Only this version is accepted.
pub const FORMAT_VERSION: u32 = 1;

/// Where a baseline entry applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Host,
    Container,
}

/// Errors produced when reading, parsing, validating, or writing a baseline.
#[derive(Debug, Error)]
pub enum BaselineError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid baseline YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid baseline JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> BaselineError {
    BaselineError::Invalid(message.into())
}

/// One expected process identity in a baseline file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    pub scope: ScopeKind,
    pub exe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

impl BaselineEntry {
    /// Convert this entry into the identity used for comparison and learning.
    #[must_use]
    pub fn identity(&self) -> ProcessIdentity {
        ProcessIdentity {
            scope: self.scope,
            exe: self.exe.clone(),
            exe_dev: self.exe_dev,
            exe_ino: self.exe_ino,
            parent_exe: self.parent_exe.clone(),
            user: self.user,
            container: self.container.clone(),
        }
    }

    fn from_identity(identity: &ProcessIdentity) -> Self {
        Self {
            scope: identity.scope,
            exe: identity.exe.clone(),
            exe_dev: identity.exe_dev,
            exe_ino: identity.exe_ino,
            parent_exe: identity.parent_exe.clone(),
            user: identity.user,
            cmd_pattern: None,
            container: identity.container.clone(),
        }
    }
}

/// The observed identity of a running (or exec-ing) process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub scope: ScopeKind,
    pub exe: String,
    pub exe_dev: Option<u64>,
    pub exe_ino: Option<u64>,
    pub parent_exe: Option<String>,
    pub user: Option<u32>,
    pub container: Option<String>,
}

/// Why an observed identity does not fit the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftReason {
    NewExe,
    NewParent,
    NewUser,
    ExeReplaced,
}

impl DriftReason {
    /// Priority when several baseline entries match the same scope + exe:
    /// a replaced binary matters more than a new parent, which matters more
    /// than a new user.
    const fn rank(self) -> u8 {
        match self {
            Self::ExeReplaced => 0,
            Self::NewParent => 1,
            Self::NewUser => 2,
            Self::NewExe => 3,
        }
    }
}

/// A detected deviation from the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub reason: DriftReason,
    /// The baseline entry the identity was compared against, if any.
    pub expected: Option<BaselineEntry>,
}

/// A versioned, sorted snapshot of expected process identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<String>,
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
}

impl Default for Baseline {
    fn default() -> Self {
        Self::new()
    }
}

impl Baseline {
    /// An empty baseline at the current [`FORMAT_VERSION`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: FORMAT_VERSION,
            generated: None,
            entries: Vec::new(),
        }
    }

    /// Read, parse, validate, and canonicalize a baseline file.
    #[tracing::instrument(skip_all, fields(path = %path.display()))]
    pub fn from_yaml_file(path: &Path) -> Result<Self, BaselineError> {
        let text = fs::read_to_string(path).map_err(|source| BaselineError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_yaml_str(&text)
    }

    /// Parse, validate, and canonicalize a baseline document.
    #[tracing::instrument(skip_all, fields(bytes = text.len()))]
    pub fn from_yaml_str(text: &str) -> Result<Self, BaselineError> {
        let mut baseline: Self = serde_yaml::from_str(text)?;
        baseline.validate()?;
        baseline.canonicalize();
        Ok(baseline)
    }

    /// Validate the version and that every entry names an absolute executable.
    pub fn validate(&self) -> Result<(), BaselineError> {
        if self.version != FORMAT_VERSION {
            return Err(invalid(format!(
                "unsupported baseline version {} (expected {FORMAT_VERSION})",
                self.version
            )));
        }
        for entry in &self.entries {
            if !entry.exe.starts_with('/') {
                return Err(invalid(format!(
                    "baseline exe {:?} must be an absolute path",
                    entry.exe
                )));
            }
        }
        Ok(())
    }

    /// Sort entries deterministically and drop exact duplicates.
    pub fn canonicalize(&mut self) {
        self.entries.sort_by(|a, b| {
            (
                &a.scope,
                &a.exe,
                &a.parent_exe,
                &a.user,
                &a.container,
                a.exe_dev,
                a.exe_ino,
                &a.cmd_pattern,
            )
                .cmp(&(
                    &b.scope,
                    &b.exe,
                    &b.parent_exe,
                    &b.user,
                    &b.container,
                    b.exe_dev,
                    b.exe_ino,
                    &b.cmd_pattern,
                ))
        });
        self.entries.dedup();
    }

    /// Serialize to YAML. The output is canonicalized and validated first.
    #[tracing::instrument(skip_all, fields(entries = self.entries.len()))]
    pub fn to_yaml_string(&self) -> Result<String, BaselineError> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical.canonicalize();
        Ok(serde_yaml::to_string(&canonical)?)
    }

    /// Parse a JSON baseline (the same object model as the YAML form).
    #[tracing::instrument(skip_all, fields(bytes = text.len()))]
    pub fn from_json_str(text: &str) -> Result<Self, BaselineError> {
        let mut baseline: Self = serde_json::from_str(text)?;
        baseline.validate()?;
        baseline.canonicalize();
        Ok(baseline)
    }

    /// Serialize to canonical JSON (stable key order is not guaranteed by the
    /// serializer, so callers compare parsed values or YAML for round-trips).
    #[tracing::instrument(skip_all, fields(entries = self.entries.len()))]
    pub fn to_json_string(&self) -> Result<String, BaselineError> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical.canonicalize();
        Ok(serde_json::to_string_pretty(&canonical)?)
    }

    /// Write the canonical baseline as JSON.
    #[tracing::instrument(skip_all, fields(path = %path.display()))]
    pub fn to_json_file(&self, path: &Path) -> Result<(), BaselineError> {
        let text = self.to_json_string()?;
        fs::write(path, text).map_err(|source| BaselineError::Write {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Write the canonical baseline to a file.
    #[tracing::instrument(skip_all, fields(path = %path.display()))]
    pub fn to_yaml_file(&self, path: &Path) -> Result<(), BaselineError> {
        let text = self.to_yaml_string()?;
        fs::write(path, text).map_err(|source| BaselineError::Write {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Compare an observed identity against the baseline (DESIGN §20).
    ///
    /// Entries match on scope, exe, and (for containers) the container id.
    /// The most severe drift among matching variants is returned; an exact
    /// match wins over every drift.
    #[must_use]
    pub fn check(&self, identity: &ProcessIdentity) -> Option<Drift> {
        let mut matched = false;
        let mut best: Option<(u8, DriftReason, &BaselineEntry)> = None;
        for entry in &self.entries {
            if entry.scope != identity.scope || entry.exe != identity.exe {
                continue;
            }
            if entry.scope == ScopeKind::Container && entry.container != identity.container {
                continue;
            }
            matched = true;
            let reason = entry_drift(entry, identity)?;
            let rank = reason.rank();
            if best.is_none_or(|(best_rank, _, _)| rank < best_rank) {
                best = Some((rank, reason, entry));
            }
        }
        if !matched {
            return Some(Drift {
                reason: DriftReason::NewExe,
                expected: None,
            });
        }
        best.map(|(_, reason, entry)| Drift {
            reason,
            expected: Some(entry.clone()),
        })
    }

    /// Add an observed identity when it is not already covered by the
    /// baseline. Existing variants for the same exe are kept, so learning a
    /// new parent or user adds an entry rather than overwriting one.
    /// Add `identity` when the baseline does not already cover it. Returns
    /// `true` when an entry was added.
    pub fn learn(&mut self, identity: &ProcessIdentity) -> bool {
        if self.check(identity).is_some() {
            self.entries.push(BaselineEntry::from_identity(identity));
            self.canonicalize();
            true
        } else {
            false
        }
    }
}

fn entry_drift(entry: &BaselineEntry, identity: &ProcessIdentity) -> Option<DriftReason> {
    if let (Some(expected), Some(observed)) = (entry.exe_ino, identity.exe_ino) {
        if expected != observed {
            return Some(DriftReason::ExeReplaced);
        }
    }
    if let (Some(expected), Some(observed)) = (&entry.parent_exe, &identity.parent_exe) {
        if expected != observed {
            return Some(DriftReason::NewParent);
        }
    }
    if let (Some(expected), Some(observed)) = (entry.user, identity.user) {
        if expected != observed {
            return Some(DriftReason::NewUser);
        }
    }
    None
}

/// Default capacity of a [`DriftDedup`]: enough for a busy node, small enough
/// to bound memory.
pub const DEFAULT_DEDUP_CAP: usize = 4096;

type DedupKey = (
    ScopeKind,
    String,
    Option<String>,
    Option<u32>,
    Option<String>,
    DriftReason,
);

/// Bounded LRU of already-reported drifts, so a looping process cannot flood
/// the output. The oldest key is evicted once the cap is reached.
#[derive(Debug, Clone)]
pub struct DriftDedup {
    cap: usize,
    order: VecDeque<DedupKey>,
    seen: BTreeSet<DedupKey>,
}

impl Default for DriftDedup {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_CAP)
    }
}

impl DriftDedup {
    /// Create a deduplicator holding at most `cap` keys. A cap of zero reports
    /// nothing.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::new(),
            seen: BTreeSet::new(),
        }
    }

    /// Number of keys currently remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no keys are remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Returns `true` the first time a given identity + reason is seen, and
    /// `false` afterwards until the key is evicted.
    pub fn should_report(&mut self, identity: &ProcessIdentity, reason: DriftReason) -> bool {
        if self.cap == 0 {
            return false;
        }
        let key = (
            identity.scope,
            identity.exe.clone(),
            identity.parent_exe.clone(),
            identity.user,
            identity.container.clone(),
            reason,
        );
        if self.seen.contains(&key) {
            return false;
        }
        while self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
        true
    }
}

/// The final path component of `path` (`"/usr/bin/ls"` → `"ls"`).
#[must_use]
pub fn exe_basename(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((_, basename)) => basename,
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn host(exe: &str) -> ProcessIdentity {
        ProcessIdentity {
            scope: ScopeKind::Host,
            exe: exe.to_owned(),
            exe_dev: None,
            exe_ino: None,
            parent_exe: None,
            user: None,
            container: None,
        }
    }

    fn entry(exe: &str) -> BaselineEntry {
        BaselineEntry::from_identity(&host(exe))
    }

    fn sshd_entry() -> BaselineEntry {
        BaselineEntry {
            scope: ScopeKind::Host,
            exe: "/usr/bin/sshd".to_owned(),
            exe_dev: Some(8),
            exe_ino: Some(42),
            parent_exe: Some("/sbin/init".to_owned()),
            user: Some(0),
            cmd_pattern: Some("sshd: *".to_owned()),
            container: None,
        }
    }

    fn sample() -> Baseline {
        let mut baseline = Baseline::new();
        baseline.generated = Some("2026-12-01T00:00:00Z".to_owned());
        baseline.entries = vec![sshd_entry(), entry("/bin/sh")];
        baseline.canonicalize();
        baseline
    }

    #[test]
    fn yaml_roundtrip_omits_none_and_orders_deterministically() {
        let text = sample().to_yaml_string().expect("serialize");
        assert!(
            !text.contains("container"),
            "None fields stay absent:\n{text}"
        );
        assert!(!text.contains("cmd_pattern: null"));
        assert!(text.contains("version: 1"));

        let parsed = Baseline::from_yaml_str(&text).expect("parse");
        assert_eq!(parsed, sample());

        // Input order does not matter: parsing sorts and dedups.
        let shuffled = r#"
version: 1
entries:
  - {scope: host, exe: /bin/sh}
  - {scope: host, exe: /usr/bin/sshd, exe_dev: 8, exe_ino: 42, parent_exe: /sbin/init, user: 0, cmd_pattern: "sshd: *"}
  - {scope: host, exe: /bin/sh}
"#;
        let mut expected = sample();
        expected.generated = None;
        let a = Baseline::from_yaml_str(shuffled).expect("parse");
        assert_eq!(a.entries.len(), 2);
        assert_eq!(a, expected);
        // Re-serializing is stable.
        assert_eq!(
            a.to_yaml_string().expect("serialize"),
            expected.to_yaml_string().expect("serialize")
        );
    }

    #[test]
    fn rejects_wrong_version() {
        let text = "version: 2\nentries: []\n";
        assert!(matches!(
            Baseline::from_yaml_str(text),
            Err(BaselineError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_relative_exe() {
        let text = "version: 1\nentries:\n  - {scope: host, exe: bin/sh}\n";
        assert!(matches!(
            Baseline::from_yaml_str(text),
            Err(BaselineError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = "version: 1\nentries:\n  - {scope: host, exe: /bin/sh, bogus: 1}\n";
        assert!(matches!(
            Baseline::from_yaml_str(text),
            Err(BaselineError::Yaml(_))
        ));
    }

    #[test]
    fn known_identity_has_no_drift() {
        let baseline = sample();
        let identity = sshd_entry().identity();
        assert_eq!(baseline.check(&identity), None);
    }

    #[test]
    fn new_exe_drift() {
        let baseline = sample();
        let drift = baseline.check(&host("/usr/bin/curl")).expect("drift");
        assert_eq!(drift.reason, DriftReason::NewExe);
        assert_eq!(drift.expected, None);
    }

    #[test]
    fn new_parent_drift() {
        let baseline = sample();
        let mut identity = sshd_entry().identity();
        identity.parent_exe = Some("/usr/bin/bash".to_owned());
        let drift = baseline.check(&identity).expect("drift");
        assert_eq!(drift.reason, DriftReason::NewParent);
        assert_eq!(drift.expected, Some(sshd_entry()));
    }

    #[test]
    fn new_user_drift() {
        let baseline = sample();
        let mut identity = sshd_entry().identity();
        identity.user = Some(1000);
        // Matching parent keeps the parent rule from firing first.
        identity.parent_exe = sshd_entry().parent_exe;
        let drift = baseline.check(&identity).expect("drift");
        assert_eq!(drift.reason, DriftReason::NewUser);
    }

    #[test]
    fn exe_replaced_drift_wins_over_user() {
        let baseline = sample();
        let mut identity = sshd_entry().identity();
        identity.exe_ino = Some(43);
        identity.user = Some(1000);
        let drift = baseline.check(&identity).expect("drift");
        assert_eq!(drift.reason, DriftReason::ExeReplaced);
    }

    #[test]
    fn container_entries_do_not_match_other_containers() {
        let mut baseline = Baseline::new();
        let mut entry = entry("/bin/sh");
        entry.scope = ScopeKind::Container;
        entry.container = Some("abc".to_owned());
        baseline.entries.push(entry);

        let mut same = ProcessIdentity {
            scope: ScopeKind::Container,
            ..host("/bin/sh")
        };
        same.container = Some("abc".to_owned());
        assert_eq!(baseline.check(&same), None);

        let mut other = same.clone();
        other.container = Some("def".to_owned());
        let drift = baseline.check(&other).expect("drift");
        assert_eq!(drift.reason, DriftReason::NewExe);

        // Host entries are not matched by container identities.
        let host_baseline = sample();
        assert_eq!(
            host_baseline.check(&other).map(|drift| drift.reason),
            Some(DriftReason::NewExe)
        );
    }

    #[test]
    fn learn_merges_and_is_idempotent() {
        let mut baseline = Baseline::new();
        let identity = host("/bin/sh");
        baseline.learn(&identity);
        baseline.learn(&identity);
        assert_eq!(baseline.entries.len(), 1);
        assert_eq!(baseline.entries[0], entry("/bin/sh"));
    }

    #[test]
    fn learn_keeps_distinct_parent_variants() {
        let mut baseline = Baseline::new();
        let mut first = host("/bin/sh");
        first.parent_exe = Some("/bin/bash".to_owned());
        baseline.learn(&first);

        let mut second = first.clone();
        second.parent_exe = Some("/usr/bin/bash".to_owned());
        baseline.learn(&second);
        assert_eq!(baseline.entries.len(), 2);
        // Both variants survive, sorted deterministically.
        assert!(baseline
            .entries
            .iter()
            .any(|e| e.parent_exe == first.parent_exe));
        assert!(baseline
            .entries
            .iter()
            .any(|e| e.parent_exe == second.parent_exe));

        // Learning an existing variant again changes nothing.
        baseline.learn(&first);
        assert_eq!(baseline.entries.len(), 2);
    }

    #[test]
    fn dedup_is_bounded() {
        let mut dedup = DriftDedup::new(2);
        let one = host("/bin/one");
        let two = host("/bin/two");
        let three = host("/bin/three");

        assert!(dedup.should_report(&one, DriftReason::NewExe));
        assert!(!dedup.should_report(&one, DriftReason::NewExe));
        assert!(dedup.should_report(&two, DriftReason::NewExe));
        assert_eq!(dedup.len(), 2);
        // Evicts `one`, the oldest key.
        assert!(dedup.should_report(&three, DriftReason::NewExe));
        assert_eq!(dedup.len(), 2);
        assert!(!dedup.should_report(&three, DriftReason::NewExe));
        assert!(!dedup.should_report(&two, DriftReason::NewExe));
        assert!(dedup.should_report(&one, DriftReason::NewExe));
    }

    #[test]
    fn dedup_is_per_reason() {
        let mut dedup = DriftDedup::default();
        let identity = host("/bin/sh");
        assert!(dedup.should_report(&identity, DriftReason::NewExe));
        assert!(dedup.should_report(&identity, DriftReason::NewParent));
        assert!(dedup.should_report(&identity, DriftReason::NewUser));
        assert!(dedup.should_report(&identity, DriftReason::ExeReplaced));
        assert!(!dedup.should_report(&identity, DriftReason::ExeReplaced));
        assert_eq!(dedup.len(), 4);
    }

    #[test]
    fn zero_cap_never_reports() {
        let mut dedup = DriftDedup::new(0);
        assert!(!dedup.should_report(&host("/bin/sh"), DriftReason::NewExe));
        assert!(dedup.is_empty());
    }

    #[test]
    fn basename_helper() {
        assert_eq!(exe_basename("/usr/bin/ls"), "ls");
        assert_eq!(exe_basename("ls"), "ls");
        assert_eq!(exe_basename("/"), "");
        assert_eq!(exe_basename("/usr/bin/"), "");
    }

    #[test]
    fn file_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("baseline.yaml");
        sample().to_yaml_file(&path).expect("write");
        let loaded = Baseline::from_yaml_file(&path).expect("read");
        assert_eq!(loaded, sample());

        let missing = dir.path().join("missing.yaml");
        assert!(matches!(
            Baseline::from_yaml_file(&missing),
            Err(BaselineError::Read { .. })
        ));
    }

    fn exe_text() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop::sample::select(vec!['a', 'b', 'c', '0', '.', '-', '/']),
            1..12,
        )
        .prop_map(|chars| {
            let tail: String = chars.into_iter().collect();
            format!("/{tail}")
        })
    }

    fn arb_entry() -> impl Strategy<Value = BaselineEntry> {
        (
            any::<bool>(),
            exe_text(),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(exe_text()),
            proptest::option::of(any::<u32>()),
            proptest::option::of(exe_text()),
            proptest::option::of(exe_text()),
        )
            .prop_map(
                |(
                    container,
                    exe,
                    exe_dev,
                    exe_ino,
                    parent_exe,
                    user,
                    cmd_pattern,
                    container_id,
                )| {
                    BaselineEntry {
                        scope: if container {
                            ScopeKind::Container
                        } else {
                            ScopeKind::Host
                        },
                        exe,
                        exe_dev,
                        exe_ino,
                        parent_exe,
                        user,
                        cmd_pattern,
                        container: container_id,
                    }
                },
            )
    }

    proptest! {
        #[test]
        fn arbitrary_baselines_roundtrip(entries in prop::collection::vec(arb_entry(), 0..32)) {
            let mut baseline = Baseline::new();
            baseline.entries = entries;
            baseline.canonicalize();

            let yaml = baseline.to_yaml_string().expect("serialize");
            let parsed = Baseline::from_yaml_str(&yaml).expect("parse");
            prop_assert_eq!(&parsed, &baseline);
            prop_assert_eq!(parsed.to_yaml_string().expect("reserialize"), yaml);
        }
    }
}
