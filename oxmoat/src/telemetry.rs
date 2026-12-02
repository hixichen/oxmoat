//! Shared runtime state for the health and metrics endpoint (DESIGN §17).
//!
//! The event pump runs on a blocking thread while `/metrics` and the probes are
//! served by tokio tasks; this type is the only shared mutable state. Counters
//! use bounded label sets (event kind/action/source/severity, attach methods and
//! policy rule names) and never include pids, paths or other event data.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use oxmoat_core::event::{Action, Event, EventKind, Severity};
use oxmoat_core::health::{HealthState, Probe, DEFAULT_MAX_TICK_AGE_MS};
use oxmoat_core::metrics::Registry;

use crate::logging::BuildInfo;

/// Compile-time and startup facts rendered as constant metrics.
#[derive(Debug, Clone)]
pub struct Facts {
    pub build: BuildInfo,
    pub kernel_release: String,
    pub arch: String,
    pub mode: String,
    pub policies_loaded: u64,
    pub programs_attached: u64,
    pub policy_rules: Vec<(String, u64)>,
    /// `(feature, method, degraded)` per attach plan entry.
    pub attach_methods: Vec<(String, String, bool)>,
    /// `(feature, attached programs)` after the runtime attach pass.
    pub feature_programs: Vec<(String, u64)>,
    /// `(rule, method)` for every enforce-capable rule.
    pub enforce_methods: Vec<(String, String)>,
    pub plan_json: String,
    pub start_time_seconds: u64,
}

/// Latest kernel `STATS` counters (updated by the pump, read by `/metrics`).
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelCounters {
    pub events: u64,
    pub dropped: u64,
    pub rate_limited: u64,
    pub blocked: u64,
    pub killed: u64,
    pub matched: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EventKey {
    kind: &'static str,
    action: &'static str,
    source: String,
    severity: &'static str,
}

#[derive(Debug)]
pub struct Telemetry {
    facts: Facts,
    start: Instant,
    health: Mutex<HealthState>,
    events: Mutex<BTreeMap<EventKey, u64>>,
    kernel: Mutex<KernelCounters>,
    would_block: AtomicU64,
    sink_errors: AtomicU64,
    process_cache_entries: AtomicUsize,
    break_glass: AtomicBool,
    last_tick_unix: AtomicU64,
}

impl Telemetry {
    #[must_use]
    pub fn new(facts: Facts) -> Self {
        let mut health = HealthState::new(DEFAULT_MAX_TICK_AGE_MS);
        health.tick(0);
        Self {
            facts,
            start: Instant::now(),
            health: Mutex::new(health),
            events: Mutex::new(BTreeMap::new()),
            kernel: Mutex::new(KernelCounters::default()),
            would_block: AtomicU64::new(0),
            sink_errors: AtomicU64::new(0),
            process_cache_entries: AtomicUsize::new(0),
            break_glass: AtomicBool::new(false),
            last_tick_unix: AtomicU64::new(unix_now()),
        }
    }

    #[must_use]
    pub fn plan_json(&self) -> &str {
        &self.facts.plan_json
    }

    /// Milliseconds since the agent state was created.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn tick(&self) {
        let now_ms = self.now_ms();
        let mut health = self
            .health
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        health.tick(now_ms);
        drop(health);
        self.last_tick_unix.store(unix_now(), Ordering::Relaxed);
    }

    pub fn ready(&self) {
        self.health
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .ready();
    }

    pub fn fail(&self, reason: impl Into<String>) {
        self.health
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .fail(reason);
    }

    #[must_use]
    pub fn healthz(&self) -> Probe {
        self.health
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .healthz(self.now_ms())
    }

    #[must_use]
    pub fn readyz(&self) -> Probe {
        self.health
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .readyz()
    }

    pub fn record_event(&self, event: &Event) {
        let key = EventKey {
            kind: kind_name(event.kind),
            action: action_name(event.action),
            source: event.source.clone().unwrap_or_else(|| "none".to_owned()),
            severity: event.severity.map(severity_name).unwrap_or("none"),
        };
        {
            let mut events = self
                .events
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            *events.entry(key).or_insert(0) += 1;
        }
        if event.would_block {
            self.would_block.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_sink_error(&self) {
        self.sink_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_process_cache_entries(&self, entries: usize) {
        self.process_cache_entries.store(entries, Ordering::Relaxed);
    }

    pub fn set_kernel(&self, counters: KernelCounters) {
        *self
            .kernel
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = counters;
    }

    pub fn set_break_glass(&self, engaged: bool) {
        self.break_glass.store(engaged, Ordering::Relaxed);
    }

    /// Render the Prometheus text exposition for this scrape.
    #[must_use]
    pub fn render_metrics(&self) -> String {
        let mut registry = Registry::new();
        let facts = &self.facts;
        registry.gauge(
            "oxmoat_build_info",
            "Build facts (always 1).",
            &[
                ("version", facts.build.version),
                ("commit", facts.build.commit),
                ("target", facts.build.target),
                (
                    "static",
                    if facts.build.statically_linked {
                        "true"
                    } else {
                        "false"
                    },
                ),
            ],
            1.0,
        );
        registry.gauge(
            "oxmoat_start_time_seconds",
            "Unix time when the agent state was created.",
            &[],
            facts.start_time_seconds as f64,
        );
        registry.gauge(
            "oxmoat_kernel_info",
            "Running kernel (always 1).",
            &[("release", &facts.kernel_release), ("arch", &facts.arch)],
            1.0,
        );

        let events = self
            .events
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for (key, value) in events.iter() {
            registry.counter(
                "oxmoat_events_total",
                "Events emitted by kind, action, source and severity.",
                &[
                    ("kind", key.kind),
                    ("action", key.action),
                    ("source", key.source.as_str()),
                    ("severity", key.severity),
                ],
                *value,
            );
        }
        let would_block = self.would_block.load(Ordering::Relaxed);
        drop(events);

        let kernel = *self
            .kernel
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let sink_errors = self.sink_errors.load(Ordering::Relaxed);
        registry.counter(
            "oxmoat_events_dropped_total",
            "Events dropped before they reached a sink.",
            &[("reason", "ringbuf")],
            kernel.dropped,
        );
        registry.counter(
            "oxmoat_events_dropped_total",
            "Events dropped before they reached a sink.",
            &[("reason", "rate_limit")],
            kernel.rate_limited,
        );
        registry.counter(
            "oxmoat_events_dropped_total",
            "Events dropped before they reached a sink.",
            &[("reason", "sink")],
            sink_errors,
        );
        registry.counter(
            "oxmoat_kernel_events_total",
            "Events recorded by the kernel STATS map.",
            &[],
            kernel.events,
        );
        registry.counter(
            "oxmoat_kernel_matches_total",
            "File-watch matches recorded by the kernel STATS map.",
            &[],
            kernel.matched,
        );
        registry.counter(
            "oxmoat_verdicts_total",
            "Policy verdicts.",
            &[("action", "blocked")],
            kernel.blocked,
        );
        registry.counter(
            "oxmoat_kernel_events_total",
            "Events recorded by the kernel STATS map.",
            &[],
            kernel.events,
        );
        registry.counter(
            "oxmoat_kernel_matches_total",
            "File-watch matches recorded by the kernel STATS map.",
            &[],
            kernel.matched,
        );
        registry.counter(
            "oxmoat_verdicts_total",
            "Policy verdicts.",
            &[("action", "killed")],
            kernel.killed,
        );
        registry.counter(
            "oxmoat_kernel_events_total",
            "Events recorded by the kernel STATS map.",
            &[],
            kernel.events,
        );
        registry.counter(
            "oxmoat_kernel_matches_total",
            "File-watch matches recorded by the kernel STATS map.",
            &[],
            kernel.matched,
        );
        registry.counter(
            "oxmoat_verdicts_total",
            "Policy verdicts.",
            &[("action", "would_block")],
            would_block,
        );

        for (feature, method, degraded) in &facts.attach_methods {
            registry.gauge(
                "oxmoat_attach_method",
                "Chosen attach method per feature (always 1).",
                &[
                    ("feature", feature),
                    ("method", method),
                    ("degraded", if *degraded { "true" } else { "false" }),
                ],
                1.0,
            );
        }
        for (rule, method) in &facts.enforce_methods {
            registry.gauge(
                "oxmoat_enforce_method",
                "Enforcement rung per rule (always 1).",
                &[("rule", rule), ("method", method)],
                1.0,
            );
        }
        if let Some(rss) = crate::memory::rss_bytes() {
            registry.gauge(
                "oxmoat_memory_rss_bytes",
                "Resident set size of the agent process.",
                &[],
                rss as f64,
            );
        }
        if let Some(bpf) = crate::memory::bpf_map_memory_bytes() {
            registry.gauge(
                "oxmoat_bpf_map_memory_bytes",
                "Sum of memlock over open BPF fds (maps plus programs).",
                &[],
                bpf as f64,
            );
        }
        registry.gauge(
            "oxmoat_programs_attached",
            "Attached eBPF programs.",
            &[],
            facts.programs_attached as f64,
        );
        for (feature, count) in &facts.feature_programs {
            registry.gauge(
                "oxmoat_feature_programs",
                "Programs attached for one feature (0 means the feature is unavailable).",
                &[("feature", feature)],
                *count as f64,
            );
        }
        registry.gauge(
            "oxmoat_policies_loaded",
            "Loaded policy documents.",
            &[],
            facts.policies_loaded as f64,
        );
        for (action, count) in &facts.policy_rules {
            registry.gauge(
                "oxmoat_policy_rules",
                "Compiled rules by action.",
                &[("action", action)],
                *count as f64,
            );
        }
        registry.gauge(
            "oxmoat_mode",
            "Enforcement mode (label; always 1).",
            &[("mode", &facts.mode)],
            1.0,
        );
        registry.gauge(
            "oxmoat_break_glass",
            "Break-glass engaged.",
            &[],
            if self.break_glass.load(Ordering::Relaxed) {
                1.0
            } else {
                0.0
            },
        );
        registry.gauge(
            "oxmoat_process_cache_entries",
            "Entries in the /proc enrichment cache.",
            &[],
            self.process_cache_entries.load(Ordering::Relaxed) as f64,
        );
        registry.counter(
            "oxmoat_sink_errors_total",
            "Errors writing events.",
            &[("sink", "event")],
            sink_errors,
        );
        registry.gauge(
            "oxmoat_event_loop_last_tick_seconds",
            "Unix time of the event loop's last tick.",
            &[],
            self.last_tick_unix.load(Ordering::Relaxed) as f64,
        );
        registry.render()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn kind_name(kind: EventKind) -> &'static str {
    match kind {
        EventKind::Syscall => "syscall",
        EventKind::File => "file",
        EventKind::Exec => "exec",
        EventKind::ContainerExec => "container_exec",
        EventKind::Exit => "exit",
        EventKind::SshAuth => "ssh_auth",
        EventKind::SshSession => "ssh_session",
        EventKind::Agent => "agent",
    }
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Observed => "observed",
        Action::Blocked => "blocked",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxmoat_core::event::{Process, SCHEMA_VERSION};

    fn facts() -> Facts {
        Facts {
            build: BuildInfo {
                version: "0.1.0",
                git: "test",
                commit: "abc1234",
                target: "aarch64-unknown-linux-gnu",
                statically_linked: false,
            },
            kernel_release: "6.8.0".to_owned(),
            arch: "aarch64".to_owned(),
            mode: "audit".to_owned(),
            policies_loaded: 1,
            programs_attached: 7,
            feature_programs: vec![("files".to_owned(), 6)],
            policy_rules: vec![("observe".to_owned(), 2)],
            attach_methods: vec![("files".to_owned(), "lsm".to_owned(), false)],
            enforce_methods: vec![("no-ptrace".to_owned(), "lsm".to_owned())],
            plan_json: "{}".to_owned(),
            start_time_seconds: 1,
        }
    }

    fn event() -> Event {
        Event {
            v: SCHEMA_VERSION,
            ts: "2026-01-01T00:00:00.000Z".to_owned(),
            kind: EventKind::Exec,
            action: Action::Observed,
            severity: Some(Severity::Info),
            rule: None,
            source: Some("tracepoint".to_owned()),
            op: None,
            path: None,
            process: Process {
                pid: 1,
                ppid: 0,
                tid: None,
                comm: "sh".to_owned(),
                exe: None,
                uid: None,
                gid: None,
                cmdline: None,
                cgroup_id: None,
                pid_ns: None,
                mnt_ns: None,
            },
            parent: None,
            container: None,
            host: "h".to_owned(),
            would_block: false,
            break_glass: false,
            syscall: None,
            args: None,
            syscall_args: None,
            exec: None,
            via: None,
            exec_session_id: None,
            user: None,
            rhost: None,
            result: None,
            pam_func: None,
            pam_retval: None,
            message: None,
        }
    }

    #[test]
    fn metrics_include_bounded_labels_and_counters() {
        let telemetry = Telemetry::new(facts());
        telemetry.tick();
        telemetry.ready();
        assert_eq!(telemetry.healthz().status, 200);
        assert_eq!(telemetry.readyz().status, 200);
        telemetry.record_event(&event());
        telemetry.set_kernel(KernelCounters {
            dropped: 2,
            rate_limited: 3,
            blocked: 1,
            killed: 0,
            events: 0,
            matched: 0,
        });
        let text = telemetry.render_metrics();
        assert!(text.contains("oxmoat_build_info{commit=\"abc1234\""));
        assert!(text.contains("oxmoat_events_total{action=\"observed\",kind=\"exec\",severity=\"info\",source=\"tracepoint\"} 1"));
        assert!(text.contains("oxmoat_events_dropped_total{reason=\"ringbuf\"} 2"));
        assert!(text.contains("oxmoat_events_dropped_total{reason=\"rate_limit\"} 3"));
        assert!(text.contains("oxmoat_verdicts_total{action=\"blocked\"} 1"));
        assert!(text.contains(
            "oxmoat_attach_method{degraded=\"false\",feature=\"files\",method=\"lsm\"} 1"
        ));
        assert!(text.contains("oxmoat_mode{mode=\"audit\"} 1"));
    }

    #[test]
    fn stalled_loop_is_not_live() {
        let telemetry = Telemetry::new(facts());
        let mut health = telemetry
            .health
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        health.tick(0);
        let probe = health.healthz(DEFAULT_MAX_TICK_AGE_MS + 1);
        assert_eq!(probe.status, 503);
    }
}
