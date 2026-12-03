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
    pub requested_mode: String,
    pub policies_loaded: u64,
    pub policy_load_errors: u64,
    pub programs_attached: u64,
    pub policy_rules: Vec<(String, u64)>,
    /// `(policy, rule, mode)` effective at startup.
    pub rule_modes: Vec<(String, String, String)>,
    /// `(policy, requested mode)` from the policy level.
    pub requested_modes: Vec<(String, String)>,
    /// `(feature, available)`.
    pub feature_available: Vec<(String, bool)>,
    /// `(feature, method)` for failed attach attempts.
    pub attach_failures: Vec<(String, String)>,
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
    pub cgroup_egress: u64,
    pub cgroup_device: u64,
    pub cgroup_denied: u64,
    pub path_truncated: u64,
}

/// Runtime mode view updated on a switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveModes {
    pub agent: String,
    pub policies: Vec<(String, String)>,
    pub rules: Vec<(String, String, String)>,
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
    verdicts: Mutex<BTreeMap<(String, String), u64>>,
    http_requests: Mutex<BTreeMap<(String, u16), u64>>,
    drift: Mutex<BTreeMap<(String, String), u64>>,
    escape: Mutex<BTreeMap<String, u64>>,
    firecracker_findings: Mutex<BTreeMap<(String, String), u64>>,
    firecracker_jails: AtomicU64,
    firecracker_seccomp_disabled: AtomicU64,
    firecracker_walk_unknown: AtomicU64,
    firecracker_enabled: AtomicBool,
    mode_switches: Mutex<BTreeMap<String, u64>>,
    watched_inodes: AtomicU64,
    ports_listening: AtomicU64,
    ports_unexpected: AtomicU64,
    ports_json: Mutex<String>,
    port_counts: Mutex<BTreeMap<(String, String, String), u64>>,
    live_modes: Mutex<Option<LiveModes>>,
    would_block: AtomicU64,
    sink_errors: AtomicU64,
    process_cache_entries: AtomicUsize,
    break_glass: AtomicBool,
    last_tick_unix: AtomicU64,
    gvisor_enabled: AtomicBool,
    gvisor_socket: Mutex<String>,
    gvisor_connections: AtomicU64,
    gvisor_sandboxes: AtomicU64,
    gvisor_messages: Mutex<BTreeMap<String, u64>>,
    gvisor_dropped: AtomicU64,
    gvisor_decode_errors: Mutex<BTreeMap<String, u64>>,
    gvisor_unknown: AtomicU64,
    ssh_peer_lookups_skipped: AtomicU64,
    gvisor_refused: Mutex<BTreeMap<String, u64>>,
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
            verdicts: Mutex::new(BTreeMap::new()),
            http_requests: Mutex::new(BTreeMap::new()),
            drift: Mutex::new(BTreeMap::new()),
            escape: Mutex::new(BTreeMap::new()),
            firecracker_findings: Mutex::new(BTreeMap::new()),
            firecracker_jails: AtomicU64::new(0),
            firecracker_seccomp_disabled: AtomicU64::new(0),
            firecracker_walk_unknown: AtomicU64::new(0),
            firecracker_enabled: AtomicBool::new(false),
            mode_switches: Mutex::new(BTreeMap::new()),
            watched_inodes: AtomicU64::new(0),
            ports_listening: AtomicU64::new(0),
            ports_unexpected: AtomicU64::new(0),
            ports_json: Mutex::new("{\"entries\":[]}".to_owned()),
            port_counts: Mutex::new(BTreeMap::new()),
            live_modes: Mutex::new(None),
            would_block: AtomicU64::new(0),
            sink_errors: AtomicU64::new(0),
            process_cache_entries: AtomicUsize::new(0),
            break_glass: AtomicBool::new(false),
            last_tick_unix: AtomicU64::new(unix_now()),
            gvisor_enabled: AtomicBool::new(false),
            gvisor_socket: Mutex::new(String::new()),
            gvisor_connections: AtomicU64::new(0),
            gvisor_sandboxes: AtomicU64::new(0),
            gvisor_messages: Mutex::new(BTreeMap::new()),
            gvisor_dropped: AtomicU64::new(0),
            gvisor_decode_errors: Mutex::new(BTreeMap::new()),
            gvisor_unknown: AtomicU64::new(0),
            ssh_peer_lookups_skipped: AtomicU64::new(0),
            gvisor_refused: Mutex::new(BTreeMap::new()),
        }
    }

    /// `/readyz` body: the stored attach plan with the runtime modes merged
    /// in, so a mode switch is visible without a restart.
    #[must_use]
    pub fn readyz_json(&self) -> String {
        let live = self
            .live_modes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        let Some(live) = live else {
            return self.facts.plan_json.clone();
        };
        let mut value: serde_json::Value =
            serde_json::from_str(&self.facts.plan_json).unwrap_or_else(|_| serde_json::json!({}));
        value["mode"] = serde_json::json!(live.agent);
        value["policy_modes"] = serde_json::json!(live
            .policies
            .iter()
            .cloned()
            .collect::<BTreeMap<String, String>>());
        value["rule_modes"] = serde_json::json!(live
            .rules
            .iter()
            .map(|(_, rule, mode)| (rule.clone(), mode.clone()))
            .collect::<BTreeMap<String, String>>());
        if self.gvisor_enabled.load(Ordering::Relaxed) {
            value["gvisor"] = self.gvisor_json();
        }
        if self.firecracker_enabled.load(Ordering::Relaxed) {
            value["firecracker"] = serde_json::json!({
                "enabled": true,
                "jails": self.firecracker_jails(),
                "seccompDisabled": self.firecracker_seccomp_disabled(),
                "walkUnknown": self.firecracker_walk_unknown(),
            });
        }
        value.to_string()
    }

    /// Live gVisor source state for `/readyz` and `/metrics`.
    #[must_use]
    pub fn gvisor_json(&self) -> serde_json::Value {
        let messages: u64 = self
            .gvisor_messages
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .values()
            .sum();
        let decode_errors: u64 = self
            .gvisor_decode_errors
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .values()
            .sum();
        serde_json::json!({
            "enabled": self.gvisor_enabled.load(Ordering::Relaxed),
            "socket": self.gvisor_socket.lock().unwrap_or_else(|poison| poison.into_inner()).clone(),
            "listening": self.gvisor_enabled.load(Ordering::Relaxed),
            "connections": self.gvisor_connections.load(Ordering::Relaxed),
            "sandboxes": self.gvisor_sandboxes.load(Ordering::Relaxed),
            "messages": messages,
            "drops": self.gvisor_dropped.load(Ordering::Relaxed),
            "decode_errors": decode_errors,
            "unknown": self.gvisor_unknown.load(Ordering::Relaxed),
        })
    }

    /// Record that the listener is up.
    pub fn set_gvisor_listener(&self, socket: &str) {
        self.gvisor_enabled.store(true, Ordering::Relaxed);
        *self
            .gvisor_socket
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = socket.to_owned();
    }

    pub fn set_gvisor_connections(&self, count: u64) {
        self.gvisor_connections.store(count, Ordering::Relaxed);
    }

    pub fn record_gvisor_sandbox(&self) {
        self.gvisor_sandboxes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_gvisor_message(&self, message_type: &str) {
        let mut messages = self
            .gvisor_messages
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *messages.entry(message_type.to_owned()).or_insert(0) += 1;
    }

    pub fn add_gvisor_dropped(&self, delta: u64) {
        self.gvisor_dropped.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn record_gvisor_decode_error(&self, reason: &str) {
        let mut errors = self
            .gvisor_decode_errors
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *errors.entry(reason.to_owned()).or_insert(0) += 1;
    }

    pub fn inc_gvisor_unknown(&self) {
        self.gvisor_unknown.fetch_add(1, Ordering::Relaxed);
    }

    /// An SSH event whose TCP-peer lookup was skipped by the per-agent budget.
    pub fn inc_ssh_peer_lookup_skipped(&self) {
        self.ssh_peer_lookups_skipped
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_gvisor_refused(&self, reason: &str) {
        let mut refused = self
            .gvisor_refused
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *refused.entry(reason.to_owned()).or_insert(0) += 1;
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
        // Verdicts are policy-rule outcomes only. Agent lifecycle events
        // (`started`, `capabilities`, `break_glass`, ...), drift/escape/port
        // observations and the sampled cgroup events are not per-rule verdicts
        // and must not be counted under their names.
        let verdict_event = matches!(
            event.kind,
            EventKind::Syscall
                | EventKind::CompatSyscall
                | EventKind::File
                | EventKind::Exec
                | EventKind::ContainerExec
                | EventKind::Network
                | EventKind::Process
        );
        if verdict_event {
            if let Some(rule) = &event.rule {
                let verdict = if event.action == Action::Blocked {
                    "blocked"
                } else if event.action == Action::Killed {
                    "killed"
                } else if event.would_block {
                    "would_block"
                } else {
                    "observed"
                };
                let mut verdicts = self
                    .verdicts
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                *verdicts
                    .entry((rule.clone(), verdict.to_owned()))
                    .or_insert(0) += 1;
            }
        }
        match event.kind {
            EventKind::ProcessDrift => {
                if let Some(drift) = &event.drift {
                    let mut counters = self
                        .drift
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    *counters
                        .entry((drift.reason.clone(), drift.scope.clone()))
                        .or_insert(0) += 1;
                }
            }
            EventKind::ContainerEscape => {
                if let Some(signal) = &event.signal {
                    let mut counters = self
                        .escape
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    *counters.entry(signal.clone()).or_insert(0) += 1;
                }
            }
            _ => {}
        }
    }

    /// One `firecracker_escape` finding. Counted here, not in `record_event`,
    /// so a repeated jail signal cannot double count.
    pub fn record_firecracker_finding(&self, detector: &str, severity: &str) {
        let mut counters = self
            .firecracker_findings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *counters
            .entry((detector.to_owned(), severity.to_owned()))
            .or_insert(0) += 1;
    }

    pub fn set_firecracker_enabled(&self, enabled: bool) {
        self.firecracker_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn set_firecracker_jails(&self, count: u64) {
        self.firecracker_jails.store(count, Ordering::Relaxed);
    }

    pub fn firecracker_jails(&self) -> u64 {
        self.firecracker_jails.load(Ordering::Relaxed)
    }

    /// F3 walks the kernel could not resolve; they are allowed (fail open).
    pub fn set_firecracker_walk_unknown(&self, count: u64) {
        self.firecracker_walk_unknown
            .store(count, Ordering::Relaxed);
    }

    /// Latest F3 walk-unknown counter from the kernel map.
    #[must_use]
    pub fn firecracker_walk_unknown(&self) -> u64 {
        self.firecracker_walk_unknown.load(Ordering::Relaxed)
    }

    pub fn set_firecracker_seccomp_disabled(&self, count: u64) {
        self.firecracker_seccomp_disabled
            .store(count, Ordering::Relaxed);
    }

    pub fn firecracker_seccomp_disabled(&self) -> u64 {
        self.firecracker_seccomp_disabled.load(Ordering::Relaxed)
    }

    pub fn inc_http_request(&self, path: &str, code: u16) {
        let mut counters = self
            .http_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *counters.entry((path.to_owned(), code)).or_insert(0) += 1;
    }

    /// Record one runtime mode switch. `scope` is `agent`, a policy name, or
    /// `break_glass` (DESIGN §16.1; break-glass is a mode switch too).
    pub fn record_mode_switch(&self, scope: &str) {
        let mut switches = self
            .mode_switches
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *switches.entry(scope.to_owned()).or_insert(0) += 1;
    }

    pub fn set_watched_inodes(&self, count: u64) {
        self.watched_inodes.store(count, Ordering::Relaxed);
    }

    pub fn set_ports(&self, listening: u64, unexpected: u64) {
        self.ports_listening.store(listening, Ordering::Relaxed);
        self.ports_unexpected.store(unexpected, Ordering::Relaxed);
    }

    pub fn set_port_counts(&self, counts: BTreeMap<(String, String, String), u64>) {
        *self
            .port_counts
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = counts;
    }

    /// `(kernel events, drops, would_block events)` for the shutdown summary.
    #[must_use]
    pub fn summary(&self) -> (u64, u64, u64) {
        let kernel = *self
            .kernel
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        (
            kernel.events,
            kernel.dropped,
            self.would_block.load(Ordering::Relaxed),
        )
    }

    pub fn set_modes(&self, modes: &oxmoat_core::modes::ModeState) {
        let live = LiveModes {
            agent: modes.agent.to_string(),
            policies: modes
                .policies
                .iter()
                .map(|(policy, mode)| (policy.clone(), mode.to_string()))
                .collect(),
            rules: modes
                .rules
                .iter()
                .filter_map(|slot| {
                    modes
                        .rule_modes
                        .get(&slot.rule)
                        .map(|mode| (slot.policy.clone(), slot.rule.clone(), mode.to_string()))
                })
                .collect(),
        };
        *self
            .live_modes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(live);
    }

    pub fn set_ports_json(&self, json: String) {
        *self
            .ports_json
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = json;
    }

    #[must_use]
    pub fn ports_json(&self) -> String {
        self.ports_json
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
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
            "oxmoat_kernel_blocked_total",
            "Kernel enforcement verdicts that denied the operation.",
            &[],
            kernel.blocked,
        );
        registry.counter(
            "oxmoat_kernel_killed_total",
            "Kernel enforcement verdicts that sent SIGKILL.",
            &[],
            kernel.killed,
        );
        registry.counter(
            "oxmoat_kernel_events_total",
            "Events recorded by the kernel STATS map.",
            &[],
            kernel.events,
        );
        registry.counter(
            "oxmoat_cgroup_egress_total",
            "Cgroup egress decisions recorded by the kernel STATS map.",
            &[],
            kernel.cgroup_egress,
        );
        registry.counter(
            "oxmoat_cgroup_device_total",
            "Cgroup device decisions recorded by the kernel STATS map.",
            &[],
            kernel.cgroup_device,
        );
        registry.counter(
            "oxmoat_cgroup_denied_total",
            "Cgroup decisions that denied the operation.",
            &[],
            kernel.cgroup_denied,
        );
        registry.counter(
            "oxmoat_kernel_path_truncated_total",
            "In-container paths the dentry walk could not complete.",
            &[],
            kernel.path_truncated,
        );
        registry.counter(
            "oxmoat_kernel_matches_total",
            "File-watch matches recorded by the kernel STATS map.",
            &[],
            kernel.matched,
        );
        let verdicts = self
            .verdicts
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if verdicts.is_empty() {
            // Keep the family visible before the first verdict. It is a
            // sentinel, not a rule: `rule="none"` never appears on an event.
            registry.counter(
                "oxmoat_verdicts_total",
                "Policy verdicts by rule and action (`rule=none` before the first verdict).",
                &[("rule", "none"), ("action", "observed")],
                0,
            );
        }
        for ((rule, action), count) in verdicts.iter() {
            registry.counter(
                "oxmoat_verdicts_total",
                "Policy verdicts by rule and action (`rule=none` before the first verdict).",
                &[("rule", rule), ("action", action)],
                *count,
            );
        }
        let drift = self
            .drift
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for ((reason, scope), count) in drift.iter() {
            registry.counter(
                "oxmoat_drift_total",
                "Process identities outside the baseline.",
                &[("reason", reason), ("scope", scope)],
                *count,
            );
        }
        let escape = self
            .escape
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for (signal, count) in escape.iter() {
            registry.counter(
                "oxmoat_container_escape_total",
                "Container-escape signals by name.",
                &[("signal", signal)],
                *count,
            );
        }
        if self.firecracker_enabled.load(Ordering::Relaxed) {
            registry.gauge(
                "oxmoat_firecracker_jails",
                "Firecracker jails currently tracked.",
                &[],
                self.firecracker_jails.load(Ordering::Relaxed) as f64,
            );
            registry.counter(
                "oxmoat_firecracker_walk_unknown_total",
                "F3 file walks that could not prove inside/outside (allowed, fail open).",
                &[],
                self.firecracker_walk_unknown.load(Ordering::Relaxed),
            );
            registry.gauge(
                "oxmoat_firecracker_seccomp_disabled",
                "Jailed VMM threads whose seccomp mode is not filter.",
                &[],
                self.firecracker_seccomp_disabled.load(Ordering::Relaxed) as f64,
            );
            let findings = self
                .firecracker_findings
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            for ((detector, severity), count) in findings.iter() {
                registry.counter(
                    "oxmoat_firecracker_findings_total",
                    "Firecracker escape findings by detector and severity.",
                    &[("detector", detector), ("severity", severity)],
                    *count,
                );
            }
        }
        let http = self
            .http_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for ((path, code), count) in http.iter() {
            registry.counter(
                "oxmoat_http_requests_total",
                "Health/metrics requests by path and status.",
                &[("path", path), ("code", &code.to_string())],
                *count,
            );
        }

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
        for (feature, method, _degraded) in &facts.attach_methods {
            let count = facts
                .feature_programs
                .iter()
                .find(|(name, _)| name == feature)
                .map_or(0, |(_, count)| *count);
            registry.gauge(
                "oxmoat_programs_attached",
                "Attached eBPF programs per feature and method.",
                &[("feature", feature), ("method", method)],
                count as f64,
            );
        }
        registry.gauge(
            "oxmoat_programs_attached_total",
            "Attached eBPF programs (all features).",
            &[],
            facts.programs_attached as f64,
        );
        for (feature, available) in &facts.feature_available {
            registry.gauge(
                "oxmoat_feature_available",
                "Whether a feature the policy needs can attach on this kernel.",
                &[("feature", feature)],
                if *available { 1.0 } else { 0.0 },
            );
        }
        for (feature, method) in &facts.attach_failures {
            registry.counter(
                "oxmoat_attach_failures_total",
                "Attach attempts that failed.",
                &[("feature", feature), ("method", method)],
                1,
            );
        }
        registry.gauge(
            "oxmoat_watched_inodes",
            "Inodes currently in the watch map.",
            &[],
            self.watched_inodes.load(Ordering::Relaxed) as f64,
        );
        registry.counter(
            "oxmoat_policy_load_errors_total",
            "Policy documents that failed to load.",
            &[("reason", "load")],
            facts.policy_load_errors,
        );
        {
            let switches = self
                .mode_switches
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if switches.is_empty() {
                registry.counter(
                    "oxmoat_mode_switches_total",
                    "Runtime mode switches by scope.",
                    &[("scope", "agent")],
                    0,
                );
            } else {
                for (scope, count) in switches.iter() {
                    registry.counter(
                        "oxmoat_mode_switches_total",
                        "Runtime mode switches by scope.",
                        &[("scope", scope)],
                        *count,
                    );
                }
            }
        }
        let port_counts = self
            .port_counts
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if port_counts.is_empty() {
            registry.gauge(
                "oxmoat_listening_ports",
                "Listening sockets by protocol, exposure and netns kind.",
                &[("proto", "all"), ("exposure", "all"), ("netns_kind", "all")],
                self.ports_listening.load(Ordering::Relaxed) as f64,
            );
        } else {
            for ((proto, exposure, kind), count) in port_counts.iter() {
                registry.gauge(
                    "oxmoat_listening_ports",
                    "Listening sockets by protocol, exposure and netns kind.",
                    &[
                        ("proto", proto),
                        ("exposure", exposure),
                        ("netns_kind", kind),
                    ],
                    *count as f64,
                );
            }
        }
        if self.gvisor_enabled.load(Ordering::Relaxed) {
            registry.gauge(
                "oxmoat_gvisor_connections",
                "Current gVisor sandbox connections.",
                &[],
                self.gvisor_connections.load(Ordering::Relaxed) as f64,
            );
            registry.counter(
                "oxmoat_gvisor_sandboxes_total",
                "gVisor sandboxes that completed the handshake.",
                &[],
                self.gvisor_sandboxes.load(Ordering::Relaxed),
            );
            let messages = self
                .gvisor_messages
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if messages.is_empty() {
                registry.counter(
                    "oxmoat_gvisor_messages_total",
                    "gVisor wire messages by point type.",
                    &[("type", "none")],
                    0,
                );
            } else {
                for (message_type, count) in messages.iter() {
                    registry.counter(
                        "oxmoat_gvisor_messages_total",
                        "gVisor wire messages by point type.",
                        &[("type", message_type)],
                        *count,
                    );
                }
            }
            registry.counter(
                "oxmoat_gvisor_dropped_total",
                "Points gVisor reported as dropped (sum of dropped_count deltas).",
                &[],
                self.gvisor_dropped.load(Ordering::Relaxed),
            );
            let errors = self
                .gvisor_decode_errors
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if errors.is_empty() {
                registry.counter(
                    "oxmoat_gvisor_decode_errors_total",
                    "gVisor messages that could not be decoded.",
                    &[("reason", "none")],
                    0,
                );
            } else {
                for (reason, count) in errors.iter() {
                    registry.counter(
                        "oxmoat_gvisor_decode_errors_total",
                        "gVisor messages that could not be decoded.",
                        &[("reason", reason)],
                        *count,
                    );
                }
            }
            registry.counter(
                "oxmoat_ssh_peer_lookups_skipped_total",
                "SSH events whose remote-host lookup was skipped by the lookup budget (rhost left empty).",
                &[],
                self.ssh_peer_lookups_skipped.load(Ordering::Relaxed),
            );
            registry.counter(
                "oxmoat_gvisor_unknown_messages_total",
                "Wire messages whose type this build does not know.",
                &[],
                self.gvisor_unknown.load(Ordering::Relaxed),
            );
            let refused = self
                .gvisor_refused
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            for (reason, count) in refused.iter() {
                registry.counter(
                    "oxmoat_gvisor_refused_total",
                    "Sandbox connections refused before the handshake.",
                    &[("reason", reason)],
                    *count,
                );
            }
        }
        registry.gauge(
            "oxmoat_ports_unexpected",
            "Wildcard listeners that match no allow entry.",
            &[],
            self.ports_unexpected.load(Ordering::Relaxed) as f64,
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
        let live = self
            .live_modes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        let rule_modes: Vec<(String, String, String)> = live
            .as_ref()
            .map_or_else(|| facts.rule_modes.clone(), |live| live.rules.clone());
        let requested_modes: Vec<(String, String)> = live.as_ref().map_or_else(
            || facts.requested_modes.clone(),
            |live| live.policies.clone(),
        );
        for (policy, rule, mode) in &rule_modes {
            registry.gauge(
                "oxmoat_mode",
                "Effective enforcement mode per policy and rule (always 1).",
                &[("policy", policy), ("rule", rule), ("mode", mode)],
                1.0,
            );
        }
        for (policy, mode) in &requested_modes {
            registry.gauge(
                "oxmoat_mode_requested",
                "Policy-level requested mode (always 1).",
                &[("policy", policy), ("mode", mode)],
                1.0,
            );
        }
        let agent_mode = live
            .as_ref()
            .map_or_else(|| facts.requested_mode.clone(), |live| live.agent.clone());
        registry.gauge(
            "oxmoat_agent_mode",
            "Agent-level enforcement mode (always 1).",
            &[("mode", &agent_mode)],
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
        EventKind::CompatSyscall => "compat_syscall",
        EventKind::File => "file",
        EventKind::Exec => "exec",
        EventKind::ContainerExec => "container_exec",
        EventKind::Exit => "exit",
        EventKind::SshAuth => "ssh_auth",
        EventKind::SshSession => "ssh_session",
        EventKind::Agent => "agent",
        EventKind::ProcessDrift => "process_drift",
        EventKind::ContainerEscape => "container_escape",
        EventKind::PortListen => "port_listen",
        EventKind::PortClose => "port_close",
        EventKind::Egress => "egress",
        EventKind::Device => "device",
        EventKind::Container => "container",
        EventKind::Process => "process",
        EventKind::Network => "network",
        EventKind::FirecrackerEscape => "firecracker_escape",
    }
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Observed => "observed",
        Action::Blocked => "blocked",
        Action::Killed => "killed",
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
    use oxmoat_core::event::Process;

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
            requested_mode: "audit".to_owned(),
            policies_loaded: 1,
            policy_load_errors: 0,
            programs_attached: 7,
            requested_modes: vec![("p".to_owned(), "audit".to_owned())],
            rule_modes: vec![("p".to_owned(), "r".to_owned(), "audit".to_owned())],
            feature_available: vec![("files".to_owned(), true)],
            attach_failures: Vec::new(),
            feature_programs: vec![("files".to_owned(), 6)],
            policy_rules: vec![("observe".to_owned(), 2)],
            attach_methods: vec![("files".to_owned(), "lsm".to_owned(), false)],
            enforce_methods: vec![("no-ptrace".to_owned(), "lsm".to_owned())],
            plan_json: "{}".to_owned(),
            start_time_seconds: 1,
        }
    }

    fn event() -> Event {
        let mut event = Event::new(
            EventKind::Exec,
            "h",
            Process {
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
        );
        event.severity = Some(Severity::Info);
        event.source = Some("tracepoint".to_owned());
        event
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
            cgroup_egress: 4,
            cgroup_device: 5,
            cgroup_denied: 3,
            path_truncated: 6,
        });
        let text = telemetry.render_metrics();
        assert!(text.contains("oxmoat_build_info{commit=\"abc1234\""));
        assert!(text.contains("oxmoat_events_total{action=\"observed\",kind=\"exec\",severity=\"info\",source=\"tracepoint\"} 1"));
        assert!(text.contains("oxmoat_events_dropped_total{reason=\"ringbuf\"} 2"));
        assert!(text.contains("oxmoat_events_dropped_total{reason=\"rate_limit\"} 3"));
        assert!(text.contains("oxmoat_kernel_blocked_total 1"));
        assert!(text.contains("oxmoat_cgroup_egress_total 4"));
        assert!(text.contains("oxmoat_cgroup_device_total 5"));
        assert!(text.contains("oxmoat_cgroup_denied_total 3"));
        assert!(text.contains("oxmoat_kernel_path_truncated_total 6"));
        assert!(!text.contains("oxmoat_verdicts_total{action=\"blocked\",rule=\"kernel\"}"));
        telemetry.record_mode_switch("agent");
        telemetry.record_mode_switch("break_glass");
        let text = telemetry.render_metrics();
        assert!(text.contains("oxmoat_mode_switches_total{scope=\"agent\"} 1"));
        assert!(text.contains("oxmoat_mode_switches_total{scope=\"break_glass\"} 1"));
        assert!(text.contains(
            "oxmoat_attach_method{degraded=\"false\",feature=\"files\",method=\"lsm\"} 1"
        ));
        assert!(text.contains("oxmoat_mode{mode=\"audit\",policy=\"p\",rule=\"r\"} 1"));
        assert!(text.contains("oxmoat_mode_requested{mode=\"audit\",policy=\"p\"} 1"));
        assert!(text.contains("oxmoat_agent_mode{mode=\"audit\"} 1"));
        assert!(oxmoat_core::metrics::validate_exposition(&text).is_ok());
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
