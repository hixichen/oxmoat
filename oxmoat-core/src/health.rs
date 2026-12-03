//! Liveness/readiness state machine shared by the agent and `/healthz` /
//! `/readyz` (DESIGN §17).
//!
//! Liveness is derived from the event loop's last tick: a loop that has not
//! ticked within [`DEFAULT_MAX_TICK_AGE_MS`] is stalled and answers 503.
//! Readiness starts false, becomes true once policies are loaded and the attach
//! plan has been applied, and becomes false again if the agent reports a fatal
//! problem.

/// Default liveness window: the event loop must tick at least this often.
pub const DEFAULT_MAX_TICK_AGE_MS: u64 = 10_000;

/// Lifecycle phase used by readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Startup,
    Ready,
    Degraded,
    Unhealthy,
}

impl Phase {
    /// Stable lowercase name used in health responses and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }
}

/// Result of a health or readiness probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub status: u16,
    pub body: String,
}

impl Probe {
    fn ok(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            body: body.into(),
        }
    }

    fn unavailable(body: impl Into<String>) -> Self {
        Self {
            status: 503,
            body: body.into(),
        }
    }
}

/// Pure liveness/readiness state. Timestamps are milliseconds from an
/// arbitrary monotonic origin supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthState {
    phase: Phase,
    reason: Option<String>,
    last_tick_ms: Option<u64>,
    max_tick_age_ms: u64,
}

impl HealthState {
    /// State in `Startup` whose liveness window is `max_tick_age_ms` milliseconds.
    #[must_use]
    pub const fn new(max_tick_age_ms: u64) -> Self {
        Self {
            phase: Phase::Startup,
            reason: None,
            last_tick_ms: None,
            max_tick_age_ms,
        }
    }

    /// The event loop advanced.
    pub const fn tick(&mut self, now_ms: u64) {
        self.last_tick_ms = Some(now_ms);
    }

    /// Policies are loaded and the attach plan is applied.
    pub fn ready(&mut self) {
        self.phase = Phase::Ready;
        self.reason = None;
    }

    /// A non-fatal problem: still serving, but readiness is false.
    pub fn degrade(&mut self, reason: impl Into<String>) {
        self.phase = Phase::Degraded;
        self.reason = Some(reason.into());
    }

    /// A fatal problem: the agent is about to stop.
    pub fn fail(&mut self, reason: impl Into<String>) {
        self.phase = Phase::Unhealthy;
        self.reason = Some(reason.into());
    }

    /// Current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Reason given to the last `degrade` or `fail` call.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Age of the last event-loop tick, or `None` before the first tick.
    #[must_use]
    pub const fn tick_age_ms(&self, now_ms: u64) -> Option<u64> {
        match self.last_tick_ms {
            Some(last) => Some(now_ms.saturating_sub(last)),
            None => None,
        }
    }

    /// Liveness: 200 while the event loop is ticking.
    #[must_use]
    pub fn healthz(&self, now_ms: u64) -> Probe {
        if self.phase == Phase::Unhealthy {
            return Probe::unavailable(format!(
                "unhealthy: {}\n",
                self.reason.as_deref().unwrap_or("fatal error")
            ));
        }
        match self.tick_age_ms(now_ms) {
            Some(age) if age <= self.max_tick_age_ms => Probe::ok("ok\n"),
            Some(age) => Probe::unavailable(format!("event loop stalled for {age} ms\n")),
            None => Probe::unavailable("event loop has not started\n"),
        }
    }

    /// Readiness: 200 only after the attach plan is applied.
    #[must_use]
    pub fn readyz(&self) -> Probe {
        match self.phase {
            Phase::Ready => Probe::ok("ready\n"),
            Phase::Startup => Probe::unavailable("starting\n"),
            Phase::Degraded => Probe::unavailable(format!(
                "degraded: {}\n",
                self.reason.as_deref().unwrap_or("degraded")
            )),
            Phase::Unhealthy => Probe::unavailable(format!(
                "unhealthy: {}\n",
                self.reason.as_deref().unwrap_or("fatal error")
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_is_live_after_the_first_tick_but_not_ready() {
        let mut health = HealthState::new(DEFAULT_MAX_TICK_AGE_MS);
        assert_eq!(health.healthz(0).status, 503);
        assert_eq!(health.readyz().status, 503);
        health.tick(1_000);
        assert_eq!(health.healthz(1_001).status, 200);
        assert_eq!(health.readyz().status, 503);
    }

    #[test]
    fn stale_event_loop_is_unhealthy() {
        let mut health = HealthState::new(DEFAULT_MAX_TICK_AGE_MS);
        health.tick(1_000);
        health.ready();
        assert_eq!(health.healthz(11_000).status, 200);
        let probe = health.healthz(11_001);
        assert_eq!(probe.status, 503);
        assert!(probe.body.contains("stalled"));
    }

    #[test]
    fn ready_after_the_plan_is_applied() {
        let mut health = HealthState::new(DEFAULT_MAX_TICK_AGE_MS);
        health.tick(1);
        health.ready();
        assert_eq!(health.readyz().status, 200);
    }

    #[test]
    fn degraded_and_failed_states_are_not_ready() {
        let mut health = HealthState::new(DEFAULT_MAX_TICK_AGE_MS);
        health.tick(1);
        health.degrade("no file hooks");
        assert_eq!(health.readyz().status, 503);
        assert!(health.readyz().body.contains("no file hooks"));
        assert_eq!(health.healthz(2).status, 200);
        health.fail("sink closed");
        assert_eq!(health.readyz().status, 503);
        assert_eq!(health.healthz(2).status, 503);
        assert!(health.healthz(2).body.contains("sink closed"));
    }
}
