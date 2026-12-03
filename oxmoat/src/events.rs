//! Ring-buffer dispatch: decode -> enrich -> detect -> sink.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use oxmoat_common::{
    exec_flags, file_event_op, header_flags, source_name, CompatSyscallEvent, ExecEvent, FileEvent,
    SshAuthEvent, SyscallEvent, CONTAINER_RULE_ID_BASE,
};
use oxmoat_core::baseline::{Baseline, DriftDedup, DriftReason, ProcessIdentity, ScopeKind};
use oxmoat_core::caps::{AttachPlan, Capabilities};
use oxmoat_core::config::EventFormat;
use oxmoat_core::decode::{decode, Decoded};
use oxmoat_core::detect::container_escape::{
    detect as detect_escape, ContainerEscape, Observation as EscapeObservation,
};
use oxmoat_core::detect::{detect_with_filter, ExecObservation, ExecSessions};
use oxmoat_core::event::{
    bytes_to_string, file_op_name, join_child_path, would_block, Action, Container, DriftInfo,
    Event, EventKind, ExecInfo, Parent, Process, Severity,
};
use oxmoat_core::firecracker::{Firecracker, JailTable};
use oxmoat_core::policy::{CompiledPolicy, Mode, RuleAction, Scope};
use oxmoat_core::ssh::{is_shell_name, is_sshd_comm};
use oxmoat_core::syscalls::{describe_args, Arch};

use crate::enrich::Enricher;
use crate::fswatch::FileWatch;
use crate::sinks::Sink;
use crate::telemetry::Telemetry;

#[derive(Debug, Clone, Copy, Default)]
pub struct KernelStats {
    pub events: u64,
    pub dropped: u64,
    pub matched: u64,
    pub syscall_rate_limited: u64,
    pub blocked: u64,
    pub killed: u64,
    pub cgroup_egress: u64,
    pub cgroup_device: u64,
    pub cgroup_denied: u64,
    /// In-container paths the dentry walk could not complete (DESIGN §5.4).
    pub path_truncated: u64,
    /// F3 file walks that could not prove inside/outside (fail open).
    pub firecracker_walk_unknown: u64,
}

#[derive(Debug, Clone)]
struct FileRuleInfo {
    name: String,
    severity: Severity,
    action: RuleAction,
    suppress: bool,
    policy: Option<String>,
    owner: Option<String>,
    runbook: Option<String>,
    enforce_method: Option<String>,
}

#[derive(Debug, Clone)]
struct SyscallInfo {
    rule: String,
    action: RuleAction,
    scope: Scope,
    suppress: bool,
    policy: Option<String>,
    owner: Option<String>,
    runbook: Option<String>,
    enforce_method: Option<String>,
}

/// Baseline drift state (DESIGN §20).
#[derive(Debug)]
pub struct DriftState {
    pub baseline: Baseline,
    pub dedup: DriftDedup,
    pub learn: bool,
    pub until: Option<std::time::Instant>,
    pub output: Option<std::path::PathBuf>,
    /// Throttle baseline rewrites during a learning window.
    pub last_write: Option<std::time::Instant>,
}

impl DriftState {
    fn identity(event: &Event, host_mnt_ns: u32) -> ProcessIdentity {
        let scope = match (host_mnt_ns, event.process.mnt_ns) {
            (host, Some(current)) if host != 0 && current != host => ScopeKind::Container,
            _ => ScopeKind::Host,
        };
        let exe = event
            .exec
            .as_ref()
            .map(|exec| exec.filename.clone())
            .or_else(|| event.process.exe.clone())
            .unwrap_or_else(|| event.process.comm.clone());
        let (exe_dev, exe_ino) = std::fs::metadata(&exe)
            .ok()
            .map(|meta| {
                use std::os::unix::fs::MetadataExt;
                (Some(meta.dev()), Some(meta.ino()))
            })
            .unwrap_or((None, None));
        ProcessIdentity {
            scope,
            exe,
            exe_dev,
            exe_ino,
            parent_exe: event.parent.as_ref().and_then(|parent| parent.exe.clone()),
            user: event.process.uid,
            container: event
                .container
                .as_ref()
                .map(|container| container.id.clone()),
        }
    }

    fn observe(
        &mut self,
        event: &Event,
        host_mnt_ns: u32,
    ) -> Option<(DriftReason, ProcessIdentity)> {
        if self.learn
            && self
                .until
                .is_some_and(|until| std::time::Instant::now() >= until)
        {
            self.learn = false;
            if let Some(path) = &self.output {
                match self.baseline.to_yaml_file(path) {
                    Ok(()) => {
                        tracing::info!(path = %path.display(), "learning window ended; baseline written")
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "writing the learned baseline failed")
                    }
                }
            }
        }
        let identity = Self::identity(event, host_mnt_ns);
        if self.learn {
            let added = self.baseline.learn(&identity);
            let due = added
                || self
                    .last_write
                    .is_none_or(|last| last.elapsed() >= std::time::Duration::from_secs(10));
            if due {
                if let Some(path) = &self.output {
                    if let Err(err) = self.baseline.to_yaml_file(path) {
                        tracing::warn!(error = %err, "writing the learned baseline failed");
                    }
                }
                self.last_write = Some(std::time::Instant::now());
            }
            return None;
        }
        let drift = self.baseline.check(&identity)?;
        if self.dedup.should_report(&identity, drift.reason) {
            Some((drift.reason, identity))
        } else {
            None
        }
    }
}

/// Runtime collaborators for [`Handler::new`].
pub struct HandlerSetup {
    pub telemetry: Arc<Telemetry>,
    pub event_format: EventFormat,
    pub modes: Arc<Mutex<oxmoat_core::modes::ModeState>>,
    pub sink: Arc<Mutex<Sink>>,
    pub escape: ContainerEscape,
    pub drift: Option<DriftState>,
    pub firecracker: Firecracker,
    /// Startup `/proc` scan: jails that predate this agent.
    pub firecracker_table: JailTable,
    pub firecracker_scan_us: u64,
}

pub struct Handler {
    enricher: Enricher,
    sessions: ExecSessions,
    file_rules: HashMap<u32, FileRuleInfo>,
    /// In-container path rules, keyed by `CONTAINER_RULE_ID_BASE | index`.
    container_rules: HashMap<u32, FileRuleInfo>,
    /// `SYSCALL_FILTER` -> strongest policy rule that asked for the syscall.
    syscall_rules: HashMap<u16, SyscallInfo>,
    /// Rules the attach plan downgraded to observe; their events carry
    /// `would_block` even in enforce mode (DESIGN §14.2).
    downgraded: HashSet<String>,
    host_pid_ns: u32,
    host_mnt_ns: u32,
    event_format: EventFormat,
    arch: Arch,
    agent_tgid: u32,
    events_read: u64,
    decode_errors: u64,
    dirty: bool,
    /// Last comm reported for a pid, to keep the pre-exec image name for
    /// tracepoint exec records (DESIGN §5.1).
    exec_comm: HashMap<u32, String>,
    modes: Arc<Mutex<oxmoat_core::modes::ModeState>>,
    escape: ContainerEscape,
    drift: Option<DriftState>,
    firecracker: crate::firecracker::State,
    ssh_peer_limiter: oxmoat_core::ssh::PeerLookupLimiter,
    sink: Arc<Mutex<Sink>>,
    telemetry: Arc<Telemetry>,
}

impl Handler {
    pub fn new(
        compiled: &CompiledPolicy,
        host_pid_ns: u32,
        host_mnt_ns: u32,
        setup: HandlerSetup,
    ) -> Result<Self> {
        let HandlerSetup {
            telemetry,
            event_format,
            modes,
            sink,
            escape,
            drift,
            firecracker,
            firecracker_table,
            firecracker_scan_us,
        } = setup;
        let policy_meta: HashMap<String, (Option<String>, Option<String>)> = compiled
            .policies
            .iter()
            .map(|info| {
                (
                    info.name.clone(),
                    (info.owner.clone(), info.runbook.clone()),
                )
            })
            .collect();
        let meta = |policy: &str| policy_meta.get(policy).cloned().unwrap_or((None, None));
        let file_rules = compiled
            .file_rules
            .iter()
            .map(|rule| {
                let policy = compiled.rule_policies.get(&rule.name).cloned();
                let (owner, runbook) = meta(policy.as_deref().unwrap_or_default());
                (
                    rule.id,
                    FileRuleInfo {
                        name: rule.name.clone(),
                        severity: rule.severity,
                        action: rule.action,
                        suppress: rule.suppress,
                        policy,
                        owner,
                        runbook,
                        enforce_method: compiled.enforce_methods.get(&rule.name).cloned(),
                    },
                )
            })
            .collect();
        let mut syscall_rules: HashMap<u16, SyscallInfo> = HashMap::new();
        for rule in &compiled.syscall_rules {
            let policy = compiled.rule_policies.get(&rule.rule).cloned();
            let (owner, runbook) = meta(policy.as_deref().unwrap_or_default());
            let candidate = SyscallInfo {
                rule: rule.rule.clone(),
                action: rule.action,
                scope: rule.scope,
                suppress: rule.suppress,
                policy,
                owner,
                runbook,
                enforce_method: compiled.enforce_methods.get(&rule.rule).cloned(),
            };
            match syscall_rules.get(&rule.nr) {
                Some(existing)
                    if existing.action != RuleAction::Observe
                        || candidate.action == RuleAction::Observe => {}
                _ => {
                    syscall_rules.insert(rule.nr, candidate);
                }
            }
        }
        let container_rules = compiled
            .container_path_rules
            .iter()
            .map(|rule| {
                let policy = compiled.rule_policies.get(&rule.name).cloned();
                let (owner, runbook) = meta(policy.as_deref().unwrap_or_default());
                (
                    CONTAINER_RULE_ID_BASE | u32::from(rule.index),
                    FileRuleInfo {
                        name: rule.name.clone(),
                        severity: rule.severity,
                        action: rule.action,
                        suppress: rule.suppress,
                        policy,
                        owner,
                        runbook,
                        enforce_method: compiled.enforce_methods.get(&rule.name).cloned(),
                    },
                )
            })
            .collect();
        let downgraded = compiled.downgraded_rules.iter().cloned().collect();
        Ok(Self {
            enricher: Enricher::new(),
            sessions: ExecSessions::new(),
            file_rules,
            container_rules,
            syscall_rules,
            downgraded,
            host_pid_ns,
            host_mnt_ns,
            event_format,
            arch: compiled.arch,
            agent_tgid: std::process::id(),
            events_read: 0,
            decode_errors: 0,
            dirty: false,
            exec_comm: HashMap::new(),
            modes,
            escape,
            drift,
            ssh_peer_limiter: oxmoat_core::ssh::PeerLookupLimiter::new(std::time::Instant::now()),
            firecracker: crate::firecracker::State::new(
                firecracker,
                host_mnt_ns,
                host_pid_ns,
                firecracker_table,
                firecracker_scan_us,
            ),
            sink,
            telemetry,
        })
    }

    /// Whether a file event asked for a watch rescan.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// Number of decoded kernel records since startup.
    pub fn events_read(&self) -> u64 {
        self.events_read
    }

    /// Size of the /proc enrichment cache, for the metrics endpoint.
    pub fn cache_entries(&self) -> usize {
        self.enricher.len()
    }

    /// Record the event in the metrics registry, then write it to the sinks.
    fn write_event(&mut self, event: &Event) -> Result<()> {
        self.telemetry.record_event(event);
        self.telemetry
            .set_process_cache_entries(self.enricher.len());
        let result = self
            .sink
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .write(event);
        if let Err(err) = result {
            self.telemetry.inc_sink_error();
            return Err(err);
        }
        Ok(())
    }

    #[tracing::instrument(level = "trace", skip_all, name = "decode_and_dispatch")]
    pub fn handle(
        &mut self,
        bytes: &[u8],
        compiled: &CompiledPolicy,
        watch: &mut FileWatch,
    ) -> Result<()> {
        self.events_read += 1;
        let decoded = match decode(bytes) {
            Ok(decoded) => decoded,
            Err(err) => {
                self.decode_errors += 1;
                tracing::debug!(error = %err, "decode error");
                return Ok(());
            }
        };
        tracing::trace!(kind = decoded.kind(), "decoded kernel event");
        self.sweep_firecracker()?;
        match decoded {
            Decoded::Exec(exec) => self.handle_exec(exec, compiled),
            Decoded::File(file) => self.handle_file(file, compiled, watch),
            Decoded::Syscall(syscall) => self.handle_syscall(syscall, compiled),
            Decoded::CompatSyscall(compat) => self.handle_compat(compat, compiled),
            Decoded::Fork(fork) => {
                self.sessions.on_fork(fork.hdr.pid, fork.child_pid);
                if let Some(finding) = self.firecracker.observe_fork(fork.hdr.pid, fork.child_pid) {
                    let process = self.enricher.process(&fork.hdr);
                    self.emit_firecracker(&finding, process)?;
                }
                Ok(())
            }
            Decoded::Exit(exit) => {
                // The tracepoint fires per thread; only the thread-group leader
                // ends the process lifetime.
                if exit.hdr.tid == exit.hdr.pid {
                    self.sessions.on_exit(exit.hdr.pid);
                    self.enricher.forget(exit.hdr.pid);
                    self.exec_comm.remove(&exit.hdr.pid);
                    self.firecracker_remove(exit.hdr.pid);
                    if self.event_format == EventFormat::Tetragon {
                        // Tetragon consumers expect `process_exit`; the native
                        // schema does not emit exit records.
                        let process = self.enricher.process(&exit.hdr);
                        let host = self.enricher.host().to_owned();
                        let mut event = Event::new(EventKind::Exit, &host, process);
                        event.mode = Some(self.current_agent_mode());
                        event.source = source_name(exit.hdr.source).map(str::to_owned);
                        event.container =
                            self.enricher.container(exit.hdr.pid).map(Container::from);
                        self.write_event(&event)?;
                    }
                }
                Ok(())
            }
            Decoded::Egress(egress) => self.handle_egress(egress),
            Decoded::Device(device) => self.handle_device(device),
            Decoded::SshAuth(auth) => self.handle_ssh_auth(auth),
            Decoded::Firecracker(record) => {
                let process = self.enricher.process(&record.hdr);
                let blocked = record.hdr.action == oxmoat_common::Action::Blocked as u8;
                let host = self.enricher.host().to_owned();
                let mut event = Event::new(EventKind::FirecrackerEscape, &host, process.clone());
                event.process = process;
                event.mode = Some(self.current_agent_mode());
                if let Some(finding) = self.firecracker.observe_kernel(
                    &event,
                    record.signal,
                    record.detail1,
                    record.detail2,
                    blocked,
                ) {
                    self.emit_firecracker(&finding, event.process.clone())?;
                }
                Ok(())
            }
            // `ssh_session` is produced in user space from exec events.
            _ => Ok(()),
        }
    }

    fn handle_exec(&mut self, exec: ExecEvent, compiled: &CompiledPolicy) -> Result<()> {
        let pid = exec.hdr.pid;
        // The process image changed; cached /proc data from before the exec is
        // stale even though the pid is the same.
        self.enricher.forget(pid);
        let process = self.enricher.process(&exec.hdr);
        let ppid = process.ppid;

        let mut parent_comm = bytes_to_string(&exec.parent_comm);
        if parent_comm.is_empty() {
            parent_comm = self.enricher.comm(ppid);
        }
        let parent_exe = self.enricher.exe(ppid);
        let (proc_vpid, proc_pid_ns) = self.enricher.namespaces(pid);
        let (_, parent_pid_ns) = self.enricher.namespaces(ppid);
        // Kernel attribution wins; /proc is only the fallback for offsets that
        // could not be resolved from BTF.
        let vpid = if exec.vpid != 0 { exec.vpid } else { proc_vpid };
        let pid_ns = if exec.hdr.pid_ns != 0 {
            exec.hdr.pid_ns
        } else {
            proc_pid_ns
        };
        let host_pid_ns = if self.host_pid_ns != 0 {
            self.host_pid_ns
        } else {
            self.enricher.host_pid_ns()
        };
        let kernel_from_outside = exec.flags & exec_flags::FROM_OUTSIDE != 0;

        let filename = bytes_to_string(&exec.filename);
        let filename = if filename.is_empty() {
            process.exe.clone().unwrap_or_default()
        } else {
            filename
        };
        let exec_filename = filename.clone();
        let argv = self.enricher.argv(pid);
        let container = self.enricher.container(pid).map(Container::from);

        let observation = ExecObservation {
            pid,
            ppid,
            vpid,
            pid_ns,
            parent_pid_ns,
            host_pid_ns,
            parent_comm: parent_comm.clone(),
            exe: process.exe.clone(),
            kernel_from_outside,
        };
        let finding = detect_with_filter(&observation, &compiled.container_exec);

        let kind = if finding.is_some() {
            EventKind::ContainerExec
        } else {
            EventKind::Exec
        };
        let host = self.enricher.host().to_owned();
        let ssh_session = is_sshd_comm(&parent_comm) && is_shell_name(&filename);
        let session_process = process.clone();
        let blocked = exec.hdr.action == oxmoat_common::Action::Blocked as u8;
        // The kernel sets ENFORCED_RULE when the rule resolved to enforce at
        // decision time; a mode switch before the record is read must not turn
        // a blocked record into an audit one (DESIGN §16.1).
        let enforced = blocked || exec.hdr.flags & header_flags::ENFORCED_RULE != 0;
        let break_glass = exec.hdr.flags & header_flags::BREAK_GLASS != 0;
        let mut event = Event::new(kind, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.mode = Some(compiled.mode);
        event.break_glass = break_glass;
        if break_glass {
            event.reason = Some("break_glass".to_owned());
        }
        event.source = source_name(exec.hdr.source).map(str::to_owned);
        event.container = container;
        // The LSM `bprm_check` hook fires before the new image is installed;
        // report the *new* image name and keep the pre-exec comm as history
        // (DESIGN §5.1).
        let new_comm = std::path::Path::new(&filename)
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default()
            .to_owned();
        if !new_comm.is_empty() {
            if let Some(previous) = self.exec_comm.insert(pid, new_comm.clone()) {
                if previous != new_comm {
                    event.previous_comm = Some(previous);
                }
            }
            if new_comm != event.process.comm {
                event
                    .previous_comm
                    .get_or_insert_with(|| event.process.comm.clone());
                event.process.comm = new_comm;
            }
        }
        let interp = oxmoat_core::event::bytes_to_string(&exec.interp);
        event.exec = Some(ExecInfo {
            filename,
            argv,
            vpid,
            flags: exec.flags,
            interp: (!interp.is_empty() && interp != exec_filename).then_some(interp),
        });
        // Every exec inside a `container_exec` session carries its id
        // (DESIGN §24.3 exec-session audit). Non-session processes have none.
        if let Some(id) = self.sessions.get(pid) {
            event.exec_session_id = Some(id);
        }

        if let Some(finding) = finding {
            event.severity = Some(finding.severity);
            event.rule = Some("container-exec".to_owned());
            let exec_mode = self
                .modes
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .rule_mode("container-exec");
            event.mode = Some(oxmoat_core::event::effective_event_mode(
                enforced,
                break_glass,
                exec_mode,
            ));
            event.policy = compiled.rule_policies.get("container-exec").cloned();
            event.enforce_method = compiled.enforce_methods.get("container-exec").cloned();
            if let Some(policy) = &event.policy {
                if let Some(info) = compiled.policies.iter().find(|info| &info.name == policy) {
                    event.owner = info.owner.clone();
                    event.runbook = info.runbook.clone();
                }
            }
            event.via = Some(finding.via.as_str().to_owned());
            event.parent = Some(Parent {
                pid: Some(ppid),
                comm: parent_comm,
                exe: parent_exe,
            });
            event.exec_session_id = Some(self.sessions.assign(pid));
            event.would_block = would_block(
                blocked,
                compiled.container_exec.action,
                exec_mode,
                self.downgraded.contains("container-exec"),
                break_glass,
            );
        }

        self.write_event(&event)?;
        self.observe_drift(&event)?;
        self.detect_escape(&event)?;
        let findings = self.firecracker.observe_exec(&event, blocked);
        for finding in findings {
            self.emit_firecracker(&finding, event.process.clone())?;
        }
        if ssh_session {
            let with_peer = self.ssh_peer_lookup_allowed();
            let identity = crate::ssh::identify(ppid, with_peer);
            let mut session = Event::new(EventKind::SshSession, &host, session_process);
            session.mode = Some(self.current_agent_mode());
            session.source = source_name(exec.hdr.source).map(str::to_owned);
            session.rule = Some("ssh-session".to_owned());
            session.severity = Some(Severity::Info);
            session.user = identity.user;
            session.rhost = identity.rhost;
            session.message = Some("interactive shell started under sshd".to_owned());
            self.write_event(&session)?;
        }
        // An exec seen at the LSM `bprm_check` hook fires before the new image is installed,
        // so the /proc snapshot taken above can still describe the old image (comm/cmdline of
        // e.g. `env` before it execs `cat`). Drop it; the next event re-reads /proc.
        self.enricher.forget(pid);
        Ok(())
    }

    /// Take one TCP-peer lookup from the per-agent budget, counting a skip.
    fn ssh_peer_lookup_allowed(&mut self) -> bool {
        let allowed = self.ssh_peer_limiter.allow(std::time::Instant::now());
        if !allowed {
            self.telemetry.inc_ssh_peer_lookup_skipped();
        }
        allowed
    }

    /// G5: libpam result, correlated to the sshd login user and TCP peer.
    fn handle_ssh_auth(&mut self, auth: SshAuthEvent) -> Result<()> {
        if auth.hdr.pid == self.agent_tgid {
            return Ok(());
        }
        let process = self.enricher.process(&auth.hdr);
        let host = self.enricher.host().to_owned();
        let with_peer = self.ssh_peer_lookup_allowed();
        let identity = crate::ssh::identify(auth.hdr.pid, with_peer);
        let mut event = Event::new(EventKind::SshAuth, &host, process);
        event.mode = Some(self.current_agent_mode());
        event.source = source_name(auth.hdr.source).map(str::to_owned);
        event.rule = Some("ssh-auth".to_owned());
        event.severity = Some(Severity::Info);
        event.pam_func = Some(crate::ssh::pam_func_name(auth.func).to_owned());
        event.pam_retval = Some(auth.retval);
        event.result = Some(if auth.retval == 0 {
            "success".to_owned()
        } else {
            "failure".to_owned()
        });
        event.user = identity.user;
        event.rhost = identity.rhost;
        self.write_event(&event)
    }

    #[tracing::instrument(
        level = "trace",
        skip_all,
        fields(pid = syscall.hdr.pid, nr = syscall.nr)
    )]
    fn handle_syscall(&mut self, syscall: SyscallEvent, compiled: &CompiledPolicy) -> Result<()> {
        // Defence in depth: the kernel drops agent tgid records, but an event
        // produced before CONFIG was written must not leak into the sink.
        if syscall.hdr.pid == self.agent_tgid {
            return Ok(());
        }
        let process = self.enricher.process(&syscall.hdr);
        let container = self
            .enricher
            .container(syscall.hdr.pid)
            .map(Container::from);
        let host = self.enricher.host().to_owned();
        let blocked = syscall.hdr.action == oxmoat_common::Action::Blocked as u8;
        let enforced = blocked || syscall.hdr.flags & header_flags::ENFORCED_RULE != 0;
        let break_glass = syscall.hdr.flags & header_flags::BREAK_GLASS != 0;
        let mut event = Event::new(EventKind::Syscall, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.mode = Some(compiled.mode);
        event.break_glass = break_glass;
        if break_glass {
            event.reason = Some("break_glass".to_owned());
        }
        event.source = source_name(syscall.hdr.source).map(str::to_owned);
        event.container = container;
        let nr = u16::try_from(syscall.nr).ok();
        let name = nr.and_then(|nr| self.arch.name(nr));
        event.syscall = name.map(str::to_owned);
        event.args = Some(syscall.args);
        // Argument decoders are keyed by the canonical (native) name/number.
        let native_nr = name.and_then(|name| self.arch.nr(name)).or(nr);
        event.syscall_args =
            native_nr.and_then(|nr| describe_args(self.arch, nr, &syscall.args, &syscall.strs));
        if let Some(key) = nr {
            if let Some(info) = self.syscall_rules.get(&key) {
                if info.suppress {
                    return Ok(());
                }
                let mnt_ns = event.process.mnt_ns.unwrap_or(0);
                if info.scope.matches_mnt_ns(mnt_ns, self.host_mnt_ns) {
                    let syscall_mode = self
                        .modes
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .rule_mode(&info.rule);
                    let downgraded = self.downgraded.contains(&info.rule);
                    event.would_block =
                        would_block(blocked, info.action, syscall_mode, downgraded, break_glass);
                    if event.would_block && downgraded && !break_glass {
                        event.reason = Some("downgraded".to_owned());
                    }
                    event.rule = Some(info.rule.clone());
                    event.mode = Some(oxmoat_core::event::effective_event_mode(
                        enforced,
                        break_glass,
                        syscall_mode,
                    ));
                    event.policy.clone_from(&info.policy);
                    event.enforce_method.clone_from(&info.enforce_method);
                    event.owner.clone_from(&info.owner);
                    event.runbook.clone_from(&info.runbook);
                }
            }
        }
        self.detect_escape(&event)?;
        let finding = self.firecracker.observe_syscall(&event, blocked);
        self.write_event(&event)?;
        if let Some(finding) = finding {
            self.emit_firecracker(&finding, event.process.clone())?;
        }
        Ok(())
    }

    /// One 32-bit compat syscall (DESIGN §23.2). There is no name and no
    /// per-number rule: the built-in `builtin-no-32bit` rule owns the event.
    fn handle_compat(
        &mut self,
        syscall: CompatSyscallEvent,
        compiled: &CompiledPolicy,
    ) -> Result<()> {
        if syscall.hdr.pid == self.agent_tgid {
            return Ok(());
        }
        let process = self.enricher.process(&syscall.hdr);
        let container = self
            .enricher
            .container(syscall.hdr.pid)
            .map(Container::from);
        let host = self.enricher.host().to_owned();
        let blocked = syscall.hdr.action == oxmoat_common::Action::Blocked as u8;
        let killed = syscall.hdr.action == oxmoat_common::Action::Killed as u8;
        let enforced = blocked || killed || syscall.hdr.flags & header_flags::ENFORCED_RULE != 0;
        let break_glass = syscall.hdr.flags & header_flags::BREAK_GLASS != 0;
        let rule = &compiled.compat_guard.rule;
        let rule_mode = self
            .modes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .rule_mode(rule);
        let downgraded = self.downgraded.contains(rule);
        let mut event = Event::new(EventKind::CompatSyscall, &host, process);
        event.severity = Some(Severity::Medium);
        event.source = source_name(syscall.hdr.source).map(str::to_owned);
        event.container = container;
        event.syscall_nr = Some(syscall.nr);
        event.arch = Some(compiled.arch.to_string());
        event.rule = Some(rule.clone());
        event.policy = Some("builtin".to_owned());
        event.break_glass = break_glass;
        if killed {
            event.action = Action::Killed;
        } else if blocked {
            event.action = Action::Blocked;
        }
        event.would_block = would_block(
            blocked || killed,
            compiled.compat_guard.action,
            rule_mode,
            downgraded,
            break_glass,
        );
        if event.would_block && downgraded && !break_glass {
            event.reason = Some("downgraded".to_owned());
        } else if break_glass {
            event.reason = Some("break_glass".to_owned());
        }
        event.mode = Some(oxmoat_core::event::effective_event_mode(
            enforced,
            break_glass,
            rule_mode,
        ));
        event.enforce_method = compiled.enforce_methods.get(rule).cloned();
        self.write_event(&event)
    }

    fn handle_file(
        &mut self,
        file: FileEvent,
        _compiled: &CompiledPolicy,
        watch: &mut FileWatch,
    ) -> Result<()> {
        // Only structural changes alter the inode set (cert rotation, config
        // replacement); plain reads/writes must not trigger a filesystem walk.
        self.dirty = matches!(
            file.op,
            file_event_op::CREATE | file_event_op::RENAME | file_event_op::UNLINK
        );
        // Diagnostic, not a rule match: the in-container walk hit its bound
        // and prefix rules could not be evaluated (DESIGN §5.4). It has no
        // rule id, so it must not fall through to the unknown-rule drop.
        if file.op == file_event_op::PATH_TRUNCATED {
            let process = self.enricher.process(&file.hdr);
            let container = self.enricher.container(file.hdr.pid).map(Container::from);
            let host = self.enricher.host().to_owned();
            let mut event = Event::new(EventKind::File, &host, process);
            event.source = source_name(file.hdr.source).map(str::to_owned);
            event.op = Some(file_op_name(file.op).to_owned());
            event.severity = Some(Severity::Info);
            event.mode = Some(self.current_agent_mode());
            event.container = container;
            event.message = Some(
                "in-container path exceeds the dentry-walk bounds; prefix rules were not \
                 evaluated"
                    .to_owned(),
            );
            return self.write_event(&event);
        }
        let rule = self
            .file_rules
            .get(&file.rule_id)
            .or_else(|| self.container_rules.get(&file.rule_id))
            .cloned();
        let Some(rule) = rule else {
            tracing::debug!(
                rule_id = file.rule_id,
                "file event for an unknown rule id; dropped"
            );
            return Ok(());
        };
        if rule.suppress {
            return Ok(());
        }
        let process = self.enricher.process(&file.hdr);
        let container = self.enricher.container(file.hdr.pid).map(Container::from);
        let host = self.enricher.host().to_owned();
        let blocked = file.hdr.action == oxmoat_common::Action::Blocked as u8;
        let enforced = blocked || file.hdr.flags & header_flags::ENFORCED_RULE != 0;
        let break_glass = file.hdr.flags & header_flags::BREAK_GLASS != 0;
        let mut event = Event::new(EventKind::File, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.break_glass = break_glass;
        if break_glass {
            event.reason = Some("break_glass".to_owned());
        }
        event.source = source_name(file.hdr.source).map(str::to_owned);
        event.op = Some(file_op_name(file.op).to_owned());
        event.severity = Some(rule.severity);
        let rule_mode = self
            .modes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .rule_mode(&rule.name);
        let downgraded = self.downgraded.contains(&rule.name);
        event.would_block = would_block(blocked, rule.action, rule_mode, downgraded, break_glass);
        if event.would_block && downgraded && !break_glass {
            event.reason = Some("downgraded".to_owned());
        }
        event.mode = Some(oxmoat_core::event::effective_event_mode(
            enforced,
            break_glass,
            rule_mode,
        ));
        event.rule = Some(rule.name);
        event.policy.clone_from(&rule.policy);
        event.enforce_method.clone_from(&rule.enforce_method);
        event.owner.clone_from(&rule.owner);
        event.runbook.clone_from(&rule.runbook);
        event.container = container;
        let mut path = bytes_to_string(&file.path);
        if !path.is_empty() && !path.starts_with('/') {
            // The kernel carried the dentry name and the (parent) directory
            // key: create/unlink/rename and a read matched through the parent
            // after rotation (DESIGN §5.4). A deleted file's own inode is
            // already gone, so the parent is the only resolvable side.
            if let Some(parent) = watch.resolve_path(file.dev, file.ino) {
                path = join_child_path(&parent, &path);
            }
        } else if path.is_empty() {
            if let Some(resolved) = watch.resolve_path(file.dev, file.ino) {
                path = resolved;
            }
        }
        if !path.is_empty() {
            event.path = Some(path);
        }
        self.detect_escape(&event)?;
        self.write_event(&event)
    }

    /// Sampled cgroup egress decision (DESIGN §24.3). The kernel sends one
    /// record per 64 decisions, so this is never the event stream's hot path.
    fn handle_egress(&mut self, egress: oxmoat_common::EgressEvent) -> Result<()> {
        let process = self.enricher.process(&egress.hdr);
        let host = self.enricher.host().to_owned();
        let blocked = egress.action == oxmoat_common::rule_action::BLOCK as u8;
        let mut event = Event::new(EventKind::Egress, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.mode = Some(if blocked {
            Mode::Enforce
        } else {
            self.current_agent_mode()
        });
        event.severity = Some(Severity::Medium);
        event.rule = Some("egress".to_owned());
        event.source = Some("cgroup".to_owned());
        event.net = Some(oxmoat_core::event::NetInfo {
            family: format!("ipv{}", egress.family),
            proto: match egress.proto {
                oxmoat_common::egress_proto::TCP => "tcp".to_owned(),
                oxmoat_common::egress_proto::UDP => "udp".to_owned(),
                _ => "any".to_owned(),
            },
            addr: format_addr(egress.family, &egress.addr),
            port: egress.port,
        });
        self.write_event(&event)
    }

    /// Sampled cgroup device decision (DESIGN §24.3).
    fn handle_device(&mut self, device: oxmoat_common::DeviceEvent) -> Result<()> {
        let process = self.enricher.process(&device.hdr);
        let host = self.enricher.host().to_owned();
        let blocked = device.action == oxmoat_common::rule_action::BLOCK as u8;
        let mut event = Event::new(EventKind::Device, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.mode = Some(if blocked {
            Mode::Enforce
        } else {
            self.current_agent_mode()
        });
        event.severity = Some(Severity::Medium);
        event.rule = Some("device".to_owned());
        event.source = Some("cgroup".to_owned());
        event.device = Some(oxmoat_core::event::DeviceInfo {
            kind: if device.major == 0 {
                "any".to_owned()
            } else {
                "node".to_owned()
            },
            major: device.major,
            minor: device.minor,
            access: access_name(device.access),
        });
        self.write_event(&event)
    }

    fn current_agent_mode(&self) -> Mode {
        self.modes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .agent
    }

    /// Emit a `container_escape` event when an observation matches a signal
    /// (DESIGN §21). Never blocks by itself; blocking stays with the rule.
    fn detect_escape(&mut self, event: &Event) -> Result<()> {
        if !self.escape.enabled {
            return Ok(());
        }
        let mnt_ns = event.process.mnt_ns.unwrap_or(0);
        let in_container = event.container.is_some()
            || (mnt_ns != 0 && self.host_mnt_ns != 0 && mnt_ns != self.host_mnt_ns);
        let observation = EscapeObservation {
            in_container,
            mnt_ns,
            host_mnt_ns: self.host_mnt_ns,
            pid_ns: event.process.pid_ns.unwrap_or(0),
            host_pid_ns: self.host_pid_ns,
            container_id: event
                .container
                .as_ref()
                .map(|container| container.id.clone()),
            syscall: event.syscall.clone(),
            path: event
                .path
                .clone()
                .or_else(|| event.exec.as_ref().map(|exec| exec.filename.clone())),
            target_outside_pid_ns: false,
        };
        let Some(finding) = detect_escape(&observation, &self.escape) else {
            return Ok(());
        };
        let host = self.enricher.host().to_owned();
        let mut escape = Event::new(EventKind::ContainerEscape, &host, event.process.clone());
        escape.mode = Some(self.current_agent_mode());
        escape.severity = Some(finding.signal.severity());
        escape.rule = Some("container-escape".to_owned());
        escape.signal = Some(finding.signal.as_str().to_owned());
        escape.detail = Some(finding.detail.clone());
        escape.container = event.container.clone();
        tracing::warn!(
            signal = finding.signal.as_str(),
            detail = %finding.detail,
            pid = event.process.pid,
            "container escape signal"
        );
        self.write_event(&escape)
    }

    /// Drain periodic jail state (seccomp, namespaces) into events.
    fn sweep_firecracker(&mut self) -> Result<()> {
        let findings = self.firecracker.maybe_rescan();
        if !findings.is_empty() {
            tracing::debug!(
                scan_us = self.firecracker.last_scan_us(),
                jails = self.firecracker.table().len(),
                "firecracker jail rescan"
            );
        }
        for finding in findings {
            let process = Process {
                pid: finding.jail.tgid,
                ppid: 0,
                tid: None,
                comm: "firecracker".to_owned(),
                exe: None,
                uid: Some(finding.jail.uid),
                gid: Some(finding.jail.gid),
                cmdline: None,
                cgroup_id: finding.jail.cgroup_id,
                pid_ns: Some(finding.jail.pid_ns).filter(|ns| *ns != 0),
                mnt_ns: Some(finding.jail.mnt_ns).filter(|ns| *ns != 0),
            };
            self.emit_firecracker(&finding, process)?;
        }
        self.telemetry
            .set_firecracker_jails(self.firecracker.table().len() as u64);
        Ok(())
    }

    fn firecracker_remove(&mut self, tgid: u32) {
        if self.firecracker.table().by_tgid(tgid).is_some() {
            self.firecracker.remove(tgid);
            tracing::debug!(pid = tgid, "jailed VMM exited");
        }
        self.telemetry
            .set_firecracker_jails(self.firecracker.table().len() as u64);
    }

    fn emit_firecracker(
        &mut self,
        finding: &crate::firecracker::Finding,
        process: Process,
    ) -> Result<()> {
        let host = self.enricher.host().to_owned();
        let event =
            crate::firecracker::event_for(&host, process, finding, self.current_agent_mode());
        self.telemetry.record_firecracker_finding(
            finding.finding.signal.as_str(),
            &finding.finding.severity().to_string(),
        );
        self.telemetry
            .set_firecracker_jails(self.firecracker.table().len() as u64);
        self.telemetry
            .set_firecracker_seccomp_disabled(self.firecracker.seccomp_disabled());
        tracing::warn!(
            signal = finding.finding.signal.as_str(),
            jail = %finding.jail.id,
            pid = event.process.pid,
            detail = %finding.finding.detail,
            "firecracker escape signal"
        );
        self.write_event(&event)
    }

    /// Compare an exec against the baseline (DESIGN §20).
    fn observe_drift(&mut self, event: &Event) -> Result<()> {
        let Some(state) = self.drift.as_mut() else {
            return Ok(());
        };
        let Some((reason, identity)) = state.observe(event, self.host_mnt_ns) else {
            return Ok(());
        };
        let host = self.enricher.host().to_owned();
        let mut drift = Event::new(EventKind::ProcessDrift, &host, event.process.clone());
        drift.mode = Some(self.current_agent_mode());
        drift.severity = Some(Severity::High);
        drift.rule = Some("baseline".to_owned());
        drift.detail = Some(format!(
            "process identity outside the baseline ({reason:?})"
        ));
        drift.drift = Some(DriftInfo {
            reason: match reason {
                DriftReason::NewExe => "new_exe",
                DriftReason::NewParent => "new_parent",
                DriftReason::NewUser => "new_user",
                DriftReason::ExeReplaced => "exe_replaced",
            }
            .to_owned(),
            scope: match identity.scope {
                ScopeKind::Host => "host",
                ScopeKind::Container => "container",
            }
            .to_owned(),
            exe: identity.exe.clone(),
            parent_exe: identity.parent_exe.clone(),
            user: identity.user,
            container: identity.container.clone(),
        });
        drift.container = event.container.clone();
        tracing::warn!(
            reason = ?reason,
            exe = %identity.exe,
            "process drift"
        );
        self.write_event(&drift)
    }

    fn agent_process(&self) -> Process {
        Process {
            pid: std::process::id(),
            ppid: 0,
            tid: None,
            comm: "oxmoat".to_owned(),
            exe: std::env::current_exe()
                .ok()
                .map(|path| path.to_string_lossy().into_owned()),
            uid: None,
            gid: None,
            cmdline: None,
            cgroup_id: None,
            pid_ns: None,
            mnt_ns: None,
        }
    }

    /// One `agent` event describing the probed capabilities and the attach
    /// plan chosen from them (DESIGN §14.1).
    pub fn capabilities(&mut self, caps: &Capabilities, plan: &AttachPlan) -> Result<()> {
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, self.agent_process());
        event.mode = Some(self.current_agent_mode());
        event.severity = Some(Severity::Info);
        event.rule = Some("capabilities".to_owned());
        event.message = Some(
            serde_json::to_string(&serde_json::json!({
                "capabilities": caps,
                "plan": plan,
            }))
            .context("serializing capabilities")?,
        );
        tracing::info!(plan = %oxmoat_core::caps::summary(plan), "capabilities and attach plan");
        self.write_event(&event)
    }

    /// One `agent` event at startup with the policy hashes and modes.
    pub fn started(
        &mut self,
        policies: &[oxmoat_core::policy::PolicyInfo],
        mode: Mode,
    ) -> Result<()> {
        let process = self.agent_process();
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, process);
        event.mode = Some(mode);
        event.severity = Some(Severity::Info);
        event.rule = Some("started".to_owned());
        event.message = Some(
            serde_json::json!({
                "policies": policies
                    .iter()
                    .map(|policy| serde_json::json!({
                        "name": policy.name,
                        "mode": policy.mode.to_string(),
                        "sha256": policy.sha256,
                        "source": policy.source,
                    }))
                    .collect::<Vec<_>>(),
                "mode": mode.to_string(),
            })
            .to_string(),
        );
        self.write_event(&event)
    }

    /// Emitted once when break-glass is engaged: the SIGUSR1 handler flips the
    /// shared flag and the pump reports it (WARN + `agent` event).
    pub fn break_glass_engaged(&mut self) -> Result<()> {
        // The SIGUSR1 handler logs the single WARN line (OBSERVABILITY.md);
        // this only emits the agent event. One signal must produce one log.
        let process = self.agent_process();
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, process);
        // Break-glass reports audit: nothing is enforced until restart.
        event.mode = Some(Mode::Audit);
        event.severity = Some(Severity::High);
        event.rule = Some("break_glass".to_owned());
        event.reason = Some("break_glass".to_owned());
        event.message = Some("break glass engaged; enforcement disabled".to_owned());
        self.write_event(&event)
    }

    /// Periodic `agent` event (DESIGN §11).
    pub fn publish_stats(&self, kernel: KernelStats) {
        self.telemetry
            .set_firecracker_walk_unknown(kernel.firecracker_walk_unknown);
        self.telemetry.set_kernel(crate::telemetry::KernelCounters {
            events: kernel.events,
            dropped: kernel.dropped,
            rate_limited: kernel.syscall_rate_limited,
            blocked: kernel.blocked,
            killed: kernel.killed,
            matched: kernel.matched,
            cgroup_egress: kernel.cgroup_egress,
            cgroup_device: kernel.cgroup_device,
            cgroup_denied: kernel.cgroup_denied,
            path_truncated: kernel.path_truncated,
        });
    }

    /// Final `agent` `stopped` event (both event formats) carrying the same
    /// summary as the shutdown log line (OBSERVABILITY.md).
    pub fn stopped(
        &mut self,
        uptime_secs: u64,
        exit_reason: &str,
        events: u64,
        drops: u64,
        would_block: u64,
    ) -> Result<()> {
        let process = self.agent_process();
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, process);
        event.mode = Some(self.current_agent_mode());
        event.severity = Some(Severity::Info);
        event.rule = Some("stopped".to_owned());
        event.message = Some(
            serde_json::json!({
                "uptime_secs": uptime_secs,
                "exit_reason": exit_reason,
                "kernel_events": events,
                "drops": drops,
                "would_block": would_block,
                "programs_detached": true,
            })
            .to_string(),
        );
        self.write_event(&event)
    }

    pub fn report_stats(&mut self, kernel: KernelStats) -> Result<()> {
        let process = self.agent_process();
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, process);
        event.mode = Some(self.current_agent_mode());
        event.severity = Some(Severity::Info);
        event.message = Some(format!(
            "events_read={} decode_errors={} kernel_events={} kernel_drops={} watch_matches={} syscall_rate_limited={} blocked={} killed={} path_truncated={}",
            self.events_read,
            self.decode_errors,
            kernel.events,
            kernel.dropped,
            kernel.matched,
            kernel.syscall_rate_limited,
            kernel.blocked,
            kernel.killed,
            kernel.path_truncated
        ));
        tracing::debug!(
            events_read = self.events_read,
            decode_errors = self.decode_errors,
            kernel_events = kernel.events,
            kernel_drops = kernel.dropped,
            watch_matches = kernel.matched,
            syscall_rate_limited = kernel.syscall_rate_limited,
            blocked = kernel.blocked,
            killed = kernel.killed,
            path_truncated = kernel.path_truncated,
            "agent stats"
        );
        self.write_event(&event)
    }
}

fn format_addr(family: u8, addr: &[u8; 16]) -> String {
    if family == 4 {
        format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3])
    } else {
        let mut out = String::new();
        for (index, chunk) in addr.chunks(2).enumerate() {
            if index > 0 {
                out.push(':');
            }
            out.push_str(&format!("{:x}", u16::from_be_bytes([chunk[0], chunk[1]])));
        }
        out
    }
}

fn access_name(access: u32) -> String {
    const READ: u32 = 1;
    const WRITE: u32 = 2;
    const MKNOD: u32 = 4;
    let mut parts = Vec::new();
    if access & READ != 0 {
        parts.push("read");
    }
    if access & WRITE != 0 {
        parts.push("write");
    }
    if access & MKNOD != 0 {
        parts.push("mknod");
    }
    if parts.is_empty() {
        "any".to_owned()
    } else {
        parts.join(",")
    }
}
