//! Ring-buffer dispatch: decode -> enrich -> detect -> sink.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use oxmoat_common::{
    exec_flags, file_event_op, header_flags, source_name, ExecEvent, FileEvent, SshAuthEvent,
    SyscallEvent, CONTAINER_RULE_ID_BASE,
};
use oxmoat_core::caps::{AttachPlan, Capabilities};
use oxmoat_core::config::EventFormat;
use oxmoat_core::decode::{decode, Decoded};
use oxmoat_core::detect::{detect_with_filter, ExecObservation, ExecSessions};
use oxmoat_core::event::{
    bytes_to_string, file_op_name, join_child_path, would_block, Action, Container, Event,
    EventKind, ExecInfo, Parent, Process, Severity,
};
use oxmoat_core::policy::{CompiledPolicy, RuleAction, Scope};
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
}

#[derive(Debug, Clone)]
struct FileRuleInfo {
    name: String,
    severity: Severity,
    action: RuleAction,
    suppress: bool,
}

pub struct Handler {
    enricher: Enricher,
    sessions: ExecSessions,
    sink: Sink,
    file_rules: HashMap<u32, FileRuleInfo>,
    /// In-container path rules, keyed by `CONTAINER_RULE_ID_BASE | index`.
    container_rules: HashMap<u32, FileRuleInfo>,
    /// `SYSCALL_FILTER` -> strongest policy rule that asked for the syscall.
    syscall_rules: HashMap<u16, (String, RuleAction, Scope, bool)>,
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
    telemetry: Arc<Telemetry>,
}

impl Handler {
    pub fn new(
        compiled: &CompiledPolicy,
        host_pid_ns: u32,
        host_mnt_ns: u32,
        telemetry: Arc<Telemetry>,
        event_format: EventFormat,
    ) -> Result<Self> {
        let file_rules = compiled
            .file_rules
            .iter()
            .map(|rule| {
                (
                    rule.id,
                    FileRuleInfo {
                        name: rule.name.clone(),
                        severity: rule.severity,
                        action: rule.action,
                        suppress: rule.suppress,
                    },
                )
            })
            .collect();
        let mut syscall_rules = HashMap::new();
        for rule in &compiled.syscall_rules {
            let entry = syscall_rules
                .entry(rule.nr)
                .or_insert_with(|| (rule.rule.clone(), rule.action, rule.scope, rule.suppress));
            if entry.1 == RuleAction::Observe && rule.action != RuleAction::Observe {
                *entry = (rule.rule.clone(), rule.action, rule.scope, rule.suppress);
            }
        }
        let container_rules = compiled
            .container_path_rules
            .iter()
            .map(|rule| {
                (
                    CONTAINER_RULE_ID_BASE | u32::from(rule.index),
                    FileRuleInfo {
                        name: rule.name.clone(),
                        severity: rule.severity,
                        action: rule.action,
                        suppress: rule.suppress,
                    },
                )
            })
            .collect();
        let downgraded = compiled.downgraded_rules.iter().cloned().collect();
        Ok(Self {
            enricher: Enricher::new(),
            sessions: ExecSessions::new(),
            sink: Sink::new(&compiled.output, event_format)?,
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
        if let Err(err) = self.sink.write(event) {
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
        match decoded {
            Decoded::Exec(exec) => self.handle_exec(exec, compiled),
            Decoded::File(file) => self.handle_file(file, compiled, watch),
            Decoded::Syscall(syscall) => self.handle_syscall(syscall, compiled),
            Decoded::Fork(fork) => {
                self.sessions.on_fork(fork.hdr.pid, fork.child_pid);
                Ok(())
            }
            Decoded::Exit(exit) => {
                // The tracepoint fires per thread; only the thread-group leader
                // ends the process lifetime.
                if exit.hdr.tid == exit.hdr.pid {
                    self.sessions.on_exit(exit.hdr.pid);
                    self.enricher.forget(exit.hdr.pid);
                    if self.event_format == EventFormat::Tetragon {
                        // Tetragon consumers expect `process_exit`; the native
                        // schema does not emit exit records.
                        let process = self.enricher.process(&exit.hdr);
                        let host = self.enricher.host().to_owned();
                        let mut event = Event::new(EventKind::Exit, &host, process);
                        event.source = source_name(exit.hdr.source).map(str::to_owned);
                        event.container =
                            self.enricher.container(exit.hdr.pid).map(Container::from);
                        self.write_event(&event)?;
                    }
                }
                Ok(())
            }
            Decoded::SshAuth(auth) => self.handle_ssh_auth(auth),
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
        let break_glass = exec.hdr.flags & header_flags::BREAK_GLASS != 0;
        let mut event = Event::new(kind, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.break_glass = break_glass;
        event.source = source_name(exec.hdr.source).map(str::to_owned);
        event.container = container;
        event.exec = Some(ExecInfo {
            filename,
            argv,
            vpid,
            flags: exec.flags,
        });

        if let Some(finding) = finding {
            event.severity = Some(finding.severity);
            event.rule = Some("container-exec".to_owned());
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
                compiled.mode,
                self.downgraded.contains("container-exec"),
                break_glass,
            );
        }

        self.write_event(&event)?;
        if ssh_session {
            let identity = crate::ssh::identify(ppid);
            let mut session = Event::new(EventKind::SshSession, &host, session_process);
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

    /// G5: libpam result, correlated to the sshd login user and TCP peer.
    fn handle_ssh_auth(&mut self, auth: SshAuthEvent) -> Result<()> {
        if auth.hdr.pid == self.agent_tgid {
            return Ok(());
        }
        let process = self.enricher.process(&auth.hdr);
        let host = self.enricher.host().to_owned();
        let identity = crate::ssh::identify(auth.hdr.pid);
        let mut event = Event::new(EventKind::SshAuth, &host, process);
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
        let break_glass = syscall.hdr.flags & header_flags::BREAK_GLASS != 0;
        let mut event = Event::new(EventKind::Syscall, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.break_glass = break_glass;
        event.source = source_name(syscall.hdr.source).map(str::to_owned);
        event.container = container;
        let nr = u16::try_from(syscall.nr).ok();
        event.syscall = nr.and_then(|nr| self.arch.name(nr)).map(str::to_owned);
        event.args = Some(syscall.args);
        event.syscall_args =
            nr.and_then(|nr| describe_args(self.arch, nr, &syscall.args, &syscall.strs));
        if let Some(nr) = nr {
            if let Some((rule, action, scope, suppress)) = self.syscall_rules.get(&nr) {
                if *suppress {
                    return Ok(());
                }
                let mnt_ns = event.process.mnt_ns.unwrap_or(0);
                if scope.matches_mnt_ns(mnt_ns, self.host_mnt_ns) {
                    event.would_block = would_block(
                        blocked,
                        *action,
                        compiled.mode,
                        self.downgraded.contains(rule),
                        break_glass,
                    );
                    event.rule = Some(rule.clone());
                }
            }
        }
        self.write_event(&event)
    }

    fn handle_file(
        &mut self,
        file: FileEvent,
        compiled: &CompiledPolicy,
        watch: &mut FileWatch,
    ) -> Result<()> {
        // Only structural changes alter the inode set (cert rotation, config
        // replacement); plain reads/writes must not trigger a filesystem walk.
        self.dirty = matches!(
            file.op,
            file_event_op::CREATE | file_event_op::RENAME | file_event_op::UNLINK
        );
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
        let break_glass = file.hdr.flags & header_flags::BREAK_GLASS != 0;
        let mut event = Event::new(EventKind::File, &host, process);
        if blocked {
            event.action = Action::Blocked;
        }
        event.break_glass = break_glass;
        event.source = source_name(file.hdr.source).map(str::to_owned);
        event.op = Some(file_op_name(file.op).to_owned());
        event.severity = Some(rule.severity);
        event.would_block = would_block(
            blocked,
            rule.action,
            compiled.mode,
            self.downgraded.contains(&rule.name),
            break_glass,
        );
        event.rule = Some(rule.name);
        event.container = container;
        let mut path = bytes_to_string(&file.path);
        let named = matches!(
            file.op,
            file_event_op::CREATE | file_event_op::UNLINK | file_event_op::RENAME
        );
        if named && !path.is_empty() && !path.starts_with('/') {
            // The kernel carries the dentry name and the parent directory key
            // (DESIGN §5.4); a deleted file's own inode is already gone.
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
        self.write_event(&event)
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

    /// Emitted once when break-glass is engaged: the SIGUSR1 handler flips the
    /// shared flag and the pump reports it (WARN + `agent` event).
    pub fn break_glass_engaged(&mut self) -> Result<()> {
        tracing::warn!("break glass engaged; all enforcement verdicts disabled until restart");
        let process = self.agent_process();
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, process);
        event.severity = Some(Severity::High);
        event.rule = Some("break_glass".to_owned());
        event.message = Some("break glass engaged; enforcement disabled".to_owned());
        self.write_event(&event)
    }

    /// Periodic `agent` event (DESIGN §11).
    pub fn publish_stats(&self, kernel: KernelStats) {
        self.telemetry.set_kernel(crate::telemetry::KernelCounters {
            events: kernel.events,
            dropped: kernel.dropped,
            rate_limited: kernel.syscall_rate_limited,
            blocked: kernel.blocked,
            killed: kernel.killed,
            matched: kernel.matched,
        });
    }

    pub fn report_stats(&mut self, kernel: KernelStats) -> Result<()> {
        let process = self.agent_process();
        let host = self.enricher.host().to_owned();
        let mut event = Event::new(EventKind::Agent, &host, process);
        event.severity = Some(Severity::Info);
        event.message = Some(format!(
            "events_read={} decode_errors={} kernel_events={} kernel_drops={} watch_matches={} syscall_rate_limited={} blocked={} killed={}",
            self.events_read,
            self.decode_errors,
            kernel.events,
            kernel.dropped,
            kernel.matched,
            kernel.syscall_rate_limited,
            kernel.blocked,
            kernel.killed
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
            "agent stats"
        );
        self.write_event(&event)
    }
}
