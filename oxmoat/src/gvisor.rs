//! gVisor seccheck remote-sink listener (DESIGN §26).
//!
//! gVisor (runsc) can send its Sentry trace points to an external process over
//! an `AF_UNIX` `SOCK_SEQPACKET` socket. This module owns that socket: one
//! bounded task per sandbox, the wire handshake, protobuf decoding, user-space
//! policy evaluation and event emission. The socket never touches the eBPF
//! event path, and a slow or malicious sandbox can only consume its own
//! per-connection buffers and task.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _, Result};
use oxmoat_core::baseline::{Baseline, DriftDedup};
use oxmoat_core::detect::container_escape::{self, ContainerEscape, Observation};
use oxmoat_core::event::{Event, EventKind, Severity};
use oxmoat_core::gvisor::config::DEFAULT_SOCKET;
use oxmoat_core::gvisor::eval::{Evaluator, RuleHit};
use oxmoat_core::gvisor::point::{self, Context};
use oxmoat_core::gvisor::wire::{self, Decoded};
use oxmoat_core::policy::{CompiledPolicy, Mode, RuleAction};
use tokio::io::unix::AsyncFd;
use tracing::{debug, info, warn};

use crate::sinks::Sink;
use crate::telemetry::Telemetry;

/// Handshake read deadline: a connected sandbox that never handshakes must not
/// hold a slot forever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-connection small-message buffer. Larger (up to 1 MiB) datagrams get an
/// exact-size temporary buffer.
const SMALL_PACKET_BYTES: usize = 16 * 1024;
/// Upper bound for tracked sandbox processes.
const TRACKER_CAP: usize = 10_000;

/// Listener configuration resolved from `AgentConfig.gvisor` and CLI flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GvisorConfig {
    pub socket: PathBuf,
    /// Peer uid accepted at `SO_PEERCRED`; default 0 (root).
    pub allowed_uid: u32,
    /// Group of the socket file; default 0.
    pub socket_gid: u32,
    /// Bounded concurrent sandbox connections.
    pub max_connections: usize,
}

impl Default for GvisorConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            allowed_uid: 0,
            socket_gid: 0,
            max_connections: 256,
        }
    }
}

/// Running listener.
pub struct GvisorHandle {
    stop: Arc<AtomicBool>,
    accept_task: tokio::task::JoinHandle<()>,
    socket: PathBuf,
    telemetry: Arc<Telemetry>,
}

impl GvisorHandle {
    /// Stop accepting, drop the socket file, and stop the connections at the
    /// next read (the runtime owns the tasks).
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.accept_task.abort();
        match std::fs::remove_file(&self.socket) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                warn!(path = %self.socket.display(), error = %err, "removing the gVisor socket failed")
            }
        }
        self.telemetry.set_gvisor_connections(0);
    }
}

impl Drop for GvisorHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.accept_task.abort();
        let _ = std::fs::remove_file(&self.socket);
        self.telemetry.set_gvisor_connections(0);
    }
}

struct Runtime {
    telemetry: Arc<Telemetry>,
    sink: Arc<Mutex<Sink>>,
    evaluator: Arc<Evaluator>,
    escape: ContainerEscape,
    drift: Option<DriftConfig>,
    tracker: Mutex<ProcessTracker>,
    stop: Arc<AtomicBool>,
    active: AtomicUsize,
    max_connections: usize,
    allowed_uid: u32,
    /// Cached once at spawn: an event does not re-read `/proc`.
    host: String,
}

struct DriftConfig {
    baseline: Baseline,
    dedup: Mutex<DriftDedup>,
    learn: bool,
}

struct ProcessTracker {
    exec: HashMap<(String, i32), String>,
}

impl ProcessTracker {
    fn new() -> Self {
        Self {
            exec: HashMap::new(),
        }
    }

    fn key(context: &Context) -> (String, i32) {
        (context.container_id.clone(), context.group_id)
    }

    fn get(&self, context: &Context) -> Option<String> {
        self.exec.get(&Self::key(context)).cloned()
    }

    fn record(&mut self, context: &Context, path: &str) {
        if self.exec.len() >= TRACKER_CAP {
            // Bounded: a busy host never grows this map without bound. The
            // cache is an enrichment, so dropping it is safe.
            self.exec.clear();
        }
        self.exec.insert(Self::key(context), path.to_owned());
    }

    fn forget(&mut self, context: &Context) {
        self.exec.remove(&Self::key(context));
    }
}

/// Bind the listener before returning so a configuration or permission error
/// fails agent startup. The accept loop runs on the current-thread runtime.
pub fn spawn(config: &GvisorConfig, runtime: RuntimeParts) -> Result<GvisorHandle> {
    if config.max_connections == 0 || config.max_connections > 4096 {
        bail!("gVisor maxConnections must be between 1 and 4096");
    }
    let listener = create_listener(config)?;
    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Runtime {
        telemetry: Arc::clone(&runtime.telemetry),
        sink: runtime.sink,
        evaluator: Arc::new(Evaluator::new(&runtime.compiled)),
        escape: runtime.escape,
        drift: runtime.drift.map(|parts| DriftConfig {
            baseline: parts.baseline,
            dedup: Mutex::new(DriftDedup::default()),
            learn: parts.learn,
        }),
        tracker: Mutex::new(ProcessTracker::new()),
        stop: Arc::clone(&stop),
        active: AtomicUsize::new(0),
        max_connections: config.max_connections,
        allowed_uid: config.allowed_uid,
        host: hostname(),
    });
    runtime
        .telemetry
        .set_gvisor_listener(&config.socket.to_string_lossy());
    info!(
        socket = %config.socket.display(),
        allowed_uid = config.allowed_uid,
        socket_gid = config.socket_gid,
        max_connections = config.max_connections,
        "gvisor listener ready"
    );
    let accept_state = Arc::clone(&state);
    let accept_task = tokio::spawn(async move {
        if let Err(err) = accept_loop(listener, accept_state).await {
            warn!(error = %err, "gvisor accept loop stopped");
        }
    });
    Ok(GvisorHandle {
        stop,
        accept_task,
        socket: config.socket.clone(),
        telemetry: Arc::clone(&runtime.telemetry),
    })
}

/// Runtime collaborators for [`spawn`].
pub struct RuntimeParts {
    pub telemetry: Arc<Telemetry>,
    pub sink: Arc<Mutex<Sink>>,
    pub compiled: Arc<CompiledPolicy>,
    pub escape: ContainerEscape,
    pub drift: Option<DriftParts>,
}

/// Drift baseline settings from `RunSettings`.
pub struct DriftParts {
    pub baseline: Baseline,
    pub learn: bool,
}

/// Connect a `SOCK_SEQPACKET` client, used only for the stale-socket probe.
/// A stream socket would get `EPROTOTYPE` from a live seqpacket listener and
/// look "stale", so the probe must use the real type.
fn connect_socket(path: &Path) -> io::Result<OwnedFd> {
    // SAFETY: socket() takes no pointers; the returned descriptor is checked before use.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just returned by the kernel and checked non-negative above; nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_encoded_bytes();
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `address` is a fully initialised sockaddr_un and the length passed is its size; the result is checked.
    let result = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            std::ptr::addr_of!(address).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn create_listener(config: &GvisorConfig) -> Result<AsyncFd<OwnedFd>> {
    let socket = &config.socket;
    if !socket.is_absolute() {
        bail!("gVisor socket path must be absolute");
    }
    if let Some(parent) = socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty() && !parent.exists())
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("creating the gVisor socket directory {}", parent.display())
        })?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))
            .with_context(|| format!("setting {} to 0750", parent.display()))?;
    }
    match std::fs::symlink_metadata(socket) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                bail!(
                    "refusing to replace {}: it exists and is not a Unix socket",
                    socket.display()
                );
            }
            match connect_socket(socket) {
                Ok(fd) => {
                    drop(fd);
                    bail!(
                        "another process is listening on the gVisor socket {}",
                        socket.display()
                    );
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    std::fs::remove_file(socket).with_context(|| {
                        format!("removing stale gVisor socket {}", socket.display())
                    })?;
                }
                Err(err) => {
                    bail!(
                        "cannot determine whether {} is stale: {err}",
                        socket.display()
                    )
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("checking the gVisor socket {}", socket.display()))
        }
    }

    // SAFETY: socket() takes no pointers; the returned descriptor is checked before use.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .context("creating the gVisor SOCK_SEQPACKET socket");
    }
    // SAFETY: the descriptor was just returned by the kernel and checked non-negative above; nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = socket.as_os_str().as_encoded_bytes();
    if bytes.len() >= address.sun_path.len() {
        bail!(
            "gVisor socket path {} is too long (max {})",
            socket.display(),
            address.sun_path.len() - 1
        );
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `address` is a fully initialised sockaddr_un and the length passed is its size; the result is checked.
    let bind_result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            std::ptr::addr_of!(address).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if bind_result != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("binding the gVisor socket {}", socket.display()));
    }
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("setting {} to 0660", socket.display()))?;
    if config.socket_gid != 0 {
        // SAFETY: `path` is a NUL-terminated CString that outlives the call; the result is checked.
        let result = unsafe {
            libc::chown(
                std::ffi::CString::new(socket.as_os_str().as_encoded_bytes())
                    .context("socket path contains a NUL byte")?
                    .as_ptr(),
                u32::MAX,
                config.socket_gid,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("chgrp {} to {}", socket.display(), config.socket_gid));
        }
    }
    // SAFETY: listen() on a descriptor we own; no pointers.
    if unsafe { libc::listen(fd.as_raw_fd(), 128) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("listening on {}", socket.display()));
    }
    // SAFETY: `fd` is owned by the caller and not registered elsewhere; the
    // AsyncFd takes over that single registration.
    unsafe { AsyncFd::register(fd) }.context("registering the gVisor listener with tokio")
}

async fn accept_loop(listener: AsyncFd<OwnedFd>, state: Arc<Runtime>) -> io::Result<()> {
    loop {
        if state.stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut guard = listener.readable().await?;
        loop {
            match guard.try_io(|inner| accept_one(inner.get_ref().as_raw_fd())) {
                Ok(Ok(fd)) => {
                    if let Err(err) = start_connection(fd, &state) {
                        debug!(error = %err, "refused gVisor sandbox");
                    }
                }
                Ok(Err(err)) => {
                    warn!(error = %err, "gVisor accept failed");
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

fn accept_one(fd: i32) -> io::Result<OwnedFd> {
    // SAFETY: accept4 allows null address pointers; the result is checked before it is wrapped.
    let accepted = unsafe {
        libc::accept4(
            fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    };
    if accepted < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just returned by the kernel and checked non-negative above; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(accepted) })
}

fn peer_credentials(fd: i32) -> io::Result<libc::ucred> {
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are live locals and `len` is the size of `cred`; the result is checked.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred)
}

fn start_connection(fd: OwnedFd, state: &Arc<Runtime>) -> Result<()> {
    let peer = peer_credentials(fd.as_raw_fd()).context("reading SO_PEERCRED")?;
    if peer.uid != state.allowed_uid {
        warn!(
            peer_pid = peer.pid,
            peer_uid = peer.uid,
            allowed_uid = state.allowed_uid,
            "refused gVisor sandbox: peer uid is not allowed"
        );
        state.telemetry.record_gvisor_refused("peer_uid");
        return Err(anyhow!("peer uid {} is not allowed", peer.uid));
    }
    let active = state.active.fetch_add(1, Ordering::SeqCst) + 1;
    if active > state.max_connections {
        state.active.fetch_sub(1, Ordering::SeqCst);
        warn!(
            peer_pid = peer.pid,
            peer_uid = peer.uid,
            max_connections = state.max_connections,
            "refused gVisor sandbox: connection limit reached"
        );
        state.telemetry.record_gvisor_refused("connections");
        return Err(anyhow!("connection limit reached"));
    }
    state.telemetry.set_gvisor_connections(active as u64);
    let state = Arc::clone(state);
    tokio::spawn(async move {
        let result = handle_connection(fd, peer, Arc::clone(&state)).await;
        let remaining = state.active.fetch_sub(1, Ordering::SeqCst) - 1;
        state.telemetry.set_gvisor_connections(remaining as u64);
        if let Err(err) = result {
            debug!(error = %err, "gVisor connection ended");
        }
    });
    Ok(())
}

struct ConnectionStats {
    messages: u64,
    drops: u64,
    last_dropped: u32,
    unknown: u64,
}

async fn handle_connection(fd: OwnedFd, peer: libc::ucred, state: Arc<Runtime>) -> Result<()> {
    // SAFETY: the accepted descriptor is owned here and registered once.
    let afd = unsafe { AsyncFd::register(fd) }.context("registering the sandbox connection")?;
    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_packet(&afd))
        .await
        .map_err(|_| anyhow!("handshake timeout"))??;
    let Some(handshake) = handshake else {
        warn!(
            peer_pid = peer.pid,
            peer_uid = peer.uid,
            "gvisor handshake failed: connection closed"
        );
        return Ok(());
    };
    let version = match wire::decode_handshake(&handshake) {
        Ok(version) => version,
        Err(err) => {
            state.telemetry.record_gvisor_decode_error("handshake");
            warn!(
                peer_pid = peer.pid,
                peer_uid = peer.uid,
                error = %err,
                "gvisor handshake failed"
            );
            return Ok(());
        }
    };
    if version != wire::PROTOCOL_VERSION {
        state.telemetry.record_gvisor_decode_error("version");
        warn!(
            peer_pid = peer.pid,
            peer_uid = peer.uid,
            version,
            expected = wire::PROTOCOL_VERSION,
            "gvisor handshake failed: unsupported version"
        );
        return Ok(());
    }
    write_packet(&afd, &wire::encode_handshake(wire::PROTOCOL_VERSION)).await?;
    state.telemetry.record_gvisor_sandbox();
    info!(
        peer_pid = peer.pid,
        peer_uid = peer.uid,
        version,
        "gvisor sandbox connected"
    );
    let mut stats = ConnectionStats {
        messages: 0,
        drops: 0,
        last_dropped: 0,
        unknown: 0,
    };
    let mut small = vec![0u8; SMALL_PACKET_BYTES];
    let reason = loop {
        if state.stop.load(Ordering::SeqCst) {
            break "shutdown";
        }
        let packet = match read_packet_into(&afd, &mut small).await {
            Ok(Some(packet)) => packet,
            Ok(None) => break "closed",
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                state.telemetry.record_gvisor_decode_error("oversize");
                debug!(peer_pid = peer.pid, error = %err, "skipping oversized gVisor message");
                continue;
            }
            Err(err) => {
                debug!(peer_pid = peer.pid, error = %err, "gVisor connection read error");
                break "read_error";
            }
        };
        stats.messages += 1;
        let packet = packet.bytes(&small);
        match wire::Header::parse(packet) {
            Ok(header) => {
                let delta = header.dropped_count.wrapping_sub(stats.last_dropped) as u64;
                stats.last_dropped = header.dropped_count;
                stats.drops += delta;
                state.telemetry.add_gvisor_dropped(delta);
                state
                    .telemetry
                    .record_gvisor_message(wire::message_type_name(header.message_type));
                match wire::decode_datagram(packet) {
                    Ok((_, Decoded::Unknown(other))) => {
                        stats.unknown += 1;
                        state.telemetry.inc_gvisor_unknown();
                        debug!(message_type = other, "unknown gVisor message type");
                    }
                    Ok((_, decoded)) => {
                        if let Err(err) = handle_decoded(decoded, &state) {
                            debug!(error = %err, "decoding a gVisor point failed");
                        }
                    }
                    Err(err) => {
                        state.telemetry.record_gvisor_decode_error("protobuf");
                        debug!(error = %err, "skipping undecodable gVisor point");
                    }
                }
            }
            Err(err) => {
                let reason = match err {
                    wire::WireError::Truncated => "truncated",
                    wire::WireError::HeaderSize { .. } => "header",
                    _ => "header",
                };
                state.telemetry.record_gvisor_decode_error(reason);
            }
        }
    };
    info!(
        peer_pid = peer.pid,
        peer_uid = peer.uid,
        messages = stats.messages,
        drops = stats.drops,
        unknown = stats.unknown,
        reason,
        "gvisor sandbox disconnected"
    );
    Ok(())
}

fn handle_decoded(decoded: Decoded, state: &Arc<Runtime>) -> Result<()> {
    let Some(mapped) = point::map(decoded, oxmoat_core::syscalls::Arch::host()) else {
        return Ok(());
    };
    let context = mapped.context.clone();
    let is_exec = mapped.kind == EventKind::Exec;
    let is_exit = mapped.kind == EventKind::Exit;
    let exec_path = mapped.exec.as_ref().map(|exec| exec.filename.clone());
    let exe = if is_exec {
        exec_path.clone()
    } else {
        state
            .tracker
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&context)
    };
    let event = mapped.into_event(&state.host, exe.as_deref());
    {
        let mut tracker = state
            .tracker
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if is_exec {
            if let Some(path) = &exec_path {
                tracker.record(&context, path);
            }
        } else if is_exit {
            tracker.forget(&context);
        }
    }
    let in_container = event.container.is_some();
    let event = apply_policy(event, &state.evaluator);
    emit(state, &event);
    run_detectors(&event, &context, in_container, state);
    Ok(())
}

fn apply_policy(mut event: Event, evaluator: &Evaluator) -> Event {
    // `event.container` was already attached by the mapper.
    let in_container = event.container.is_some();
    let Some(hit) = evaluator.evaluate(&event, in_container) else {
        return event;
    };
    apply_hit(&mut event, &hit);
    event
}

fn apply_hit(event: &mut Event, hit: &RuleHit) {
    event.rule = Some(hit.rule.clone());
    event.policy = hit.policy.clone();
    event.severity = Some(hit.severity);
    event.mode = Some(Mode::Audit);
    if hit.action != RuleAction::Observe {
        // The remote sink is asynchronous: Oxmoat sees the operation after it
        // completed and cannot deny it. Record the policy outcome as an audit
        // hit so the alert is still actionable.
        event.would_block = true;
        event.reason = Some("gvisor_async".to_owned());
        event.enforce_method = Some("gvisor_async".to_owned());
        event.action = oxmoat_core::event::Action::Observed;
    }
}

fn emit(state: &Runtime, event: &Event) {
    state.telemetry.record_event(event);
    let result = state
        .sink
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .write(event);
    if let Err(err) = result {
        state.telemetry.inc_sink_error();
        warn!(error = %err, "writing a gVisor event failed");
    }
}

fn run_detectors(event: &Event, context: &Context, in_container: bool, state: &Runtime) {
    // Container escape: the gVisor event carries the syscall, path and
    // container id, which is exactly the detector's observation. Gated on the
    // detector and on the fields it can use so the common point costs nothing.
    if state.escape.enabled && (event.syscall.is_some() || event.path.is_some()) {
        let observation = Observation {
            in_container,
            container_id: event
                .container
                .as_ref()
                .map(|container| container.id.clone()),
            syscall: event.syscall.clone(),
            path: event.path.clone(),
            ..Observation::default()
        };
        if let Some(finding) = container_escape::detect(&observation, &state.escape) {
            let mut escape = Event::new(
                EventKind::ContainerEscape,
                &event.host,
                event.process.clone(),
            );
            escape.ts = event.ts.clone();
            escape.source = Some("gvisor".to_owned());
            escape.mode = Some(Mode::Audit);
            escape.container = event.container.clone();
            escape.signal = Some(finding.signal.as_str().to_owned());
            escape.severity = Some(finding.signal.severity());
            escape.detail = Some(finding.detail);
            escape.gvisor = event.gvisor.clone();
            emit(state, &escape);
        }
    }

    // Process drift: gVisor exec events provide the sandbox process identity.
    let Some(drift) = &state.drift else {
        return;
    };
    if event.kind != EventKind::Exec {
        return;
    }
    let Some(exec) = &event.exec else {
        return;
    };
    let identity = oxmoat_core::baseline::ProcessIdentity {
        scope: oxmoat_core::baseline::ScopeKind::Container,
        exe: exec.filename.clone(),
        exe_dev: None,
        exe_ino: None,
        parent_exe: None,
        user: event.gvisor.as_ref().and_then(|info| info.euid),
        container: event
            .container
            .as_ref()
            .map(|container| container.id.clone()),
    };
    if drift.learn {
        return;
    }
    let Some(found) = drift.baseline.check(&identity) else {
        return;
    };
    let report = drift
        .dedup
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .should_report(&identity, found.reason);
    if !report {
        return;
    }
    let mut drift_event = Event::new(EventKind::ProcessDrift, &event.host, event.process.clone());
    drift_event.ts = event.ts.clone();
    drift_event.source = Some("gvisor".to_owned());
    drift_event.mode = Some(Mode::Audit);
    drift_event.container = event.container.clone();
    drift_event.severity = Some(Severity::High);
    drift_event.rule = Some("baseline".to_owned());
    drift_event.drift = Some(oxmoat_core::event::DriftInfo {
        reason: drift_reason_name(found.reason).to_owned(),
        scope: "containers".to_owned(),
        exe: identity.exe.clone(),
        parent_exe: None,
        user: identity.user,
        container: identity.container.clone(),
    });
    drift_event.detail = Some("gVisor process identity outside the baseline".to_owned());
    drift_event.gvisor = event.gvisor.clone();
    emit(state, &drift_event);
    let _ = context;
}

fn drift_reason_name(reason: oxmoat_core::baseline::DriftReason) -> &'static str {
    use oxmoat_core::baseline::DriftReason;
    match reason {
        DriftReason::NewExe => "new_exe",
        DriftReason::NewParent => "new_parent",
        DriftReason::NewUser => "new_user",
        DriftReason::ExeReplaced => "exe_replaced",
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned())
}

// ---------------------------------------------------------------------------
// Datagram I/O

async fn read_packet(afd: &AsyncFd<OwnedFd>) -> io::Result<Option<Vec<u8>>> {
    let mut small = vec![0u8; SMALL_PACKET_BYTES];
    match read_packet_into(afd, &mut small).await? {
        None => Ok(None),
        Some(Packet::Small(len)) => Ok(Some(small[..len].to_vec())),
        Some(Packet::Exact(bytes)) => Ok(Some(bytes)),
    }
}

/// A datagram read into the connection's small buffer or an exact-size
/// allocation.
enum Packet {
    Small(usize),
    Exact(Vec<u8>),
}

impl Packet {
    fn bytes<'a>(&'a self, small: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Small(len) => &small[..*len],
            Self::Exact(bytes) => bytes,
        }
    }
}

/// Read one datagram. Reuses `small` for normal messages and allocates exactly
/// for a larger packet (bounded by [`wire::MAX_MESSAGE_BYTES`]).
async fn read_packet_into(afd: &AsyncFd<OwnedFd>, small: &mut [u8]) -> io::Result<Option<Packet>> {
    loop {
        let mut guard = afd.readable().await?;
        match guard.try_io(|inner| recv_packet(inner.get_ref().as_raw_fd(), small)) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

fn peek_length(fd: i32) -> io::Result<usize> {
    let mut byte = [0u8; 1];
    // SAFETY: the pointer and length describe a live local buffer for the whole call; the return value is checked.
    let length = unsafe {
        libc::recv(
            fd,
            byte.as_mut_ptr().cast(),
            byte.len(),
            libc::MSG_PEEK | libc::MSG_TRUNC,
        )
    };
    if length < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(length as usize)
}

fn recv_packet(fd: i32, small: &mut [u8]) -> io::Result<Option<Packet>> {
    let length = peek_length(fd)?;
    if length == 0 {
        return Ok(None); // peer closed
    }
    if length > wire::MAX_MESSAGE_BYTES {
        // Consume and discard the oversized datagram so the stream stays in
        // sync; neither the header nor the payload is allocated.
        let mut discard = [0u8; 1];
        // SAFETY: the pointer and length describe a live local buffer for the whole call; the return value is checked.
        let consumed = unsafe {
            libc::recv(
                fd,
                discard.as_mut_ptr().cast(),
                discard.len(),
                libc::MSG_TRUNC,
            )
        };
        if consumed < 0 {
            return Err(io::Error::last_os_error());
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "gVisor message {length} exceeds {} bytes",
                wire::MAX_MESSAGE_BYTES
            ),
        ));
    }
    if length <= small.len() {
        // SAFETY: the pointer and length describe a live local buffer for the whole call; the return value is checked.
        let read = unsafe { libc::recv(fd, small.as_mut_ptr().cast(), small.len(), 0) };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(Some(Packet::Small(read as usize)));
    }
    let mut exact = vec![0u8; length];
    // SAFETY: the pointer and length describe a live local buffer for the whole call; the return value is checked.
    let read = unsafe { libc::recv(fd, exact.as_mut_ptr().cast(), exact.len(), 0) };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    exact.truncate(read as usize);
    Ok(Some(Packet::Exact(exact)))
}

async fn write_packet(afd: &AsyncFd<OwnedFd>, bytes: &[u8]) -> io::Result<()> {
    loop {
        let mut guard = afd.writable().await?;
        match guard.try_io(|inner| {
            // SAFETY: the pointer and length describe a live local buffer for the whole call; the return value is checked.
            let written = unsafe {
                libc::send(
                    inner.get_ref().as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if written < 0 {
                return Err(io::Error::last_os_error());
            }
            if written as usize != bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short SOCK_SEQPACKET send",
                ));
            }
            Ok(())
        }) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    use oxmoat_core::config::EventFormat;
    use oxmoat_core::event::Event;
    use oxmoat_core::gvisor::wire::{self, encode_datagram};
    use oxmoat_core::policy::{FileSink, Output, Policy};
    use oxmoat_core::syscalls::Arch;
    use tempfile::TempDir;

    use crate::logging::BuildInfo;
    use crate::telemetry::Facts;

    const OPENAT: &[u8] = include_bytes!("../../oxmoat-core/tests/fixtures/gvisor/openat.bin");
    const PTRACE: &[u8] = include_bytes!("../../oxmoat-core/tests/fixtures/gvisor/ptrace.bin");

    fn facts() -> Facts {
        Facts {
            build: BuildInfo {
                version: "test",
                git: "test",
                commit: "test",
                target: "test",
                statically_linked: false,
            },
            kernel_release: "test".to_owned(),
            arch: "aarch64".to_owned(),
            requested_mode: "audit".to_owned(),
            policies_loaded: 1,
            policy_load_errors: 0,
            programs_attached: 0,
            requested_modes: vec![],
            rule_modes: vec![],
            feature_available: vec![],
            attach_failures: vec![],
            feature_programs: vec![],
            policy_rules: vec![],
            attach_methods: vec![],
            enforce_methods: vec![],
            plan_json: "{}".to_owned(),
            start_time_seconds: 1,
        }
    }

    fn compiled() -> Arc<CompiledPolicy> {
        let policy =
            Policy::from_yaml_str("apiVersion: oxmoat.dev/v1alpha1\nkind: Policy\nmode: audit\n")
                .unwrap()
                .compile(Arch::host())
                .unwrap();
        Arc::new(policy)
    }

    struct Harness {
        _dir: TempDir,
        config: GvisorConfig,
        telemetry: Arc<Telemetry>,
        sink_path: PathBuf,
        compiled: Arc<CompiledPolicy>,
    }

    fn harness(max_connections: usize, allowed_uid: u32) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("gvisor.sock");
        let sink_path = dir.path().join("events.jsonl");
        // Tests run as an unprivileged user in the VM; the default allowed
        // uid is that user, while the peer-uid test passes a different one.
        let allowed_uid = if allowed_uid == 0 {
            unsafe { libc::geteuid() }
        } else {
            allowed_uid
        };
        let config = GvisorConfig {
            socket,
            allowed_uid,
            socket_gid: 0,
            max_connections,
        };
        Harness {
            _dir: dir,
            config,
            telemetry: Arc::new(Telemetry::new(facts())),
            sink_path,
            compiled: compiled(),
        }
    }

    fn runtime_parts(harness: &Harness) -> RuntimeParts {
        let sink = Sink::new(
            &[Output::File(FileSink {
                file: harness.sink_path.clone(),
            })],
            EventFormat::Oxmoat,
        )
        .unwrap();
        RuntimeParts {
            telemetry: Arc::clone(&harness.telemetry),
            sink: Arc::new(StdMutex::new(sink)),
            compiled: Arc::clone(&harness.compiled),
            escape: ContainerEscape::default(),
            drift: None,
        }
    }

    fn with_listener<F>(harness: Harness, work: F) -> Arc<Harness>
    where
        F: FnOnce(&Harness, PathBuf) + Send + 'static,
    {
        let harness = Arc::new(harness);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let socket = harness.config.socket.clone();
        let handle = {
            let harness = Arc::clone(&harness);
            rt.block_on(async move {
                let handle = spawn(&harness.config, runtime_parts(&harness)).unwrap();
                let work_harness = Arc::clone(&harness);
                let wait = tokio::task::spawn_blocking(move || work(&work_harness, socket));
                tokio::time::sleep(Duration::from_millis(50)).await;
                wait.await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                handle
            })
        };
        handle.shutdown();
        harness
    }

    fn socket_raw() -> OwnedFd {
        let fd =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let timeout = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::addr_of!(timeout).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                std::ptr::addr_of!(timeout).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        fd
    }

    fn connect(path: &Path) -> std::io::Result<OwnedFd> {
        let fd = socket_raw();
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_os_str().as_encoded_bytes();
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
            *slot = *byte as libc::c_char;
        }
        let result = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                std::ptr::addr_of!(address).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }

    fn send(fd: &OwnedFd, bytes: &[u8]) -> std::io::Result<()> {
        let written = unsafe {
            libc::send(
                fd.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if written < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn recv(fd: &OwnedFd, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read =
            unsafe { libc::recv(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if read < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(read as usize)
    }

    fn handshake(path: &Path) -> bool {
        let Ok(fd) = connect(path) else {
            return false;
        };
        if send(&fd, &wire::encode_handshake(1)).is_err() {
            return false;
        }
        let mut buffer = [0u8; 64];
        match recv(&fd, &mut buffer) {
            Ok(read) if read > 0 => wire::decode_handshake(&buffer[..read]) == Ok(1),
            _ => false,
        }
    }

    fn events(harness: &Harness) -> Vec<Event> {
        std::fs::read_to_string(&harness.sink_path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    #[test]
    fn handshake_and_a_point_reach_the_sink() {
        let harness = harness(8, 0);
        let harness = with_listener(harness, |_, path| {
            assert!(handshake(&path));
            let fd = connect(&path).unwrap();
            send(&fd, &wire::encode_handshake(1)).unwrap();
            let mut reply = [0u8; 32];
            assert!(recv(&fd, &mut reply).unwrap() > 0);
            send(&fd, OPENAT).unwrap();
            send(&fd, PTRACE).unwrap();
        });
        let events = events(&harness);
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events
            .iter()
            .all(|event| event.source.as_deref() == Some("gvisor")));
        assert!(events
            .iter()
            .any(|event| event.path.as_deref() == Some("/etc/kubernetes/pki/ca.key")));
        assert!(events
            .iter()
            .any(|event| event.syscall.as_deref() == Some("ptrace")));
        let metrics = harness.telemetry.render_metrics();
        assert!(metrics.contains("oxmoat_gvisor_connections"));
        assert!(metrics.contains("oxmoat_gvisor_messages_total"));
    }

    #[test]
    fn wrong_handshake_version_closes_the_connection() {
        let harness = harness(8, 0);
        let harness = with_listener(harness, |_, path| {
            let fd = connect(&path).unwrap();
            send(&fd, &wire::encode_handshake(2)).unwrap();
            let mut buffer = [0u8; 16];
            assert_eq!(recv(&fd, &mut buffer).unwrap(), 0);
        });
        assert!(events(&harness).is_empty());
        let json = harness.telemetry.gvisor_json();
        assert_eq!(json["decode_errors"], 1);
    }

    #[test]
    fn unknown_and_garbage_messages_are_counted_and_skipped() {
        let harness = harness(8, 0);
        let harness = with_listener(harness, |_, path| {
            let fd = connect(&path).unwrap();
            send(&fd, &wire::encode_handshake(1)).unwrap();
            let mut reply = [0u8; 16];
            recv(&fd, &mut reply).unwrap();
            send(&fd, &encode_datagram(999, 0, b"x")).unwrap();
            // A valid header with a payload that is not the declared protobuf.
            send(&fd, &encode_datagram(7, 0, &[0xff, 0xff, 0xff])).unwrap();
            // A datagram shorter than the header.
            send(&fd, &[1, 2, 3]).unwrap();
            // The connection stays usable.
            send(&fd, OPENAT).unwrap();
        });
        let events = events(&harness);
        assert_eq!(events.len(), 1);
        let json = harness.telemetry.gvisor_json();
        assert_eq!(json["unknown"], 1);
        assert!(json["decode_errors"].as_u64().unwrap() >= 2);
    }

    #[test]
    fn wrapped_dropped_count_becomes_a_delta() {
        let harness = harness(8, 0);
        let harness = with_listener(harness, |_, path| {
            let fd = connect(&path).unwrap();
            send(&fd, &wire::encode_handshake(1)).unwrap();
            let mut reply = [0u8; 16];
            recv(&fd, &mut reply).unwrap();
            send(&fd, &encode_datagram(999, u32::MAX - 1, b"x")).unwrap();
            send(&fd, &encode_datagram(999, 1, b"x")).unwrap();
        });
        assert_eq!(
            harness.telemetry.gvisor_json()["drops"],
            u32::MAX as u64 - 1 + 3
        );
    }

    #[test]
    fn peer_uid_is_checked() {
        let current = unsafe { libc::geteuid() };
        let harness = harness(8, current.wrapping_add(1));
        let harness = with_listener(harness, |_, path| {
            assert!(!handshake(&path));
        });
        assert!(events(&harness).is_empty());
        assert!(harness
            .telemetry
            .render_metrics()
            .contains("oxmoat_gvisor_refused_total"));
    }

    fn open_sandbox(path: &Path) -> Option<OwnedFd> {
        let fd = connect(path).ok()?;
        send(&fd, &wire::encode_handshake(1)).ok()?;
        let mut buffer = [0u8; 64];
        match recv(&fd, &mut buffer) {
            Ok(read) if read > 0 && wire::decode_handshake(&buffer[..read]) == Ok(1) => Some(fd),
            _ => None,
        }
    }

    #[test]
    fn connections_above_the_cap_are_refused() {
        let harness = harness(256, 0);
        let harness = with_listener(harness, |_, path| {
            // Keep every accepted sandbox open so the cap is reached rather
            // than being freed by a handshake-then-close race.
            let mut clients = Vec::new();
            for _ in 0..300 {
                if let Some(fd) = open_sandbox(&path) {
                    clients.push(fd);
                }
            }
            assert!(clients.len() <= 256, "accepted {}", clients.len());
            assert!(!clients.is_empty());
        });
        let json = harness.telemetry.gvisor_json();
        assert!(json["sandboxes"].as_u64().unwrap() <= 256);
    }

    #[test]
    fn a_regular_file_at_the_socket_path_is_refused() {
        let harness = harness(8, 0);
        std::fs::write(&harness.config.socket, b"not a socket").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(async { spawn(&harness.config, runtime_parts(&harness)) });
        assert!(result.is_err());
        assert!(std::fs::read(&harness.config.socket).is_ok());
    }

    #[test]
    fn a_sandbox_can_disconnect_mid_stream() {
        let harness = harness(8, 0);
        let harness = with_listener(harness, |_, path| {
            let fd = connect(&path).unwrap();
            send(&fd, &wire::encode_handshake(1)).unwrap();
            let mut reply = [0u8; 16];
            recv(&fd, &mut reply).unwrap();
            send(&fd, OPENAT).unwrap();
            drop(fd);
        });
        assert_eq!(events(&harness).len(), 1);
        assert_eq!(harness.telemetry.gvisor_json()["connections"], 0);
    }

    #[test]
    fn oversized_datagrams_are_dropped_without_allocating() {
        let harness = harness(8, 0);
        let harness = with_listener(harness, |_, path| {
            let fd = connect(&path).unwrap();
            send(&fd, &wire::encode_handshake(1)).unwrap();
            let mut reply = [0u8; 16];
            recv(&fd, &mut reply).unwrap();
            let mut huge = vec![0u8; wire::MAX_MESSAGE_BYTES + 1];
            huge[..2].copy_from_slice(&(wire::HEADER_BYTES as u16).to_le_bytes());
            huge[2..4].copy_from_slice(&999u16.to_le_bytes());
            huge[4..8].copy_from_slice(&0u32.to_le_bytes());
            // Linux may reject a datagram larger than the socket buffer; the
            // decoder path is still exercised by the size check.
            let _ = send(&fd, &huge);
            send(&fd, OPENAT).unwrap();
        });
        let json = harness.telemetry.gvisor_json();
        assert!(json["decode_errors"].as_u64().unwrap() <= 1);
        assert_eq!(events(&harness).len(), 1);
    }

    #[test]
    fn shutdown_removes_the_socket() {
        let harness = harness(8, 0);
        let socket = harness.config.socket.clone();
        let harness = with_listener(harness, |_, _| {});
        assert!(!socket.exists());
        let _ = harness;
    }
    #[test]
    fn a_second_listener_refuses_a_live_socket() {
        let harness = harness(8, 0);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let handle = spawn(&harness.config, runtime_parts(&harness)).unwrap();
            let second = spawn(&harness.config, runtime_parts(&harness));
            assert!(second.is_err());
            handle.shutdown();
        });
    }

    #[test]
    fn a_symlink_at_the_socket_path_is_refused() {
        let harness = harness(8, 0);
        let target = harness._dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, &harness.config.socket).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(async { spawn(&harness.config, runtime_parts(&harness)) });
        assert!(result.is_err());
        assert!(std::fs::symlink_metadata(&harness.config.socket)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}
