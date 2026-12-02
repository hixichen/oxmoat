//! Root-only Unix socket for runtime mode switching (DESIGN §16.1).
//!
//! `/run/oxmoat.sock`, mode 0600, one request line per connection. The peer
//! must have uid 0 (`SO_PEERCRED`). The listener thread only reads a bounded
//! line and hands it to the agent loop; parsing and state changes happen there.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::mpsc::UnboundedSender;

/// One accepted request and its reply channel.
#[derive(Debug)]
pub struct Request {
    pub line: String,
    pub peer_pid: u32,
    pub peer_uid: u32,
    pub reply: Sender<String>,
}

const MAX_LINE: usize = 4096;
const REPLY_TIMEOUT: Duration = Duration::from_secs(2);

/// Bind `path` and serve requests on a background thread.
///
/// # Errors
/// Invalid path, permission, or an already-bound socket.
pub fn spawn(path: &Path, tx: UnboundedSender<Request>) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating the mode socket directory {}", parent.display()))?;
    }
    if path.exists() {
        // A stale socket from a previous run: remove it only when nothing is
        // listening (connect fails). Never delete a live control socket.
        if UnixStream::connect(path).is_err() {
            let _ = std::fs::remove_file(path);
        } else {
            anyhow::bail!(
                "another agent is already listening on the mode socket {}",
                path.display()
            );
        }
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding the mode socket {}", path.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting mode 0600 on {}", path.display()))?;
    std::thread::Builder::new()
        .name("oxmoat-mode-socket".to_owned())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let tx = tx.clone();
                        std::thread::spawn(move || {
                            let _ = handle(stream, &tx);
                        });
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "mode socket accept failed");
                    }
                }
            }
        })
        .context("spawning the mode socket thread")?;
    Ok(())
}

fn handle(stream: UnixStream, tx: &UnboundedSender<Request>) -> Result<()> {
    let (pid, uid) = peer_credentials(&stream).unwrap_or((0, u32::MAX));
    let reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let mut bounded = reader.take(MAX_LINE as u64);
    bounded.read_line(&mut line)?;
    let mut stream = stream;
    if uid != 0 {
        let _ = writeln!(
            stream,
            "{{\"error\":\"permission denied: the mode socket requires uid 0\"}}"
        );
        return Ok(());
    }
    if line.len() > MAX_LINE {
        let _ = writeln!(stream, "{{\"error\":\"request too long\"}}");
        return Ok(());
    }
    let (reply, reply_rx) = std::sync::mpsc::channel();
    if tx
        .send(Request {
            line,
            peer_pid: pid,
            peer_uid: uid,
            reply,
        })
        .is_err()
    {
        let _ = writeln!(stream, "{{\"error\":\"agent is shutting down\"}}");
        return Ok(());
    }
    let response = reply_rx
        .recv_timeout(REPLY_TIMEOUT)
        .unwrap_or_else(|_| "{\"error\":\"timed out\"}".to_owned());
    stream.write_all(response.as_bytes())?;
    if !response.ends_with('\n') {
        stream.write_all(b"\n")?;
    }
    stream.flush()?;
    Ok(())
}

fn peer_credentials(stream: &UnixStream) -> Option<(u32, u32)> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for the duration of the call.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (result == 0).then_some((cred.pid as u32, cred.uid))
}
