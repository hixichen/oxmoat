//! Health and metrics HTTP endpoint (DESIGN §17).
//!
//! Hand-written HTTP/1.1 on the existing tokio runtime: GET only, a 4 KiB
//! request-head limit, a 2 s read timeout, `Connection: close`, and at most
//! [`MAX_CONNECTIONS`] concurrent connections. Request bodies are never read
//! and nothing from the request is echoed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use oxmoat_core::http::{
    method_not_allowed, parse_request_head, response, Method, Route, MAX_CONNECTIONS,
    MAX_HEAD_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::telemetry::Telemetry;

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Bind `addr` and serve until the task is aborted.
///
/// # Errors
/// Invalid address, permission, or an already-bound port.
pub fn spawn(addr: SocketAddr, telemetry: Arc<Telemetry>) -> Result<tokio::task::JoinHandle<()>> {
    let listener = std::net::TcpListener::bind(addr)
        .with_context(|| format!("binding the health/metrics listener on {addr}"))?;
    listener
        .set_nonblocking(true)
        .context("setting the listener non-blocking")?;
    let listener = TcpListener::from_std(listener)
        .with_context(|| format!("registering the listener on {addr} with tokio"))?;
    Ok(tokio::spawn(serve(listener, telemetry)))
}

async fn serve(listener: TcpListener, telemetry: Arc<Telemetry>) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = match Arc::clone(&limit).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => return,
        };
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let telemetry = Arc::clone(&telemetry);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle(stream, telemetry).await {
                        tracing::debug!(error = %err, "health/metrics connection failed");
                    }
                });
            }
            Err(err) => {
                tracing::debug!(error = %err, "accepting a health/metrics connection failed");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

async fn handle(mut stream: TcpStream, telemetry: Arc<Telemetry>) -> Result<()> {
    let mut buffer = vec![0u8; MAX_HEAD_BYTES + 1];
    let filled = match tokio::time::timeout(READ_TIMEOUT, read_head(&mut stream, &mut buffer)).await
    {
        Ok(Ok(filled)) => filled,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            // Timed out before a complete head: reject without reading further.
            telemetry.inc_http_request("timeout", 431);
            return write_all(
                &mut stream,
                &response(
                    431,
                    "text/plain; charset=utf-8",
                    "request head too large or incomplete\n",
                ),
            )
            .await;
        }
    };
    let head = &buffer[..filled];
    let request = match parse_request_head(head) {
        Ok(request) => request,
        Err(err) => {
            telemetry.inc_http_request("bad-request", err.status());
            return write_all(
                &mut stream,
                &response(
                    err.status(),
                    "text/plain; charset=utf-8",
                    &format!("{}\n", err.reason()),
                ),
            )
            .await;
        }
    };
    if request.method != Method::Get {
        telemetry.inc_http_request("method", 405);
        return write_all(&mut stream, &method_not_allowed()).await;
    }
    let bytes = match Route::parse(&request.path) {
        Some(Route::Healthz) => {
            let probe = telemetry.healthz();
            telemetry.inc_http_request("/healthz", probe.status);
            response(probe.status, "text/plain; charset=utf-8", &probe.body)
        }
        Some(Route::Readyz) => {
            let probe = telemetry.readyz();
            telemetry.inc_http_request("/readyz", probe.status);
            if probe.status == 200 {
                response(200, "application/json", &telemetry.readyz_json())
            } else {
                response(probe.status, "text/plain; charset=utf-8", &probe.body)
            }
        }
        Some(Route::Metrics) => {
            telemetry.inc_http_request("/metrics", 200);
            response(200, METRICS_CONTENT_TYPE, &telemetry.render_metrics())
        }
        Some(Route::Ports) => {
            telemetry.inc_http_request("/ports", 200);
            response(200, "application/json", &telemetry.ports_json())
        }
        None => {
            telemetry.inc_http_request("unknown", 404);
            response(404, "text/plain; charset=utf-8", "not found\n")
        }
    };
    write_all(&mut stream, &bytes).await
}

/// Read until the blank line, the size limit, EOF, or an error.
async fn read_head(stream: &mut TcpStream, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    loop {
        if filled > MAX_HEAD_BYTES {
            // The parser sees the extra byte and answers 431.
            return Ok(filled);
        }
        let read = stream.read(&mut buffer[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                anyhow::bail!("connection closed before a request");
            }
            return Ok(filled);
        }
        filled += read;
        if filled >= 4 {
            let head = &buffer[..filled];
            if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                // Ignore anything after the blank line: no request body is
                // ever read or interpreted.
                return Ok(position + 4);
            }
        }
    }
}

async fn write_all(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    match tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(bytes).await?;
        stream.shutdown().await
    })
    .await
    {
        Ok(result) => result.map_err(Into::into),
        Err(_) => anyhow::bail!("timed out writing the response"),
    }
}
