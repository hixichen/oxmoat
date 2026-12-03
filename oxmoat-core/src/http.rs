//! Minimal HTTP/1.1 request parsing for the agent's health and metrics
//! endpoint (DESIGN §17).
//!
//! The agent never implements a general-purpose web server: requests are GET
//! only, the request head is capped at 4 KiB, no request body is read, and
//! responses close the connection. Everything here is pure so malformed input,
//! oversized heads, unknown paths and wrong methods are unit tested without a
//! socket.

use std::fmt;

/// Maximum number of bytes accepted before the terminating blank line.
pub const MAX_HEAD_BYTES: usize = 4096;
/// Maximum accepted request target (origin-form path) length.
pub const MAX_TARGET_BYTES: usize = 1024;
/// Maximum accepted method length (`GET`, `HEAD`, ...).
pub const MAX_METHOD_BYTES: usize = 16;
/// Maximum number of simultaneously served connections.
pub const MAX_CONNECTIONS: usize = 16;

/// Request method. Every method other than `GET` is rejected with 405.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Other,
}

/// A parsed request head. Only the method and path are retained; headers are
/// validated and discarded, and no body is ever read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub path: String,
}

/// Why a request head was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// More than [`MAX_HEAD_BYTES`] before the head terminator.
    HeadTooLarge,
    /// The head is incomplete or not a syntactically valid HTTP/1.x head.
    Malformed,
    /// The request target is longer than [`MAX_TARGET_BYTES`].
    TargetTooLong,
    /// A version other than HTTP/1.0 or HTTP/1.1.
    UnsupportedVersion,
}

impl ParseError {
    /// HTTP status used when rejecting the request head.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::HeadTooLarge => 431,
            Self::Malformed => 400,
            Self::TargetTooLong => 414,
            Self::UnsupportedVersion => 505,
        }
    }

    /// HTTP reason phrase for rejecting a malformed request head.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::HeadTooLarge => "Request Header Fields Too Large",
            Self::Malformed => "Bad Request",
            Self::TargetTooLong => "URI Too Long",
            Self::UnsupportedVersion => "HTTP Version Not Supported",
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

/// Paths served by the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Healthz,
    Readyz,
    Metrics,
    Ports,
}

impl Route {
    /// Resolve a path to a route. Query strings and fragments are rejected
    /// (they are never useful to this endpoint) so no request data can reach a
    /// response.
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        match path {
            "/healthz" => Some(Self::Healthz),
            "/readyz" => Some(Self::Readyz),
            "/metrics" => Some(Self::Metrics),
            "/ports" => Some(Self::Ports),
            _ => None,
        }
    }
}

/// Parse one request head (bytes up to and including the blank line).
///
/// # Errors
/// Returns the specific rejection so the server can answer 400/414/431/505
/// without echoing anything from the request.
pub fn parse_request_head(head: &[u8]) -> Result<Request, ParseError> {
    if head.len() > MAX_HEAD_BYTES {
        return Err(ParseError::HeadTooLarge);
    }
    if !head.ends_with(b"\r\n\r\n") {
        return Err(ParseError::Malformed);
    }
    let text = std::str::from_utf8(head).map_err(|_| ParseError::Malformed)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(ParseError::Malformed)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(ParseError::Malformed)?;
    let target = parts.next().ok_or(ParseError::Malformed)?;
    let version = parts.next().ok_or(ParseError::Malformed)?;
    if parts.next().is_some() {
        return Err(ParseError::Malformed);
    }
    if method.is_empty()
        || method.len() > MAX_METHOD_BYTES
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
    {
        return Err(ParseError::Malformed);
    }
    if target.len() > MAX_TARGET_BYTES {
        return Err(ParseError::TargetTooLong);
    }
    if !target.starts_with('/') || target.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(ParseError::Malformed);
    }
    match version {
        "HTTP/1.0" | "HTTP/1.1" => {}
        "HTTP/" => return Err(ParseError::Malformed),
        _ if version.starts_with("HTTP/") => return Err(ParseError::UnsupportedVersion),
        _ => return Err(ParseError::Malformed),
    }
    // Headers are validated only to reject obviously broken input; their
    // content is never used.
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ParseError::Malformed);
        };
        if name.is_empty()
            || name.bytes().any(|byte| byte.is_ascii_control())
            || value
                .bytes()
                .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            return Err(ParseError::Malformed);
        }
    }
    let method = if method == "GET" {
        Method::Get
    } else {
        Method::Other
    };
    // The path is everything before an (unexpected but harmless) query string.
    let path = target.split(['?', '#']).next().unwrap_or(target);
    Ok(Request {
        method,
        path: path.to_owned(),
    })
}

/// Build a complete HTTP/1.1 response with `Connection: close`.
///
/// Bodies are always server-generated constants (or JSON built from the attach
/// plan); request data is never interpolated.
#[must_use]
pub fn response(status: u16, content_type: &str, body: &str) -> Vec<u8> {
    let reason = status_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let mut bytes = Vec::with_capacity(head.len() + body.len());
    bytes.extend_from_slice(head.as_bytes());
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

/// Response for a method other than GET.
#[must_use]
pub fn method_not_allowed() -> Vec<u8> {
    let body = "method not allowed\n";
    let mut bytes = response(405, "text/plain; charset=utf-8", body);
    // Insert `Allow` without a second formatting pass: a fixed-length splice
    // keeps the header set identical to `response`.
    let marker = b"Cache-Control: no-store\r\n";
    if let Some(pos) = bytes
        .windows(marker.len())
        .position(|window| window == marker)
    {
        bytes.splice(pos..pos, b"Allow: GET\r\n".iter().copied());
    }
    bytes
}

/// HTTP reason phrase for a status code, or `Unknown`.
#[must_use]
pub const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        414 => "URI Too Long",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_minimal_get() {
        let request = parse_request_head(b"GET /healthz HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(request.method, Method::Get);
        assert_eq!(request.path, "/healthz");
        assert_eq!(Route::parse(&request.path), Some(Route::Healthz));
    }

    #[test]
    fn ignores_headers_and_http_1_0() {
        let head = b"GET /metrics HTTP/1.0\r\nHost: localhost\r\nUser-Agent: test\r\n\r\n";
        let request = parse_request_head(head).unwrap();
        assert_eq!(request.path, "/metrics");
        assert_eq!(Route::parse(&request.path), Some(Route::Metrics));
    }

    #[test]
    fn query_string_does_not_select_a_route() {
        let request = parse_request_head(b"GET /healthz?x=1 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(request.path, "/healthz");
    }

    #[test]
    fn unknown_paths_are_not_routed() {
        assert_eq!(Route::parse("/"), None);
        assert_eq!(Route::parse("/healthz/"), None);
        assert_eq!(Route::parse("/metrics?x"), None);
    }

    #[test]
    fn non_get_is_other() {
        for method in ["POST", "PUT", "HEAD", "DELETE"] {
            let head = format!("{method} /healthz HTTP/1.1\r\n\r\n");
            assert_eq!(
                parse_request_head(head.as_bytes()).unwrap().method,
                Method::Other
            );
        }
    }

    #[test]
    fn rejects_oversized_heads() {
        let mut head = b"GET /healthz HTTP/1.1\r\nX: ".to_vec();
        head.resize(MAX_HEAD_BYTES + 1, b'a');
        assert_eq!(parse_request_head(&head), Err(ParseError::HeadTooLarge));
        assert_eq!(ParseError::HeadTooLarge.status(), 431);
    }

    #[test]
    fn rejects_oversized_targets() {
        let mut path = String::from("/");
        path.push_str(&"a".repeat(MAX_TARGET_BYTES));
        let head = format!("GET {path} HTTP/1.1\r\n\r\n");
        assert_eq!(
            parse_request_head(head.as_bytes()),
            Err(ParseError::TargetTooLong)
        );
    }

    #[test]
    fn rejects_malformed_heads() {
        for head in [
            &b"GET /healthz HTTP/1.1\n\n"[..],
            b"GET /healthz\r\n\r\n",
            b"GET  /healthz HTTP/1.1\r\n\r\n",
            b"GET /healthz HTTP/1.1 extra\r\n\r\n",
            b"get /healthz HTTP/1.1\r\n\r\n",
            b"GET healthz HTTP/1.1\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nbroken\r\n\r\n",
            b"GET /he\x00althz HTTP/1.1\r\n\r\n",
            b"GET /healthz HTTP/2.0\r\n\r\n",
        ] {
            assert!(
                parse_request_head(head).is_err(),
                "expected a rejection for {:?}",
                String::from_utf8_lossy(head)
            );
        }
    }

    #[test]
    fn rejects_other_http_versions_with_505() {
        assert_eq!(
            parse_request_head(b"GET / HTTP/1.2\r\n\r\n"),
            Err(ParseError::UnsupportedVersion)
        );
    }

    #[test]
    fn responses_close_the_connection_and_carry_a_length() {
        let bytes = response(200, "text/plain; charset=utf-8", "ok\n");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\nok\n"));
    }

    #[test]
    fn method_not_allowed_lists_get() {
        let text = String::from_utf8(method_not_allowed()).unwrap();
        assert!(text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(text.contains("Allow: GET\r\n"));
        assert!(text.contains("Content-Length: 19\r\n"));
    }
}
