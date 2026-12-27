use crate::clipboard::constant_time_eq;
use age::secrecy::ExposeSecret;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADER_COUNT: usize = 64;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// RAII guard enforcing a hard upper bound on concurrent HTTP connections.
pub struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    pub fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Generate a 256-bit (64 lowercase hex chars) CSPRNG token using `age::x25519::Identity` + SHA-256.
pub fn generate_token_hex_64(domain: &str) -> Zeroizing<String> {
    let identity = age::x25519::Identity::generate();
    let raw_secret = identity.to_string();
    let mut hasher = Sha256::new();
    hasher.update(b"allkey-ui-token-v1:");
    hasher.update(domain.as_bytes());
    hasher.update(b":");
    hasher.update(raw_secret.expose_secret().as_bytes());
    let mut digest = Zeroizing::new(hasher.finalize().to_vec());
    let encoded = hex::encode(&*digest);
    digest.zeroize();
    Zeroizing::new(encoded)
}

/// Generate a per-session unpredictable API path prefix (`/api/s-<16-hex>`) to isolate
/// the `allkey_sid` session cookie `Path` from any other service on `127.0.0.1:<other-port>`.
pub fn generate_api_prefix() -> String {
    let identity = age::x25519::Identity::generate();
    let raw_secret = identity.to_string();
    let mut hasher = Sha256::new();
    hasher.update(b"allkey-ui-api-prefix-v1:");
    hasher.update(raw_secret.expose_secret().as_bytes());
    let mut digest = Zeroizing::new(hasher.finalize().to_vec());
    let suffix = hex::encode(&digest[..8]);
    digest.zeroize();
    format!("/api/s-{suffix}")
}

/// Generate a 128-bit (32 lowercase hex chars) per-request CSP nonce.
pub fn generate_csp_nonce_hex_32() -> String {
    let identity = age::x25519::Identity::generate();
    let raw_secret = identity.to_string();
    let mut hasher = Sha256::new();
    hasher.update(b"allkey-ui-csp-nonce-v1:");
    hasher.update(raw_secret.expose_secret().as_bytes());
    let mut digest = Zeroizing::new(hasher.finalize().to_vec());
    let encoded = hex::encode(&digest[..16]);
    digest.zeroize();
    encoded
}

/// Build the `Set-Cookie` header value that clears `allkey_sid` for a given `api_prefix`.
pub fn clear_session_cookie_header(api_prefix: &str) -> String {
    format!("allkey_sid=; HttpOnly; SameSite=Strict; Path={api_prefix}; Max-Age=0")
}

/// Parsed HTTP/1.1 request with zeroizing headers and body buffer.
#[derive(Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub path_segments: Vec<String>,
    pub query: BTreeMap<String, String>,
    pub headers: Vec<(String, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl Drop for HttpRequest {
    fn drop(&mut self) {
        for (k, v) in &mut self.headers {
            k.zeroize();
            v.zeroize();
        }
        self.headers.clear();
    }
}

impl HttpRequest {
    pub fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_values(&self, name_lower: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn cookie(&self, cookie_name: &str) -> Option<Zeroizing<String>> {
        let mut found: Option<Zeroizing<String>> = None;
        for header_val in self.header_values("cookie") {
            for part in header_val.split(';') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == cookie_name {
                        if found.is_some() {
                            // Duplicate session cookie — fail closed
                            return None;
                        }
                        found = Some(Zeroizing::new(v.trim().to_string()));
                    }
                }
            }
        }
        found
    }
}

/// HTTP/1.1 response with zeroizing sensitive headers/body and mandatory security headers.
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub csp: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl Drop for HttpResponse {
    fn drop(&mut self) {
        for (k, v) in &mut self.extra_headers {
            k.zeroize();
            v.zeroize();
        }
        self.extra_headers.clear();
    }
}

impl HttpResponse {
    pub fn json_ok(value: &serde_json::Value) -> Self {
        Self::json(200, value)
    }

    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self::json_serialized(status, value)
    }

    /// Serialize any `Serialize` struct directly into a `Zeroizing<Vec<u8>>` body without
    /// allocating intermediate `serde_json::Value` strings for sensitive payloads.
    pub fn json_serialized<T: Serialize + ?Sized>(status: u16, value: &T) -> Self {
        let mut body = Zeroizing::new(Vec::new());
        if serde_json::to_writer(&mut *body, value).is_err() {
            body.zeroize();
            body.extend_from_slice(
                br#"{"error":"internal_error","message":"Serialization failed"}"#,
            );
        }
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            csp: "default-src 'none'; frame-ancestors 'none'".to_string(),
            extra_headers: Vec::new(),
            body,
        }
    }

    pub fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &json!({
                "error": code,
                "message": message.into(),
            }),
        )
    }

    pub fn html_with_csp_nonce(html: String, nonce: &str) -> Self {
        let csp = format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
             img-src 'self' data:; connect-src 'self'; font-src 'none'; object-src 'none'; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        );
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            csp,
            extra_headers: Vec::new(),
            body: Zeroizing::new(html.into_bytes()),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    pub fn serialize_to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut head = Zeroizing::new(format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Content-Security-Policy: {}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Referrer-Policy: no-referrer\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            self.csp
        ));
        for (k, v) in &self.extra_headers {
            debug_assert!(
                !k.to_ascii_lowercase().starts_with("access-control-allow-"),
                "CORS headers are strictly forbidden"
            );
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");

        let mut out = Zeroizing::new(Vec::with_capacity(head.len() + self.body.len()));
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    pub fn write_to<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let raw = self.serialize_to_bytes();
        writer.write_all(&raw)?;
        writer.flush()
    }
}

pub fn finish_and_close(mut stream: TcpStream, resp: &HttpResponse) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = resp.write_to(&mut stream);
    // Half-close write side (TCP FIN) first so peers cleanly receive the full HTTP response.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    // Briefly drain unread client bytes (bounded to 50ms / 64 KiB) to prevent Windows Winsock
    // from emitting a TCP RST on `closesocket()` that wipes early 413/431/408/503 responses.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 4096];
    let mut drained = 0usize;
    let drain_deadline = Instant::now() + Duration::from_millis(50);
    while drained < MAX_BODY_BYTES {
        let remaining = drain_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        match stream.read(&mut drain) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

pub fn write_503_and_close(stream: TcpStream) {
    let resp = HttpResponse::error(
        503,
        "service_unavailable",
        "Too many concurrent local UI connections.",
    );
    finish_and_close(stream, &resp);
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        423 => "Locked",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly decode percent-encoded bytes. Rejects malformed `%` escapes, invalid UTF-8,
/// and NUL / ASCII control bytes.
pub fn percent_decode_strict(input: &str, plus_as_space: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = decode_hex_nibble(bytes[i + 1])?;
                let lo = decode_hex_nibble(bytes[i + 2])?;
                let val = (hi << 4) | lo;
                if val == 0 || val < 0x20 || val == 0x7f {
                    return None;
                }
                out.push(val);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b if b < 0x20 || b == 0x7f => return None,
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

struct ParsedTarget {
    path: String,
    segments: Vec<String>,
    query: BTreeMap<String, String>,
}

fn parse_target(target: &str) -> std::result::Result<ParsedTarget, HttpResponse> {
    if !target.starts_with('/') {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Request target must be an origin-form path starting with '/'.",
        ));
    }
    if target.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Request target contains invalid characters.",
        ));
    }

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    let mut segments = Vec::new();
    if raw_path != "/" {
        for raw_seg in raw_path.strip_prefix('/').unwrap_or("").split('/') {
            let decoded = percent_decode_strict(raw_seg, false).ok_or_else(|| {
                HttpResponse::error(400, "bad_request", "Malformed percent-encoding in URL path.")
            })?;
            if decoded.contains('/') || decoded.contains('\\') || decoded == ".." {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Invalid path segment.",
                ));
            }
            segments.push(decoded);
        }
    }

    let decoded_path = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };

    let mut query = BTreeMap::new();
    if let Some(q) = raw_query {
        if !q.is_empty() {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
                let k = percent_decode_strict(rk, true).ok_or_else(|| {
                    HttpResponse::error(
                        400,
                        "bad_request",
                        "Malformed percent-encoding in query key.",
                    )
                })?;
                let v = percent_decode_strict(rv, true).ok_or_else(|| {
                    HttpResponse::error(
                        400,
                        "bad_request",
                        "Malformed percent-encoding in query value.",
                    )
                })?;
                query.insert(k, v);
            }
        }
    }

    Ok(ParsedTarget {
        path: decoded_path,
        segments,
        query,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Read and parse a single HTTP/1.1 request from a `TcpStream` under a hard total deadline
/// (`total_timeout`, defeating byte-at-a-time Slowloris DoS attacks).
pub fn read_http_request_from_stream(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> std::result::Result<Option<HttpRequest>, HttpResponse> {
    let deadline = Instant::now() + total_timeout;
    let mut buf = Zeroizing::new(Vec::with_capacity(2048));
    let mut chunk = Zeroizing::new([0u8; 4096]);

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos > MAX_HEADER_BYTES {
                return Err(HttpResponse::error(
                    431,
                    "headers_too_large",
                    "HTTP request headers exceed 16 KiB limit.",
                ));
            }
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES + 4 {
            return Err(HttpResponse::error(
                431,
                "headers_too_large",
                "HTTP request headers exceed 16 KiB limit.",
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HttpResponse::error(
                408,
                "request_timeout",
                "Timed out reading HTTP request headers.",
            ));
        }
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));

        let max_read = (MAX_HEADER_BYTES + 4 - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..max_read]) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Incomplete HTTP request.",
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                return Err(HttpResponse::error(
                    408,
                    "request_timeout",
                    "Timed out reading HTTP request headers.",
                ));
            }
            Err(_) => {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Failed reading HTTP request.",
                ));
            }
        }
    };

    let (method, parsed_target, headers, expected_len) = parse_header_block(&buf[..header_end])?;

    let leftover = &buf[header_end + 4..];
    if leftover.len() > expected_len {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Request body length exceeds Content-Length.",
        ));
    }

    let mut body = Zeroizing::new(Vec::with_capacity(expected_len));
    body.extend_from_slice(leftover);

    while body.len() < expected_len {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HttpResponse::error(
                408,
                "request_timeout",
                "Timed out reading HTTP request body.",
            ));
        }
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));

        let to_read = (expected_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Incomplete HTTP request body.",
                ));
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                return Err(HttpResponse::error(
                    408,
                    "request_timeout",
                    "Timed out reading HTTP request body.",
                ));
            }
            Err(_) => {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Failed reading HTTP request body.",
                ));
            }
        }
    }

    Ok(Some(HttpRequest {
        method,
        path: parsed_target.path,
        path_segments: parsed_target.segments,
        query: parsed_target.query,
        headers,
        body,
    }))
}

/// Read and strictly parse a single HTTP/1.1 request from any `Read` (used by unit tests).
pub fn read_http_request<R: Read>(
    reader: &mut R,
) -> std::result::Result<Option<HttpRequest>, HttpResponse> {
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut buf = Zeroizing::new(Vec::with_capacity(2048));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos > MAX_HEADER_BYTES {
                return Err(HttpResponse::error(
                    431,
                    "headers_too_large",
                    "HTTP request headers exceed 16 KiB limit.",
                ));
            }
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES + 4 {
            return Err(HttpResponse::error(
                431,
                "headers_too_large",
                "HTTP request headers exceed 16 KiB limit.",
            ));
        }
        if Instant::now() >= deadline {
            return Err(HttpResponse::error(
                408,
                "request_timeout",
                "Timed out reading HTTP request.",
            ));
        }

        let max_read = (MAX_HEADER_BYTES + 4 - buf.len()).min(chunk.len());
        match reader.read(&mut chunk[..max_read]) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Incomplete HTTP request.",
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                return Err(HttpResponse::error(
                    408,
                    "request_timeout",
                    "Timed out reading HTTP request.",
                ));
            }
            Err(_) => {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Failed reading HTTP request.",
                ));
            }
        }
    };

    let (method, parsed_target, headers, expected_len) = parse_header_block(&buf[..header_end])?;

    let leftover = &buf[header_end + 4..];
    if leftover.len() > expected_len {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Request body length exceeds Content-Length.",
        ));
    }

    let mut body = Zeroizing::new(Vec::with_capacity(expected_len));
    body.extend_from_slice(leftover);
    while body.len() < expected_len {
        if Instant::now() >= deadline {
            return Err(HttpResponse::error(
                408,
                "request_timeout",
                "Timed out reading HTTP request body.",
            ));
        }
        let to_read = (expected_len - body.len()).min(chunk.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Incomplete HTTP request body.",
                ));
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                return Err(HttpResponse::error(
                    408,
                    "request_timeout",
                    "Timed out reading HTTP request body.",
                ));
            }
            Err(_) => {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Incomplete HTTP request body.",
                ));
            }
        }
    }

    Ok(Some(HttpRequest {
        method,
        path: parsed_target.path,
        path_segments: parsed_target.segments,
        query: parsed_target.query,
        headers,
        body,
    }))
}

type ParsedHeaders = (String, ParsedTarget, Vec<(String, String)>, usize);

fn parse_header_block(header_bytes: &[u8]) -> std::result::Result<ParsedHeaders, HttpResponse> {
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| {
        HttpResponse::error(400, "bad_request", "HTTP headers must be valid UTF-8.")
    })?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpResponse::error(400, "bad_request", "Missing HTTP request line."))?;

    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Malformed HTTP request line.",
        ));
    }
    let method = parts[0];
    let raw_target = parts[1];
    let version = parts[2];

    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Invalid HTTP method.",
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpResponse::error(
            400,
            "bad_request",
            "Unsupported HTTP version.",
        ));
    }

    let parsed_target = parse_target(raw_target)?;

    let mut headers = Vec::new();
    let mut host_count: usize = 0;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(HttpResponse::error(
                431,
                "headers_too_large",
                "Too many HTTP request headers (max 64).",
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpResponse::error(
                400,
                "bad_request",
                "Obsolete header folding is not allowed.",
            ));
        }
        let (raw_name, raw_val) = line
            .split_once(':')
            .ok_or_else(|| HttpResponse::error(400, "bad_request", "Malformed HTTP header line."))?;
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_token_byte) {
            return Err(HttpResponse::error(
                400,
                "bad_request",
                "Invalid HTTP header name.",
            ));
        }
        if raw_val.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(HttpResponse::error(
                400,
                "bad_request",
                "Invalid HTTP header value.",
            ));
        }

        let name = raw_name.to_ascii_lowercase();
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t').to_string();

        if name == "transfer-encoding" {
            return Err(HttpResponse::error(
                501,
                "not_implemented",
                "Transfer-Encoding is not supported.",
            ));
        }
        if name == "host" {
            host_count += 1;
            if host_count > 1 {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Duplicate Host header is forbidden.",
                ));
            }
        }
        if name == "content-length" {
            if content_length.is_some() {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Duplicate Content-Length header is forbidden.",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpResponse::error(
                    400,
                    "bad_request",
                    "Invalid Content-Length header.",
                ));
            }
            let parsed = val.parse::<usize>().map_err(|_| {
                HttpResponse::error(413, "payload_too_large", "Request body exceeds 64 KiB limit.")
            })?;
            if parsed > MAX_BODY_BYTES {
                return Err(HttpResponse::error(
                    413,
                    "payload_too_large",
                    "Request body exceeds 64 KiB limit.",
                ));
            }
            content_length = Some(parsed);
        }

        headers.push((name, val));
    }

    Ok((method.to_string(), parsed_target, headers, content_length.unwrap_or(0)))
}

fn is_json_content_type(val: &str) -> bool {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("application/json") {
        let after = rest.trim_start();
        after.is_empty() || after.starts_with(';')
    } else {
        false
    }
}

/// Pure full-chain security boundary validator for every incoming HTTP request.
///
/// Enforces:
/// 1. Exact single `Host: 127.0.0.1:<port>` on EVERY request (blocks DNS rebinding).
/// 2. Zero CORS support (`OPTIONS` rejected with 405).
/// 3. `Sec-Fetch-Site` enforcement (`same-origin` on API paths; `none|same-origin` on non-API).
/// 4. Strict `Origin: http://127.0.0.1:<port>` check (mandatory on all `POST`/`PUT`/`DELETE`).
/// 5. Unconditional `Content-Type: application/json` check on all `POST`/`PUT`/`DELETE` API requests.
/// 6. Dual constant-time session auth (`Cookie: allkey_sid` + `X-Allkey-Token`) on all `<api_prefix>/*`
///    except `POST <api_prefix>/bootstrap`, clearing invalid cookies via `Max-Age=0`.
pub fn validate_request_security(
    req: &HttpRequest,
    expected_port: u16,
    api_prefix: &str,
    expected_cookie_token: &str,
    expected_api_token: &str,
) -> std::result::Result<(), HttpResponse> {
    let expected_host = format!("127.0.0.1:{expected_port}");
    let expected_origin = format!("http://127.0.0.1:{expected_port}");

    // 1. Exact single Host header (anti-DNS-rebinding)
    let hosts = req.header_values("host");
    if hosts.len() != 1 || !constant_time_eq(hosts[0].as_bytes(), expected_host.as_bytes()) {
        return Err(HttpResponse::error(
            403,
            "forbidden_host",
            "Request Host header does not match local allkey UI listener.",
        ));
    }

    // 2. Reject OPTIONS outright (never emit CORS preflight headers)
    if req.method == "OPTIONS" {
        return Err(HttpResponse::error(
            405,
            "method_not_allowed",
            "CORS preflight requests are not allowed.",
        ));
    }

    let api_prefix_slash = format!("{api_prefix}/");
    let is_session_api = req.path == api_prefix || req.path.starts_with(&api_prefix_slash);
    let is_any_api = is_session_api || req.path == "/api" || req.path.starts_with("/api/");

    // 3. Sec-Fetch-Site check
    let fetch_sites = req.header_values("sec-fetch-site");
    if fetch_sites.len() > 1 {
        return Err(HttpResponse::error(
            403,
            "forbidden_fetch_site",
            "Multiple Sec-Fetch-Site headers are forbidden.",
        ));
    }
    if let Some(&site) = fetch_sites.first() {
        let allowed = if is_any_api {
            site == "same-origin"
        } else {
            site == "none" || site == "same-origin"
        };
        if !allowed {
            return Err(HttpResponse::error(
                403,
                "forbidden_fetch_site",
                "Cross-site requests are forbidden.",
            ));
        }
    }

    // 4. Origin check
    let origins = req.header_values("origin");
    if origins.len() > 1 {
        return Err(HttpResponse::error(
            403,
            "forbidden_origin",
            "Multiple Origin headers are forbidden.",
        ));
    }
    if let Some(&origin) = origins.first() {
        if !constant_time_eq(origin.as_bytes(), expected_origin.as_bytes()) {
            return Err(HttpResponse::error(
                403,
                "forbidden_origin",
                "Cross-origin requests are forbidden.",
            ));
        }
    } else if is_any_api && matches!(req.method.as_str(), "POST" | "PUT" | "DELETE") {
        return Err(HttpResponse::error(
            403,
            "forbidden_origin",
            "Missing Origin header on mutating API request.",
        ));
    }

    if !is_session_api {
        return Ok(());
    }

    // 5. Unconditional Content-Type: application/json check on all POST/PUT/DELETE API requests
    if matches!(req.method.as_str(), "POST" | "PUT" | "DELETE") {
        let content_types = req.header_values("content-type");
        if content_types.len() != 1 || !is_json_content_type(content_types[0]) {
            return Err(HttpResponse::error(
                415,
                "unsupported_media_type",
                "Content-Type must be application/json.",
            ));
        }
    }

    // 6. Dual session authentication (Cookie + X-Allkey-Token) for all <api_prefix>/* except bootstrap
    let bootstrap_path = format!("{api_prefix}/bootstrap");
    let is_bootstrap = req.method == "POST" && req.path == bootstrap_path;
    if !is_bootstrap {
        let cookie_val = req.cookie("allkey_sid");
        let token_headers = req.header_values("x-allkey-token");
        let cookie_ok = !expected_cookie_token.is_empty()
            && cookie_val
                .as_deref()
                .map(|c| constant_time_eq(c.as_bytes(), expected_cookie_token.as_bytes()))
                .unwrap_or(false);
        let token_ok = !expected_api_token.is_empty()
            && token_headers.len() == 1
            && constant_time_eq(token_headers[0].as_bytes(), expected_api_token.as_bytes());
        if !cookie_ok || !token_ok {
            let mut resp = HttpResponse::error(
                401,
                "unauthorized",
                "Missing or invalid session credentials.",
            );
            if !cookie_ok {
                resp = resp.with_header("Set-Cookie", clear_session_cookie_header(api_prefix));
            }
            return Err(resp);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const TEST_PREFIX: &str = "/api/s-0123456789abcdef";

    fn parse_raw(raw: &[u8]) -> std::result::Result<HttpRequest, HttpResponse> {
        let mut cursor = Cursor::new(raw);
        read_http_request(&mut cursor).map(|opt| opt.expect("expected request"))
    }

    #[test]
    fn test_parse_valid_request_and_query_decoding() {
        let raw = format!(
            "GET {TEST_PREFIX}/entries?preset=ai&q=hello+world%21 HTTP/1.1\r\n\
             Host: 127.0.0.1:43210\r\n\
             Cookie: other=1; allkey_sid=abc123\r\n\
             X-Allkey-Token: tok999\r\n\r\n"
        );
        let req = parse_raw(raw.as_bytes()).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, format!("{TEST_PREFIX}/entries"));
        assert_eq!(req.path_segments, vec!["api", "s-0123456789abcdef", "entries"]);
        assert_eq!(req.query.get("preset").map(String::as_str), Some("ai"));
        assert_eq!(req.query.get("q").map(String::as_str), Some("hello world!"));
        assert_eq!(req.cookie("allkey_sid").as_deref().map(String::as_str), Some("abc123"));
        assert_eq!(req.header("x-allkey-token"), Some("tok999"));
    }

    #[test]
    fn test_rejects_malformed_requests_duplicates_and_transfer_encoding() {
        let te = b"POST /api/unlock HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(parse_raw(te).unwrap_err().status, 501);

        let dup_host = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(parse_raw(dup_host).unwrap_err().status, 400);

        let dup_cl = b"POST /api/lock HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_raw(dup_cl).unwrap_err().status, 400);

        let bad_pct = b"GET /api/entries/%ZZ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(parse_raw(bad_pct).unwrap_err().status, 400);

        let nul_pct = b"GET /api/entries/foo%00bar HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(parse_raw(nul_pct).unwrap_err().status, 400);

        let slash_pct = b"GET /api/entries/..%2Fsecret HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(parse_raw(slash_pct).unwrap_err().status, 400);
    }

    #[test]
    fn test_rejects_oversized_headers_header_count_and_body() {
        let big_val = "A".repeat(MAX_HEADER_BYTES + 64);
        let big_hdr = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Big: {big_val}\r\n\r\n");
        assert_eq!(parse_raw(big_hdr.as_bytes()).unwrap_err().status, 431);

        let mut many_hdrs = String::from("GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n");
        for i in 0..=MAX_HEADER_COUNT {
            many_hdrs.push_str(&format!("X-H-{i}: 1\r\n"));
        }
        many_hdrs.push_str("\r\n");
        assert_eq!(parse_raw(many_hdrs.as_bytes()).unwrap_err().status, 431);

        let big_body = format!(
            "POST /api/unlock HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert_eq!(parse_raw(big_body.as_bytes()).unwrap_err().status, 413);
    }

    #[test]
    fn test_json_content_type_strict_parser() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("APPLICATION/JSON; charset=utf-8"));
        assert!(is_json_content_type("application/json ; charset=utf-8"));
        assert!(!is_json_content_type("application/json garbage"));
        assert!(!is_json_content_type("application/json-patch+json"));
        assert!(!is_json_content_type("text/plain"));
    }

    #[test]
    fn test_security_matrix_dns_rebinding_csrf_and_dual_auth() {
        let port = 54321u16;
        let sid = "a".repeat(64);
        let tok = "b".repeat(64);

        // 1. DNS Rebinding -> 403
        let req = parse_raw(b"GET / HTTP/1.1\r\nHost: evil.attacker.com:54321\r\n\r\n").unwrap();
        assert_eq!(
            validate_request_security(&req, port, TEST_PREFIX, &sid, &tok)
                .unwrap_err()
                .status,
            403
        );

        // 2. localhost alias -> 403
        let req = parse_raw(b"GET / HTTP/1.1\r\nHost: localhost:54321\r\n\r\n").unwrap();
        assert_eq!(
            validate_request_security(&req, port, TEST_PREFIX, &sid, &tok)
                .unwrap_err()
                .status,
            403
        );

        // 3. GET / Sec-Fetch-Site
        let req_ok = parse_raw(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nSec-Fetch-Site: none\r\n\r\n",
        )
        .unwrap();
        assert!(validate_request_security(&req_ok, port, TEST_PREFIX, &sid, &tok).is_ok());

        let req_cross = parse_raw(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            validate_request_security(&req_cross, port, TEST_PREFIX, &sid, &tok)
                .unwrap_err()
                .status,
            403
        );

        // 4. POST without Origin -> 403
        let req_no_origin = parse_raw(
            format!(
                "POST {TEST_PREFIX}/unlock HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\
                 Content-Type: application/json\r\nCookie: allkey_sid={sid}\r\n\
                 X-Allkey-Token: {tok}\r\nContent-Length: 2\r\n\r\n{{}}"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            validate_request_security(&req_no_origin, port, TEST_PREFIX, &sid, &tok)
                .unwrap_err()
                .status,
            403
        );

        // 5. POST with missing Content-Type even with empty body -> 415
        let req_empty_no_ct = parse_raw(
            format!(
                "POST {TEST_PREFIX}/lock HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\
                 Origin: http://127.0.0.1:54321\r\nCookie: allkey_sid={sid}\r\n\
                 X-Allkey-Token: {tok}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            validate_request_security(&req_empty_no_ct, port, TEST_PREFIX, &sid, &tok)
                .unwrap_err()
                .status,
            415
        );

        // 6. Missing Cookie -> 401 with Set-Cookie Max-Age=0
        let req_no_cookie = parse_raw(
            format!(
                "GET {TEST_PREFIX}/status HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\
                 Sec-Fetch-Site: same-origin\r\nX-Allkey-Token: {tok}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let err_resp = validate_request_security(&req_no_cookie, port, TEST_PREFIX, &sid, &tok)
            .unwrap_err();
        assert_eq!(err_resp.status, 401);
        assert!(err_resp
            .extra_headers
            .iter()
            .any(|(k, v)| k == "Set-Cookie" && v.contains("Max-Age=0") && v.contains(TEST_PREFIX)));

        // 7. Valid /status -> OK
        let req_valid = parse_raw(
            format!(
                "GET {TEST_PREFIX}/status HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\
                 Sec-Fetch-Site: same-origin\r\nCookie: allkey_sid={sid}\r\n\
                 X-Allkey-Token: {tok}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(validate_request_security(&req_valid, port, TEST_PREFIX, &sid, &tok).is_ok());

        // 8. POST <api_prefix>/bootstrap allowed without Cookie/Token
        let req_boot = parse_raw(
            format!(
                "POST {TEST_PREFIX}/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\
                 Origin: http://127.0.0.1:54321\r\nSec-Fetch-Site: same-origin\r\n\
                 Content-Type: application/json; charset=utf-8\r\nContent-Length: 12\r\n\r\n{{\"token\":\"\"}}"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(validate_request_security(&req_boot, port, TEST_PREFIX, &sid, &tok).is_ok());
    }

    #[test]
    fn test_connection_guard_limit_and_raii_release() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut guards = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            guards.push(
                ConnectionGuard::try_acquire(&active, MAX_CONCURRENT_CONNECTIONS)
                    .expect("should acquire under limit"),
            );
        }
        assert!(ConnectionGuard::try_acquire(&active, MAX_CONCURRENT_CONNECTIONS).is_none());
        guards.pop();
        assert!(ConnectionGuard::try_acquire(&active, MAX_CONCURRENT_CONNECTIONS).is_some());
    }

    #[test]
    fn test_csp_nonce_and_api_prefix_uniqueness() {
        let n1 = generate_csp_nonce_hex_32();
        let n2 = generate_csp_nonce_hex_32();
        assert_eq!(n1.len(), 32);
        assert_ne!(n1, n2);

        let p1 = generate_api_prefix();
        let p2 = generate_api_prefix();
        assert!(p1.starts_with("/api/s-"));
        assert_eq!(p1.len(), "/api/s-".len() + 16);
        assert_ne!(p1, p2);

        let resp = HttpResponse::html_with_csp_nonce("<html></html>".to_string(), &n1);
        let raw = String::from_utf8(resp.serialize_to_bytes().to_vec()).unwrap();
        assert!(raw.contains(&format!("script-src 'nonce-{n1}'")));
        assert!(raw.contains(&format!("style-src 'nonce-{n1}'")));
        assert!(!raw.contains("unsafe-inline"));
        assert!(!raw.to_ascii_lowercase().contains("access-control-allow"));
    }
}
