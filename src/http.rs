//! Minimal std-only HTTP service face for the standalone verification queue.
//!
//! The service reuses the same [`QueueStore`], protocol types, cross-process
//! file lock and process-local [`TrustPolicy`] as the CLI. It never persists
//! trust configuration, never talks to ProofMesh, and keeps offline mode as
//! the default (offline receipts may only be `not_run`).
//!
//! Authentication is mandatory by default: configure bearer tokens for the
//! `submit`, `worker`, `executor` and `admin` roles (or one `all` token).
//! Anonymous access exists only as an explicit loopback-only test mode.
//!
//! API (all bodies are JSON, `schema_version` 1):
//! * `GET  /healthz`                       public liveness probe
//! * `POST /v1/jobs`                       submit role: enqueue a [`Request`]
//! * `POST /v1/claims`                     worker role: claim the oldest queued job
//! * `POST /v1/leases/renew`               worker role: renew an active execution lease
//! * `POST /v1/receipts`                   worker role (executor for trusted verdicts);
//!   settle or requeue a leased job with a [`Receipt`]
//! * `POST /v1/reap`                       admin role: requeue or exhaust expired leases
//! * `GET  /v1/jobs/{id}`                  any authenticated role: job status

use crate::protocol::{
    is_valid_identifier, Outcome, Receipt, Request, MAX_PREVIEW_BYTES, SCHEMA_VERSION,
};
use crate::queue::{
    CompleteResult, EnqueueResult, QueueError, QueueState, QueueStore, ReapSummary, TrustPolicy,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum bytes accepted for the request line plus all headers.
pub const MAX_HEADER_BYTES: usize = 8_192;
/// Maximum request body bytes, aligned with the protocol preview limit.
pub const MAX_BODY_BYTES: usize = MAX_PREVIEW_BYTES;
/// Maximum request target length.
pub const MAX_PATH_BYTES: usize = 1_024;
/// Maximum simultaneous connections; extra connections get a non-blocking 503.
pub const MAX_CONNECTIONS: usize = 64;
/// Maximum capabilities accepted on one claim.
pub const MAX_CAPABILITIES: usize = 32;
/// Minimum bearer token length.
pub const MIN_TOKEN_LEN: usize = 16;
/// Maximum logical-clock advance a client-supplied timestamp may request in
/// one call (and the resulting bound for subsequent client timestamps).
pub const MAX_CLIENT_CLOCK_ADVANCE: u64 = 86_400;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_POLL: Duration = Duration::from_millis(10);
const TRUSTED_HEADER: &str = "x-verifier-now";
const CONFIDENTIAL_HEADERS: [&str; 5] = [
    "content-length",
    "host",
    "x-verifier-now",
    "authorization",
    "content-type",
];

const ROLE_SUBMIT: u8 = 1;
const ROLE_WORKER: u8 = 2;
const ROLE_EXECUTOR: u8 = 4;
const ROLE_ADMIN: u8 = 8;
const ROLE_ALL: u8 = ROLE_SUBMIT | ROLE_WORKER | ROLE_EXECUTOR | ROLE_ADMIN;

/// Permission role a bearer token may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Submit,
    Worker,
    Executor,
    Admin,
}

/// Bearer token with its granted role mask. Its `Debug` output never reveals
/// the token value.
#[derive(Clone, PartialEq, Eq)]
pub struct ScopedToken {
    token: String,
    roles: u8,
}

impl ScopedToken {
    /// Token allowed to act in every role (equivalent to `--auth-token`).
    pub fn all(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            roles: ROLE_ALL,
        }
    }

    /// Token scoped to one role. `Executor` also grants `Worker`, because an
    /// executor must claim and renew the lease whose receipt it signs.
    pub fn for_role(role: Role, token: impl Into<String>) -> Self {
        let roles = match role {
            Role::Submit => ROLE_SUBMIT,
            Role::Worker => ROLE_WORKER,
            Role::Executor => ROLE_WORKER | ROLE_EXECUTOR,
            Role::Admin => ROLE_ADMIN,
        };
        Self {
            token: token.into(),
            roles,
        }
    }

    fn matches(&self, presented: &str) -> bool {
        constant_time_eq(self.token.as_bytes(), presented.as_bytes())
    }
}

impl fmt::Debug for ScopedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedToken")
            .field("token", &"<redacted>")
            .field("roles", &self.roles)
            .finish()
    }
}

/// Clock source used for lease expiry and monotonic queue timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockMode {
    /// Unix wall-clock seconds, clamped to the queue's monotonic watermark.
    Wall,
    /// Deterministic logic clock starting at `start`, advancing by one per
    /// mutating request.
    Logical { start: u64 },
}

/// Process-local service configuration. Nothing in here is written to disk.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Optional `max_attempts` for a fresh queue; must match an existing queue.
    pub max_attempts: Option<u32>,
    /// Controlled executor identity allowed to issue authoritative verdicts.
    /// `None` keeps the service offline-only.
    pub trusted_executor: Option<String>,
    /// Clock source; defaults to [`ClockMode::Wall`].
    pub clock: ClockMode,
    /// Whether the `X-Verifier-Now` header is honoured (admin-only, bounded).
    pub allow_client_clock: bool,
    /// Bearer tokens and their roles. Empty requires `allow_anonymous_loopback`.
    pub tokens: Vec<ScopedToken>,
    /// Explicit opt-in for loopback-only, unauthenticated test mode.
    pub allow_anonymous_loopback: bool,
    /// Explicit opt-in for binding a non-loopback address (still needs tokens).
    pub allow_non_loopback_bind: bool,
    /// Total deadline for reading one request (headers and body).
    pub request_timeout: Duration,
    /// Maximum simultaneous connections.
    pub max_connections: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_attempts: None,
            trusted_executor: None,
            clock: ClockMode::Wall,
            allow_client_clock: false,
            tokens: Vec::new(),
            allow_anonymous_loopback: false,
            allow_non_loopback_bind: false,
            request_timeout: SOCKET_TIMEOUT,
            max_connections: MAX_CONNECTIONS,
        }
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("max_attempts", &self.max_attempts)
            .field("trusted_executor", &self.trusted_executor)
            .field("clock", &self.clock)
            .field("allow_client_clock", &self.allow_client_clock)
            .field("token_count", &self.tokens.len())
            .field("allow_anonymous_loopback", &self.allow_anonymous_loopback)
            .field("allow_non_loopback_bind", &self.allow_non_loopback_bind)
            .field("request_timeout", &self.request_timeout)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

/// Error mapped onto an HTTP error response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    headers: Vec<(String, String)>,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            headers: Vec::new(),
        }
    }

    fn bad_http(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_http", message)
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<QueueError> for ApiError {
    fn from(err: QueueError) -> Self {
        match err {
            QueueError::Protocol(_)
            | QueueError::InvalidTtl
            | QueueError::InvalidMaxAttempts(_)
            | QueueError::MaxAttemptsMismatch { .. }
            | QueueError::TimeOverflow => Self::new(400, "invalid_request", err.to_string()),
            QueueError::CounterOverflow(name) => {
                Self::new(500, "counter_overflow", format!("counter overflow: {name}"))
            }
            QueueError::ClockRollback { .. } => Self::new(409, "clock_rollback", err.to_string()),
            QueueError::CapacityExceeded(_) => Self::new(429, "capacity_exceeded", err.to_string()),
            QueueError::RequestConflict(_) => Self::new(409, "request_conflict", err.to_string()),
            QueueError::UnknownJob(_) => Self::new(404, "unknown_job", err.to_string()),
            QueueError::BindingMismatch(_) => Self::new(409, "binding_mismatch", err.to_string()),
            QueueError::StaleLease(_) => Self::new(409, "stale_lease", err.to_string()),
            QueueError::ReceiptConflict(_) => Self::new(409, "receipt_conflict", err.to_string()),
            QueueError::UntrustedVerdict(_) => Self::new(403, "untrusted_verdict", err.to_string()),
            // Storage and lock errors can embed local state-directory paths;
            // never echo those to network clients.
            QueueError::CorruptState(_) | QueueError::Io(_) => {
                Self::new(500, "queue_storage_error", "queue storage error")
            }
            QueueError::LockTimeout(_) => {
                Self::new(503, "queue_lock_timeout", "queue lock timeout")
            }
        }
    }
}

fn unauthorized() -> ApiError {
    ApiError::new(401, "unauthorized", "missing or invalid bearer token")
        .with_header("WWW-Authenticate", "Bearer")
}

fn forbidden(what: &str) -> ApiError {
    ApiError::new(
        403,
        "forbidden",
        format!("token lacks the required role: {what}"),
    )
}

fn require_role(roles: u8, needed: u8, what: &str) -> Result<(), ApiError> {
    if roles & needed == 0 {
        return Err(forbidden(what));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = 0u8;
    for index in 0..max_len {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        diff |= left ^ right;
    }
    diff == 0 && a.len() == b.len()
}

fn role_mask(tokens: &[ScopedToken]) -> u8 {
    tokens.iter().fold(0u8, |mask, entry| mask | entry.roles)
}

struct AuthPolicy {
    tokens: Vec<ScopedToken>,
    anonymous: bool,
}

impl AuthPolicy {
    fn authenticate(&self, req: &HttpRequest) -> Result<u8, ApiError> {
        if self.anonymous {
            return Ok(ROLE_ALL);
        }
        let raw = req.header("authorization").ok_or_else(unauthorized)?;
        let presented = parse_bearer(raw).ok_or_else(unauthorized)?;
        let mut mask = 0u8;
        for entry in &self.tokens {
            if entry.matches(presented) {
                mask |= entry.roles;
            }
        }
        if mask == 0 {
            return Err(unauthorized());
        }
        Ok(mask)
    }
}

fn parse_bearer(raw: &str) -> Option<&str> {
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if token.is_empty() || token.bytes().any(|b| b == b' ' || b == b'\t') {
        return None;
    }
    Some(token)
}

fn validate_token_value(token: &str) -> Result<(), ApiError> {
    if token.len() < MIN_TOKEN_LEN
        || token.len() > 4_096
        || token.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(ApiError::new(
            400,
            "invalid_config",
            format!(
                "each bearer token must be {MIN_TOKEN_LEN}..=4096 printable ASCII characters without whitespace"
            ),
        ));
    }
    Ok(())
}

struct Prepared {
    store: QueueStore,
    policy: TrustPolicy,
    auth: AuthPolicy,
}

fn validate_auth_config(config: &ServerConfig, bind_is_loopback: bool) -> Result<(), ApiError> {
    for entry in &config.tokens {
        validate_token_value(&entry.token)?;
    }
    if config.request_timeout.is_zero() {
        return Err(ApiError::new(
            400,
            "invalid_config",
            "request_timeout must be greater than zero",
        ));
    }
    if config.max_connections == 0 {
        return Err(ApiError::new(
            400,
            "invalid_config",
            "max_connections must be greater than zero",
        ));
    }
    if !bind_is_loopback && !config.allow_non_loopback_bind {
        return Err(ApiError::new(
            400,
            "invalid_config",
            "refusing to bind a non-loopback address; pass --allow-non-loopback-bind with bearer tokens",
        ));
    }
    let mask = role_mask(&config.tokens);
    if config.allow_anonymous_loopback {
        if !config.tokens.is_empty() || mask != 0 {
            return Err(ApiError::new(
                400,
                "invalid_config",
                "--allow-anonymous-loopback conflicts with configured bearer tokens",
            ));
        }
        if !bind_is_loopback {
            return Err(ApiError::new(
                400,
                "invalid_config",
                "--allow-anonymous-loopback requires a loopback bind address",
            ));
        }
        if config.trusted_executor.is_some() {
            return Err(ApiError::new(
                400,
                "invalid_config",
                "controlled mode (--trusted-executor) requires bearer tokens",
            ));
        }
        if config.allow_client_clock {
            return Err(ApiError::new(
                400,
                "invalid_config",
                "--allow-client-clock requires bearer tokens",
            ));
        }
        return Ok(());
    }
    if config.tokens.is_empty() || mask == 0 {
        return Err(ApiError::new(
            400,
            "invalid_config",
            "bearer authentication is required: configure --auth-token, role tokens or --allow-anonymous-loopback",
        ));
    }
    if config.trusted_executor.is_some() && mask & ROLE_EXECUTOR == 0 {
        return Err(ApiError::new(
            400,
            "invalid_config",
            "controlled mode (--trusted-executor) requires an --executor-token or --auth-token",
        ));
    }
    if config.allow_client_clock && mask & ROLE_ADMIN == 0 {
        return Err(ApiError::new(
            400,
            "invalid_config",
            "--allow-client-clock requires an --admin-token or --auth-token",
        ));
    }
    Ok(())
}

fn build_store(state_dir: &Path, config: &ServerConfig) -> Result<QueueStore, ApiError> {
    let store = match config.max_attempts {
        Some(limit) => QueueStore::with_max_attempts(state_dir, limit)?,
        None => QueueStore::in_state_dir(state_dir),
    };
    // Fail fast on corrupt state or a max_attempts mismatch with existing data.
    store.read(|_| Ok(()))?;
    Ok(store)
}

fn prepare(
    state_dir: &Path,
    config: &ServerConfig,
    bind_is_loopback: bool,
) -> Result<Prepared, ApiError> {
    validate_auth_config(config, bind_is_loopback)?;
    let store = build_store(state_dir, config)?;
    let policy = match &config.trusted_executor {
        Some(worker) => TrustPolicy::with_trusted_executor(worker)?,
        None => TrustPolicy::offline_only(),
    };
    Ok(Prepared {
        store,
        policy,
        auth: AuthPolicy {
            tokens: config.tokens.clone(),
            anonymous: config.allow_anonymous_loopback,
        },
    })
}

/// Validate configuration, auth/trust policy and existing queue state before
/// binding a listener. `bind_is_loopback` describes the address to be bound.
pub fn validate_config(
    state_dir: &Path,
    config: &ServerConfig,
    bind_is_loopback: bool,
) -> Result<(), ApiError> {
    prepare(state_dir, config, bind_is_loopback).map(|_| ())
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn ok(value: &Value) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status: 200,
                headers: Vec::new(),
                body,
            },
            Err(err) => Self::error(&ApiError::new(
                500,
                "serialization_error",
                format!("serialize response failed: {err}"),
            )),
        }
    }

    fn error(err: &ApiError) -> Self {
        Self {
            status: err.status,
            headers: err.headers.clone(),
            body: error_body(err),
        }
    }
}

fn error_body(err: &ApiError) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "error": err.message,
        "code": err.code,
        "schema_version": SCHEMA_VERSION,
    }))
    .unwrap_or_else(|_| {
        b"{\"error\":\"serialization failed\",\"code\":\"serialization_error\"}".to_vec()
    })
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_response<W: Write>(writer: &mut W, response: &HttpResponse) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\n",
        response.status,
        reason_phrase(response.status),
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    writer.write_all(head.as_bytes())?;
    writer.write_all(&response.body)?;
    writer.flush()
}

fn write_overload(stream: TcpStream) {
    let body =
        br#"{"error":"too many concurrent connections","code":"server_busy","schema_version":1}"#;
    let head = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if stream.set_nonblocking(true).is_ok() {
        let mut writer = &stream;
        let _ = writer.write_all(head.as_bytes());
        let _ = writer.write_all(body);
        let _ = writer.flush();
        // Drain whatever the client already sent so closing does not reset the
        // connection before the 503 is read (notably on Windows).
        let mut reader = &stream;
        let mut sink = [0u8; 512];
        for _ in 0..16 {
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
}

fn request_timeout() -> ApiError {
    ApiError::new(408, "request_timeout", "request exceeded the read deadline")
}

fn headers_too_large() -> ApiError {
    ApiError::new(
        413,
        "headers_too_large",
        format!("HTTP request headers exceed {MAX_HEADER_BYTES} bytes"),
    )
}

fn io_read_error(err: io::Error, deadline: Instant) -> ApiError {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) || Instant::now() >= deadline
    {
        return request_timeout();
    }
    if err.kind() == io::ErrorKind::UnexpectedEof {
        return ApiError::bad_http("truncated HTTP request body");
    }
    ApiError::new(400, "http_read_error", "failed to read HTTP request")
}

struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
    buffer: [u8; 4096],
    pos: usize,
    len: usize,
}

impl<'a> DeadlineReader<'a> {
    fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            buffer: [0u8; 4096],
            pos: 0,
            len: 0,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ))
        } else {
            Ok(remaining)
        }
    }

    fn fill(&mut self) -> io::Result<()> {
        let remaining = self.remaining()?;
        self.stream.set_read_timeout(Some(remaining))?;
        loop {
            match self.stream.read(&mut self.buffer) {
                Ok(n) => {
                    self.pos = 0;
                    self.len = n;
                    return Ok(());
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = {
            let available = self.fill_buf()?;
            if available.is_empty() {
                return Ok(0);
            }
            let n = available.len().min(out.len());
            out[..n].copy_from_slice(&available[..n]);
            n
        };
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for DeadlineReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos == self.len {
            self.fill()?;
        }
        Ok(&self.buffer[self.pos..self.len])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.len);
    }
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    remaining: &mut usize,
    deadline: Instant,
) -> Result<Option<String>, ApiError> {
    if Instant::now() >= deadline {
        return Err(request_timeout());
    }
    let mut buf = Vec::new();
    loop {
        if Instant::now() >= deadline {
            return Err(request_timeout());
        }
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_read_error(err, deadline)),
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(ApiError::bad_http(
                "connection closed before end of HTTP line",
            ));
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(index) => (index + 1, true),
            None => (available.len(), false),
        };
        if buf.len() + take > *remaining {
            return Err(headers_too_large());
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if done {
            break;
        }
    }
    *remaining -= buf.len();
    if !buf.ends_with(b"\r\n") {
        return Err(ApiError::bad_http("HTTP lines must end with CRLF"));
    }
    buf.truncate(buf.len() - 2);
    if buf.contains(&b'\r') {
        return Err(ApiError::bad_http("bare CR in HTTP line"));
    }
    let line = String::from_utf8(buf)
        .map_err(|_| ApiError::bad_http("HTTP request is not valid UTF-8"))?;
    Ok(Some(line))
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn valid_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
}

fn parse_decimal_u64(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

fn read_request<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
    continue_sink: Option<&TcpStream>,
) -> Result<Option<HttpRequest>, ApiError> {
    let mut remaining = MAX_HEADER_BYTES;
    let Some(first) = read_line_bounded(reader, &mut remaining, deadline)? else {
        return Ok(None);
    };
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() != 3 {
        return Err(ApiError::bad_http("malformed HTTP request line"));
    }
    let (method, path, version) = (parts[0], parts[1], parts[2]);
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(ApiError::new(
            400,
            "unsupported_http_version",
            "unsupported HTTP version",
        ));
    }
    if method.is_empty()
        || method.len() > 32
        || !method.bytes().all(is_tchar)
        || !path.starts_with('/')
        || path.len() > MAX_PATH_BYTES
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(ApiError::bad_http("malformed HTTP request line"));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    loop {
        let Some(line) = read_line_bounded(reader, &mut remaining, deadline)? else {
            return Err(ApiError::bad_http(
                "connection closed before end of HTTP headers",
            ));
        };
        if line.is_empty() {
            break;
        }
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            return Err(ApiError::bad_http("malformed HTTP header"));
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_tchar) {
            return Err(ApiError::bad_http("invalid HTTP header name"));
        }
        let name = raw_name.to_ascii_lowercase();
        let value = raw_value
            .trim_matches(|c| c == ' ' || c == '\t')
            .to_string();
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ApiError::bad_http("invalid HTTP header value"));
        }
        let count = counts.entry(name.clone()).or_insert(0);
        *count += 1;
        if name == "host" {
            if *count > 1 {
                return Err(ApiError::bad_http("duplicate Host header"));
            }
            headers.insert(name, value);
        } else if CONFIDENTIAL_HEADERS.contains(&name.as_str()) {
            if let Some(existing) = headers.get(&name) {
                if existing != &value {
                    return Err(ApiError::bad_http("conflicting duplicate HTTP header"));
                }
            } else {
                headers.insert(name, value);
            }
        } else {
            // Non-singleton headers (Via, X-Forwarded-For, Accept, ...) may
            // legitimately repeat across proxies; keep the first value.
            headers.entry(name).or_insert(value);
        }
    }
    if version == "HTTP/1.1" {
        match headers.get("host") {
            Some(host) if valid_host(host) => {}
            Some(_) => return Err(ApiError::bad_http("invalid Host header")),
            None => return Err(ApiError::bad_http("missing Host header")),
        }
    } else if let Some(host) = headers.get("host") {
        if !valid_host(host) {
            return Err(ApiError::bad_http("invalid Host header"));
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(ApiError::new(
            400,
            "transfer_encoding_unsupported",
            "Transfer-Encoding is not supported; send Content-Length",
        ));
    }
    let content_length = match headers.get("content-length") {
        Some(raw) => parse_decimal_u64(raw)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| ApiError::bad_http("invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(ApiError::new(
            413,
            "body_too_large",
            format!("request body exceeds {MAX_BODY_BYTES} bytes"),
        ));
    }
    let expects_continue = headers
        .get("expect")
        .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"));
    if expects_continue && content_length > 0 {
        if let Some(mut sink) = continue_sink {
            sink.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .map_err(|_| {
                    ApiError::new(
                        400,
                        "http_write_error",
                        "failed to send 100 Continue response",
                    )
                })?;
            sink.flush().map_err(|_| {
                ApiError::new(
                    400,
                    "http_write_error",
                    "failed to send 100 Continue response",
                )
            })?;
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|err| io_read_error(err, deadline))?;
    }
    Ok(Some(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    }))
}

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|err| ApiError::new(400, "invalid_json", format!("invalid JSON body: {err}")))
}

fn http_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    value.len() <= 128 && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"-_:.".contains(&byte))
}

fn is_json_content_type(req: &HttpRequest) -> bool {
    req.header("content-type").is_some_and(|raw| {
        raw.split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    })
}

fn parse_client_clock(req: &HttpRequest) -> Result<u64, ApiError> {
    let raw = req.header(TRUSTED_HEADER).unwrap_or_default();
    parse_decimal_u64(raw).ok_or_else(|| {
        ApiError::new(
            400,
            "invalid_clock",
            "X-Verifier-Now must be a non-negative decimal integer",
        )
    })
}

fn clock_floor(state: &QueueState, clock: ClockMode) -> u64 {
    state.last_clock.max(match clock {
        ClockMode::Logical { start } => start,
        ClockMode::Wall => 0,
    })
}

fn check_client_clock_bound(
    store: &QueueStore,
    config: &ServerConfig,
    now: u64,
) -> Result<(), ApiError> {
    let floor = store.read(|state| Ok(clock_floor(state, config.clock)))?;
    let ceiling = floor.saturating_add(MAX_CLIENT_CLOCK_ADVANCE);
    if now > ceiling {
        return Err(ApiError::new(
            400,
            "clock_out_of_range",
            format!("X-Verifier-Now exceeds the allowed advance of {MAX_CLIENT_CLOCK_ADVANCE}"),
        ));
    }
    Ok(())
}

fn clock_for_state(
    state: &QueueState,
    config: &ServerConfig,
    supplied: Option<u64>,
) -> Result<u64, QueueError> {
    if let Some(now) = supplied {
        let ceiling = clock_floor(state, config.clock).saturating_add(MAX_CLIENT_CLOCK_ADVANCE);
        if now > ceiling {
            return Err(QueueError::Protocol(
                "X-Verifier-Now exceeds the allowed clock advance".into(),
            ));
        }
        return Ok(now);
    }
    match config.clock {
        ClockMode::Logical { start } => {
            if state.last_clock < start {
                Ok(start)
            } else {
                state
                    .last_clock
                    .checked_add(1)
                    .ok_or(QueueError::CounterOverflow("logical_clock"))
            }
        }
        ClockMode::Wall => {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            Ok(wall.max(state.last_clock))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    worker_id: String,
    ttl: u64,
    #[serde(default)]
    capabilities: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewBody {
    request_id: String,
    lease_id: String,
    worker_id: String,
    ttl: u64,
}

#[derive(Debug, Clone, Copy)]
enum Route<'a> {
    Health,
    Jobs,
    Job(&'a str),
    Claims,
    Renew,
    Receipts,
    Reap,
}

fn route_of(path: &str) -> Option<(Route<'_>, &'static str)> {
    match path {
        "/healthz" => Some((Route::Health, "GET")),
        "/v1/jobs" => Some((Route::Jobs, "POST")),
        "/v1/claims" => Some((Route::Claims, "POST")),
        "/v1/leases/renew" => Some((Route::Renew, "POST")),
        "/v1/receipts" => Some((Route::Receipts, "POST")),
        "/v1/reap" => Some((Route::Reap, "POST")),
        _ => match path.strip_prefix("/v1/jobs/") {
            Some(id) if !id.is_empty() && !id.contains('/') => Some((Route::Job(id), "GET")),
            _ => None,
        },
    }
}

fn sanitize_capabilities(capabilities: Vec<String>) -> Result<Vec<String>, ApiError> {
    if capabilities.len() > MAX_CAPABILITIES {
        return Err(ApiError::new(
            400,
            "invalid_request",
            format!("at most {MAX_CAPABILITIES} capabilities are allowed"),
        ));
    }
    for capability in &capabilities {
        if !is_valid_identifier(capability) {
            return Err(ApiError::new(
                400,
                "invalid_request",
                "invalid capability identifier",
            ));
        }
    }
    let mut capabilities = capabilities;
    capabilities.sort();
    capabilities.dedup();
    Ok(capabilities)
}

fn health_value(config: &ServerConfig) -> Value {
    json!({
        "status": "ok",
        "schema_version": SCHEMA_VERSION,
        "mode": if config.trusted_executor.is_some() { "controlled" } else { "offline_only" },
        "clock": match config.clock {
            ClockMode::Wall => "wall",
            ClockMode::Logical { .. } => "logical",
        },
    })
}

fn is_authoritative_receipt(receipt: &Receipt) -> bool {
    receipt.trusted || matches!(receipt.outcome, Outcome::Passed | Outcome::Failed)
}

fn require_executor_for_trusted_worker(
    config: &ServerConfig,
    roles: u8,
    worker_id: &str,
) -> Result<(), ApiError> {
    if config.trusted_executor.as_deref() == Some(worker_id) {
        require_role(roles, ROLE_EXECUTOR, "executor")?;
    }
    Ok(())
}

fn to_value(value: impl serde::Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|err| ApiError::new(500, "serialization_error", err.to_string()))
}

fn dispatch(
    store: &QueueStore,
    policy: &TrustPolicy,
    auth: &AuthPolicy,
    config: &ServerConfig,
    req: &HttpRequest,
) -> Result<Value, ApiError> {
    if req.path.contains('?') || req.path.contains('#') {
        return Err(ApiError::new(
            400,
            "query_not_supported",
            "query strings and fragments are not supported",
        ));
    }
    let Some((route, expected_method)) = route_of(&req.path) else {
        return Err(ApiError::new(404, "not_found", "unknown path"));
    };
    if req.method != expected_method {
        return Err(ApiError::new(
            405,
            "method_not_allowed",
            format!("{} {} is not allowed", req.method, req.path),
        )
        .with_header("Allow", expected_method));
    }
    if matches!(route, Route::Health) {
        return Ok(health_value(config));
    }
    let roles = auth.authenticate(req)?;
    if req.method == "POST" && !is_json_content_type(req) {
        return Err(ApiError::new(
            415,
            "unsupported_media_type",
            "Content-Type must be application/json",
        ));
    }
    let supplied_now = if req.header(TRUSTED_HEADER).is_some() {
        if !config.allow_client_clock {
            return Err(ApiError::new(
                400,
                "client_clock_disabled",
                "X-Verifier-Now requires the service flag --allow-client-clock",
            ));
        }
        require_role(roles, ROLE_ADMIN, "admin")?;
        let now = parse_client_clock(req)?;
        check_client_clock_bound(store, config, now)?;
        Some(now)
    } else {
        None
    };

    match route {
        Route::Health => Ok(health_value(config)),
        Route::Jobs => {
            require_role(roles, ROLE_SUBMIT, "submit")?;
            let request: Request = parse_json(&req.body)?;
            if !http_identifier(&request.request_id) {
                return Err(ApiError::new(
                    400,
                    "invalid_request_id",
                    "invalid request_id",
                ));
            }
            let outcome: EnqueueResult = store.transact(|state| state.enqueue(request))?;
            to_value(outcome)
        }
        Route::Job(id) => {
            if !http_identifier(id) {
                return Err(ApiError::new(
                    400,
                    "invalid_request_id",
                    "invalid request_id",
                ));
            }
            let view = store.read(|state| state.status(id))?;
            let mut value = to_value(view)?;
            if roles & (ROLE_EXECUTOR | ROLE_ADMIN) == 0 {
                if let Some(active) = value.get_mut("active_lease").and_then(Value::as_object_mut) {
                    active.insert("lease_id".to_string(), json!("<redacted>"));
                }
            }
            Ok(value)
        }
        Route::Claims => {
            require_role(roles, ROLE_WORKER, "worker")?;
            let body: ClaimBody = parse_json(&req.body)?;
            require_executor_for_trusted_worker(config, roles, &body.worker_id)?;
            let capabilities = sanitize_capabilities(body.capabilities)?;
            let lease = store.transact_maybe(|state| {
                let now = clock_for_state(state, config, supplied_now)?;
                let changed = state.claim_has_work(&capabilities, now);
                let lease = state.claim(&body.worker_id, &capabilities, now, body.ttl)?;
                Ok((lease, changed))
            })?;
            match lease {
                Some(lease) => to_value(json!({"status": "claimed", "lease": lease})),
                None => Ok(json!({"status": "empty", "lease": null})),
            }
        }
        Route::Renew => {
            require_role(roles, ROLE_WORKER, "worker")?;
            let body: RenewBody = parse_json(&req.body)?;
            require_executor_for_trusted_worker(config, roles, &body.worker_id)?;
            let lease = store.transact(|state| {
                let now = clock_for_state(state, config, supplied_now)?;
                state.renew(
                    &body.request_id,
                    &body.lease_id,
                    &body.worker_id,
                    now,
                    body.ttl,
                )
            })?;
            to_value(json!({"status": "renewed", "lease": lease}))
        }
        Route::Receipts => {
            require_role(roles, ROLE_WORKER, "worker")?;
            let receipt: Receipt = parse_json(&req.body)?;
            require_executor_for_trusted_worker(config, roles, &receipt.worker_id)?;
            if is_authoritative_receipt(&receipt) {
                require_role(roles, ROLE_EXECUTOR, "executor")?;
            }
            let outcome: CompleteResult = store.transact(|state| {
                let now = clock_for_state(state, config, supplied_now)?;
                state.complete(receipt, policy, now)
            })?;
            to_value(outcome)
        }
        Route::Reap => {
            require_role(roles, ROLE_ADMIN, "admin")?;
            let summary: ReapSummary = store.transact(|state| {
                let now = clock_for_state(state, config, supplied_now)?;
                state.reap_expired(now)
            })?;
            to_value(summary)
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    store: &QueueStore,
    policy: &TrustPolicy,
    auth: &AuthPolicy,
    config: &ServerConfig,
    serial: &Mutex<()>,
) {
    if stream.set_write_timeout(Some(SOCKET_TIMEOUT)).is_err() {
        return;
    }
    let deadline = Instant::now()
        .checked_add(config.request_timeout)
        .unwrap_or_else(|| Instant::now() + SOCKET_TIMEOUT);
    let response = {
        let mut reader = DeadlineReader::new(&stream, deadline);
        match read_request(&mut reader, deadline, Some(&stream)) {
            Ok(Some(req)) => {
                let respond =
                    |request: &HttpRequest| match dispatch(store, policy, auth, config, request) {
                        Ok(value) => HttpResponse::ok(&value),
                        Err(err) => HttpResponse::error(&err),
                    };
                if req.method == "GET" && req.path == "/healthz" {
                    respond(&req)
                } else {
                    let _serial = serial
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    respond(&req)
                }
            }
            Ok(None) => return,
            Err(err) => HttpResponse::error(&err),
        }
    };
    let mut writer = &stream;
    let _ = write_response(&mut writer, &response);
}

fn join_finished(handles: &mut Vec<JoinHandle<()>>) {
    let mut pending = Vec::with_capacity(handles.len());
    for handle in handles.drain(..) {
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            pending.push(handle);
        }
    }
    *handles = pending;
}

struct ActiveGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Handle for an in-process HTTP service bound to a live listener.
pub struct ServerHandle {
    /// Actually bound socket address (`127.0.0.1:0` resolves to the real port).
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ServerHandle {
    fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }

    /// Signal the accept loop to stop, wait for in-flight connections (bounded
    /// by the request deadline), and return.
    pub fn shutdown(mut self) {
        self.stop();
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the HTTP service on an already-bound listener in a background thread.
///
/// Validation (auth, trust policy, existing queue state) runs before the
/// listener begins accepting. The listener is switched to non-blocking mode;
/// accepted sockets are switched back to blocking mode immediately.
pub fn spawn(
    listener: TcpListener,
    state_dir: PathBuf,
    config: ServerConfig,
) -> Result<ServerHandle, ApiError> {
    let addr = listener
        .local_addr()
        .map_err(|err| ApiError::new(500, "bind_error", format!("local_addr failed: {err}")))?;
    let prepared = prepare(&state_dir, &config, addr.ip().is_loopback())?;
    listener
        .set_nonblocking(true)
        .map_err(|err| ApiError::new(500, "bind_error", format!("nonblocking failed: {err}")))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = shutdown.clone();
    let active = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(prepared.store);
    let policy = Arc::new(prepared.policy);
    let auth = Arc::new(prepared.auth);
    let config = Arc::new(config);
    let serial = Arc::new(Mutex::new(()));

    let join = thread::Builder::new()
        .name("pm-verifier-accept".into())
        .spawn(move || {
            let mut connections: Vec<JoinHandle<()>> = Vec::new();
            while !shutdown_loop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        join_finished(&mut connections);
                        if stream.set_nonblocking(false).is_err() {
                            continue;
                        }
                        if active.load(Ordering::SeqCst) >= config.max_connections {
                            write_overload(stream);
                            continue;
                        }
                        active.fetch_add(1, Ordering::SeqCst);
                        let guard_active = active.clone();
                        let store = store.clone();
                        let policy = policy.clone();
                        let auth = auth.clone();
                        let config = config.clone();
                        let serial = serial.clone();
                        let spawned = thread::Builder::new()
                            .name("pm-verifier-conn".into())
                            .spawn(move || {
                                let _guard = ActiveGuard {
                                    active: guard_active,
                                };
                                handle_connection(stream, &store, &policy, &auth, &config, &serial);
                            });
                        match spawned {
                            Ok(handle) => connections.push(handle),
                            Err(_) => {
                                active.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => thread::sleep(ACCEPT_POLL),
                }
            }
            for handle in connections {
                let _ = handle.join();
            }
        })
        .map_err(|err| ApiError::new(500, "bind_error", format!("spawn accept loop: {err}")))?;

    Ok(ServerHandle {
        addr,
        shutdown,
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    fn parse(raw: &[u8]) -> Result<Option<HttpRequest>, ApiError> {
        let mut reader = BufReader::new(Cursor::new(raw.to_vec()));
        read_request(&mut reader, Instant::now() + Duration::from_secs(5), None)
    }

    #[test]
    fn parser_rejects_oversized_headers_and_truncated_body() {
        let huge = format!(
            "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
            "a".repeat(MAX_HEADER_BYTES)
        );
        let err = parse(huge.as_bytes()).unwrap_err();
        assert_eq!(err.status, 413);
        assert_eq!(err.code, "headers_too_large");

        let truncated = "POST /v1/jobs HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc";
        let err = parse(truncated.as_bytes()).unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "invalid_http");

        let valid = "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        let req = parse(valid.as_bytes()).unwrap().unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/healthz");
        assert!(parse(b"").unwrap().is_none());
    }

    #[test]
    fn parser_is_strict_about_http_syntax() {
        for raw in [
            "GET /healthz HTTP/1.1\nHost: x\n\n",
            "GET /healthz HTTP/1.1\r\nHost: x\rX: 1\r\n\r\n",
            "GET /healthz HTTP/1.1\r\nHost : x\r\n\r\n",
            "GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: +0\r\n\r\n",
            "GET /healthz HTTP/1.1\r\nHost: x\r\nBad@Name: 1\r\n\r\n",
            "GET /healthz HTTP/1.1\r\nHost: x\r\nHost: x\r\n\r\n",
            "GET /healthz HTTP/1.1\r\n\r\n",
        ] {
            let err = parse(raw.as_bytes()).unwrap_err();
            assert_eq!(err.status, 400, "input: {raw:?}");
        }
        assert!(parse(b"GET /healthz HTTP/1.0\r\n\r\n").unwrap().is_some());
        assert!(constant_time_eq(b"same-token", b"same-token"));
        assert!(!constant_time_eq(b"same-token", b"same-toke"));
        assert!(!constant_time_eq(b"same-token", b"same-tokeN"));
        let expired = {
            let mut reader = BufReader::new(Cursor::new(
                b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            ));
            read_request(&mut reader, Instant::now() - Duration::from_secs(1), None)
        };
        assert_eq!(expired.unwrap_err().status, 408);
    }
}
