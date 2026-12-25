//! Strict lexeme-preserving JSON canonicalizer and `runner-v1` schema validation.
//!
//! Shared by `pm-verifier-server` (`RunnerPayload::validate`) and `pm-worker`
//! (`validate_runner_plan`, `plan_need`, `execute_runner`, `parse_runner_v1_result`).
//! Zero external dependencies beyond `std`.

use crate::protocol::{
    is_valid_protocol_identifier, is_valid_sha256_hex, FailureClass, Outcome, Request,
    SCHEMA_VERSION,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RUNNER_JOB_BYTES: usize = 1_048_576;
pub const MAX_JSON_DEPTH: usize = 128;
pub const MAX_DIAGNOSTICS_LEN: usize = 16_384;
pub const MAX_ARTIFACTS: usize = 128;
pub const MAX_ARTIFACT_BYTES: u64 = 1_073_741_824;
pub const MIN_MEMORY_MB: u64 = 16;
pub const MAX_MEMORY_MB: u64 = 1_048_576;
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
pub const MIN_OUTPUT_BYTES: u64 = 1_024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    /// Exact raw JSON numeric lexeme (e.g. `"1e-05"`, `"1e+20"`, `"1.0"`, `"42"`),
    /// verified valid RFC 8259 syntax and finite IEEE-754 f64.
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_exact_u64(&self) -> Option<u64> {
        match self {
            Self::Number(raw) => {
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                raw.parse::<u64>().ok()
            }
            _ => None,
        }
    }

    fn as_finite_f64(&self) -> Option<f64> {
        match self {
            Self::Number(raw) => raw.parse::<f64>().ok().filter(|f| f.is_finite()),
            _ => None,
        }
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum");
        }
        self.skip_ws();
        let b = self.peek().ok_or("unexpected end of JSON input")?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.parse_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("invalid JSON token"),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, &'static str> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal")
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated unicode escape")?;
        let mut val = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in unicode escape"),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected string");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or("unterminated string escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&first) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("lone high UTF-16 surrogate in JSON string");
                                }
                                self.pos += 2;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err("invalid low UTF-16 surrogate in JSON string");
                                }
                                let scalar = 0x10000
                                    + (((first as u32 - 0xD800) << 10) | (second as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or("invalid surrogate pair scalar")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err("lone low UTF-16 surrogate in JSON string");
                            } else {
                                let ch = char::from_u32(first as u32)
                                    .ok_or("invalid unicode escape")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid escape sequence in JSON string"),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string"),
                _ => {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or("invalid UTF-8")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_number(&mut self) -> Result<JsonVal, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err("leading zero in JSON number");
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("missing fractional digits in JSON number");
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("missing exponent digits in JSON number");
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let lexeme = &self.src[start..self.pos];
        if !lexeme.parse::<f64>().is_ok_and(|f| f.is_finite()) {
            return Err("non-finite JSON number");
        }
        Ok(JsonVal::Number(lexeme.to_owned()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum");
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(next_depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum");
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after object key");
            }
            self.pos += 1;
            let val = self.parse_value(next_depth)?;
            if map.insert(key, val).is_some() {
                return Err("duplicate JSON object key");
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object"),
            }
        }
    }
}

/// Parse UTF-8 JSON bytes while enforcing depth <= 128, rejecting duplicate keys,
/// non-finite numbers, and lone surrogates, and preserving exact numeric lexemes.
pub fn parse_strict_json(bytes: &[u8]) -> Result<JsonVal, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 in JSON")?;
    let mut parser = Parser::new(text);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after JSON document");
    }
    Ok(val)
}

fn write_json_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u8;
                let hex = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(hex[(code >> 4) as usize]);
                out.push(hex[(code & 0x0f) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Emit compact canonical UTF-8 JSON (`sort_keys=True`, `separators=(",",":")`,
/// `ensure_ascii=False`) while preserving exact numeric lexemes verbatim.
pub fn write_canonical_json(val: &JsonVal, out: &mut Vec<u8>) {
    match val {
        JsonVal::Null => out.extend_from_slice(b"null"),
        JsonVal::Bool(true) => out.extend_from_slice(b"true"),
        JsonVal::Bool(false) => out.extend_from_slice(b"false"),
        JsonVal::Number(raw) => out.extend_from_slice(raw.as_bytes()),
        JsonVal::Str(s) => write_json_string(s, out),
        JsonVal::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        JsonVal::Object(map) => {
            out.push(b'{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_json_string(k, out);
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
    }
}

pub fn is_valid_runner_kind(value: &str) -> bool {
    let b = value.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

pub fn is_valid_artifact_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 {
        return false;
    }
    value.split('/').all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && !seg.ends_with('.')
            && !seg.contains("..")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    })
}

pub fn is_valid_media_type(value: &str) -> bool {
    if !(3..=127).contains(&value.len()) {
        return false;
    }
    let Some((ty, sub)) = value.split_once('/') else {
        return false;
    };
    if sub.contains('/') {
        return false;
    }
    let valid_part = |part: &str| {
        let b = part.as_bytes();
        (1..=63).contains(&b.len())
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter().all(|&c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || b"!#$&^_.+-".contains(&c)
            })
    };
    valid_part(ty) && valid_part(sub)
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedRunnerJob {
    pub job_id: String,
    pub runner_kind: String,
    pub timeout_secs: u64,
    pub max_memory_mb: u64,
    pub max_cpus: f64,
    pub max_output_bytes: u64,
    pub network: String,
    pub project_id: Option<String>,
    pub work_id: Option<String>,
    pub work_version: Option<u64>,
    pub bench_id: Option<String>,
    pub manifest_version: Option<String>,
    pub request_id: Option<String>,
    pub capability: Option<String>,
    pub environment_id: Option<String>,
    pub source_delivery_id: Option<String>,
    pub source_version: Option<u64>,
    pub input_content_sha256: Option<String>,
}

const JOB_PROVENANCE_STR_KEYS: [&str; 8] = [
    "project_id",
    "work_id",
    "bench_id",
    "manifest_version",
    "request_id",
    "capability",
    "environment_id",
    "source_delivery_id",
];

const JOB_PROVENANCE_INT_KEYS: [&str; 2] = ["work_version", "source_version"];

fn read_optional_id(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<String>, &'static str> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or("provenance field must be string")?;
            if !is_valid_protocol_identifier(s) {
                return Err("invalid provenance identifier");
            }
            Ok(Some(s.to_owned()))
        }
    }
}

fn read_optional_pos_u64(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<u64>, &'static str> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => {
            let n = v
                .as_exact_u64()
                .filter(|&n| n >= 1)
                .ok_or("provenance integer must be >= 1")?;
            Ok(Some(n))
        }
    }
}

/// Strictly validate `job_json` against `contracts/runner-v1/job.schema.json`.
/// When `expected_request` is `Some`, enforces `job.request_id == request.request_id`
/// and checks any echoed provenance fields match `expected_request`.
pub fn validate_runner_job_json(
    job_json: &str,
    expected_request: Option<&Request>,
) -> Result<ParsedRunnerJob, &'static str> {
    if job_json.is_empty()
        || job_json.len() > MAX_RUNNER_JOB_BYTES
        || job_json.as_bytes().contains(&0)
    {
        return Err("invalid runner job_json size or NUL byte");
    }
    let root = parse_strict_json(job_json.as_bytes())?;
    let map = root.as_object().ok_or("job must be a JSON object")?;

    for key in map.keys() {
        let allowed = matches!(
            key.as_str(),
            "schema_version"
                | "job_id"
                | "runner_kind"
                | "params"
                | "timeout_secs"
                | "resource_limits"
                | "input_content_sha256"
        ) || JOB_PROVENANCE_STR_KEYS.contains(&key.as_str())
            || JOB_PROVENANCE_INT_KEYS.contains(&key.as_str());
        if !allowed {
            return Err("unknown top-level job field");
        }
    }

    let schema_version = map
        .get("schema_version")
        .and_then(JsonVal::as_exact_u64)
        .ok_or("missing or invalid schema_version")?;
    if schema_version != u64::from(SCHEMA_VERSION) {
        return Err("unsupported job schema_version");
    }

    let job_id = map
        .get("job_id")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_protocol_identifier(s))
        .ok_or("invalid job_id")?
        .to_owned();

    let runner_kind = map
        .get("runner_kind")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_runner_kind(s))
        .ok_or("invalid runner_kind")?
        .to_owned();

    if map.get("params").and_then(JsonVal::as_object).is_none() {
        return Err("params must be a JSON object");
    }

    let timeout_secs = map
        .get("timeout_secs")
        .and_then(JsonVal::as_exact_u64)
        .filter(|&t| (1..=MAX_TIMEOUT_SECS).contains(&t))
        .ok_or("invalid timeout_secs")?;

    let limits = map
        .get("resource_limits")
        .and_then(JsonVal::as_object)
        .ok_or("resource_limits must be a JSON object")?;
    for key in limits.keys() {
        if !matches!(
            key.as_str(),
            "max_memory_mb" | "max_cpus" | "max_output_bytes" | "network"
        ) {
            return Err("unknown resource_limits field");
        }
    }
    let max_memory_mb = limits
        .get("max_memory_mb")
        .and_then(JsonVal::as_exact_u64)
        .filter(|&m| (MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&m))
        .ok_or("invalid resource_limits.max_memory_mb")?;
    let max_cpus = limits
        .get("max_cpus")
        .and_then(JsonVal::as_finite_f64)
        .filter(|&c| c > 0.0 && c <= 1024.0)
        .ok_or("invalid resource_limits.max_cpus")?;
    let max_output_bytes = limits
        .get("max_output_bytes")
        .and_then(JsonVal::as_exact_u64)
        .filter(|&b| (MIN_OUTPUT_BYTES..=MAX_ARTIFACT_BYTES).contains(&b))
        .ok_or("invalid resource_limits.max_output_bytes")?;
    let network = match limits.get("network") {
        None => "none".to_owned(),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or("resource_limits.network must be a string")?;
            if !matches!(s, "none" | "restricted") {
                return Err("resource_limits.network must be 'none' or 'restricted'");
            }
            s.to_owned()
        }
    };

    let project_id = read_optional_id(map, "project_id")?;
    let work_id = read_optional_id(map, "work_id")?;
    let bench_id = read_optional_id(map, "bench_id")?;
    let manifest_version = read_optional_id(map, "manifest_version")?;
    let request_id = read_optional_id(map, "request_id")?;
    let capability = read_optional_id(map, "capability")?;
    let environment_id = read_optional_id(map, "environment_id")?;
    let source_delivery_id = read_optional_id(map, "source_delivery_id")?;
    let work_version = read_optional_pos_u64(map, "work_version")?;
    let source_version = read_optional_pos_u64(map, "source_version")?;
    if source_delivery_id.is_some() != source_version.is_some() {
        return Err("source_delivery_id and source_version must be provided together");
    }

    let input_content_sha256 = match map.get("input_content_sha256") {
        None => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| is_valid_sha256_hex(s))
                .ok_or("invalid input_content_sha256")?;
            Some(s.to_owned())
        }
    };

    if let Some(req) = expected_request {
        if request_id.as_deref() != Some(req.request_id.as_str()) {
            return Err("job request_id mismatch");
        }
        if project_id.as_deref().is_some_and(|v| v != req.project_id)
            || work_id.as_deref().is_some_and(|v| v != req.work_id)
            || work_version.is_some_and(|v| v != req.work_version)
            || bench_id.as_deref().is_some_and(|v| v != req.bench_id)
            || manifest_version
                .as_deref()
                .is_some_and(|v| v != req.manifest_version)
            || capability.as_deref().is_some_and(|v| v != req.capability)
            || environment_id
                .as_deref()
                .is_some_and(|v| v != req.environment_id)
        {
            return Err("job provenance does not match request");
        }
    }

    Ok(ParsedRunnerJob {
        job_id,
        runner_kind,
        timeout_secs,
        max_memory_mb,
        max_cpus,
        max_output_bytes,
        network,
        project_id,
        work_id,
        work_version,
        bench_id,
        manifest_version,
        request_id,
        capability,
        environment_id,
        source_delivery_id,
        source_version,
        input_content_sha256,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRunnerResult {
    pub job_id: String,
    pub runner_kind: String,
    pub ok: bool,
    pub verdict: Outcome,
    pub failure_class: Option<FailureClass>,
    pub trusted_execution: bool,
    pub config_sha256: String,
    pub result_sha256: String,
    pub diagnostics: String,
    pub request_id: Option<String>,
}

/// Strictly validate `result.json` bytes against `contracts/runner-v1/result.schema.json`
/// (12 required fields, all 4 `allOf` invariants, provenance binding, and lexeme-preserving
/// canonical `result_sha256` verification via `verify_sha256(&core_bytes, expected_hex)`).
pub fn validate_runner_result_json(
    bytes: &[u8],
    expected_request: &Request,
    expected_job: &ParsedRunnerJob,
    verify_sha256: impl FnOnce(&[u8], &str) -> bool,
) -> Result<ParsedRunnerResult, &'static str> {
    let root = parse_strict_json(bytes)?;
    let JsonVal::Object(mut map) = root else {
        return Err("result must be a JSON object");
    };

    for key in map.keys() {
        let allowed = matches!(
            key.as_str(),
            "schema_version"
                | "job_id"
                | "runner_kind"
                | "ok"
                | "verdict"
                | "failure_class"
                | "trusted_execution"
                | "config_sha256"
                | "result_sha256"
                | "metrics"
                | "artifacts"
                | "diagnostics"
                | "summary"
        ) || JOB_PROVENANCE_STR_KEYS.contains(&key.as_str())
            || JOB_PROVENANCE_INT_KEYS.contains(&key.as_str());
        if !allowed {
            return Err("unknown top-level result field");
        }
    }

    let schema_version = map
        .get("schema_version")
        .and_then(JsonVal::as_exact_u64)
        .ok_or("missing or invalid schema_version")?;
    if schema_version != u64::from(SCHEMA_VERSION) {
        return Err("unsupported result schema_version");
    }

    let job_id = map
        .get("job_id")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_protocol_identifier(s))
        .ok_or("invalid result job_id")?
        .to_owned();
    if job_id != expected_job.job_id {
        return Err("result job_id mismatch");
    }

    let runner_kind = map
        .get("runner_kind")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_runner_kind(s))
        .ok_or("invalid result runner_kind")?
        .to_owned();
    if runner_kind != expected_job.runner_kind {
        return Err("result runner_kind mismatch");
    }

    let ok = map
        .get("ok")
        .and_then(JsonVal::as_bool)
        .ok_or("missing or invalid ok")?;
    let trusted_execution = map
        .get("trusted_execution")
        .and_then(JsonVal::as_bool)
        .ok_or("missing or invalid trusted_execution")?;

    let verdict = match map.get("verdict").and_then(JsonVal::as_str) {
        Some("passed") => Outcome::Passed,
        Some("failed") => Outcome::Failed,
        Some("not_run") => Outcome::NotRun,
        Some("infra_fault") => Outcome::InfraFault,
        _ => return Err("invalid verdict"),
    };

    let failure_class = match map.get("failure_class") {
        Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => match s.as_str() {
            "proof_rejected" => Some(FailureClass::ProofRejected),
            "resource_limit" => Some(FailureClass::ResourceLimit),
            "timeout" => Some(FailureClass::Timeout),
            "environment" => Some(FailureClass::Environment),
            "invalid_input" => Some(FailureClass::InvalidInput),
            _ => return Err("invalid failure_class"),
        },
        _ => return Err("missing or invalid failure_class"),
    };

    let config_sha256 = map
        .get("config_sha256")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_sha256_hex(s))
        .ok_or("invalid config_sha256")?
        .to_owned();
    let result_sha256 = map
        .get("result_sha256")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_sha256_hex(s))
        .ok_or("invalid result_sha256")?
        .to_owned();

    // Validate `metrics`: object with exact u64 `duration_ms` and finite numbers elsewhere.
    let metrics = map
        .get("metrics")
        .and_then(JsonVal::as_object)
        .ok_or("metrics must be a JSON object")?;
    if metrics
        .get("duration_ms")
        .and_then(JsonVal::as_exact_u64)
        .is_none()
    {
        return Err("metrics.duration_ms must be an unsigned integer");
    }
    for (k, v) in metrics {
        if k == "duration_ms" {
            continue;
        }
        if v.as_finite_f64().is_none() {
            return Err("metrics values must be finite JSON numbers");
        }
    }

    // Validate `artifacts`: array <= 128 items, exact 4 fields, unique valid names.
    let artifacts = match map.get("artifacts") {
        Some(JsonVal::Array(arr)) => arr,
        _ => return Err("artifacts must be a JSON array"),
    };
    if artifacts.len() > MAX_ARTIFACTS {
        return Err("artifacts exceeds maximum count");
    }
    let mut seen_names = BTreeSet::new();
    for item in artifacts {
        let a_map = item
            .as_object()
            .ok_or("artifact entry must be a JSON object")?;
        if a_map.len() != 4 {
            return Err("artifact entry must contain exact 4 required fields");
        }
        let name = a_map
            .get("name")
            .and_then(JsonVal::as_str)
            .filter(|s| is_valid_artifact_name(s))
            .ok_or("invalid artifact name")?;
        if !seen_names.insert(name.to_owned()) {
            return Err("duplicate artifact name");
        }
        if a_map
            .get("sha256")
            .and_then(JsonVal::as_str)
            .is_none_or(|s| !is_valid_sha256_hex(s))
        {
            return Err("invalid artifact sha256");
        }
        if a_map
            .get("bytes")
            .and_then(JsonVal::as_exact_u64)
            .is_none_or(|b| b > MAX_ARTIFACT_BYTES)
        {
            return Err("invalid artifact bytes");
        }
        if a_map
            .get("media_type")
            .and_then(JsonVal::as_str)
            .is_none_or(|s| !is_valid_media_type(s))
        {
            return Err("invalid artifact media_type");
        }
    }

    let diagnostics = map
        .get("diagnostics")
        .and_then(JsonVal::as_str)
        .filter(|s| s.chars().count() <= MAX_DIAGNOSTICS_LEN)
        .ok_or("invalid diagnostics")?
        .to_owned();

    if let Some(summary) = map.get("summary") {
        if summary.as_object().is_none() {
            return Err("summary must be a JSON object");
        }
    }

    let project_id = read_optional_id(&map, "project_id")?;
    let work_id = read_optional_id(&map, "work_id")?;
    let bench_id = read_optional_id(&map, "bench_id")?;
    let manifest_version = read_optional_id(&map, "manifest_version")?;
    let request_id = read_optional_id(&map, "request_id")?;
    let capability = read_optional_id(&map, "capability")?;
    let environment_id = read_optional_id(&map, "environment_id")?;
    let source_delivery_id = read_optional_id(&map, "source_delivery_id")?;
    let work_version = read_optional_pos_u64(&map, "work_version")?;
    let source_version = read_optional_pos_u64(&map, "source_version")?;
    if source_delivery_id.is_some() != source_version.is_some() {
        return Err("source_delivery_id and source_version must be provided together");
    }
    if request_id.as_deref() != Some(expected_request.request_id.as_str()) {
        return Err("result request_id mismatch");
    }
    if project_id
        .as_deref()
        .is_some_and(|v| v != expected_request.project_id)
        || work_id
            .as_deref()
            .is_some_and(|v| v != expected_request.work_id)
        || work_version.is_some_and(|v| v != expected_request.work_version)
        || bench_id
            .as_deref()
            .is_some_and(|v| v != expected_request.bench_id)
        || manifest_version
            .as_deref()
            .is_some_and(|v| v != expected_request.manifest_version)
        || capability
            .as_deref()
            .is_some_and(|v| v != expected_request.capability)
        || environment_id
            .as_deref()
            .is_some_and(|v| v != expected_request.environment_id)
        || (expected_job.source_delivery_id.is_some()
            && source_delivery_id.is_some()
            && source_delivery_id != expected_job.source_delivery_id)
        || (expected_job.source_version.is_some()
            && source_version.is_some()
            && source_version != expected_job.source_version)
    {
        return Err("result provenance mismatch");
    }

    // All 4 `allOf` verdict invariants.
    match verdict {
        Outcome::Passed => {
            if !ok || failure_class.is_some() || !trusted_execution {
                return Err("passed verdict violates allOf invariants");
            }
        }
        Outcome::NotRun => {
            if ok || failure_class.is_some() || trusted_execution {
                return Err("not_run verdict violates allOf invariants");
            }
        }
        Outcome::Failed => {
            if ok || failure_class != Some(FailureClass::ProofRejected) || !trusted_execution {
                return Err("failed verdict violates allOf invariants");
            }
        }
        Outcome::InfraFault => {
            if ok
                || !matches!(
                    failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::Environment
                            | FailureClass::InvalidInput
                    )
                )
            {
                return Err("infra_fault verdict violates allOf invariants");
            }
        }
    }

    // Lexeme-preserving canonical core payload for `result_sha256`:
    // drop `result_sha256` and `metrics.duration_ms`, sort object keys by Unicode scalar
    // value (`BTreeMap`) and `artifacts` by `name`.
    map.remove("result_sha256");
    if let Some(JsonVal::Object(metrics_map)) = map.get_mut("metrics") {
        metrics_map.remove("duration_ms");
    }
    if let Some(JsonVal::Array(items)) = map.get_mut("artifacts") {
        items.sort_by(|a, b| {
            let name_a = a
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let name_b = b
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            name_a.cmp(name_b)
        });
    }
    let mut core_bytes = Vec::with_capacity(bytes.len());
    write_canonical_json(&JsonVal::Object(map), &mut core_bytes);
    if !verify_sha256(&core_bytes, &result_sha256) {
        return Err("result_sha256 mismatch");
    }

    Ok(ParsedRunnerResult {
        job_id,
        runner_kind,
        ok,
        verdict,
        failure_class,
        trusted_execution,
        config_sha256,
        result_sha256,
        diagnostics,
        request_id,
    })
}

/// Produce the lexeme-preserving canonical core bytes for a `result.json` object
/// (dropping `result_sha256` and `metrics.duration_ms`, sorting keys and `artifacts`).
pub fn canonical_result_core_bytes(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let JsonVal::Object(mut map) = parse_strict_json(bytes)? else {
        return Err("result must be a JSON object");
    };
    map.remove("result_sha256");
    if let Some(JsonVal::Object(metrics_map)) = map.get_mut("metrics") {
        metrics_map.remove("duration_ms");
    }
    if let Some(JsonVal::Array(items)) = map.get_mut("artifacts") {
        items.sort_by(|a, b| {
            let name_a = a
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let name_b = b
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            name_a.cmp(name_b)
        });
    }
    let mut out = Vec::with_capacity(bytes.len());
    write_canonical_json(&JsonVal::Object(map), &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> Request {
        Request {
            schema_version: 1,
            request_id: "runner-job-1".into(),
            project_id: "proj-1".into(),
            bench_id: "parity-725".into(),
            manifest_version: "0.1.0".into(),
            work_id: "work-1".into(),
            work_version: 1,
            delivery_id: "del-1".into(),
            capability: "lab725:holdout-check".into(),
            environment_id: "runner-v1".into(),
            content_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn strict_json_preserves_numeric_lexemes_and_rejects_dups_depth_and_surrogates() {
        let raw = br#"{
          "z": 1e-05,
          "a": 1e+20,
          "m": 1.0,
          "s": "hello \u4e16\u754c \n\t\"\\"
        }"#;
        let parsed = parse_strict_json(raw).expect("valid strict JSON");
        let mut out = Vec::new();
        write_canonical_json(&parsed, &mut out);
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "{\"a\":1e+20,\"m\":1.0,\"s\":\"hello 世界 \\n\\t\\\"\\\\\",\"z\":1e-05}"
        );

        // Duplicate keys rejected (including escaped equivalent).
        assert!(parse_strict_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json(br#"{"a":1,"\u0061":2}"#).is_err());
        // Non-finite numbers and NaN/Infinity rejected.
        assert!(parse_strict_json(br#"{"a":NaN}"#).is_err());
        assert!(parse_strict_json(br#"{"a":Infinity}"#).is_err());
        assert!(parse_strict_json(br#"{"a":1e309}"#).is_err());
        // Lone surrogates rejected; valid surrogate pair decoded to UTF-8.
        assert!(parse_strict_json(br#""\uD800""#).is_err());
        assert!(parse_strict_json(br#""\uDC00""#).is_err());
        let pair = parse_strict_json(br#""\uD83D\uDE00""#).unwrap();
        assert_eq!(pair, JsonVal::Str("😀".into()));
        // Depth > 128 rejected.
        let deep = format!("{}{}", "[".repeat(129), "]".repeat(129));
        assert!(parse_strict_json(deep.as_bytes()).is_err());
        let ok_depth = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(parse_strict_json(ok_depth.as_bytes()).is_ok());
    }

    #[test]
    fn validate_job_enforces_schema_network_enum_and_request_binding() {
        let req = sample_request();
        let good = r#"{
            "schema_version": 1,
            "job_id": "runner-job-1",
            "runner_kind": "lab_probe",
            "params": {"n": 42},
            "timeout_secs": 30,
            "resource_limits": {
                "max_memory_mb": 256,
                "max_cpus": 0.5,
                "max_output_bytes": 65536,
                "network": "none"
            },
            "request_id": "runner-job-1",
            "capability": "lab725:holdout-check",
            "environment_id": "runner-v1"
        }"#;
        let parsed = validate_runner_job_json(good, Some(&req)).expect("valid job");
        assert_eq!(parsed.max_memory_mb, 256);
        assert_eq!(parsed.max_cpus, 0.5);
        assert_eq!(parsed.network, "none");

        // network: false must be rejected.
        let bad_net = good.replace("\"none\"", "false");
        assert!(validate_runner_job_json(&bad_net, Some(&req)).is_err());
        // network: "restricted" is allowed by job.schema.json.
        let restricted = good.replace("\"none\"", "\"restricted\"");
        assert_eq!(
            validate_runner_job_json(&restricted, Some(&req))
                .unwrap()
                .network,
            "restricted"
        );
        // Mismatched request_id rejected.
        let wrong_id = good.replace("\"request_id\": \"runner-job-1\"", "\"request_id\": \"other\"");
        assert!(validate_runner_job_json(&wrong_id, Some(&req)).is_err());
        // Unknown top-level field rejected.
        let extra = good.replace("\"params\": {\"n\": 42},", "\"params\": {\"n\": 42}, \"extra\": 1,");
        assert!(validate_runner_job_json(&extra, Some(&req)).is_err());
    }

    #[test]
    fn canonical_result_core_drops_duration_and_sorts_artifacts_and_preserves_floats() {
        let raw = r#"{
            "schema_version": 1,
            "job_id": "j1",
            "runner_kind": "lab_probe",
            "ok": true,
            "verdict": "passed",
            "failure_class": null,
            "trusted_execution": true,
            "config_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "result_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "metrics": {"duration_ms": 999, "eps": 1e-05, "big": 1e+20, "one": 1.0},
            "artifacts": [
                {"name": "z/out.json", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bytes": 2, "media_type": "application/json"},
                {"name": "a/out.json", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bytes": 2, "media_type": "application/json"}
            ],
            "diagnostics": "ok",
            "summary": {"eps": 1e-05, "big": 1e+20, "one": 1.0}
        }"#;
        let core = canonical_result_core_bytes(raw.as_bytes()).unwrap();
        let text = std::str::from_utf8(&core).unwrap();
        assert!(!text.contains("result_sha256"));
        assert!(!text.contains("duration_ms"));
        assert!(text.contains(r#""big":1e+20,"eps":1e-05,"one":1.0"#));
        let pos_a = text.find("a/out.json").unwrap();
        let pos_z = text.find("z/out.json").unwrap();
        assert!(pos_a < pos_z, "artifacts must be sorted by name: {text}");
    }
}
