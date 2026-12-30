use crate::protocol::{ProtocolError, MAX_ATTEMPTS_LIMIT};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    Protocol(String),
    InvalidTtl,
    InvalidMaxAttempts(u32),
    MaxAttemptsMismatch { existing: u32, requested: u32 },
    TimeOverflow,
    CounterOverflow(&'static str),
    ClockRollback { last: u64, provided: u64 },
    CapacityExceeded(&'static str),
    RequestConflict(String),
    UnknownJob(String),
    BindingMismatch(String),
    StaleLease(String),
    ReceiptConflict(String),
    UntrustedVerdict(String),
    CorruptState(String),
    LockTimeout(String),
    Io(String),
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::InvalidTtl => write!(f, "lease_ttl must be > 0"),
            Self::InvalidMaxAttempts(n) => write!(
                f,
                "max_attempts must be in 1..={MAX_ATTEMPTS_LIMIT}, got {n}"
            ),
            Self::MaxAttemptsMismatch {
                existing,
                requested,
            } => write!(
                f,
                "queue max_attempts mismatch: existing={existing}, requested={requested}"
            ),
            Self::TimeOverflow => write!(f, "lease expiry timestamp overflow"),
            Self::CounterOverflow(name) => write!(f, "monotonic counter overflow: {name}"),
            Self::ClockRollback { last, provided } => {
                write!(
                    f,
                    "clock rollback rejected: last={last}, provided={provided}"
                )
            }
            Self::CapacityExceeded(kind) => write!(f, "queue capacity exceeded for {kind}"),
            Self::RequestConflict(id) => {
                write!(
                    f,
                    "request_id '{id}' already exists with different bindings"
                )
            }
            Self::UnknownJob(id) => write!(f, "unknown request_id '{id}'"),
            Self::BindingMismatch(id) => {
                write!(f, "receipt bindings do not match request '{id}'")
            }
            Self::StaleLease(msg) => write!(f, "stale or mismatched lease: {msg}"),
            Self::ReceiptConflict(id) => {
                write!(f, "conflicting receipt already recorded for '{id}'")
            }
            Self::UntrustedVerdict(msg) => write!(f, "untrusted verdict rejected: {msg}"),
            Self::CorruptState(msg) => write!(f, "corrupt persisted queue state: {msg}"),
            Self::LockTimeout(msg) => write!(f, "timed out acquiring queue lock: {msg}"),
            Self::Io(msg) => write!(f, "queue I/O error: {msg}"),
        }
    }
}

impl std::error::Error for QueueError {}

impl From<ProtocolError> for QueueError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err.message)
    }
}
