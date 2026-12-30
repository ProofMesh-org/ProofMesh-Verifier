use crate::{
    auth::{Authenticator, PatHostAuth, StaticWorkerAuth},
    compute_max_long_polls,
    draft_queue::DraftQueue,
    http::{
        build_internal_router, build_router, build_worker_router, map_queue_error,
        prune_settled_queue_entries, App, Config, DEFAULT_MAX_RETAINED_JOBS,
        DEFAULT_RETENTION_SECS, SIGNATURE_KID_HEADER,
    },
    parse_bool_flag, parse_max_worker_connections,
    payload::{LeanPayload, PayloadStore, RunnerPayloadStore},
    quarantine::{spawn_host_quarantine_worker, QuarantineStore},
    registry::WorkerRegistry,
    resolve_quarantine_token, serve,
    signing::{ReceiptSigner, SIGNING_DOMAIN},
    validate_bind_addr, StartupError,
};
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, Method, Request, StatusCode as Code},
    routing::{get, post},
    Json, Router,
};
use hmac::{Hmac, Mac};
use pm_verifier_contract::{
    protocol::Request as JobRequest,
    queue::{QueueError, QueueStore},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore},
    time::timeout,
};
use tower::ServiceExt;

mod capacity_keepalive;
mod dispatch_ack;
mod probe_diagnostics;
mod queue_capacity;
mod queue_index;
mod queue_recovery;
mod slot_capacity;
mod trusted_completion;

const HOST_TOKEN: &str = "host-token-0123456789abcdef0123456789";
const WORKER_TOKEN: &str = "worker-token-0123456789abcdef01234567";
const KEY_V1: &str = "receipt-key-v1-0123456789abcdef012345";
const KEY_V2: &str = "receipt-key-v2-fedcba9876543210fedcba";
const CALLBACK_TOKEN: &str = "callback-token-0123456789abcdef012345";

include!("tests/app_fixtures.rs");
include!("tests/mock_host.rs");
include!("tests/payloads.rs");
include!("tests/requests.rs");

// Keep these tests in the parent module to preserve their fully qualified test names.
include!("tests/capacity_claims.rs");
include!("tests/capacity_wakeup.rs");
include!("tests/draft_compat.rs");
include!("tests/long_poll.rs");
include!("tests/module_declarations.rs");
include!("tests/module_eligibility.rs");
include!("tests/quarantine.rs");
include!("tests/queue_lifecycle.rs");
include!("tests/queue_scopes.rs");
include!("tests/resource_protocol.rs");
include!("tests/routing.rs");
include!("tests/unified_channel.rs");
include!("tests/worker_metadata.rs");
include!("tests/worker_readiness.rs");
include!("verifier_p1_fix_tests.rs");
