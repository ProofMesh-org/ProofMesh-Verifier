# Unified Verifier Deployment (`pm-verifier-server`)

`pm-verifier-server` unifies trusted formal L1 verification, transient in-memory `lean4:l1-draft` verification, live Host PAT authentication, anti-self-verification, negative-canary quarantine, long polling, and transitional `/v1/draft/*` compatibility in a single dual-listener binary.

The retired `pm-draft-server` and `pm-legacy-verifier-bridge` binaries have been removed. Dedicated heavy lanes (`AXIOMS`, `L2`, `BUILD_L1`, `BUILD_L2`, `CERTIFICATE`) continue running separate single-listener `pm-verifier-server` instances without `PM_VERIFY_HOST_URL`.

## Dual-listener L1 pool configuration

Build with `cargo build --locked --release -p pm-verifier-server --bin pm-verifier-server` and install under `/opt/proofmesh-verifier/`. Configure `/etc/proofmesh/pm-verifier-server.env`:

```dotenv
PM_VERIFY_BIND=127.0.0.1:8791
PM_VERIFY_WORKER_BIND=127.0.0.1:8792
PM_VERIFY_STATE=/var/lib/pm-verifier/lean4-l1
PM_VERIFY_CAPABILITY=lean4:l1
PM_VERIFY_ENVIRONMENT=lean436
PM_VERIFY_SUBMIT_TOKEN=<32+ random ASCII>
PM_VERIFY_RECEIPT_KEY=<32+ random ASCII>
PM_VERIFY_RECEIPT_KEY_ID=key-2026-12
PM_VERIFY_HOST_URL=http://127.0.0.1:8788
PM_VERIFY_HOST_CALLBACK_TOKEN=<32+ random ASCII>
PM_VERIFY_ALLOW_SELF_VERIFY=0
PM_VERIFY_CANARY_INTERVAL=10
PM_VERIFY_ENABLE_DRAFT_COMPAT=1
# Optional static core operator worker:
# PM_VERIFY_WORKER_TOKEN=<32+ random ASCII>
# PM_VERIFY_WORKER_ID=trusted-core-1
```

## Reverse proxy boundary

Expose **only** the Worker listener (`127.0.0.1:8792`) behind TLS on `POST /v1/claim`, `POST /v1/payload`, `POST /v1/renew`, `POST /v1/complete` (plus transitional `POST /v1/draft/enroll` and `POST /v1/draft/plan` while older containers upgrade). Never proxy `127.0.0.1:8791` or `/internal/*`.

## Security invariants

- Internal routes (`/v1/enqueue`, `/v1/enqueue-lean`, `/v1/status`, `/v1/stats`, `/v1/workers/unquarantine`) exist only on `PM_VERIFY_BIND` (`:8791`).
- `lean4:l1-draft` jobs live strictly in memory (30 min TTL) and are never written to `queue.json` or signed.
- Trusted L1 dispatch, lease renewal, and HMAC signing always re-verify the caller's PAT synchronously against `GET /api/health` and enforce `QuarantineStore` (`state_dir/quarantined.json`).
- Any worker reporting `passed` on a provably-failing negative canary is quarantined immediately in memory and on disk (`0ms` local block) and reported to `pm-host` (`POST /internal/verifiers/quarantine`).
