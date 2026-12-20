# ProofMesh Verifier

ProofMesh Verifier is an independent HTTP-only execution service. It has no dependency on the ProofMesh main database.

## Workspace

- pm-verifier-contract contains envelope, queue, receipt, HMAC, Lean and Lab Runner v1 types.
- pm-executor is the migrated Lean executor with static sorry and axiom guards, scope and overlay support, cgroup/resource limits, certificates and probes.
- pm-worker provides inventory paging, lease fencing, SQLite completion journaling, reconnect handling and the pm-executor client.
- pm-verifier-server exposes the authenticated queue and health endpoint.

Build both binaries with cargo build --locked --bin pm-verifier-server --bin pm-worker.

## Secure startup

The server binds to 127.0.0.1:8787 by default and refuses to start without tokens. Give each role its own token with --submit-token, --worker-token, --executor-token, and --admin-token. --trusted-executor WORKER_ID additionally requires the executor token. Non-loopback binding requires --allow-non-loopback-bind. Anonymous mode is limited to an explicitly requested loopback server and cannot enable trusted execution.

    cargo run --locked --bin pm-verifier-server -- --state-dir ./verifier-state \
      --submit-token "$SUBMIT_TOKEN" --worker-token "$WORKER_TOKEN" \
      --executor-token "$EXECUTOR_TOKEN" --admin-token "$ADMIN_TOKEN" \
      --trusted-executor worker-a --receipt-hmac-secret "$RECEIPT_SECRET"

All mutating endpoints require JSON, have an 8 MiB request limit and a 30 second total request timeout. Bearer comparisons use constant-time equality. GET /healthz is public. Ordinary workers can claim, renew and send diagnostic receipts. Only an executor token, the configured executor identity, and a valid HMAC can submit a trusted passed or failed receipt.

## End-to-end worker

    cargo run --locked --bin pm-worker -- --url http://127.0.0.1:8787 \
      --token "$EXECUTOR_TOKEN" --worker-id worker-a --lean /path/to/lean \
      --workdir /path/to/sandbox --trusted-executor \
      --hmac-secret "$RECEIPT_SECRET" --once

Lean is optional in CI fixture tests. When installed, the worker uses the real Lean executable with the migrated bounded executor. See docs/CUTOVER_AND_WORKER_MIGRATION.md and docs/LAB_RUNNER_CONTRACT.md.
