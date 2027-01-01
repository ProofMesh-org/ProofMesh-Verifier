# Unified Verifier Deployment (`pm-verifier-server`)

`pm-verifier-server` unifies trusted formal L1 verification, transient in-memory `lean4:l1-draft` verification, live Host PAT authentication, anti-self-verification, negative-canary quarantine, long polling, Client enrollment and optional legacy draft plans in a single dual-listener binary.

The retired `pm-draft-server` and `pm-legacy-verifier-bridge` binaries have been removed. Dedicated heavy lanes (`AXIOMS`, `L2`, `BUILD_L1`, `BUILD_L2`, `CERTIFICATE`) continue running separate single-listener `pm-verifier-server` instances without `PM_VERIFY_HOST_URL`.

## Production upgrade checks

After `prod-deploy` approval the serialized production job queries the live
release before each upload. An existing SHA must be an ancestor of the target
or equal to it. A matching SHA still triggers a restart. A stale pin, missing
history, failed status query or inconsistent release stops the job. Verify the
Host release manifest and the deployed version before requesting a new run.

Install the updated forced-command receiver on the server separately. Its
`status` command checks the release record against the live symlink. For a
first install the job also requires `status-fresh` to confirm both are absent.
An older receiver can report a valid deployed SHA but cannot confirm an empty
installation. Keep all normal publishers in the same production concurrency
group. Do not overlap manual maintenance or resume pre-guard deployment runs.

The receiver still restores the previous release if its health check fails.
An intentional downgrade requires a coordinated operator rollback with
drained queues and compatible state backups, outside the automatic job.
Run `bash tests/production-upload.sh` on Linux to exercise the checks offline.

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
PM_VERIFY_QUARANTINE_TOKEN=<32+ random ASCII>
# Deprecated alias (still accepted with a startup warning if PM_VERIFY_QUARANTINE_TOKEN is unset;
# setting both to different values or omitting both while PM_VERIFY_HOST_URL is set fails startup):
# PM_VERIFY_HOST_CALLBACK_TOKEN=<32+ random ASCII>
PM_VERIFY_ALLOW_SELF_VERIFY=0
PM_VERIFY_CANARY_INTERVAL=10
# On PAT-enabled L1 this flag controls only legacy plans.
PM_VERIFY_ENABLE_DRAFT_COMPAT=1
# Optional tuning:
# PM_VERIFY_LEASE_TTL_SECS=120         # range [5, 3600]
# PM_VERIFY_MAX_QUEUE_WAIT_SECS=86400  # time from enqueue to last allowed dispatch, 1s to 365d
# PM_VERIFY_RETENTION_SECS=86400       # settled-job TTL (max 365d, 0 keeps latest 3072, subject to capacity)
# PM_VERIFY_MIN_QUERY_GRACE_SECS=300   # 1..3600 seconds, at most the nonzero TTL
# PM_VERIFY_ALLOW_NON_LOOPBACK=0       # set 1 only behind TLS proxy
# Optional worker connection cap (128..=8192, default 2560; clamped to RLIMIT_NOFILE - 512):
# PM_VERIFY_MAX_CONNECTIONS=2560
# Optional static core operator worker (required only when PM_VERIFY_HOST_URL is unset):
# PM_VERIFY_WORKER_TOKEN=<32+ random ASCII>
# PM_VERIFY_WORKER_ID=trusted-core-1
```

Formal queues prune expired results first. At 4,096 jobs, a new request can then evict the oldest settled result whose age has reached `PM_VERIFY_MIN_QUERY_GRACE_SECS`. The grace period also applies to count-only pruning. If every slot is active or still within grace, retry after `429 queue_capacity_exceeded`. Byte-budget failures still return 503.

Host defaults to a 2-second reconcile interval (`PM_VERIFY_RECONCILE_INTERVAL_MS=2000`) and scans up to 64 pending MCP jobs per sweep. A 4,096-job rotation takes 128 seconds at that rate. The default 300 seconds allows two nominal rotations plus 44 seconds. Increase it for slower sweeps or longer intervals. Host reads do not acknowledge consumption. Monitor `queue_metrics.capacity_evictions_total` in `/v1/stats` and `queue_capacity_eviction` warnings.

All configured static secrets (`PM_VERIFY_SUBMIT_TOKEN`, `PM_VERIFY_RECEIPT_KEY`, `PM_VERIFY_WORKER_TOKEN`, `PM_VERIFY_HOST_CALLBACK_TOKEN`) must be at least 32 printable ASCII characters, mutually distinct, and must not start with `pmt_` (reserved for participant PATs). `PM_VERIFY_HOST_URL` must be a loopback HTTP origin (`http://127.0.0.1:<port>` or `http://[::1]:<port>`). On the Worker side, `PM_VERIFY_WORKER_TOKEN_FILE` (absolute regular file, `O_NOFOLLOW`, max 4096 bytes) may be used instead of `PM_VERIFY_WORKER_TOKEN`.

## Reverse proxy boundary

Expose **only** the Worker listener (`127.0.0.1:8792`) behind TLS on `POST /v1/enroll`, `POST /v1/capacity`, `POST /v1/resource-claim`, `POST /v1/dispatch-ack`, `POST /v1/start`, `POST /v1/decline`, `POST /v1/claim`, `POST /v1/payload`, `POST /v1/runner-payload`, `POST /v1/renew`, `POST /v1/complete` and the Client fallback `POST /v1/draft/enroll`. Allow `POST /v1/draft/plan` only during the legacy compatibility window. Never proxy `127.0.0.1:8791` or `/internal/*`.

Configure the reverse proxy with a `64 KiB` request body limit on the Worker surface and an upstream read timeout of `>= 60s` (exceeding the `25s` long-poll window and `40s` server connection timeout). Ensure `LimitNOFILE=16384` (configured in `deploy/pm-verifier-server.service`) so `PM_VERIFY_MAX_CONNECTIONS` is not clamped by the default `1024` FD limit.

### Checking the public Worker routes

For Nginx, include [worker-ingress.nginx.conf.example](worker-ingress.nginx.conf.example)
inside the existing HTTPS `server`. Review the active configuration first.
Replace the old Worker locations together, including any exact matches that
would override the prefix. Keep TLS, site access controls and unrelated routes
intact. Point the upstream at the local **Worker** socket and preserve
`Authorization` and all `X-PM-*` headers. Do not add them to access logs.
If the site inherits response headers such as HSTS, repeat the applicable
headers on the 405 branch where `add_header Allow` overrides inheritance.
Check any inherited `proxy_set_header` directives as well.

Keep a backup outside the include path. Run `nginx -t` before a graceful
reload. From outside the proxy, run the following check after the Server and
proxy changes and before rolling out Workers. This also works for the
ProofMesh Caddy configuration with the same route list.

```sh
bash deploy/check-worker-ingress.sh https://worker.example.org
```

This opt-in check uses no credentials and submits no jobs. All 11 native POST
routes must reach authentication (401), GET on the acknowledgement route
must return 405, and unknown or management paths must return 404. Checking
only `/v1/claim` and `/v1/stats` can miss an outdated proxy. A passing check
does not establish that a signed job can complete. If it fails, stop the
rollout, check the Worker listener and active locations, and restore the
backup with another config test and graceful reload if necessary. The
Verifier deploy receiver does not install this site configuration.

### Retiring participant v3.1/v3.2 plans ([#69](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/69))

Keep both enrollment paths in the proxy. The Client tries `/v1/enroll` first
and falls back to `/v1/draft/enroll` on 404 or 405. Both perform fresh PAT
authentication and return the same `worker_id`, `worker_alias`, `trusted`,
`ready` and `quarantined` fields. On PAT-enabled L1, this version keeps both
routes when `PM_VERIFY_ENABLE_DRAFT_COMPAT=0`. **Older servers disable both
draft routes with that setting.** Upgrade the binary before changing the flag.

1. Inventory **staging and production separately** while compatibility is
   enabled (the default with Host PAT auth). For every L1 instance, record
   the release, time range, registered image versions and recent activity.
   Compare authenticated internal `GET /v1/stats` samples using the following
   filter on the trusted host. Keep raw worker and member details private.

   ```sh
   jq '{draft_plan_requests, queued_jobs, leased_jobs,
        workers: [.workers[] | {worker_version, status, last_seen, active_jobs,
                               last_draft_plan_at, draft_plan_active}]}' < stats.json
   ```

   `draft_plan_requests` counts authenticated attempts since process start,
   including rejected retries. `last_draft_plan_at` is the Unix time of the
   last plan attempt reaching worker registration. `draft_plan_active` covers
   preclaims, probes and claimed bindings. Check ingress POST counts as well.
   A restart resets counters and idle PAT rows can disappear after 24 hours.
   Missing data, unknown versions or a single empty snapshot cannot establish
   retirement. Reconcile with the deployment inventory, including offline
   and pinned containers. Investigate `compat-v3`, v3.1/v3.2 and any plan use
   regardless of the reported version.
   To share aggregate evidence, run the offline helper on full stats files
   in time order from one instance. Supply Unix seconds for the first and
   last sample and the corresponding ingress count for POST /v1/draft/plan.
   Repeat separately for production. Keep the source files private.

   ```sh
   python3 deploy/draft_plan_inventory.py staging --since "$start" --until "$end" \
     --ingress "$plan_posts" first.json last.json
   ```

   Exit 2 means invalid input, 1 flags findings, and 0 means no findings
   in these samples. Always check process continuity and coverage manually.
   A restart can reset even a zero counter. Worker versions are self-reported
   and can differ from image tags. The report omits identities, groups
   unrecognized versions under `unknown`, and checks the final sample for
   work to drain. Never use it alone to authorize removal.

2. Drain affected workers, allow renewal and completion, then upgrade them
   to the native `pm-worker --service` image. Check the Engine and Client
   Compose pins, Daemon proxy and smoke tests, and Web and Engine ingress
   lists together. Verify new installs and reinstalls in isolation. Wait for
   zero legacy traffic across the fleet's reconnect and upgrade window and
   no active bindings. Pause submissions and drain queued and leased jobs
   before restarting the server, since drafts live in memory.
3. After both inventories clear, switch staging first. Set
   `PM_VERIFY_ENABLE_DRAFT_COMPAT=0`, restart, and drop only `draft/plan` from
   the proxy allowlist. The unregistered route returns 404 without leasing
   work. Verify anonymous POSTs on the Worker listener return 401 for
   enrollment and 404 for plans. Check the public ingress with
   `bash deploy/check-worker-ingress.sh https://worker.example.org --plan-retired`.
   Confirm enrollment, trusted and draft L1, failure recovery and signed
   receipts before repeating in production. If a legacy caller returns,
   pause, drain and restore the previous flag and proxy configuration.
   Record both outcomes on #69 before deleting the binding and wire translation.

## Security invariants

- Internal routes (`GET /healthz` unauthenticated; authenticated `POST /v1/enqueue`, `POST /v1/enqueue-lean`, `POST /v1/enqueue-runner`, `POST /v1/status`, `GET /v1/stats`, `POST /v1/workers/unquarantine`) exist only on `PM_VERIFY_BIND` (`:8791`). Staging (the required organization Actions variable `PROOFMESH_STAGING_ORIGIN`) and production (the required organization Actions variable `PROOFMESH_PRODUCTION_ORIGIN`, a bare HTTPS origin without a trailing slash) deploy checks verify anonymous `POST /v1/claim` returns `401` and public `GET /v1/stats` returns `404`.
- `lean4:l1-draft` jobs live strictly in memory. Pending and leased jobs share `2048` slots. Pending jobs expire after `30 min`. A separate history retains up to `2048` results for up to `30 min` from completion, evicting the oldest first. Drafts allow at most `3` attempts with a `30s` failure-time backoff per failing worker and a healthy-waiter broadcast via `notify_waiters`. They are never written to `queue.json` or signed and settle as `completed` with `draft_result` (`trusted: false`, `signed: null`).
- PAT verification against `GET /api/health` reuses a `10s` cache for idle polls, requires a fresh check (`<= 2s` cache age) immediately before trusted L1 dispatch, and forces a zero-cache synchronous re-verification (`fresh = true`) on trusted lease renewal and HMAC receipt signing while enforcing `QuarantineStore` (`state_dir/quarantined.json`).
- Any worker reporting `passed` on a provably-failing negative canary is quarantined immediately in memory and on disk (`0ms` local block across all PATs belonging to that member) and reported durably to `pm-host` (`POST /internal/verifiers/quarantine` with persisted outbox retry across `503` / restarts).
- `GET /v1/stats` reports per-worker `worker_version` (from `X-PM-Worker-Version`), `backend` (`lean` or capability prefix), `effective_kinds`, online/ready state, and capacity metadata.

## Resource protocol v1

Deploy the Server and update the proxy first. Keep each Worker's capacity,
claim, dispatch acknowledgement, payload, start, decline, renew and complete
calls on the same Server. Report capacity before each claim. A change to
capacity, slot count or configuration invalidates older waiting polls.
Capacity, drafts and synthetic challenges are in memory. Give each process a
distinct Worker identity and partition its cgroup or assign a separate budget.
See [budget sizing and Personal mode](../docs/RESOURCE_BUDGET.md).

| Worker | Server | Expected behavior |
| --- | --- | --- |
| Previous | Updated | Existing `/v1/claim`, payload, renew and complete remain available. |
| Updated | Updated | Negotiate capacity before claiming, then start or return the lease. |
| Updated | Capacity v1 without `dispatch_ack` | Normal resource claims. Lost claim or start responses may need lease expiry. |
| Updated | No capacity v1 support | No claim. Upgrade the Server and proxy together. A legacy challenge timeout can clear readiness. |
| Personal | External Host | Existing heartbeat, Host confirmation and draft lease protocol. Native decline is unavailable on that API. |

All operations below use Worker bearer authentication. Identity comes from
the token. The Worker reports even while paused. A report expires after 90 s
and must then be refreshed before the next resource claim.

| POST path | JSON request | Success |
| --- | --- | --- |
| `/v1/capacity` | `{"protocol":1,"available_slots":1,"reason":"ready","config_id":"<configuration fingerprint>","mathlib":true}` | `{"protocol":1,"resource_decline":true,"ttl_secs":90,"dispatch_ack":true}` |
| `/v1/resource-claim` | Same headers and long polling as legacy claim | Bound request and lease or `null` |
| `/v1/dispatch-ack` | No body. Original claim ID and scope headers | Live unstarted binding or `null`. Never schedules work. |
| `/v1/start` | `{"request_id":"…","lease_id":"…"}` | Execution boundary acknowledged |
| `/v1/decline` | Same binding with `"reason":"temporary"` or `"reason":"permanent"` | Returned before execution, no verdict |

When capacity advertises `dispatch_ack: true`, preserve the single
`X-PM-Dispatch-Id` header on claim, lookup and start. Use a fresh random 128-bit
ID in lowercase hexadecimal per operation. Keep each ID local to its slot.
Never log the IDs or configure general proxy retries of POSTs.

- If a resource claim loses its response, query `/v1/dispatch-ack` with the
  original ID and worker, capability, environment and module headers. This
  read-only lookup cannot consume another slot, renew the lease or advance a
  challenge. The original worker identity and capacity generation must match.
- Start uses a separate ID. A retry of the same start may return `started`
  only while that exact lease is live. A different ID or a legacy second
  start still gets 409. Never execute on a conflict or decline an ambiguous
  start. The Worker bounds fast retries of connection resets, truncated
  transfers and 502–504 responses to a single 4.5 s window per operation.
  Draining, authentication failure and server retry instructions take priority.
- These keys live only on the active in-memory lease. A server restart,
  replacement of the trusted queue snapshot by another process, a missing
  route or an exhausted recovery window can leave a lease awaiting normal
  expiry. The queue file format is unchanged. Upgrade the proxy, then the
  Server, then Workers. Keep Workers on one Server throughout a lease.

Decline retries must reuse the binding. A stale lease cannot return a later
attempt. Temporary declines back off for that Worker and request. Permanent
declines exclude the current configuration. A challenge remains due. Execution
faults after start use ordinary receipts. The trusted queue persists resource
metadata. Before rollback to an older strict decoder, drain work and retain a
backup of the state directory. Older binaries may reject snapshots containing
resource metadata.

For `--service-once`, exit 0 means idle or processed, 75 means temporarily
unavailable (retry with backoff), and 2 indicates invalid configuration or an
unsupported Server. Exit 1 covers other errors such as authentication, lease or transport failures.
Do not schedule a legacy trial claim to test compatibility.

## Bounded Drain & Long-Poll Wakeup

`pm-worker` accepts `--drain-timeout-secs SECS` or `PM_VERIFY_DRAIN_TIMEOUT_SECS` (default `750`, valid range `[0, 3600]`), aligned with `stop_grace_period: 780s` and Watchtower `WATCHTOWER_TIMEOUT=780s`:

- **1st `SIGTERM`**: enters bounded drain (`0` escalates immediately to `ForceStop`), stops claiming new work, keeps renewing any active in-flight lease, and submits its genuine receipt on completion. During `POST /v1/complete`, the renew loop stays active with a dedicated `10s` HTTP timeout (`RENEW_HTTP_TIMEOUT_SECS = 10`) to protect short-TTL leases, and a `2xx` completion wins over any concurrent or late `renew 409`.
- **Long-poll wakeup**: when drain begins during `POST /v1/resource-claim`, the Worker posts `POST /v1/capacity {available_slots: 0, reason: "draining"}`; the Server bumps `capacity_generation`, notifies `capacity_notify`, and wakes the blocked long-poll immediately with `200 null` (or returns any lease already assigned milliseconds earlier, which the Worker returns via `POST /v1/decline {reason: "temporary"}` before `v1/start`).
- **2nd `SIGTERM`, `SIGINT`, or drain timeout**: escalates immediately to `ForceStop`, cancels and reaps the active child process group, releases local reservations, and never submits a false `InfraFault` receipt.
- **Ambiguity safety**: transport errors on `POST /v1/start` never trigger `v1/decline`; transport errors on `POST /v1/complete` during drain log clearly and exit `0` without retry backoff so the lease protocol reconciles safely.
