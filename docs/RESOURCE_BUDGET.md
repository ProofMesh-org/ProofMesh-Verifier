# Worker resource admission

Personal and Service use one process-local executor budget. The executor samples
the process CPU affinity and every visible ancestor CPU quota. The effective
CPU grant is their minimum. Fractional grants are recorded in millicores, so a
half-core grant can run one Lean thread under cgroup throttling. Service chooses
the ceiling of the grant, capped at 16 threads. An explicit
`PM_VERIFY_LEAN_THREADS` value must be 1–64 and cannot exceed that allocatable
thread count. An invalid or over-budget explicit value is a configuration
error.

Memory admission uses the smaller of host `MemAvailable` and cgroup remaining
memory. The static limit is the detected memory ceiling. Each reservation also
accounts for Lean's configured `-M` heap, one eighth of that heap for mapped
resident files, and 256 MiB of process overhead. Dynamic admission retains a
1 GiB safety margin. A missing memory sample or a failed read for a detected
cgroup limit pauses new admissions. A system without a cgroup memory limit is
reported separately and can still admit work when host availability is known.

Personal reserves 15% of its configured 8 or 16 GiB slot for other resident
processes, subtracts the safety margin and process overhead, then derives the
heap limit with the same mapped-page estimate. Service reads
`PM_VERIFY_LEAN_MEMORY_MB` for its remote Lean configuration. A local plan
cannot exceed an explicitly configured Worker limit. The ordinary Service
timeout remains 180 seconds. Lab Runner retains its own isolation and
`PM_VERIFY_RUNNER_MAX_MEM_BYTES` setting.

Ordinary Service Lean work defaults to 1024 MiB. Work whose permitted imports include
`Mathlib` or a submodule needs at least 8192 MiB when the budget is a default. An explicit smaller memory limit is rejected.
Unknown import metadata is treated as Mathlib-capable. The shared protocol
classifier is used for imported module names, with source import declarations
also checked after masking Lean comments.

A Service worker can reload a corrected local plan from the spool on its next
claim. Resource declines for these plans use temporary backoff even when the
current file exceeds a static limit. In one-shot mode a static configuration
error still exits with code 2. Remote plans retain configuration-based exclusion
for static resource mismatches.

The memory breaker pauses below 3 GiB. After a pause, three valid samples at
least one second apart must each show at least 3.5 GiB before admission resumes.
Any low, missing, or failed sample resets that recovery streak. New low samples
are observed immediately even when they arrive less than a second apart.
Personal also requires its existing Host self-check confirmation before it can
claim work.

Reservations are atomic within one Worker process and count claims in flight,
tasks awaiting start, running tasks, and process-tree cleanup. A reservation is
released only when its owning attempt has finished cleanup. Static CPU, memory,
and slot ceilings are checked on every reservation and adjustment. The dynamic
check subtracts safety margin and outstanding commitments that have not yet
been observed in actual use. If an external quota drops below active use, new
admissions freeze while active tasks finish safely.

The executor does not set a virtual-address ceiling from physical memory. Lean
inherits the existing `RLIMIT_AS`. Its `-M` heap setting and the container's
cgroup memory limit govern physical resource use. Separate Worker processes
sharing an unpartitioned cgroup cannot share this in-process ledger safely.
Assign separate cgroup quotas or split the budget explicitly between processes.

Trusted Service workers can fill every admitted slot with formal work. Without a
`/v1/capacity` report, `/v1/claim` admits one live lease per worker. After
negotiation, both claim endpoints use the smaller of `max_slots` and the
reported `available_slots` as the limit on simultaneous leases. A reduction
leaves existing leases intact and blocks new work until usage falls below
the new limit. A paused or expired report stops new admissions.

Trusted leases, drafts (only in the shared `lean4:l1` pool), and synthetic
probes or canaries each occupy one slot, including before `/v1/start`. For
PAT workers, each trusted dispatch advances the canary counter. When a
challenge is due, the next free slot goes to the challenge. Existing jobs
can finish, but new trusted jobs and drafts wait for the challenge to pass.

`GET /v1/stats` reports both worker and pool availability. The configured
`total_slots` and `max_concurrency` describe ceilings. Use
`available_trusted_slots` for formal work and `available_draft_slots` for
drafts. These counts overlap. The combined `available_slots` sums the larger
of the two counts on each worker. With two admitted slots and one trusted
lease, a ready trusted L1 worker can take one more trusted job or one draft.
A `lean4:l1-glue` worker can take one more trusted job. Job-specific
requirements such as imports and submitter identity still apply at claim time.

### CPU and memory admission (TRES)

Service adds an optional `tres` object to `POST /v1/capacity`. For example,
a worker with eight CPUs and 16 GiB of memory might report the following.

```json
{
  "protocol": 1,
  "config_id": "worker-123",
  "reason": "ready",
  "mathlib": true,
  "max_slots": 4,
  "available_slots": 4,
  "tres": {
    "cpu_millis_total": 8000,
    "cpu_millis_available": 6000,
    "mem_mib_total": 16384,
    "mem_mib_available": 8192
  }
}
```

One CPU is 1,000 millicores. Both totals must be positive. Availability
may be zero and cannot exceed its total. An explicit `null` or incomplete
object is rejected. Omitting `tres` restores scalar slot admission. Expiry
clears the vector and stops new admissions until the worker reports again.

Workers begin with a scalar v1 report. When the server replies with
`"tres_supported": true`, the worker sends a fresh vector report with the
next sequence and waits for its acknowledgement before the first claim.
Changing configuration or losing the connection resets
negotiation. If a server rollback causes HTTP 422 on a vector report, the
worker retries once without the vector, preserving the report sequence.
Older servers can continue to serve scalar workers throughout a rollout.

The readiness `config_id` includes the operator concurrency limit, CPU quota
and total memory ceiling. A change to the configured Lean or Lake executable
path, workspace path or project revision requires a fresh Mathlib probe for
a Trusted PAT, even after a fast restart. Changes in available memory can
change the sampled slot count and invalidate outstanding polls without
invalidating a Mathlib probe.

The worker uses its sampled budget and subtracts local reservations.
A hold for an unanswered claim still limits local concurrency, but its
resources remain available to that poll. For each dimension the server
takes the smaller of two balances, flooring each at zero.

- Total capacity minus all live lease demand.
- Reported availability minus demand from live leases still awaiting
  `/v1/start` or started since the report.

A report from another slot cannot erase an in-flight grant. Only a new
sample after start can cover that lease. Declined or expired leases stop
counting immediately.

Replaying the same boot ID and sequence as a keepalive cannot replenish
either balance. Slot limits, mandatory challenges, and local execution
checks still apply.

For Runner jobs the server persists the validated CPU and memory limits and
restores missing limits from live sidecars at startup. Workers advertise
`PM_VERIFY_RUNNER_MAX_MEM_BYTES` in the optional `x-pm-runner-max-mem-bytes`
capacity header. The scheduler skips jobs above that ceiling and adds up to
256 MiB of VM headroom per job, capped at the ceiling. Without the header it
assumes the full 256 MiB.

Lean and Runner workers report the smaller of the static ledger balance and the
sampled free memory after subtracting outstanding commitments that have
yet to appear in the sample. Both balances exclude reclaimable polling holds.
The sample reflects host and cgroup constraints at refresh time. A keepalive
may reuse it. Reservations without attributed usage remain fully charged.
The worker still checks local admission before starting a job.
The server reserves a single 1 GiB safety margin per Runner worker across
all leases, including during backfill.

Existing queue files load without `runner_mem_mib`. Older servers reject
unknown queue fields, so once this field is persisted they cannot open the
updated Runner queue directly.

The server estimates demand from the Lean payload and attempt history.
The heavy class takes precedence. Each duration is capped at the lease TTL.

| Work | Millicores | MiB | Estimated seconds |
| --- | ---: | ---: | ---: |
| L1 or Draft with only Init and no required modules | 1,000 | 1,024 | 60 |
| Mathlib or any required modules | 1,000 | 6,144 | 180 |
| L2, L1 glue, or a retry after `resource_limit` | 1,000 | 12,288 | 300 |

On a single-slot worker with 1–999 millicores, the default CPU demand for
one throttled Lean thread is the full quota, including probes and canaries.
After `resource_limit`, the CPU minimum is the larger of that quota and
the explicit CPU hint, if present.

Hosts can supply `"resource_hint": {"cpu_millis": 2000, "mem_mib": 8192, "est_duration_secs": 90}`
on `POST /v1/enqueue-lean`. All three fields must be positive integers.
The respective maxima are 64,000 millicores, 1,048,576 MiB and 3,600 seconds.
A hint replaces the defaults, subject to the TTL cap and a heavy minimum
after a resource-limit failure. Only a hint can require more than one CPU.
The server keeps hints in memory and rejects conflicting live replays.
Lean resource hints stay out of worker payloads, sidecars and `queue.json`.
After restart, recovered Lean jobs use the default estimates, even on replay.

### Lean peak memory

For a standard Linux Lean probe, `peak_rss_kb` measures the compiler's peak
resident memory in KiB. A direct launch uses `wait4`. With Bubblewrap or
`lake env lean`, the worker samples the compiler's `VmHWM` about every
25 ms and again before terminating the job. The measurement excludes
wrapper overhead, path discovery and version checks. Each run measures a
single process, the main Lean compiler. Its peak cannot establish the
worker's memory capacity or whether the worker as a whole ran out of memory.

If thread exhaustion triggers a single-thread retry of the same probe,
`peak_rss_kb` is the maximum of the known peaks from both runs. A single
reading still counts, even if the retry fails to start. If neither run
yields a reading, the peak remains unknown. Each lease is measured separately.

Point `PM_VERIFY_LEAN_BIN` at the actual toolchain executable. The sampler
looks for that executable with `--stdin` under the current job only. A brief
process or restricted procfs can leave the value unknown, and a final spike
before exit can be missed. No additional sandbox permissions are required.
Prewarmed probes continue to use their own measurement.

### Draft resource-limit retries

For `lean4:l1-draft`, the exact probe diagnostic
`probe exceeded its diagnostic budget` with `infra_fault / resource_limit`
ends the job immediately. Moving a probe does not change its output cap.
Other resource limits allow at most one more execution within the original
attempt cap. For up to 30 seconds, a different worker with a live CPU and
memory report can claim it subject to the heavy minimum, the Host hint and
free capacity. This is a placement estimate. It does not increase Lean's
`-M` limit. Legacy workers can still claim first attempts.

If no worker takes the retry, or pre-start declines exhaust the budget,
the next queue refresh preserves the original fault. Declines do not extend
the window. An active retry runs under its own lease and ends with its own
result or lease timeout. Draft results stay unsigned. The completion event
reports a bounded `resource_reason`, `requeued` and optional task `peak_rss_kb`.
These fields do not measure the machine's memory capacity.

### Trusted resource-limit retries

On the first `infra_fault / resource_limit`, the server checks online
Trusted workers against the job's eligibility rules and total demand.

1. Prefer a strictly larger TRES tier. The original worker also needs a
   changed `config_id`. Equal, smaller and scalar workers cannot claim it.
2. Without a larger eligible tier, allow one recovery on a different
   worker at the same tier or on a scalar worker. If the failed ceiling is
   unknown, any other eligible worker can recover the job.
3. Without either option, sign the failure immediately. No retry waits
   for a new worker to join.

TRES retries retain the heavy minimum and Host hint. Escalation also
requires the failed total plus 1 MiB. Both paths account for 125% of
peak RSS, rounded up to MiB and capped at 1,048,576 MiB. For peer recovery
the RSS estimate is capped at the failed tier when known. Claims check
free resources and charge active leases at the same estimate.

A second consecutive resource limit ends peer recovery with the exact
signed failure. After escalation, another retry requires a proven increase
and a further eligible tier online, for example 16 → 32 → 64 GiB. Other
failures and expired leases interrupt the streak. The original deadline,
attempt cap and independent Offline and Draft policies still apply.

The completion log includes grant-time `worker_mem_mib`, `config_id` and
receipt `peak_rss_kb`. Retry placement and ceilings stay in memory for
rollback compatibility. After reload, `queue.json` still supplies failure
classes and worker IDs. With two consecutive limits and no known last
ceiling, all claims fail closed until the original dispatch deadline.
No third attempt is spent and no receipt is reconstructed.

Under `scheduler` in `GET /v1/stats`, `resource_limit_early_stops` counts committed
stops before the attempt cap, excluding replays. `resource_limit_tier_skips`
counts worker/job exclusions per primary scheduling scan, excluding the
Draft recheck. Repeated polls can count the same job again. Both counters
reset on restart.

### Backfill reservations

With TRES enabled, the scheduler skips jobs the worker cannot run even
when idle. This includes jobs that fail identity, module, Mathlib or
retry checks. The highest-ranked remaining job runs immediately if it fits.
Otherwise, the scheduler orders active leases by expected finish and adds
back their CPU and memory until both would suffice. The resulting time
is the reserved start. Expected finish is the earlier of lease expiry and
acquisition time plus the estimated duration. Renewing a lease does not
restart the estimate. While the same eligible Trusted job remains blocked,
the worker keeps the earlier of its reserved start and the new forecast.
A larger local reservation for a Draft cannot move that deadline later.
The reservation ends when it expires, the head changes, or the job leaves
the queue, becomes ineligible, or fits immediately.

A lower-ranked job can use spare capacity only if it fits now and its
estimated finish is at or before the reserved start. The same deadline
applies to Draft fallback, even with Trusted slot headroom disabled.
For example, if an 8 GiB lease on a 16 GiB worker should finish in 90
seconds, a waiting 12 GiB job allows a 30-second, 1 GiB check to backfill.
A 180-second check waits. If no release can cover the shortfall, the worker
waits for a capacity update or a lease to settle. Estimates do not enforce
execution timeouts. Overdue leases stay charged until settlement or expiry.

`GET /v1/stats` includes the last live `tres` report on each reporting
worker. Slot counts remain scalar. The `scheduler` counters
`backfill_dispatches` and `backfill_reservations` count jobs dispatched
under a reservation and scheduling attempts that left capacity idle for
the waiting job, respectively. Both reset on server restart.

### Queue priority and Trusted headroom

In the shared L1 pool, eligible Trusted work gets first choice. Before
admitting a draft, a Trusted worker with two or more slots checks again for
queued formal jobs it can run. If any qualify, the worker limits concurrent
drafts to its admission limit minus `PM_VERIFY_TRUSTED_RESERVED_SLOTS`
(default 1, set to 0 to disable), leaving room for at least one draft.
A job that requires a missing module, needs unavailable Mathlib support,
or would violate the self-verification rule reserves no slots on that worker.
When no eligible formal jobs remain, drafts can use all available slots.
Existing leases keep their slots.

`available_draft_slots` reports spare L1 capacity **before reservation** at
both worker and pool level. For example, a two-slot Trusted worker with
one running draft reports one spare slot even when the reservation prevents
a second draft. The `scheduler` object in `/v1/stats` reports
`trusted_reserved_slots`, `draft_headroom_deferrals` (otherwise eligible
claim attempts blocked by reservation), `affinity_hits` (Trusted leases with
a warm match), and `fairshare_tracked_submitters`. Counters, dispatch usage
and worker cache history reset on server restart.

For `queue_wait_ms` and `queued.max_wait_ms`, each confirmed requeue
starts a new wait interval. Worker execution time stays in `worker_attempt_ms`.
If no enqueue timestamp was observed for a claim, the tracker omits that
sample. The scheduler still uses the original age when ordering work.

Within each queue, wait time earns 10 points per second. FairShare adds
`2000 / (1 + live leases + recent dispatches)` across both queues, with a
five-minute dispatch half-life. Missing member IDs share the anonymous
bucket. An infrastructure retry gains 500 points. Trusted jobs can earn
up to 800 points for matching modules or targets on the claiming worker,
fading to zero over ten minutes. A cold worker can always take eligible work.

At ten minutes, jobs take equal top priority. Ties go to the oldest job,
then the lexicographically smallest request ID. Formal age uses the original
dispatch deadline minus the configured queue wait window. Changing that
window on restart can shift estimated ages for pending jobs. Stored deadlines
and lease expiry are unaffected.

Ordinary Lean checks take a shared workspace lock. Module builds take an
exclusive lock on that workspace, and overlay preparation serializes staging
per cache root. Lock waits consume the execution timeout. For a dedicated
build worker sharing one workspace, set `PM_VERIFY_MAX_CONCURRENCY=1` to
avoid queuing multiple builds behind the same lock.

Personal uses the existing Host claim and completion protocol. If resources
shrink after a Personal claim but before execution, it leaves the lease
unstarted and uncompleted, then stops claiming for the rest of that process.
The Host has no resource decline endpoint for this protocol, so the lease will
expire. This path does not report a proof failure or a probe result. Service
resource pause and decline require the negotiated native capacity protocol
described in [the deployment guide](../deploy/README.md#resource-protocol-v1).
Older Server deployments cannot safely receive unsupported resource claims.
