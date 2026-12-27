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

Service workers can report multiple slots. The legacy claim protocol admits
one active lease. For resource claims, the server subtracts live leases from
the current sampled limit. A worker may hold one trusted lease at a time.
Only the shared `lean4:l1` pool can fill additional slots with drafts.

`GET /v1/stats` reports both worker and pool availability. The configured
`total_slots` and `max_concurrency` describe ceilings. Use
`available_trusted_slots` for formal work and `available_draft_slots` for
drafts. These counts overlap. The combined `available_slots` sums the larger
of the two counts on each worker. For example, with two admitted slots and one
trusted lease, an L1 worker has zero trusted and one draft slot free. A
`lean4:l1-glue` worker has zero of each. Job-specific requirements such as
imports and submitter identity still apply at claim time.

Personal uses the existing Host claim and completion protocol. If resources
shrink after a Personal claim but before execution, it leaves the lease
unstarted and uncompleted, then stops claiming for the rest of that process.
The Host has no resource decline endpoint for this protocol, so the lease will
expire. This path does not report a proof failure or a probe result. Service
resource pause and decline require the negotiated native capacity protocol
described in [the deployment guide](../deploy/README.md#resource-protocol-v1).
Older Server deployments cannot safely receive unsupported resource claims.
