# Per-job verification telemetry

The authenticated Host can read an optional top-level `metrics` object on
`POST /v1/status` for durable and draft requests. Existing `state`, `signed`
and `draft_result` keep their original meanings. Example of an observation
on a timed-out probe:

```json
{"queue_wait_ms":2010,"compile_ms":180003,"peak_rss_mb":8032.25,"memory_limit_mb":8192,"memory_signal":"OOM_NEAR_LIMIT"}
```

- `queue_wait_ms` measures local monotonic time from a new enqueue to the
  first successful lease grant. Retries and idempotent enqueues do not reset
  the observation. It excludes transport and subsequent retry intervals.
- `compile_ms` is the elapsed duration of the final Lean probe call, including
  probe setup and checking its output. The cold path and prewarmed path
  exclude workspace lock waits and preflight. Worker `elapsed_ms` has a
  broader scope and cannot stand in for a missing probe measurement.
  When a draft's resource retry finds no eligible peer and the original
  receipt becomes final, its measurements are retained. A later lease
  timeout does not inherit measurements from that original receipt.
- `peak_rss_mb` is from the reported peak in KiB divided by 1024. Group
  memory usage and group OOM counters are never treated as one job's RSS.
  The standard Lean worker reports the smaller of its Lean `-M` setting and
  a readable, finite process-visible memory ceiling, in whole MiB. When the
  cgroup limit is unknown the field reflects only the configured Lean limit.
- `MEMORY_LIMIT` indicates an explicit executor memory failure. A timeout
  or SIGKILL and a measured peak at least 95% of the reported limit produce
  `OOM_NEAR_LIMIT`. This signal cannot prove that the kernel killed the
  process because of memory pressure. It does not change the outcome.

Workers send optional `x-pm-compile-ms` and `x-pm-memory-limit-mb` headers
on completion. The server ignores malformed observations. The telemetry
is advisory, separate from the signed receipt and not used for scoring,
scheduling, retries or validation. Older workers, specialized jobs, a
server restart or eviction from the bounded process-local tracker may
leave fields missing. Missing values should remain unknown.

The executor promotes multiline Lean error blocks before truncating the
display diagnostic and receipt detail. This happens after source-error
classification. It cannot restore output beyond a process output limit.
