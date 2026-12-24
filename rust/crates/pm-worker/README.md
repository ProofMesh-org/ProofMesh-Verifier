# Rust Worker protocol library and standalone CLI

For Linux `--personal`, opt-in `--shared-drafts`, native bundle selection, the isolated node image and rollback, see the [personal Worker guide](../../../docs/RUST_PERSONAL_WORKER.md).

### PAT service display names

Use `pm-worker --service --display-name home-lean-01` or set `PM_VERIFY_DISPLAY_NAME`. Both service modes prefer the CLI value. Omit both settings to leave the current name alone. Use `--display-name ""` or an empty environment value to clear it and show the original ID. The worker removes control characters, trims whitespace and sends at most 64 Unicode characters.

Leave `--worker-id` unset for PATs. It checks the expected lease identity locally and cannot rename the server's PAT-derived worker. Different workers may have identical names. Machines sharing a PAT also share one ID and one name. The last explicit update wins. Use separate PATs to identify machines independently.

The worker sends the update on claim until the first successful response, including an idle response. Later polls leave the name alone. The verifier keeps it in the in-memory worker registry. Restart the configured worker to reapply the name after a verifier restart or registry eviction.

The default registration is personal. `Personal::shared_drafts` requires the pinned Mathlib checkout, explicit Host acknowledgement and confirmed L1 and L1_MATHLIB checks. Both modes use one basic L1/SHORT draft slot. Use `transport::Host` on a dedicated blocking thread with an HTTPS base URL, a device credential and a nonzero timeout. Only loopback addresses may use HTTP. The client keeps the base path, rejects URL credentials, does not follow redirects and never automatically retries a POST.

`Registration::heartbeat` sends protocol 1 inventory pages, stopping at the first missing acknowledgement or retired response. Before claiming, supply a passing L1 self-check. The final heartbeat must report a healthy instance and L1 support and must accept or confirm that same check ID. Later heartbeats may omit the result while the Host continues confirming it. A new failed L1 check stops claims immediately, including during the Host’s health grace period. Keep the same registration for the lifetime of the process. Do not reuse it across Hosts.

A lease belongs to one job and epoch. Call `renew` before its deadline. Stop execution on lease loss. A transport error during completion leaves the lease `Unconfirmed`. Reconcile against the authoritative Host before taking further action. Enable the completion journal below for restart protection. This client does not implement team admission tokens, compiler isolation, certificate queues or automatic installation.

Run `cargo test --locked --manifest-path rust/Cargo.toml -p pm-worker` for protocol tests. With `PROOFMESH_REQUIRE_PG_TEST=1` and `PROOFMESH_DATABASE_URL` set to a disposable PostgreSQL 16 database, run `cargo test --locked --manifest-path rust/Cargo.toml -p pm-host rust_worker_http_roundtrip` for an isolated loopback Host and database. The fixture supplies a synthetic self-check and a negative result, checks both job rows directly and on Linux verifies that the Host persisted the locally sampled hardware.

The HTTP client samples host and cgroup headroom before each heartbeat and personal claim, at most once per second per registration. Below 3 GiB it stops new claims while allowing existing leases to renew and report results. Recovery needs three consecutive samples at or above 3.5 GiB and a fresh healthy heartbeat. Missing readings do not recover a paused Worker. A v1 memory controller wins on hybrid hosts. On v2 only inactive file pages count as reclaimable, bounded by current usage. The smallest applicable parent or host headroom wins.

On Linux, `Host::heartbeat` attaches `capabilities.hardware` before splitting inventory pages. Each registration caches the last valid sample for 60 seconds using a monotonic clock. `collected_at` uses Unix seconds. The Host allowlist also runs before transmission. The inventory includes CPU topology, kernel, host memory, root filesystem usage, and cgroup v2 limits and throttling. On cgroup v1 the container measurements are unknown. Missing procfs readings can yield zero total or unknown available memory. Hardware inventory never determines claim eligibility. Other platforms retain the caller's payload.

The Python Worker still ships. Run the Rust replacements for the retired Python cases on Linux with `cargo test --locked --manifest-path rust/Cargo.toml -p pm-worker hardware`.

| Historical Python case | Rust case | Expected result |
| --- | --- | --- |
| `test_cpu_fields_counts_physical_cores_across_all_cpuinfo_blocks` | `physical_cores_are_socket_core_pairs` | Four distinct socket/core pairs. Use the first model and 2400 MHz reading. A repeated pair adds no physical core. |
| `test_hardware_cache_is_first_sample_then_at_sixty_seconds` | `refresh_at_sixty_seconds_and_keep_last_good_sample` | Samples at 0 and 60 seconds, reuse at 10 and 59.999 seconds. A failed refresh preserves the last sample. |
| `test_sample_uses_mounted_cgroup_and_portable_disk_usage` | `mounted_cgroup_v2_and_portable_disk_usage` | Missing child and parent traversal both use the mounted root. Ignore malformed counter lines. Read total and available bytes from the fixture filesystem. |

The Host stores hardware and its collection time together. For a continuing Worker ID an older or equal timestamp cannot replace the stored sample. The rest of the heartbeat still updates. An accepted self-check instance change with a valid sample starts a new clock baseline. Absent or malformed hardware preserves the previous pair. A retired instance cannot update it.

For the Linux container check, build the `pm-worker` library test executable using `cargo test --locked --manifest-path rust/Cargo.toml -p pm-worker --lib --no-run --message-format=json` and copy the reported executable into a compatible test image as `worker-test`. With a cgroup v2 limit of 512 MiB (`mem_limit: 512m`), run `worker-test --ignored --exact hardware::tests::reports_container_limit_separately_from_host_memory`. It verifies the host total against procfs and the container limit against 536870912 bytes. The default suite uses synthetic mount fixtures.

`Host::supervise` runs a trusted local operation under an accepted lease. Pass the supplied cancellation flag through to `pm_executor::run`, `run_cache_build` or `run_trusted_probe`. The supervisor renews at one third of the initial remaining duration. An independent watchdog signals cancellation at the monotonic deadline or on local shutdown, including while the renewal call is blocked. A conflict or lost lease discards the result and prevents completion. Temporary transport errors leave the deadline unchanged. The caller waits for in-flight HTTP and the cooperative operation to return. This API neither submits a result nor admits arbitrary job source for execution.

## Completion recovery

Construct `Host::new(...)?` and call `.with_completion_journal(&absolute_path)?` before claiming. Reopen the same journal on every restart. The file belongs in a private persistent local directory shared by the processes operating that Worker ID. `Host::complete` durably reserves the Host URL (including path), worker, job and lease epoch before the first POST. SQLite's unique key arbitrates concurrent senders; only the reserving caller sends. The record stores SHA-256 hashes for the scope, job ID and JSON result, the numeric epoch, and a confirmation bit. Credentials, proof source, diagnostics and the report body stay out of storage. Credential rotation leaves the attempt identity intact.

Only a 200 JSON reply with `ok: true`, followed by a successful durable update, confirms delivery. After a crash, `pending_completions(worker)` lists uncertain attempts and `completion_state(worker, job, epoch)` resolves a known identity. A repeated claim for that attempt recovers its state before supervision. The same report cannot be sent twice; changed reports conflict and a new epoch is independently eligible. Preserve confirmed records too: deleting or rolling back the journal removes duplicate protection. Plain `Host::new` keeps the existing process-local behavior.

The current Host has no verifier-authorized readback of a specific attempt's completion digest. The public verification-job endpoint is member-facing, and `409` does not establish delivery. A crash after reservation but before the write reaches the network therefore also remains `Unconfirmed`. This journal prevents ambiguous replay; it cannot prove the Host committed an unacknowledged POST. No job payload is retained for re-execution. These guarantees cover personal verification completions; the personal daemon checks for pending completions at startup and before claiming.

`cargo test --locked --manifest-path rust/Cargo.toml -p pm-worker recovery_tests` runs with synthetic jobs and a loopback receiver. One test terminates the Worker subprocess after the receiver reads the whole POST but before it returns an acknowledgment. Additional cases race senders and inject a failed confirmation write.

## Standalone compatibility probe

Build with `cargo build --locked --manifest-path rust/Cargo.toml -p pm-worker --bin pm-worker`. `pm-worker --version` prints the package version (0.1.0 on this branch). To probe a controlled fixture Host, set `PROOFMESH_TOKEN` to its disposable device credential and run `pm-worker --probe-host --url http://127.0.0.1:8000 --worker-id fixture-probe`. Use a dedicated fixture Worker ID: this registers a heartbeat and can acquire a lease. The probe accepts literal loopback endpoints and uses the same transport configuration as the library, including its redirect and retry policy.

Like the Python probe, it emits one `host_compatibility` JSON report for heartbeat, admission policy read, and personal zero-wait claim. Exit status is 0 when all three answer successfully, 1 for a failed probe, and 2 for invalid arguments or configuration. A retired heartbeat suppresses the claim. The Rust diagnostic advertises only the basic personal L1/SHORT lane and submits no self-check attestation. A returned job is reported by ID and left for the Host to reclaim; it is never compiled, renewed, or completed. Error reports include HTTP status but omit arbitrary Host error bodies. A green probe checks protocol reachability, not verification readiness or admission.

## 资源准入

见[预算配置与 Personal 兼容性](../../../docs/RESOURCE_BUDGET.md)及[原生协议、升级顺序和退出码](../../../deploy/README.md#resource-protocol-v1)。

## 优雅排空（Bounded Drain）

`--service` / `--service-once` 支持通过 `--drain-timeout-secs SECS` 或环境变量 `PM_VERIFY_DRAIN_TIMEOUT_SECS` 配置有界排空超时（默认 `750` 秒，允许范围 `[0, 3600]`，设为 `0` 时收到首个 `SIGTERM` 即立即强制取消）：

- 第 1 次 `SIGTERM` 进入有界排空：停止新认领；若正在等待 `/v1/resource-claim` 长轮询，会尽力发送 `POST /v1/capacity {available_slots: 0, reason: "draining"}` 立即唤醒服务端并等待响应，若竞态获得未启动的租约则通过 `POST /v1/decline {reason: "temporary"}` 退回；若已有活跃任务则保持 `/v1/renew` 心跳并等待其正常完成与提交回执。
- 第 2 次 `SIGTERM`、`SIGINT` 或达到排空超时后升级为强制取消：置位取消标志、终止并回收子进程组、释放本地资源预留，并且绝不提交虚假的 `InfraFault` 回执。
- `POST /v1/complete` 期间保持 `10s` 独立超时续约客户端活跃以保护短 TTL 租约；一旦 `complete` 返回 `2xx` 即以 `complete` 结果为准（忽略并发/迟到的 `renew 409`）。
