# Rust Worker CLI (`pm-worker`)

Standalone binary-only verifier worker for `pm-verifier-server` (`--service` / `--service-once`), container liveness checks (`--healthcheck`), and release metadata (`--bundle-info`, `--version`).

The legacy `--personal`, `--shared-drafts`, and `--probe-host` modes have been retired.

### PAT service display names

Use `pm-worker --service --display-name home-lean-01` or set `PM_VERIFY_DISPLAY_NAME`. Both service modes prefer the CLI value. Omit both settings to leave the current name alone. Use `--display-name ""` or an empty environment value to clear it and show the original ID. The worker removes control characters, trims whitespace and sends at most 64 Unicode characters.

Leave `--worker-id` unset for PATs. It checks the expected lease identity locally and cannot rename the server's PAT-derived worker. Different workers may have identical names. Machines sharing a PAT also share one ID and one name. The last explicit update wins. Use separate PATs to identify machines independently.

The worker sends the update on claim until the first successful response, including an idle response. Later polls leave the name alone. The verifier keeps it in the in-memory worker registry. Restart the configured worker to reapply the name after a verifier restart or registry eviction.

## 资源准入

见[预算配置](../../../docs/RESOURCE_BUDGET.md)及[原生协议、升级顺序和退出码](../../../deploy/README.md#resource-protocol-v1)。

## 优雅排空（Bounded Drain）

`--service` / `--service-once` 支持通过 `--drain-timeout-secs SECS` 或环境变量 `PM_VERIFY_DRAIN_TIMEOUT_SECS` 配置有界排空超时（默认 `750` 秒，允许范围 `[0, 3600]`，设为 `0` 时收到首个 `SIGTERM` 即立即强制取消）：

- 第 1 次 `SIGTERM` 进入有界排空：停止新认领；若正在等待 `/v1/resource-claim` 长轮询，会尽力发送 `POST /v1/capacity {available_slots: 0, reason: "draining"}` 立即唤醒服务端并等待响应，若竞态获得未启动的租约则通过 `POST /v1/decline {reason: "temporary"}` 退回；若已有活跃任务则保持 `/v1/renew` 心跳并等待其正常完成与提交回执。
- 第 2 次 `SIGTERM`、`SIGINT` 或达到排空超时后升级为强制取消：置位取消标志、终止并回收子进程组、释放本地资源预留，并且绝不提交虚假的 `InfraFault` 回执。
- `POST /v1/complete` 期间保持 `10s` 独立超时续约客户端活跃以保护短 TTL 租约；一旦 `complete` 返回 `2xx` 即以 `complete` 结果为准（忽略并发/迟到的 `renew 409`）。
