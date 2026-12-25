# Rust Worker CLI (`pm-worker`)

Standalone binary-only verifier worker for `pm-verifier-server` (`--service` / `--service-once`), container liveness checks (`--healthcheck`), and release metadata (`--bundle-info`, `--version`).

The legacy `--personal`, `--shared-drafts`, and `--probe-host` modes have been retired. For unified service deployment, Resource Protocol v1, and bounded drain, see [deploy/README.md](../../../deploy/README.md) and [docs/TRUSTED_LEAN_LANES.md](../../../docs/TRUSTED_LEAN_LANES.md).

### PAT service display names

Use `pm-worker --service --display-name home-lean-01` or set `PM_VERIFY_DISPLAY_NAME`. Both service modes prefer the CLI value. Omit both settings to leave the current name alone. Use `--display-name ""` or an empty environment value to clear it and show the original ID. The worker removes control characters, trims whitespace and sends at most 64 Unicode characters.

Leave `--worker-id` unset for PATs. It checks the expected lease identity locally and cannot rename the server's PAT-derived worker. Different workers may have identical names. Machines sharing a PAT also share one ID and one name. The last explicit update wins. Use separate PATs to identify machines independently.

The worker sends the update on claim until the first successful response, including an idle response. Later polls leave the name alone. The verifier keeps it in the in-memory worker registry. Restart the configured worker to reapply the name after a verifier restart or registry eviction.

## 资源准入与优雅排空

- 资源预算见 [docs/RESOURCE_BUDGET.md](../../../docs/RESOURCE_BUDGET.md) 及 [deploy/README.md](../../../deploy/README.md#resource-protocol-v1)。
- `--service` / `--service-once` 支持通过 `--drain-timeout-secs SECS` 或环境变量 `PM_VERIFY_DRAIN_TIMEOUT_SECS` 配置有界排空超时（默认 `750` 秒，允许范围 `[0, 3600]`，设为 `0` 时收到首个 `SIGTERM` 即立即强制取消），完整流程见 [deploy/README.md](../../../deploy/README.md#bounded-drain--long-poll-wakeup)。
