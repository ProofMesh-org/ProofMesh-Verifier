# ProofMesh Verifier

独立验证服务的协议校验、执行租约队列与回执状态机（关联 `#1` / `#3`）。

受信服务使用 `pm-verifier-server` 和 `pm-worker --service`。L1、公理审计、L2 预检、分档模块构建及证书检查的部署与验收见 [受信 Lean 验证服务](docs/TRUSTED_LEAN_LANES.md)。

## 离线协议工具

- 默认无参数模式向后兼容：从 `stdin` 读取单个不超过 `16 KiB` 的 JSON，校验协议 v1 字段并返回 `execution=not_run`、`verdict=null`。
- 队列子命令：`preview`、`enqueue`、`claim`、`renew`、`reap`、`complete`、`status`，使用跨进程锁与原子替换持久化到本地 `<state-dir>/queue.json`。
- 独立 HTTP 服务面：`serve` 子命令在既有 11 项绑定协议与离线队列之上提供 `GET /healthz`、`POST /v1/jobs`、`POST /v1/claims`、`POST /v1/leases/renew`、`POST /v1/receipts`、`POST /v1/reap`、`GET /v1/jobs/{request_id}`；默认回环监听、默认 offline-only，默认要求 Bearer 鉴权并按 submit/worker/executor/admin 角色隔离（`--auth-token` / 角色令牌 / 环境变量 / `--auth-token-file`，或显式 `--allow-anonymous-loopback` 仅回环测试模式）；受控执行端需独立 `--executor-token`，非回环绑定需 `--allow-non-loopback-bind`，响应 JSON 与 CLI 子命令一致。详见 [docs/HTTP_SERVICE.md](docs/HTTP_SERVICE.md)。
- **信任边界**：默认离线模式永不签发 `passed` 回执；`--trusted-executor <worker_id>` 仅对当次进程生效，绝不落盘到 `queue.json`。
- **执行与故障契约**：不透明 22 字节 `lease_id`、单调 `epoch` 与时钟保护、`InfraFault` 在 `max_attempts` 内自动重排、超时毒丸自动进入 `exhausted` 防止队头饥饿。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo run --locked --quiet < examples/lean4-proof.json
cargo run --locked --quiet < examples/parity-725.json
PM_VERIFIER_AUTH_TOKEN='<至少 16 位随机令牌>' cargo run --locked --quiet -- serve --state-dir ./state --bind 127.0.0.1:8787 --logical-clock --clock-start 100
```

参见 [docs/PARITY.md](docs/PARITY.md)、[docs/QUEUE_BRIDGE.md](docs/QUEUE_BRIDGE.md)、[docs/CUTOVER_AND_SWITCHOVER.md](docs/CUTOVER_AND_SWITCHOVER.md)、[主仓架构提案](https://github.com/ProofMesh-org/ProofMesh/issues/885) 与 [本仓 #1](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/1) / [#3](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/3) / [#9](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/9)。开发变更请基于 `dev`，稳定基线保留在 `main`。
