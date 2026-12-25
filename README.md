# ProofMesh Verifier

独立验证服务的协议校验、执行租约队列与回执状态机（关联 `#1` / `#3`）。

受信服务使用 `pm-verifier-server` 和 `pm-worker --service`。L1、公理审计、L2 预检、分档模块构建及证书检查的部署与验收见 [受信 Lean 验证服务](docs/TRUSTED_LEAN_LANES.md)。

## 离线协议工具

- 默认无参数模式向后兼容：从 `stdin` 读取单个不超过 `16 KiB` 的 JSON，校验协议 v1 字段并返回 `execution=not_run`、`verdict=null`。
- 队列子命令：`preview`、`enqueue`、`claim`、`renew`、`reap`、`complete`、`status`，使用跨进程锁与原子替换持久化到本地 `<state-dir>/queue.json`。
- **信任边界**：默认离线模式永不签发 `passed` 回执；`--trusted-executor <worker_id>` 仅对当次进程生效，绝不落盘到 `queue.json`。
- **执行与故障契约**：不透明 22 字节 `lease_id`、单调 `epoch` 与时钟保护、`InfraFault` 在 `max_attempts` 内自动重排、超时毒丸自动进入 `exhausted` 防止队头饥饿。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo run --locked --quiet < examples/lean4-proof.json
cargo run --locked --quiet < examples/parity-725.json
```

参见 [docs/PARITY.md](docs/PARITY.md)、[docs/QUEUE_BRIDGE.md](docs/QUEUE_BRIDGE.md)、[docs/CUTOVER_AND_SWITCHOVER.md](docs/CUTOVER_AND_SWITCHOVER.md)、[主仓架构提案](https://github.com/ProofMesh-org/ProofMesh/issues/885) 与 [本仓 #1](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/1) / [#3](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/3) / [#9](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/9)。开发变更请基于 `dev`，稳定基线保留在 `main`。
