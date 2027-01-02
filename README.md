# ProofMesh Verifier

独立验证服务的协议校验、执行租约队列与回执状态机（关联 `#1` / `#3`）。

本仓包含三层运行面，按场景区分：

- **离线协议工具（根 crate `pm-verifier-contract`）**：`stdin` 校验与本地队列子命令（`preview` / `enqueue` / `claim` / `renew` / `reap` / `complete` / `status`）。默认 `offline_only`，永不签发 `passed`（已退役旧 `serve` 子命令）。
- **草稿验证池（`lean4:l1-draft`）**：由统一 L1 池的 `pm-verifier-server` 纯内存队列承载。排队与在途合计上限 2048，另存最近 2048 份结算结果，排队与历史的 TTL 均为 30 分钟。每份草稿最多尝试 3 次，失败后退避 30 秒并广播唤醒健康节点。草稿不落盘到 `queue.json`、不调用签名密钥、始终返回 `trusted: false` 与 `signed: null`。个人/参与方节点（PAT）默认承接草稿，获授 `trusted_verifier` 角色后才参与正式 L1。部署与边界见 [deploy/README.md](deploy/README.md)，队列语义见 [docs/TRUSTED_LEAN_LANES.md](docs/TRUSTED_LEAN_LANES.md#租约重排与终态)。
- **受信验证服务（`pm-verifier-server` + `pm-worker --service`）**：承载正式 L1（`lean4:l1` / `lean4:l1-glue`）、五个专用重档位（`AXIOMS` / `L2` / `BUILD_L1` / `BUILD_L2` / `CERTIFICATE`）及独立 LAMPAS Runner，执行结果落盘并附 HMAC-SHA256 签名回执。部署拓扑、资源协议与有界排空见 [deploy/README.md](deploy/README.md)，档位验收、租约重排上限、终态边界及与 Host 的责任划分见 [docs/TRUSTED_LEAN_LANES.md](docs/TRUSTED_LEAN_LANES.md)，`#35` / `#36` 之后的 Worker 资源准入与内存/线程上限见 [docs/RESOURCE_BUDGET.md](docs/RESOURCE_BUDGET.md)。

## 离线协议工具

- 默认无参数模式向后兼容：从 `stdin` 读取单个不超过 `16 KiB` 的 JSON，校验协议 v1 字段并返回 `execution=not_run`、`verdict=null`。
- 队列子命令：`preview`、`enqueue`、`claim`、`renew`、`reap`、`complete`、`status`，使用跨进程锁与原子替换持久化到本地 `<state-dir>/queue.json`。共享同一状态目录的 CLI 和服务端须一起升级。运行期间请保留 `queue.json.lock`，内核会在持锁进程退出时自动释放锁。
- **信任边界**：默认离线模式永不签发 `passed` 回执；`--trusted-executor <worker_id>` 仅对当次进程生效，绝不落盘到 `queue.json`。
- **执行与故障契约**：不透明 22 字节 `lease_id`、单调 `epoch` 与时钟保护、`InfraFault` 在 `max_attempts` 内自动重排（达上限按终态 `completed` 落盘）、租约过期达上限自动进入 `exhausted` 防止队头饥饿。完整规则见 [docs/TRUSTED_LEAN_LANES.md](docs/TRUSTED_LEAN_LANES.md#租约重排与终态)。

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
# 工作区包含多个二进制，运行离线协议工具须显式指定 -p pm-verifier-contract
cargo run --locked --quiet -p pm-verifier-contract -- < examples/lean4-proof.json
cargo run --locked --quiet -p pm-verifier-contract -- < examples/parity-725.json
```

## 文档导航

- 统一 L1/草稿双监听部署、环境变量、反代边界、Resource Protocol v1 与有界排空：[deploy/README.md](deploy/README.md)
- 受信 Lean 档位、租约重排与终态、草稿失败退避、Host 责任划分与项目依赖：[docs/TRUSTED_LEAN_LANES.md](docs/TRUSTED_LEAN_LANES.md)
- `#35` / `#36` 后的 Worker 资源预算与内存断路器：[docs/RESOURCE_BUDGET.md](docs/RESOURCE_BUDGET.md)
- 离线能力对齐矩阵、PM 侧表责划分与历史切流手册：[docs/PARITY.md](docs/PARITY.md)、[docs/QUEUE_BRIDGE.md](docs/QUEUE_BRIDGE.md)、[docs/CUTOVER_AND_SWITCHOVER.md](docs/CUTOVER_AND_SWITCHOVER.md)
- Crate 级说明：[pm-worker](rust/crates/pm-worker/README.md)、[pm-executor](rust/crates/pm-executor/README.md)

参见 [主仓架构提案](https://github.com/ProofMesh-org/ProofMesh/issues/885)、[主仓文档治理 #1165](https://github.com/ProofMesh-org/ProofMesh/issues/1165) 与 [本仓 #1](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/1) / [#3](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/3) / [#9](https://github.com/ProofMesh-org/ProofMesh-Verifier/issues/9)。开发变更请基于 `dev`，稳定基线保留在 `main`。
