# 验证器能力对齐与迁移记录（#1 / #3）

本仓提供独立验证服务的协议校验、执行租约队列与回执状态机（`src/protocol.rs`、`src/queue.rs`），**默认离线模式不执行 Lean / 725 核验，也不签发任何通过判定**。进程内显式 `--trusted-executor <worker_id>` 仅在当次进程生效，绝不持久化到 `queue.json`。

受信服务的执行要求、五个专用档位、灰度检查与回滚见 [受信 Lean 验证服务](TRUSTED_LEAN_LANES.md)。下表中的离线行为仅描述协议工具。

## 能力对齐矩阵（Lean4 + 725）

| 阶段 | capability | 对应研究台 / 权威实现 | 本仓离线行为 | 迁移与回滚 |
| --- | --- | --- | --- | --- |
| L1 证明检查 | `lean4:l1` | `ProofMesh-Bench-Lean4` / v3 Worker | 校验绑定与摘要，离线仅接受 `not_run` | 停用派发，保留状态供核对 |
| L1 拼接检查 | `lean4:l1-glue` | `ProofMesh-Bench-Lean4`（`bench.json`） | 同上，独立执行租约绑定 | 同上 |
| AXIOMS 审计 | `lean4:axioms` | `verify` 和 `check_axioms` | 同上 | 同上 |
| 模块构建 | `lean4:module-build` | `build_bound_module`，按签名环境区分两个档位 | 同上 | 同上 |
| L2 完整复验 | `lean4:l2` | `preflight` 与本地 toolkit | 同上 | 同上 |
| 证书 / 通过回执 | `lean4:certificate` | `certificate::export` 与本地 checklemma | 离线永久拒绝 `passed`；仅进程内受信任执行端可写入 | 撤销受控执行端参数即回退离线 |
| 725 留出复核 | `lab725:holdout-check` | `ProofMesh-Bench-725`（`bench.json`） | 同上，独立绑定 `content_sha256` 且不自动晋升 | 同上 |

## 回执分类与重试契约

| `Receipt.outcome` | `failure_class` | `trusted` 约束 | 队列状态流转 | 对应 v3 / Rust 分类 |
| --- | --- | --- | --- | --- |
| `not_run` | `null`（禁止携带） | 必须 `false` | 进入终态 `completed` | 离线未执行 |
| `passed` | `null`（禁止携带） | 必须 `true` 且命中当次进程 `TrustPolicy` | 进入终态 `completed` | `ok = true` |
| `failed` | 必须 `proof_rejected` | 必须 `true` 且命中当次进程 `TrustPolicy` | 进入终态 `completed`（不换 Worker 重试） | `LEAN_DIAG` |
| `infra_fault` | `resource_limit` / `timeout` / `environment` | `true` 时须命中 `TrustPolicy` | `attempts < max_attempts` 时清租约重排回 `queued`；达上限后入终态 `completed` | `RESOURCE_LIMIT` / `TRANSPORT` / `ENV_FAULT` |

## 边界说明

- 独立执行租约（不透明 22B `lease-<16 hex>`、独立单调 `epoch: u64`）与 PM 用户工作租约完全解耦。
- 验证服务仅读写本地 `<state-dir>/queue.json`（跨进程锁 + 唯一临时文件 + `fsync` + 原子替换），不回写 PM 工单、交付或复核状态；集群停机时 PM 仍可人工协作。
