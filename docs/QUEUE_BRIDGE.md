# 队列桥接与责任边界（#1 / #3）

## PM 侧表责划分（对照 ProofMesh `dev`）

| 组件 / 表 | 责任方 | 职责 |
| --- | --- | --- |
| `external_verification_jobs` | PM Host | MCP 请求的外部派发与回执对账 |
| `pm_delivery_verifications` | PM Host | v4 项目交付绑定、派发状态、签名结论与证明状态 |
| `ProofMesh-Verifier`（本仓） | 独立验证服务协议与执行队列 | 锁定请求/回执 11 项绑定字段、执行租约、防重放冲突、可重试故障分类；**不读写 PM 数据库或交付状态** |

## 避免重复派发约束

1. 命中 `submission_receipts` 幂等重放时必须直接返回既有终态，不得重新派发 Worker 作业（关联 `ProofMesh#875`）。
2. 任一 `request_id` 在同一时刻最多持有一个活跃执行租约（`JobState::Leased`），旧租约到期经 `reap` 或 `InfraFault` 重排后由新 `epoch` 与新不透明 `lease_id` 接管。
3. 持久队列租约过期回收时达到 `max_attempts` 的毒丸作业自动进入 `JobState::Exhausted`（无回执），提交 `InfraFault` 回执且达到 `max_attempts` 时则进入终态 `JobState::Completed` 并落盘该回执，避免无限重排导致队头饥饿。
4. v4 主仓迁移 0026 已撤下 `public_verification_jobs` 和 `verification_jobs`。历史 `enqueue_no_worker_bridge` 记录不得补签。排查新交付时，先按项目、能力、环境查看 Host 的派发记录，再查独立服务的同一请求 ID（Host 侧表责与迁移说明归主仓维护，关联 [ProofMesh#1165](https://github.com/ProofMesh-org/ProofMesh/issues/1165)）。
5. 参考 [受信 Lean 验证服务](TRUSTED_LEAN_LANES.md) 区分草稿、主证明和专用档位。Host 对账保留完整绑定，Worker 不持有 PM 数据库凭据。
