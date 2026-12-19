# 队列桥接与责任边界（#1 / #3）

## PM 侧表责划分（对照 ProofMesh `dev`）

| 组件 / 表 | 责任方 | 职责 |
| --- | --- | --- |
| `public_verification_jobs` | PM 提交幂等层（`pm-data/src/repo/nodes/verification.rs`） | 按 `(operation, member_id, agent_id, node_id, lease_epoch, submission_id, request_digest)` 幂等登记与回执查询 |
| `verification_jobs` | Worker 执行队列（`pm-data/src/repo/verifier_jobs.rs`） | 独立执行租约（`lease_epoch`、`lease_expires_at`、`attempts`、`max_attempts`）与 Worker 认领/回写 |
| `ProofMesh-Verifier`（本仓） | 独立验证服务协议与执行队列 | 锁定请求/回执 11 项绑定字段、执行租约、防重放冲突、可重试故障分类；**不读写 PM 数据库或交付状态** |

## 避免重复派发约束

1. 命中 `submission_receipts` 幂等重放时必须直接返回既有终态，不得重新派发 Worker 作业（关联 `ProofMesh#875`）。
2. 任一 `request_id` 在同一时刻最多持有一个活跃执行租约（`JobState::Leased`），旧租约到期经 `reap` 或 `InfraFault` 重排后由新 `epoch` 与新不透明 `lease_id` 接管。
3. 超过 `max_attempts` 的过期毒丸作业自动进入 `JobState::Exhausted`，避免无限重排导致队头饥饿。
4. `enqueue_no_worker_bridge` 仅代表 PM 尚未启用独立桥接派发器；本仓协议与回执字段已与 `ProofMesh-Bench-Lean4` 和 `ProofMesh-Bench-725` 对齐。
