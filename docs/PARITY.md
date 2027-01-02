# 验证器能力对齐与迁移记录（#1 / #3）

本仓提供独立验证服务的协议校验、执行租约队列与回执状态机（`src/protocol.rs`、`src/queue.rs`），**默认离线模式不执行 Lean / LAMPAS 核验，也不签发任何通过判定**。进程内显式 `--trusted-executor <worker_id>` 仅在当次进程生效，绝不持久化到 `queue.json`。

受信服务的执行要求、五个专用档位、灰度检查与回滚见 [受信 Lean 验证服务](TRUSTED_LEAN_LANES.md)。下表中的离线行为仅描述协议工具。

## 能力对齐矩阵（Lean4 + LAMPAS）

| 阶段 | capability | 对应研究台 / 权威实现 | 本仓离线行为 | 迁移与回滚 |
| --- | --- | --- | --- | --- |
| L1 证明检查 | `lean4:l1` | `ProofMesh-Bench-Lean4` / v3 Worker | 校验绑定与摘要，离线仅接受 `not_run` | 停用派发，保留状态供核对 |
| L1 拼接检查 | `lean4:l1-glue` | `ProofMesh-Bench-Lean4`（`bench.json`） | 同上，独立执行租约绑定 | 同上 |
| AXIOMS 审计 | `lean4:axioms` | `verify` 和 `check_axioms` | 同上 | 同上 |
| 模块构建 | `lean4:module-build` | `build_bound_module`，按签名环境区分两个档位 | 同上 | 同上 |
| L2 完整复验 | `lean4:l2` | `preflight` 与本地 toolkit | 同上 | 同上 |
| 证书 / 通过回执 | `lean4:certificate` | `certificate::export` 与本地 checklemma | 离线永久拒绝 `passed`；仅进程内受信任执行端可写入 | 撤销受控执行端参数即回退离线 |
| LAMPAS 留出复核 | `lab725:holdout-check` | `ProofMesh-Bench-LAMPAS`（`bench.json`） | 同上，独立绑定 `content_sha256` 且不自动晋升 | 同上 |

## 回执分类与重试契约

| `Receipt.outcome` | `failure_class` | `trusted` 约束 | 队列状态流转 | 对应 v3 / Rust 分类 |
| --- | --- | --- | --- | --- |
| `not_run` | `null`（禁止携带） | 必须 `false` | 进入终态 `completed` | 离线未执行 |
| `passed` | `null`（禁止携带） | 必须 `true` 且命中当次进程 `TrustPolicy` | 进入终态 `completed` | `ok = true` |
| `failed` | 必须 `proof_rejected` | 必须 `true` 且命中当次进程 `TrustPolicy` | 进入终态 `completed`（不换 Worker 重试） | `LEAN_DIAG` |
| `infra_fault` | `resource_limit` / `timeout` / `environment` | `true` 时须命中 `TrustPolicy` | `attempts < max_attempts` 时清租约重排回 `queued`；达上限后入终态 `completed` | `RESOURCE_LIMIT` / `TRANSPORT` / `ENV_FAULT` |

正式队列的 `POST /v1/complete` 在每次尝试成功落盘后更新一次 Worker 统计。首次结算和故障重排均记录 `trusted_completed`，通过日志字段 `status` 区分 `completed` 与 `requeued`。相同终态回执再次提交时返回 `replayed`，单独记录 `trusted_replayed`，必要时恢复缺失的签名文件。重放不会增加检查次数、改变故障冷却或采集新的金丝雀样本。统计保存在进程内，重启后重放旧回执不会补记历史计数。

## 边界说明

- 独立执行租约（不透明 22B `lease-<16 hex>`、独立单调 `epoch: u64`）与 PM 用户工作租约完全解耦。
- 验证服务在本地状态目录维护 `queue.json` 与 `queue-diagnostics/`。写入使用跨进程锁、唯一临时文件、`fsync` 和原子替换，不回写 PM 工单、交付或复核状态。

## 队列查询与复测

Unix 服务在内存中保留一份校验通过的快照，索引正式请求 ID、各 Worker 的租约到期时间及排队状态。每次查询都核对文件身份、大小和时间戳。其他进程原子替换快照后，下一次读取会在锁内重新加载和校验。重启时从原有队列重建索引。其他平台对已有文件沿用锁内读取。

同 ID 的正式请求优先。确认正式队列里没有该 ID 时，状态查询直接转到草稿队列。正式结果的诊断和签名仍在锁内读取。没有排队任务和到期租约时，空领取可以跳过写事务。实际派发仍在事务内校验。

在 Linux 上运行 `python3 tests/queue_polling.py target/release/pm-verifier-server --check`，可复测不同历史规模下的草稿查询与空领取。脚本使用临时目录及本机回环地址，报告逻辑读取字节、HTTP 往返延迟 p95 和占锁 200 毫秒期间的返回情况。比较旧版时去掉 `--check`。

## 正式队列容量与备份

- HTTP 与离线 CLI 共用 `QueueStore`。快照最多 4,096 条任务、16 MiB。接收新任务时按紧凑 JSON 大小、全部在途任务的剩余尝试、租约和最终回执预留空间。资源退回增加元数据时也会检查预算。容量不足时 HTTP 返回 503 `queue_capacity_exceeded`，已保留的回执仍可查询和重放。
- 旧快照中的内联诊断继续可读。新增诊断的 JSON 字符串超过 96 字节时，原始 UTF-8 正文保存在 `queue-diagnostics/<sha256>`，每次尝试最多 4,096 字节。相同内容共用文件。通过 `QueueState::status` 获取含正文的历史和回执，直接读取快照中的 `detail` 可能得到 `null`。查询会校验所引用文件，损坏或缺失会报错。
- 字节预算针对队列格式，实际磁盘仍需为快照替换、诊断、载荷和签名文件留出空间。诊断先于快照落盘，写入失败保留旧快照并回滚新文件。清理任务后才删除失去最后一个引用的文件。进程重启后首次成功提交会清扫崩溃残留。
- 停止写入后整体备份或恢复状态目录，保留同一时点的快照、诊断、载荷和签名文件。首次写入外置诊断后，旧版程序不识别新增的 `diagnostics` 字段。升级前请保留完整备份，回退前先核对升级后新增的请求和回执。
