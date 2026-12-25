# 停服切换与 Worker 换端指南（历史切流基线与同机计划模式）

> **当前行为与历史迁移区分**：本指南记录将 `ProofMesh` 主仓内置 `pm-worker` / `pm-executor` 切换至独立仓库 `ProofMesh-org/ProofMesh-Verifier`（关联 `ProofMesh#985` / `ProofMesh#1018` 与本仓 `#9`）的停服切流与同机预置计划（`PM_VERIFY_PLANS`）流程。现行统一双监听 L1/草稿池部署请以 [deploy/README.md](../deploy/README.md) 为准，远程源码载荷（`/v1/enqueue-lean`）及五个专用重档位请以 [受信 Lean 验证服务](TRUSTED_LEAN_LANES.md) 为准。

新增 AXIOMS、L2、BUILD_L1、BUILD_L2、CERTIFICATE 时，按 [受信 Lean 验证服务](TRUSTED_LEAN_LANES.md) 单独配置和验收。专用档位使用 `/v1/enqueue-lean` 接受数据，独立于下文的同机计划模式。

## 1. 切换前置检查清单
- 本仓 CI 全绿：`cargo fmt --all --check`、`cargo clippy --workspace --locked --all-targets -- -D warnings`、`cargo test --workspace --locked` 以及 `tests/service_e2e.py`（涵盖 Lean `4.36.0` L1 编译与 `sorry` 拒收、角色鉴权隔离、服务重启回读、外部实验 Runner `Lab Runner Contract v1` 绑定校验与拒收 `lean4:*` 冒充）。
- 主仓 `tests/cross_repo/workbenches-v1.json` 中 `verifier.commit` 已固定为本仓验收通过的 40 位 SHA。
- 已为每个独立 `(capability, environment_id)` 实例准备 **3 个互不相同、≥32 字节纯 ASCII 可见字符的密钥**：
  - `PM_VERIFY_SUBMIT_TOKEN`（仅供主仓 Host / `verifier-shadow` 调用 `/v1/enqueue`、`/v1/enqueue-lean`、`/v1/status`、`/v1/stats` 与 `/v1/workers/unquarantine`）；
  - `PM_VERIFY_WORKER_TOKEN`（仅供静态 `pm-worker` 调用 `/v1/capacity`、`/v1/resource-claim`、`/v1/start`、`/v1/decline`、`/v1/claim`、`/v1/payload`、`/v1/renew` 与 `/v1/complete`；所有静态密钥不得以 `pmt_` 开头）；
  - `PM_VERIFY_RECEIPT_KEY`（用于服务端 HMAC-SHA256 签发回执与主仓端验签）。

## 2. 停服窗口操作步骤
1. **停写并记录在途状态**：暂停主仓派发新的验证任务，等待在途任务完成或导出未决任务 ID 列表留存对账。
2. **构建并启动独立 `pm-verifier-server`**：
   ```sh
   cargo build --locked --release -p pm-verifier-server --bin pm-verifier-server -p pm-worker --bin pm-worker
   install -d -m 0700 /var/lib/pm-verifier/lean4-l1
   PM_VERIFY_BIND=127.0.0.1:8791 \
   PM_VERIFY_STATE=/var/lib/pm-verifier/lean4-l1 \
   PM_VERIFY_WORKER_ID=verifier-lean4-01 \
   PM_VERIFY_CAPABILITY=lean4:l1 \
   PM_VERIFY_ENVIRONMENT=lean436 \
   PM_VERIFY_RECEIPT_KEY_ID=key-2026-12 \
   PM_VERIFY_SUBMIT_TOKEN=... \
   PM_VERIFY_WORKER_TOKEN=... \
   PM_VERIFY_RECEIPT_KEY=... \
   ./target/release/pm-verifier-server
   ```
   - 默认仅绑定 `127.0.0.1:8791`，非回环地址默认拒绝启动；如需经 HTTPS/TLS 反向代理跨机访问，必须显式设置 `PM_VERIFY_ALLOW_NON_LOOPBACK=1` 且严禁直接暴露明文端口。
   - 探活使用免鉴权 `GET /healthz`（返回 `200 {"ok":true}`，不争抢队列锁），停机发送 `SIGTERM`/`SIGINT` 触发优雅退出；已签发回执在完成时持久化落盘，轮换 `PM_VERIFY_RECEIPT_KEY` 与 `PM_VERIFY_RECEIPT_KEY_ID` 不影响既有回执验签。
   - 若同时承载外部实验能力（如 `lab725:holdout-check`），使用**独立的状态目录、独立端口与独立密钥**启动第二个 `pm-verifier-server` 实例，绝不混用 `lean4:l1` 的 `PM_VERIFY_WORKER_TOKEN` 与 `PM_VERIFY_RECEIPT_KEY`。
3. **Worker 换端（Lean 4 或外部实验 Runner）**：
   - 将管理员审计后的本地预置计划 JSON 写入绝对路径目录 `PM_VERIFY_PLANS`（文件名为 `sha256(request_id).json`，目录对非管理员只读）。
   - 启动单次消费（`--service-once`）或常驻轮询（`--service`，自动周期性 `/v1/renew` 续租并响应 `SIGTERM`/`SIGINT` 优雅退出）：
     ```sh
     PM_VERIFY_URL=http://127.0.0.1:8791 \
     PM_VERIFY_PLANS=/var/lib/pm-verifier/plans \
     PM_VERIFY_WORKER_ID=verifier-lean4-01 \
     PM_VERIFY_CAPABILITY=lean4:l1 \
     PM_VERIFY_ENVIRONMENT=lean436 \
     PM_VERIFY_POLL_MS=1000 \
     PM_VERIFY_WORKER_TOKEN=... \
     /opt/proofmesh/pm-worker --service
     ```
   - **Runner 白名单强制开启（Fail-Closed）与内存上限**：
     - 纯 `lean4:*` Worker 无需配置 `PM_VERIFY_RUNNER_ALLOWLIST`。
     - 任何执行外部实验 Runner（`Plan::Runner` / 非 `lean4:*` 能力）的 Worker **必须**显式配置非空的冒号分隔绝对路径白名单 `PM_VERIFY_RUNNER_ALLOWLIST`（如 `/opt/proofmesh/runners/lab725-check`）；未设置或为空时 `pm-worker` 默认拒绝执行所有 `RunnerPlan`。
     - **安全警告**：生产环境**严禁**将通用解释器（如 `/usr/bin/python3`、`/bin/sh`、`/bin/bash`）加入 `PM_VERIFY_RUNNER_ALLOWLIST` 并允许计划传递不受限的 `args`；应仅放行经管理员审计的专用非全局可写包装脚本或编译型 Runner 可执行文件。
     - `execute_runner` 会在子进程 `pre_exec` 强制施加 `RLIMIT_AS` 虚拟内存硬上限（默认 `4 GiB`，可通过 `PM_VERIFY_RUNNER_MAX_MEM_BYTES` 在 `[64 MiB, 64 GiB]` 内按需调整），并保留独立进程组与 `waitid(WNOWAIT)` 杀组防孤儿机制。
   - **容器原生健康检查（零 Python 依赖）**：
     - `--service` 常驻模式在配置校验通过启动时、每轮轮询周期以及长任务 `/v1/renew` 续租成功时都会刷新心跳文件（优先读取 `PM_VERIFY_HEARTBEAT_FILE`，其次 `PROOFMESH_HEARTBEAT_FILE`，默认 `/tmp/proofmesh-heartbeat`）。
     - Docker Compose 可直接配置 `healthcheck: ["CMD", "/opt/proofmesh/pm-worker", "--healthcheck"]`（可选 `--max-age SECS`，默认 `120`；文件存在且 `mtime` 距今 `<= max_age` 返回 `0`，缺失或过期返回 `1`，参数非法返回 `2`）。
   - **信任边界红线**：非 `lean4:*` 能力（如 `lab725:holdout-check`）的 Runner 计划在 `pm-worker` 端拒绝执行 `lean4:*` 请求，且主仓 `verifier-shadow receipt` 仅在 `capability == "lean4:l1"` 且 HMAC-SHA256 验签与 11 项字段全量一致时输出 `verification_status: "verified"`。

## 3. 切换后冒烟验收
1. 在主仓侧使用 `verifier-shadow dispatch <SCOPE.json> <DELIVERY_ID>` 入队 1 条合成验证单，确认返回 `enqueued`（重复调用返回 `replayed`）。
2. 执行 `pm-worker --service-once` 完成编译/运行并回写回执。
3. 使用 `verifier-shadow receipt <SCOPE.json> <DELIVERY_ID>` 确认 HMAC-SHA256 验签通过且 `verification_status` 符合预期（`lean4:l1` 正例为 `verified`，`sorry` 反例与非 Lean 能力保持 `unverified`）。
4. 重启 `pm-verifier-server`，再次调用 `verifier-shadow receipt` 确认返回完全一致的已签名回执。

## 4. 回滚步骤
1. 立即停止主仓向新 `PM_VERIFY_URL` 的 `dispatch` 派发，并停止 `pm-worker` 调度。
2. 保留 `/var/lib/pm-verifier/*` 状态目录与已签发回执日志，供事后人工对账（严禁删除状态目录掩盖已出局回执）。
3. 将主仓回滚至切换前固定版本与数据库快照并恢复旧版调度；若存在新队列已完成但未回写主仓的回执，须逐条人工核验 `signed.payload` 与 `signed.mac` 后再决定是否重算。
