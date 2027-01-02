# 受信 Lean 验证服务

`pm-verifier-server` 和 `pm-worker --service` 共用 v1 绑定协议。统一的 L1/草稿验证池由双监听 `pm-verifier-server`（内部回环 + Worker 监听端口）承载；专用重档位（`AXIOMS`/`L2`/`BUILD_*`/`CERTIFICATE`）与独立的 LAMPAS Runner 仍各跑独立单监听实例并遵守原有权限边界。组织者无需让普通成员重装客户端来增加这些槽位。

| 档位 | capability | 必备条件与通过含义 |
| --- | --- | --- |
| AXIOMS | `lean4:axioms` | 校验冻结签名，编译后对指定声明运行传递公理检查（严格解析 Lean 多行换行公理报告并跳过带位置信息的编译警告）。 |
| L2 | `lean4:l2` | Lean 和 Lake 加本地 toolkit。完整预检包括上游守卫和公理检查。 |
| BUILD_L1 | `lean4:module-build` | 签名环境以 `:build-l1` 结尾。在该环境的独占锁下构建已部署模块。 |
| BUILD_L2 | `lean4:module-build` | 签名环境以 `:build-l2` 结尾。在独立的 L2 基线上执行同一 Lake 构建协议。 |
| CERTIFICATE | `lean4:certificate` | 受控项目内的 `.lake/build/bin/checklemma` 检查命题、导出依赖及叶子，再回读验证。回执 `detail` 只包含叶子证书的 `sha256:<hex>`。 |

构建层级由运维预先选定的基线和环境决定。构建成功只说明本地模块生成了非空 `.olean`。五档结果均作为附加证据，不能代替 L1 的主证明结果或人工验收。现有 `lean4:l1` 和 `lean4:l1-glue` 路径保留。

## 部署一个队列

1. 固定通过审核的二进制、Lean、Lake、项目和所有外部工具，单独配置进程权限、网络隔离、资源上限和工作空间。用不同的队列目录、地址、Worker ID 和凭据隔离项目与档位。不要把 Host 数据库、成员凭据或签名密钥挂给 Worker。
2. 服务端设置 `PM_VERIFY_BIND`、`PM_VERIFY_STATE`。专用档位与单节点实例另与 Worker 共用 `PM_VERIFY_CAPABILITY`、`PM_VERIFY_ENVIRONMENT`、`PM_VERIFY_WORKER_ID`、`PM_VERIFY_WORKER_TOKEN`（统一 L1 池配置 `PM_VERIFY_HOST_URL` 启用 PAT 鉴权后，静态 `PM_VERIFY_WORKER_TOKEN` / `PM_VERIFY_WORKER_ID` 为可选配对项，详见 [deploy/README.md](../deploy/README.md)）。服务端与 Host 共用 `PM_VERIFY_SUBMIT_TOKEN` 和 `PM_VERIFY_RECEIPT_KEY`。所有静态密钥均须独立互异、至少 32 个可见 ASCII 字符且不得以 `pmt_` 开头（`pmt_` 保留给参与方 PAT）。先启动队列。
3. Worker 设 `PM_VERIFY_URL`，指向本队列（令牌支持 `PM_VERIFY_WORKER_TOKEN` 或绝对路径文件 `PM_VERIFY_WORKER_TOKEN_FILE`；PAT 节点可通过 `--display-name` / `PM_VERIFY_DISPLAY_NAME` 设置显示名且应省略 `--worker-id`）。使用下面的基线和各档配置。先执行 `pm-worker --service-once` 做准入验证，再以 `pm-worker --service` 持续轮询。重启时检查心跳路径与工作目录权限。

```dotenv
# 示例为 L2，服务与 Worker 的前三项必须一致
PM_VERIFY_CAPABILITY=lean4:l2
PM_VERIFY_ENVIRONMENT=lean436:preflight
PM_VERIFY_WORKER_ID=alpha-l2
# 以下仅在 Worker 配置
PM_VERIFY_URL=http://127.0.0.1:8795
PM_VERIFY_LEAN_BIN=/opt/lean/bin/lean
PM_VERIFY_LAKE_BIN=/opt/lean/bin/lake
PM_VERIFY_LEAN_DIR=/srv/lean/alpha
PM_VERIFY_LEAN_TOOLCHAIN=leanprover/lean4:v4.36.0
PM_VERIFY_LEAN_TIMEOUT_SECS=300
PM_VERIFY_LEAN_MEMORY_MB=8192
PM_VERIFY_TOOLKIT_BIN=/opt/toolkit/scripts/check_guards.py
PM_VERIFY_TOOLKIT_REPO=/srv/goldbach-proofs
```

另从可信发布清单提供 `PM_VERIFY_PROJECT_REVISION`（40 位小写十六进制）和 `PM_VERIFY_LAKE_MANIFEST_SHA256`（64 位小写十六进制）。项目目录的 `lean-toolchain`、`lake-manifest.json` 和已发布版本必须相符。版本依次从 `PROOFMESH_PROJECT_REVISION`、`PROOFMESH_IMAGE_REVISION`、项目根目录的 `.proofmesh-revision` 读取。专用档位不读同机计划。检查器的 `LEAN_SYSROOT` 取自指定编译器的 `--print-prefix`，进程不会继承服务环境。

- AXIOMS 需要本地 Lean。涉及依赖时也应提供 Lake。其余档位同时要求 Lake。
- L2 的可执行守卫须能在清空环境后找到官方 CLI、Python、Node.js、`.github/scripts/outside-guard.mjs` 以及所需依赖。以声明名 `Conjectures.Demo.Test` 为例，L2 和证书接收 `Conjectures.<大写开头的字母数字段>.<大写开头的字母数字段>`。证书还要求签名为 `theorem <名称> : <命题>`，量词写入命题。
- BUILD_L1 和 BUILD_L2 各自提供 `PM_VERIFY_BUILD_MODULES`。最多 256 个互异模块名，以逗号分隔。路径由模块名在项目目录中推导。提交内容必须逐字节匹配本地源码，构建前后均核对，禁止用传入文本覆盖文件。
- 证书工作区预先编译 `checklemma`、Mathlib 和定义模块。目标模块不能已有同名可见对象。按真实基线测定内存和超时，长任务由 Worker 自动续租。

## 派发与回滚

使用 `POST /v1/enqueue-lean` 发送 11 字段 `request`、`source`、`signatures`、`target_module` 和 `allowed_imports`。证明类仅一个冻结签名，构建类的签名和导入列表均为空。每次重试保持请求 ID、摘要、目标和全部载荷一致。专用档位拒绝无正文的 `/v1/enqueue`，不接收命令、工具路径或草稿标志。

先按[部署说明](../deploy/README.md#resource-protocol-v1)升级 Server 和反向代理。新 Worker 经容量协商后使用 `POST /v1/resource-claim`，旧 Worker 使用 `POST /v1/claim`。两者均使用 Worker 令牌，专用档位还核对 `X-PM-Capability`、`X-PM-Environment`、`X-PM-Worker-Id`。不匹配返回 422，保留原任务的尝试次数。先核对鉴权后的 `GET /v1/stats` 中 `effective_kinds`、`worker_version`（来自 `X-PM-Worker-Version`）、`backend` 和在线时间，再用合成输入验证 `/v1/status` 的签名回执。只有真实工具完成正反例才开放正式流量。

运行仓库回归时使用 `cargo build --workspace --bins --locked`，然后执行 `python3 tests/service_e2e.py target/debug/pm-verifier-server target/debug/pm-worker /opt/lean/bin/lean`。此套件使用真实 Lean 和 Lake，守卫与证书工具使用合成夹具。搭配主仓的 `scripts/e2e_verifier_lanes.py` 可指定真实守卫和证书工作区。

灰度按项目逐档打开。异常时先停止 Host 对该档的派发，排空或冻结该队列，保留状态、载荷目录和用于核对旧回执的密钥。恢复时沿用原环境和请求 ID，重查 `status` 后继续。任何离线、超时或工具不可用的结果都不能替代通过回执。

## 租约、重排与终态

### 持久队列（受信 L1 与五个专用档位）

- **租约 TTL 与续租**：服务端通过 `PM_VERIFY_LEASE_TTL_SECS` 配置租约时长（默认 `120` 秒，范围 `5–3600`）。Worker 默认按 `(ttl / 3).clamp(1, 40).min(ttl - 1)` 自动周期性调用 `POST /v1/renew` 续租，也可通过 `--renew-secs` 或 `PM_VERIFY_RENEW_SECS` 在 `1–60` 秒内显式指定；长任务依靠自动续租保活，无需盲目拉大 TTL。`POST /v1/complete` 期间保持 `10s` 独立超时续约客户端活跃以保护短 TTL 租约。
- **尝试上限与 `InfraFault` 重排**。持久队列默认允许 3 次尝试（范围 1–32，离线服务可通过 `--max-attempts` 调整）。每次执行故障消耗一次尝试。正式服务收到同一作业连续两次执行超时回执后，直接签发第二次的 `infra_fault / timeout` 回执，保留两次记录，不判定证明失败。租约过期和其他故障会打断连续计数。首次超时和环境故障仍在剩余尝试与派发期限内重排。首次资源不足时按[内存预算升级规则](RESOURCE_BUDGET.md#trusted-resource-limit-retries)优先选择更大预算的在线节点，否则允许其他同档或未上报内存的合格节点重试一次。没有合格节点时立即签发故障回执。连续两次资源不足时，只有第二次已提高内存上限且还有更高预算的可用节点，才允许继续重试。无效输入直接结束。草稿重试规则见下文，离线队列维持原有策略。
- **租约过期回收**。服务启动时检查一次，此后每隔租期与 30 秒中较短的一段时间检查一次，领取也会触发回收。租约满足 `expires_at <= now` 时，`attempt_history` 追加一条 `infra_fault` / `timeout`（`detail="lease_expired"`）。若尝试与派发期限都有余量，则回到 `queued`，下一次领取换发 `epoch` 和 `lease_id`。否则进入 `exhausted`。离线队列继续支持主动调用 `POST /v1/reap`。
- **执行前资源退回**。在 `POST /v1/start` 之前成功调用 `POST /v1/decline` 会退还本次尝试并重新排队。其他合格节点可立即接手。开始执行后不得退回，执行期故障走回执。
  - `temporary` 让当前 Worker 对该任务退避 30 秒，清零连续永久退回次数，保留已排除的配置。
  - `permanent` 对该任务和 Worker 排除本次 `config_id`。首次更换配置可以立即重试，连续永久退回两次及以上时，再换配置也需等待 30 秒。退避到期后，已排除的配置和不带配置指纹的请求仍不能重领。
  - 每个任务对同一 Worker 最多保存 8 个不同的永久退回配置。尝试记录第 9 个会返回 `503 queue_capacity_exceeded`，保留原租约和尝试次数。未续租的任务按上面的租约过期规则回收。
- **退回记录兼容性**。旧快照中的 `excluded_config` 和 `retry_at` 继续生效。已有永久退回配置但缺少 `count` 时按一次永久退回处理。保存多个配置时会写入 `other_excluded_configs`，旧版严格解析器无法读取该字段。回滚前应排空相关任务并确认清理后的队列不含新增字段。
- **派发期限**。服务端正式任务从首次入队起，最多在 `PM_VERIFY_MAX_QUEUE_WAIT_SECS` 内领取（默认 86400 秒，范围 1 秒至 365 天）。重复提交、退回、重试及重启都不重置期限。到期后已有有效租约仍可续租、完成。等待派发的任务在回收时进入 `exhausted`，`/v1/status` 返回 `scheduling.reason="queue_wait_timeout"` 与 `scheduling.timed_out_at`，保留期从实际结算时刻起算。若有需要，由 Host 在检查节点状态后用新请求发起重试。
- **升级与运维**。旧快照中缺少 `dispatch` 的活跃任务从首次维护起获得完整期限。变更派发配置只影响新任务和还没有期限的旧任务。派发期限独立于租约和 `PM_VERIFY_RETENTION_SECS`，也不会延长 Host 端执行计划的有效期。按计划可用时间和队列积压设置等待上限。旧版严格解析器不能读取带 `dispatch` 的快照，升级前备份状态目录，避免混用新旧版本。回收写入失败会记录错误，并在下一轮重试。
- **终态与幂等边界**。`passed`、`failed`（`proof_rejected`）、离线 `not_run` 及达到 `max_attempts` 的 `infra_fault` 回执均为终态 `completed`。尝试耗尽的租约过期和派发等待超时产生 `exhausted`，没有签名回执，不代表证明失败。同回执重放返回 `replayed`，同请求提交不同回执返回 `409 receipt_conflict`，旧租约或旧 `epoch` 返回 `409 stale_lease`。
- **受信队列不接受 `not_run`**：`POST /v1/complete` 收到 `outcome="not_run"` 返回 `400 invalid_receipt`，不改任务状态、不写回执也不签名（`pm-verifier-server` 只在真实执行结果上结算）。`not_run` 只属于离线协议工具（`pm-verifier-contract serve`）；执行端未能运行时上报 `infra_fault` 加对应 `failure_class`，按上面的尝试预算重排。草稿队列同样拒绝 `not_run`。
- **结算记录清理**　`pm-verifier-server` 每 `600` 秒清理一次，总数达到 `3072` 条时也会在入队前清理。`completed` / `exhausted` 从最后一次结算起保留 `PM_VERIFY_RETENTION_SECS`（默认 `86400` 秒，上限 365 天）。Host 查询不缩短保留期。设为 `0` 时按结算时间保留最近 `3072` 条终态，仍在查询保护期内的记录可以暂时超过该数量。
- **满队列回压**　清理后仍满 `4096` 条时，只淘汰已结算至少 `PM_VERIFY_MIN_QUERY_GRACE_SECS` 秒的最早一条终态及其回执（同秒按 `request_id` 升序）。保护期默认 `300` 秒，范围 `1–3600` 秒，不能超过非零保留期。Host 默认每 `2` 秒扫描至多 `64` 条待结算 MCP 任务，按此速度轮转 `4096` 条约需 `128` 秒，默认窗口可覆盖两轮。若扫表较慢，请按实际耗时调大。仅剩 `queued`、`leased` 或保护期内终态时，新请求返回 `429 queue_capacity_exceeded`。

### 内存草稿队列（`lean4:l1-draft`，仅统一 L1 池启用）

- **隔离与上限**：纯内存队列，不写 `queue.json`，不调用 `ReceiptSigner`，回执始终 `trusted: false`、`signed: null`。排队和在途合计上限 `2048`，满额时新请求返回 429 `draft_queue_capacity_exceeded`。排队任务自入队起 `1800` 秒（30 分钟）后过期，尝试上限固定为 `3` 次（`DRAFT_MAX_ATTEMPTS = 3`）。
- **历史与重放**：结算后立即释放接单名额。历史独立保留最多 `2048` 条结果，每条从完成起最长保留 `1800` 秒。结算超限时先淘汰最早完成的结果，同秒按写入顺序淘汰。历史保存查询所需字段与完整载荷的 SHA-256 摘要，释放 Lean 源码。保留期内同 ID 同载荷返回 `replayed`，同 ID 异载荷返回 409 `request_conflict`，重放不会延长保留时间。结果过期或被淘汰后，该 ID 可重新入队。
- **失败时间退避与健康节点唤醒（`#54` / `#58`）**：草稿任务收到可重试的 `InfraFault`（未达 3 次，重排至队尾）或可重试的租约过期回收（未达 3 次，重排至队头）时，均按**失败/回收时刻**记录该 Worker 的 `30` 秒退避（`FAILED_WORKER_BACKOFF_SECS = 30`），同时广播 `notify_draft.notify_waiters()` 唤醒等待中的健康节点立即认领，避免故障节点立即抢回同一任务。
- **资源受限**。探针回执为 `infra_fault / resource_limit` 且诊断精确等于 `probe exceeded its diagnostic budget` 时直接返回原故障。其他资源受限在剩余次数内最多再执行一次。30 秒内只允许另一台已上报 CPU 和内存且满足[重试预算](RESOURCE_BUDGET.md#draft-resource-limit-retries)的 Worker 领取。没有合适节点或执行前退回耗尽时保留原回执。已领取的任务按租约继续执行，以本次实际回执或租约超时为终态。无效输入直接结束。
- **执行前退回**：草稿同样支持 `POST /v1/start` 前的 `POST /v1/decline`（不消耗尝试次数并广播唤醒）；`temporary` 对该 Worker 退避 `10` 秒，`permanent` 排除当前 `config_id`。
- **终态差异**：草稿达到 3 次上限时（无论是 `InfraFault` 回执还是租约过期回收），均进入 `state: "completed"` 并写入 `draft_result`（租约过期记为 `outcome="infra_fault"`、`failure_class="timeout"`、`detail="draft verification lease expired"`、`trusted=false`），**不使用 `exhausted` 状态**。

### PAT 节点冷却与负向金丝雀

- 非静态 PAT 节点发生环境类故障会触发冷却：首次 `15` 秒，连续 `>= 2` 次 `300` 秒；任务预算故障（`resource_limit` / `timeout`）记录统计但不会重置节点的 `ready` / `trusted_ready` 状态。
- 负向金丝雀的间隔上限由 `PM_VERIFY_CANARY_INTERVAL` 设置（默认 10，设为 0 关闭）。每次通过后，在上限的一半（向上取整）到上限之间随机选取下次阈值。受信任务在派发时计数，草稿在符合条件的终态结算时计数。达到阈值后，下一个空闲槽位优先领取金丝雀。已有任务可继续执行，通过检查前暂停派发新业务任务。金丝雀从实证语料或内置种子生成 `sorry_injection` / `forbidden_axiom` / `type_mismatch` 三类必败样本。任何节点误报 `passed` 会被 `0ms` 内存+磁盘（`quarantined.json`）隔离并异步回调 Host `POST /internal/verifiers/quarantine`。

## 与 Host 的责任划分

表责与主仓对账基线见 [QUEUE_BRIDGE.md](QUEUE_BRIDGE.md)（Host 侧契约由主仓维护，关联 [ProofMesh#1165](https://github.com/ProofMesh-org/ProofMesh/issues/1165)，本仓不重复复制 Host 表结构与迁移细节）：

- **PM Host**：项目、交付、成员角色/PAT 与派发对账的唯一权威；决定单节点固定 `PM_VERIFY_WORKER_ID` 或多节点池 `PM_VERIFY_WORKER_ID=*` 及 `PM_VERIFY_REQUIRED_MODULES`；验收独立服务签发的 HMAC 回执后更新交付证明状态。
- **`pm-verifier-server`**：独立承载执行队列、租约、重排、终态、HMAC 签名回执（`PM_VERIFY_RECEIPT_KEY` / `PM_VERIFY_RECEIPT_KEY_ID`）、防自验证（`PM_VERIFY_ALLOW_SELF_VERIFY=0`）与负向金丝雀隔离；配置回环 `PM_VERIFY_HOST_URL` 时通过 `GET /api/health` 校验 PAT（空闲长轮询最多复用 10 秒缓存，受信 L1 派发前要求缓存不超过 2 秒，受信续租与签发回执强制 0 缓存实时核验）并在触发隔离时通知 `POST /internal/verifiers/quarantine`；绝不读写 PM 数据库。
- **`pm-worker`**：负责资源准入、认领、执行、续租、上报回执、有界排空（详见 [deploy/README.md](../deploy/README.md#bounded-drain--long-poll-wakeup)）及健康心跳；不持有 Host 或 PM 数据库凭据，也不回写 Host 状态。

## 资源配置（`#35` / `#36` 之后）

完整准入算法、内存断路器与 Personal 模式说明以 [RESOURCE_BUDGET.md](RESOURCE_BUDGET.md) 和 [deploy/README.md](../deploy/README.md#resource-protocol-v1) 为准，核心约束摘要如下：

- **并发与锁**：未协商容量的 Worker 同时只能持有一份租约。协商后，受信任务可以占满 `max_slots` 和 `available_slots` 两者中的较小值。统一 L1 池的草稿、探针和金丝雀与受信任务共用槽位。普通校验使用工作区共享锁，模块构建使用独占锁，同一缓存目录的 overlay 暂存也会串行执行。等锁时间计入超时。共用一个工作区的专用构建节点可设置 `PM_VERIFY_MAX_CONCURRENCY=1`。
- **地址空间与内存**：执行器不再根据物理内存给 Lean 设置固定 `RLIMIT_AS`（沿用进程既有地址空间限制），物理内存由 Lean `-M` 堆上限与容器 cgroup 约束；外部 Lab Runner 仍单独强制 `RLIMIT_AS`（`PM_VERIFY_RUNNER_MAX_MEM_BYTES`，默认 `4 GiB`，允许 `64 MiB–64 GiB`）。
- **Lean 超时与堆**：默认超时 `180` 秒（`PM_VERIFY_LEAN_TIMEOUT_SECS`，范围 `1–600`）。普通任务默认堆 `1024 MiB`；允许导入含 `Mathlib`（或子模块，或导入元数据缺失）时默认至少 `8192 MiB`，显式配置更小会被拒绝；`PM_VERIFY_LEAN_MEMORY_MB` 允许 `256–32768`。
- **Lean 线程**：默认按有效 CPU 配额（进程亲和性与可见祖先 cgroup 配额交集）向上取整并封顶 `16`；显式 `PM_VERIFY_LEAN_THREADS` 允许 `1–64` 且不得超过可分配线程数。

## 可信 L1 的项目依赖

此配置只用于通过 `/v1/enqueue-lean` 发送源码的 `lean4:l1` 终审。先升级 Server，再升级有对应项目基线的 Worker，最后在 Host 启用要求。不要把同名但不同版本的项目放到同一个环境 ID 下。

- 多节点终审池的 Host 使用既有的 `PM_VERIFY_WORKER_ID=*` 来接收不同合格节点的签名结果。固定单节点配置仍只接受指定 ID。Host 在固定环境中设置 `PM_VERIFY_REQUIRED_MODULES=Project.Core,Project.Facts`。它只把项目白名单中、本次组装出的导入头实际使用的配置项写入 `required_modules`。仅允许导入的模块没有可用性承诺。未配置时省略此字段。
- Worker 在已有本地 Lean/Lake 基线配置上设置 `PM_VERIFY_CAPABILITY=lean4:l1`、与 Server 相同的 `PM_VERIFY_ENVIRONMENT` 和 `PM_VERIFY_LEAN_MODULES=Project.Core,Project.Facts`。使用容器时要把这些变量传入进程。两份列表均为精确模块名，最多 128 项、8192 字节。启用时不能同时设置本地计划目录 `PM_VERIFY_PLANS`。
- Worker 在首次领取前预留本地资源，逐项运行独立导入检查。只把通过检查的模块放入 `/v1/resource-claim` 的 `X-PM-Lean-Modules` 请求头，并同时发送通道、环境和节点 ID。能力不授予信任，也不豁免防自验证。旧版 `/v1/claim` 和兼容草稿入口即使带模块头也只能领取无此要求的任务。常驻 Worker 只撤回独立导入检查确认不可用的模块。组合导入失败时，在原探测时限内逐项复查。源码错误不会撤回健康模块。临时 CPU 或内存不足时暂停领取或推迟高内存探测，资源恢复后重试待测模块。修复缺失产物或 Lake 搜索路径后，重启 Worker 重新探测。

队列在发放租约前同时检查资源资格和模块集合。资源不足时沿用 [资源准入协议](../deploy/README.md#resource-protocol-v1)，在 `/v1/start` 之前拒领不消耗尝试次数。在 `/v1/status` 中，`queued` 且 `scheduling.reason=waiting_for_eligible_worker` 表示仍在等待合格节点。检查 `scheduling.required_modules` 和 `scheduling.environment_fault_workers`。等待本身不消耗尝试次数。

Worker 在执行前及拒证前用相同基线独立复查声明的模块。环境探针失败时返回 `infra_fault/environment`，资源或超时故障保留原有分类。队列沿用尝试上限。未确认模块故障时，新 Worker 在环境错误回执上附带 `X-PM-Module-Fault: none`，允许同一节点重试。已确认模块故障或旧版未区分故障原因时，当前请求跳过该节点，重启后仍生效。未声明的错误导入和真正的证明错误不会仅因诊断文本触发环境重试。

声明任务未结清时请保留新版 Server 和队列数据。旧 Server 不识别新增字段，不能用于承接这些请求。草稿、专用通道和旧任务不自动推断依赖。
