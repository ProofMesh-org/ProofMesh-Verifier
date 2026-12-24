# 受信 Lean 验证服务

`pm-verifier-server` 和 `pm-worker --service` 共用 v1 绑定协议。统一的 L1/草稿验证池由双监听 `pm-verifier-server`（内部回环 + Worker 监听端口）承载；专用重档位（`AXIOMS`/`L2`/`BUILD_*`/`CERTIFICATE`）与独立的 725 Runner 仍各跑独立单监听实例并遵守原有权限边界。组织者无需让普通成员重装客户端来增加这些槽位。

| 档位 | capability | 必备条件与通过含义 |
| --- | --- | --- |
| AXIOMS | `lean4:axioms` | 校验冻结签名，编译后对指定声明运行传递公理检查。 |
| L2 | `lean4:l2` | Lean 和 Lake 加本地 toolkit。完整预检包括上游守卫和公理检查。 |
| BUILD_L1 | `lean4:module-build` | 签名环境以 `:build-l1` 结尾。在该环境的独占锁下构建已部署模块。 |
| BUILD_L2 | `lean4:module-build` | 签名环境以 `:build-l2` 结尾。在独立的 L2 基线上执行同一 Lake 构建协议。 |
| CERTIFICATE | `lean4:certificate` | 受控项目内的 `.lake/build/bin/checklemma` 检查命题、导出依赖及叶子，再回读验证。回执 `detail` 只包含叶子证书的 `sha256:<hex>`。 |

构建层级由运维预先选定的基线和环境决定。构建成功只说明本地模块生成了非空 `.olean`。五档结果均作为附加证据，不能代替 L1 的主证明结果或人工验收。现有 `lean4:l1` 和 `lean4:l1-glue` 路径保留。

## 部署一个队列

1. 固定通过审核的二进制、Lean、Lake、项目和所有外部工具，单独配置进程权限、网络隔离、资源上限和工作空间。用不同的队列目录、地址、Worker ID 和凭据隔离项目与档位。不要把 Host 数据库、成员凭据或签名密钥挂给 Worker。
2. 服务端设置 `PM_VERIFY_BIND`、`PM_VERIFY_STATE`。与 Worker 共用 `PM_VERIFY_CAPABILITY`、`PM_VERIFY_ENVIRONMENT`、`PM_VERIFY_WORKER_ID`、`PM_VERIFY_WORKER_TOKEN`。服务端与 Host 共用 `PM_VERIFY_SUBMIT_TOKEN` 和 `PM_VERIFY_RECEIPT_KEY`。三类密钥均独立生成，每个至少 32 个可见 ASCII 字符。先启动队列。
3. Worker 设 `PM_VERIFY_URL`，指向本队列。使用下面的基线和各档配置。先执行 `pm-worker --service-once` 做准入验证，再以 `pm-worker --service` 持续轮询。重启时检查心跳路径与工作目录权限。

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

先按[部署说明](../deploy/README.md#resource-protocol-v1)升级 Server 和反向代理。新 Worker 经容量协商后使用 `POST /v1/resource-claim`，旧 Worker 使用 `POST /v1/claim`。两者均使用 Worker 令牌，专用档位还核对 `X-PM-Capability`、`X-PM-Environment`、`X-PM-Worker-Id`。不匹配返回 422，保留原任务的尝试次数。先核对鉴权后的 `GET /v1/stats` 中 `effective_kinds` 和在线时间，再用合成输入验证 `/v1/status` 的签名回执。只有真实工具完成正反例才开放正式流量。

运行仓库回归时使用 `cargo build --workspace --bins --locked`，然后执行 `python3 tests/service_e2e.py target/debug/pm-verifier-server target/debug/pm-worker /opt/lean/bin/lean`。此套件使用真实 Lean 和 Lake，守卫与证书工具使用合成夹具。搭配主仓的 `scripts/e2e_verifier_lanes.py` 可指定真实守卫和证书工作区。

灰度按项目逐档打开。异常时先停止 Host 对该档的派发，排空或冻结该队列，保留状态、载荷目录和用于核对旧回执的密钥。恢复时沿用原环境和请求 ID，重查 `status` 后继续。任何离线、超时或工具不可用的结果都不能替代通过回执。
