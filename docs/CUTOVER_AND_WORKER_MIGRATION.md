# 停服切换与 Worker 换端指南

## 架构与 Token

将独立 pm-verifier-server 部署在 Verifier 网络边界内。ProofMesh Host 只调用 JSON HTTP 合约。提交方使用 submit Token，普通 Worker 使用 worker Token，执行 Lean 并签发权威回执的进程使用独立 executor Token，运维使用 admin Token。每个角色使用独立随机值，保存于 secret manager 或 root-only 文件，轮换时先创建新 Token、滚动重启 Worker，再撤销旧 Token。--trusted-executor 必须与执行器的固定 worker_id 相同。启用 receipt HMAC 后，权威回执必须带 HMAC。

## 停服切换

1. 在 Host 停止向旧 Verifier 派发新任务，并等待 GET /v1/jobs/{job_id} 显示所有活动租约完成或过期。
2. 启动新服务，先使用 GET /healthz，再用 submit Token 提交一个 fixture 任务。
3. 使用 worker 或 executor Token 运行一次 Worker，确认 claim、renew、真实执行和 HMAC 回执均完成。
4. Host 验证回执中的 trusted、outcome、worker_id、lease_epoch 和 HMAC 后切换派发地址。
5. 对旧队列执行只读核对。旧任务可以按 request_id + delivery_id 幂等重投，新服务会返回已有记录。

## Dockerfile

    FROM rust:1.88-bookworm AS build
    WORKDIR /src
    COPY . .
    RUN cargo build --locked --release --bin pm-verifier-server --bin pm-worker
    FROM debian:bookworm-slim
    RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
    COPY --from=build /src/target/release/pm-verifier-server /usr/local/bin/
    COPY --from=build /src/target/release/pm-worker /usr/local/bin/
    USER 65532:65532
    ENTRYPOINT ["pm-verifier-server"]

## systemd 与环境变量

    [Service]
    User=proofmesh-verifier
    Environment=PM_VERIFIER_SUBMIT_TOKEN_FILE=/etc/proofmesh/submit.token
    Environment=PM_VERIFIER_WORKER_TOKEN_FILE=/etc/proofmesh/worker.token
    Environment=PM_VERIFIER_EXECUTOR_TOKEN_FILE=/etc/proofmesh/executor.token
    Environment=PM_VERIFIER_ADMIN_TOKEN_FILE=/etc/proofmesh/admin.token
    ExecStart=/usr/local/bin/pm-verifier-server --state-dir /var/lib/proofmesh-verifier --trusted-executor worker-a --receipt-hmac-secret-file /etc/proofmesh/receipt.key
    Restart=on-failure
    NoNewPrivileges=true
    PrivateTmp=true
    ProtectSystem=strict
    ReadWritePaths=/var/lib/proofmesh-verifier

实际部署应将文件内容加载为对应 CLI 参数或在启动包装器中读取。服务端默认回环绑定，暴露到其他主机时必须显式 --allow-non-loopback-bind 并同时启用鉴权。

## Worker 换端与恢复

新 Worker 先用独立持久目录打开 SQLite completion journal。断线时不得自动重放结果 POST。journal 的 unconfirmed 记录必须先通过 Host 查询确认，租约由服务端 expiry 自动 reclaim。确认旧 Worker 停止后再启动新 Worker，避免同一 worker_id 并发运行。

## Host 最小接入契约

提交使用 POST /v1/jobs、Authorization Bearer submit、Content-Type application/json。Worker 使用 POST /v1/claims、POST /v1/leases/{job_id}/renew 和 POST /v1/receipts。Host 轮询 GET /v1/jobs/{job_id}，只接受配置 executor identity、匹配 job/epoch/worker 的 HMAC 签名权威回执。所有 POST 都必须设置 JSON Content-Type，并对 401、403、409、408 和 503 进行分类处理。

## 回滚

停止新派发，保留新队列目录和审计日志，恢复 Host 的旧 Verifier URL。对未完成任务按原 request_id + delivery_id 重新提交，避免复制任务。旧 Worker 不得复用新 executor Token。验证旧服务恢复后，再冻结新队列目录以便事后排查。
