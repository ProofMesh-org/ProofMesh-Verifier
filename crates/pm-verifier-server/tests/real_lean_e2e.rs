use axum::serve;
use pm_verifier_server::{router, AppState, QueueStore, Role, ServerConfig, Token};
use reqwest::Client;
use serde_json::json;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
use tokio::sync::oneshot;

fn find_working_lean() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("PM_TEST_LEAN_BIN") {
        let path = PathBuf::from(explicit);
        if is_working_lean(&path) {
            return Some(path);
        }
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(if cfg!(windows) { "lean.exe" } else { "lean" });
        if is_working_lean(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_working_lean(path: &Path) -> bool {
    path.is_file()
        && Command::new(path)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
}

#[tokio::test]
async fn real_lean_http_worker_round_trip_when_lean_is_installed() {
    let Some(lean) = find_working_lean() else {
        return;
    };
    let state_dir = tempfile::tempdir().unwrap();
    let work_dir = tempfile::tempdir().unwrap();
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        state_dir: state_dir.path().to_path_buf(),
        tokens: vec![
            Token {
                value: "submit-token-123456".into(),
                role: Role::Submit,
            },
            Token {
                value: "worker-token-123456".into(),
                role: Role::Worker,
            },
            Token {
                value: "executor-token-123456".into(),
                role: Role::Executor,
            },
        ],
        allow_anonymous_loopback: false,
        allow_non_loopback_bind: false,
        trusted_executor: Some("worker-e2e".into()),
        receipt_hmac_secret: Some(b"e2e-secret".to_vec()),
    };
    let queue = Arc::new(QueueStore::open(state_dir.path()).unwrap());
    let app = router(AppState {
        queue,
        config: Arc::new(config),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    let client = Client::new();
    client.post(format!("http://{address}/v1/jobs"))
        .bearer_auth("submit-token-123456")
        .json(&json!({"job_id":"real-lean-e2e","request_id":"real-lean-request","delivery_id":"real-lean-delivery","kind":"lean","backend":"lean","source":"theorem proof : 1 + 1 = 2 := by decide","allowed_imports":[]}))
        .send().await.unwrap().error_for_status().unwrap();
    let base = format!("http://{address}");
    let lean = lean.to_path_buf();
    let work = work_dir.path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        pm_worker::run_once(
            &base,
            "worker-token-123456",
            "executor-token-123456",
            "worker-e2e",
            &lean,
            &work,
            true,
            Some(b"e2e-secret"),
        )
    })
    .await
    .unwrap()
    .unwrap();
    let status: serde_json::Value = client
        .get(format!("http://{address}/v1/jobs/real-lean-e2e"))
        .bearer_auth("submit-token-123456")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["status"], "complete");
    assert_eq!(status["receipt"]["trusted"], true);
    assert_eq!(status["receipt"]["outcome"], "passed");
    let _ = shutdown_tx.send(());
    server.await.unwrap();
}
