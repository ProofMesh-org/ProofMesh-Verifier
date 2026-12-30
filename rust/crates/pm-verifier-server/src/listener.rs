use axum::Router;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tower::ServiceExt;

// Exceeds max long-poll window (25s) with comfortable margin.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(40);

pub(super) async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    router: Router,
    max_connections: usize,
    shutdown: impl Future<Output = ()>,
) {
    let max_connections = max_connections.max(1);
    let slots = Arc::new(Semaphore::new(max_connections));
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            res = slots.clone().acquire_owned() => match res {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            _ = &mut shutdown => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };
        let Ok((socket, _)) = accepted else {
            drop(permit);
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
            }
        };
        let app = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |req| app.clone().oneshot(req));
            let _ = timeout(
                CONNECTION_TIMEOUT,
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(socket), service),
            )
            .await;
        });
    }
    drop(listener);
    let _ = timeout(
        CONNECTION_TIMEOUT + Duration::from_secs(1),
        slots.acquire_many(max_connections as u32),
    )
    .await;
}
