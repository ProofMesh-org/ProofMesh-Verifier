use super::*;
use pm_verifier_contract::queue::{CompleteResult, QueueState, TrustPolicy};

// Close a fully read POST with TCP RST, not a synthetic reqwest error.
fn reset(stream: std::net::TcpStream) {
    socket2::Socket::from(stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

fn listen(cfg: &mut ServiceConfig) -> (TcpListener, Client, ShutdownControl) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = crate::service::build_http_client(&cfg.base, Duration::from_secs(35)).unwrap();
    (
        listener,
        client,
        ShutdownControl::new(cfg.drain_timeout, false),
    )
}

const OUTAGE: Duration = Duration::from_millis(1800);

// Keep the existing test names by sharing this module across files.
include!("gateway_recovery.rs");
include!("completion_replay.rs");
include!("dispatch_ack.rs");
