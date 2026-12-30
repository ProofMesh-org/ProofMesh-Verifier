fn write_http_gateway_502(stream: &mut std::net::TcpStream) {
    stream
        .write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway",
        )
        .unwrap();
    stream.flush().unwrap();
}

fn force_stop_on_event(
    shutdown: ShutdownControl,
    event: mpsc::Receiver<()>,
) -> thread::JoinHandle<Instant> {
    thread::spawn(move || {
        event
            .recv_timeout(TEST_HTTP_LIMIT)
            .expect("stalled HTTP response");
        let at = Instant::now();
        shutdown.request_force_stop();
        at
    })
}

include!("gateway.rs");
include!("stalled_bodies.rs");
include!("recovery.rs");
