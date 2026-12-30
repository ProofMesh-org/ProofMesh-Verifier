fn write_sleep_runner_plan(
    root: &std::path::Path,
    request: &mut Request,
    sleep_secs: u64,
    write_pid_to: Option<&std::path::Path>,
) {
    let job_json = sample_runner_job_json(&request.request_id, 256, 1.0, 30, 16_384);
    request.content_sha256 = hex::encode(Sha256::digest(job_json.as_bytes()));
    let input_file = root.join("input.json");
    fs::write(&input_file, job_json.as_bytes()).unwrap();
    let result_json =
        canonical_runner_result_json(&request.request_id, "passed", true, None, true, "ok");
    let script = root.join("sleep-runner.sh");
    let parse_out = "out=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n";
    let body = match write_pid_to {
        Some(pid_file) => format!(
            "#!/bin/sh\n{parse_out}/bin/sleep {sleep_secs} &\nchild=$!\necho $child > {}\nwait $child\nprintf '%s\\n' '{}' > \"$out\"\n",
            pid_file.display(),
            result_json
        ),
        None => format!(
            "#!/bin/sh\n{parse_out}/bin/sleep {sleep_secs}\nprintf '%s\\n' '{}' > \"$out\"\n",
            result_json
        ),
    };
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let plan = json!({
        "request": &*request,
        "program": script,
        "args": [],
        "input_file": input_file,
        "timeout_secs": 30,
        "max_output_bytes": 16384,
    });
    let key = hex::encode(Sha256::digest(request.request_id.as_bytes()));
    fs::write(
        root.join(format!("{key}.json")),
        serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();
}

fn sample_lease(request: &Request, expires_at: u64) -> ExecutionLease {
    ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: request.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at,
    }
}

// A zero signal distinguishes a missing process from a permission or syscall error.
fn child_is_alive(pid: libc::pid_t) -> bool {
    assert!(pid > 1, "invalid child PID {pid}");
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    let error = std::io::Error::last_os_error();
    assert_eq!(
        error.raw_os_error(),
        Some(libc::ESRCH),
        "checking child PID {pid}: {error}"
    );
    false
}

fn wait_for_live_child_pid(path: &std::path::Path) -> libc::pid_t {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match fs::read_to_string(path) {
            Ok(text) if !text.trim().is_empty() => {
                let pid = text
                    .trim()
                    .parse::<libc::pid_t>()
                    .expect("invalid child PID");
                assert!(child_is_alive(pid), "child PID {pid} already exited");
                return pid;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("reading child PID: {e}"),
        }
        assert!(Instant::now() < deadline, "child PID was not published");
        thread::sleep(Duration::from_millis(5));
    }
}

fn accept_test_request_headers_until(
    listener: &TcpListener,
    deadline: Instant,
    phase: &str,
) -> (
    String,
    Vec<u8>,
    BTreeMap<String, String>,
    std::net::TcpStream,
) {
    listener.set_nonblocking(true).unwrap();
    loop {
        assert!(Instant::now() < deadline, "timed out waiting for {phase}");
        match listener.accept() {
            Ok((stream, _)) => return read_http_req_headers(stream),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

fn accept_test_request_until(
    listener: &TcpListener,
    deadline: Instant,
    phase: &str,
) -> (String, Vec<u8>, std::net::TcpStream) {
    let (path, body, _, stream) = accept_test_request_headers_until(listener, deadline, phase);
    (path, body, stream)
}

fn expect_http(listener: &TcpListener, path: &str) -> std::net::TcpStream {
    let (actual, _, stream) =
        accept_test_request_until(listener, Instant::now() + TEST_HTTP_LIMIT, path);
    assert_eq!(actual, path);
    stream
}

fn serve_lease(listener: &TcpListener, request: &Request, lease: &ExecutionLease) {
    write_http_json(
        &mut expect_http(listener, "/v1/capacity"),
        "200 OK",
        &resource_ack(),
    );
    write_http_json(
        &mut expect_http(listener, "/v1/resource-claim"),
        "200 OK",
        &json!({"request": request, "lease": lease}),
    );
}

fn serve_started_lease(listener: &TcpListener, request: &Request, lease: &ExecutionLease) {
    serve_lease(listener, request, lease);
    write_http_json(
        &mut expect_http(listener, "/v1/start"),
        "200 OK",
        &json!({"status": "started"}),
    );
}

const TEST_HTTP_LIMIT: Duration = Duration::from_secs(5);

struct StopOnServerPanic(ShutdownControl);

impl Drop for StopOnServerPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.request_force_stop();
        }
    }
}

fn serve_until_released(
    listener: &TcpListener,
    release: &mpsc::Receiver<()>,
    mut on_request: impl FnMut(std::net::TcpStream),
) {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + TEST_HTTP_LIMIT;
    let mut released = false;
    loop {
        if !released {
            released = match release.try_recv() {
                Ok(()) => true,
                Err(mpsc::TryRecvError::Disconnected) => panic!("HTTP release sender disconnected"),
                Err(mpsc::TryRecvError::Empty) => false,
            };
        }
        assert!(Instant::now() < deadline, "HTTP hold timed out");
        match listener.accept() {
            Ok((stream, _)) => {
                on_request(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if released {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("HTTP accept failed: {e}"),
        }
    }
}

fn join_test_http<T>(handle: thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + TEST_HTTP_LIMIT;
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "HTTP test thread failed to exit");
        thread::sleep(Duration::from_millis(5));
    }
    handle.join().unwrap()
}

fn write_stalled_json_headers(stream: &mut std::net::TcpStream) {
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n {",
        )
        .unwrap();
    stream.flush().unwrap();
}

fn setup_stub_lean_workspace(root: &std::path::Path) -> LocalLeanConfig {
    let manifest = b"{\"packages\":[]}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "c".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(root.join("lean-toolchain"), toolchain).unwrap();
    fs::write(root.join("lake-manifest.json"), manifest).unwrap();
    fs::write(root.join(".proofmesh-revision"), &rev).unwrap();
    let lean = root.join("lean");
    fs::write(
        &lean,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo 'Lean (version 4.36.0, test)'; exit 0; fi
source=$(cat)
case "$source" in
  *"theorem goal"*)
    echo "'goal' does not depend on any axioms"
    ;;
  *)
    if [ -e lost ] && echo "$source" | grep -q "import Toy.Base"; then echo '<stdin>:1:1: error: missing module'; exit 1; fi
    echo "'proofMeshSelfcheck' does not depend on any axioms"
    ;;
esac
echo 'ProofMeshSelfcheckLean:4.36.0'
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    LocalLeanConfig {
        lean,
        lake: None,
        directory: root.to_owned(),
        revision: rev,
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha,
        timeout_secs: 5,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 1,
        threads_explicit: false,
    }
}

fn hold_workspace_lock(root: &std::path::Path) -> fs::File {
    use std::os::fd::AsRawFd;
    let lock = fs::File::create(root.join(".workspace.lock")).unwrap();
    // SAFETY: lock owns this descriptor until the caller drops it.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    lock
}
