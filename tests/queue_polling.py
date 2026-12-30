"""Linux loopback benchmark for a release pm-verifier-server, no Lean required.

python3 tests/queue_polling.py target/release/pm-verifier-server [--check]
Run the same script on the baseline without --check. rchar is logical process
I/O, including page-cache hits. Latency includes the HTTP round trip.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
from http.client import HTTPConnection
import json
import math
from pathlib import Path
import secrets
import socket
from statistics import median
import subprocess
import tempfile
import threading
import time


SOURCE = "theorem goal : True := by trivial\n"
HOLD_SECS = 0.2


def request(rid, capability="lean4:l1"):
    return dict(schema_version=1, request_id=rid, project_id="demo",
                bench_id="lean4-proof", manifest_version="1", work_id=rid,
                work_version=1, delivery_id=rid, capability=capability,
                environment_id="lean436", content_sha256=hashlib.sha256(SOURCE.encode()).hexdigest())


def history(count, long_details):
    # Legacy schema with inline details. Do not enqueue a workload through the
    # server, which would measure admission and the diagnostic store instead.
    now = int(time.time()) - 2
    state = dict(schema_version=1, max_attempts=3, last_clock=now,
                 next_enqueue_seq=count + 1, next_lease_seq=count + 1, next_epoch=count + 1,
                 jobs={}, receipts={})
    for seq in range(1, count + 1):
        rid = f"test-{seq:05}"
        req = request(rid)
        result = dict(lease_id=f"lease-{seq:016x}", worker_id="worker", epoch=seq,
                      attempt=1, outcome="failed", failure_class="proof_rejected", detail="")
        state["jobs"][rid] = dict(enqueue_seq=seq, request=req, state="completed", attempts=1,
                                  active_lease=None, attempt_history=[dict(result, recorded_at=now)])
        state["receipts"][rid] = dict(req, **result, trusted=True)

    def encode():
        return (json.dumps(state, indent=2) + "\n").encode()

    if long_details:
        width, extra = divmod((16 * 1024 * 1024 - 4600 - len(encode())) // 2, count)
        assert 0 < width < 4096
        for i, (rid, receipt) in enumerate(state["receipts"].items()):
            receipt["detail"] = "x" * (width + (i < extra))
            state["jobs"][rid]["attempt_history"][0]["detail"] = receipt["detail"]
    return encode()


@contextmanager
def serve(binary, root):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    host, worker = secrets.token_hex(32), secrets.token_hex(32)
    env = dict(PM_VERIFY_BIND=f"127.0.0.1:{port}", PM_VERIFY_STATE=str(root),
               PM_VERIFY_SUBMIT_TOKEN=host, PM_VERIFY_WORKER_TOKEN=worker,
               PM_VERIFY_RECEIPT_KEY=secrets.token_hex(32), PM_VERIFY_WORKER_ID="worker",
               PM_VERIFY_CAPABILITY="lean4:l1", PM_VERIFY_ENVIRONMENT="lean436")
    child = subprocess.Popen([str(binary.resolve())], env=env, cwd=root)
    conn = HTTPConnection("127.0.0.1", port, timeout=15)

    def post(operation, body):
        token = worker if operation in ("capacity", "resource-claim") else host
        conn.request("POST", "/v1/" + operation, json.dumps(body),
                     {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        response = conn.getresponse()
        result = json.load(response)
        assert response.status == 200, (operation, response.status, result)
        return result

    try:
        for _ in range(200):
            if child.poll() is not None:
                raise RuntimeError("server failed to start")
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            raise TimeoutError("server startup timed out")
        yield post, Path("/proc") / str(child.pid) / "io"
    finally:
        conn.close()
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def measure(call, counters, lock, samples):
    def rchar():
        return int(next(row.split()[1] for row in counters.read_text().splitlines()
                        if row.startswith("rchar:")))

    def elapsed():
        start = time.perf_counter()
        call()
        return (time.perf_counter() - start) * 1000

    call()
    reads, times = [], []
    for _ in range(samples):
        before = rchar()
        times.append(elapsed())
        reads.append(rchar() - before)

    # Control for lock contention without changing the committed file.
    with lock.open("a") as marker:
        fcntl.flock(marker, fcntl.LOCK_EX)
        released = threading.Event()

        def unlock():
            released.set()
            fcntl.flock(marker, fcntl.LOCK_UN)

        release = threading.Timer(HOLD_SECS, unlock)
        release.start()
        try:
            held_ms = elapsed()
            bypassed = not released.is_set()
        finally:
            release.join()
    return dict(samples=samples, median_rchar=median(reads), max_rchar=max(reads),
                p95_ms=round(sorted(times)[math.ceil(0.95 * samples) - 1], 3),
                lock_hold_ms=HOLD_SECS * 1000, contended_ms=round(held_ms, 3),
                returned_before_unlock=bypassed)


def run(args, count, long_details):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        size = (root / "queue.json").write_bytes(history(count, long_details))
        with serve(args.binary, root) as (post, counters):
            def idle():
                assert post("resource-claim", {}) is None

            def draft():
                result = post("status", {"request_id": "draft"})
                assert result["state"] == "queued"
                assert result["request"]["capability"] == "lean4:l1-draft"

            post("capacity", dict(protocol=1, available_slots=1, config_id="example1",
                                  reason="ready", mathlib=True))
            # Measure empty claims first so no draft is eligible for dispatch.
            for operation in (idle, draft):
                if operation is draft:
                    post("enqueue-lean", dict(request=request("draft", "lean4:l1-draft"),
                                              source=SOURCE, signatures=["theorem goal : True"],
                                              allowed_imports=[]))
                report = measure(operation, counters, root / "queue.json.lock", args.samples)
                print(json.dumps(dict(operation=operation.__name__, settled=count,
                                      snapshot_bytes=size, **report)), flush=True)
                if args.check:
                    assert report["median_rchar"] < size and report["returned_before_unlock"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args()
    if options.samples < 1:
        parser.error("--samples must be positive")
    for count, long_details in ((1, False), (512, False), (2048, False), (2048, True)):
        run(options, count, long_details)
