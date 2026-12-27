"""Local integration test for unified dual-listener pm-verifier-server.

Pass the binary directory, Lean bin directory, and a pinned Mathlib workspace.
"""
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def post(addr, path, token, payload=None, expected=200):
    req = Request(addr + path, json.dumps(payload or {}).encode(), {
        "Authorization": "Bearer " + token, "Content-Type": "application/json",
        "X-PM-Draft-Capabilities": "client-memory-mb",
    })
    try:
        with urlopen(req, timeout=20) as resp:
            assert resp.status == expected, (path, resp.status, expected)
            return json.loads(resp.read() or b"null"), resp.headers
    except HTTPError as err:
        if err.code != expected:
            raise
        return None, err.headers


class Host(http.server.BaseHTTPRequestHandler):
    role = "draft_verifier"

    def log_message(self, *args):
        pass

    def do_GET(self):
        assert self.path == "/api/health"
        assert self.headers["Authorization"] in {"Bearer " + pat, "Bearer " + peer}
        member = "alice" if self.headers["Authorization"] == "Bearer " + pat else "bob"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(dict(ok=True, member_id=member, role="planner",
                                         roles=["planner", self.role])).encode())


def start(binary, addr, **env):
    proc = subprocess.Popen([bins / binary], env=env)
    processes.append(proc)
    for _ in range(100):
        assert proc.poll() is None, binary
        try:
            with socket.create_connection(("127.0.0.1", int(addr.split(":")[-1])), 1):
                return
        except OSError:
            time.sleep(.05)
    raise TimeoutError(binary)


def run_plan():
    # Native Workers claim and fetch data directly. The explicit legacy
    # draft/plan + claim flows below still exercise the compatibility adapter.
    alias = post(worker_url, "/v1/draft/enroll", pat)[0]["worker_alias"]
    manifest = hashlib.sha256((workspace / "lake-manifest.json").read_bytes()).hexdigest()
    revision = workspace / ".proofmesh-revision"
    assert revision.is_file(), f"missing deployed revision marker: {revision}"
    subprocess.run([bins / "pm-worker", "--service-once"], check=True, timeout=210, env=dict(
        PM_VERIFY_URL=worker_url, PM_VERIFY_WORKER_ID=alias, PM_VERIFY_WORKER_TOKEN=pat,
        PM_VERIFY_LEAN_BIN=str(lean / "lean"), PM_VERIFY_LAKE_BIN=str(lean / "lake"),
        PM_VERIFY_LEAN_DIR=str(workspace), PM_VERIFY_LEAN_MEMORY_MB="8192",
        PM_VERIFY_LEAN_TOOLCHAIN=(workspace / "lean-toolchain").read_text().strip(),
        PM_VERIFY_PROJECT_REVISION=revision.read_text().strip(),
        PM_VERIFY_LAKE_MANIFEST_SHA256=manifest,
        PM_VERIFY_SANDBOX=os.environ.get("PM_VERIFY_SANDBOX", "unsafe-none")))


if __name__ == "__main__":
    bins, lean, workspace = [Path(arg).resolve() for arg in sys.argv[1:]]
    pat = "pmt_" + secrets.token_hex(32)
    peer = "pmt_" + secrets.token_hex(32)
    submit, executor, signing, quarantine = [secrets.token_hex(32) for _ in range(4)]
    internal_url = f"http://127.0.0.1:{port()}"
    worker_url = f"http://127.0.0.1:{port()}"
    processes = []
    with tempfile.TemporaryDirectory() as td, http.server.HTTPServer(("127.0.0.1", 0), Host) as auth:
        threading.Thread(target=auth.serve_forever, daemon=True).start()
        (Path(td) / "queue").mkdir()
        try:
            start("pm-verifier-server", internal_url,
                  PM_VERIFY_BIND=internal_url[7:],
                  PM_VERIFY_WORKER_BIND=worker_url[7:],
                  PM_VERIFY_HOST_URL=f"http://127.0.0.1:{auth.server_port}",
                  PM_VERIFY_QUARANTINE_TOKEN=quarantine,
                  PM_VERIFY_STATE=td + "/queue",
                  PM_VERIFY_SUBMIT_TOKEN=submit,
                  PM_VERIFY_WORKER_TOKEN=executor,
                  PM_VERIFY_RECEIPT_KEY=signing,
                  PM_VERIFY_RECEIPT_KEY_ID="test",
                  PM_VERIFY_WORKER_ID="queue",
                  PM_VERIFY_CAPABILITY="lean4:l1",
                  PM_VERIFY_ENVIRONMENT="lean436",
                  PM_VERIFY_CANARY_INTERVAL="0")
            enroll_native = post(worker_url, "/v1/enroll", pat)[0]
            worker_id = post(worker_url, "/v1/draft/enroll", pat)[0]["worker_id"]
            assert enroll_native["worker_id"] == worker_id
            run_plan()
            assert post(worker_url, "/v1/draft/enroll", pat)[0]["ready"]
            print("draft probe passed")
            source = "theorem participant_example : True := by trivial\n"
            job = dict(schema_version=1, project_id="sample", bench_id="lean4-proof",
                       manifest_version="1", work_id="one", work_version=1, delivery_id="one",
                       request_id="one", environment_id="lean436", capability="lean4:l1",
                       content_sha256=hashlib.sha256(source.encode()).hexdigest())
            payload = dict(request=job, source=source, signatures=["theorem participant_example : True"])
            post(internal_url, "/v1/enqueue-lean", submit, payload)
            post(worker_url, "/v1/draft/plan", pat, expected=204)
            Host.role = "trusted_verifier"
            run_plan()
            assert post(worker_url, "/v1/draft/enroll", pat)[0]["ready"]
            post(worker_url, "/v1/draft/plan", pat)
            first = post(worker_url, "/v1/claim", pat)[0]["lease"]
            fault = dict(job, worker_id=worker_id, lease_id=first["lease_id"], epoch=first["epoch"],
                         attempt=first["attempt"], outcome="infra_fault", trusted=False,
                         failure_class="environment")
            post(worker_url, "/v1/complete", pat, fault, 200)
            post(worker_url, "/v1/draft/plan", pat, expected=429)
            pat, peer = peer, pat
            enroll_native = post(worker_url, "/v1/enroll", pat)[0]
            worker_id = post(worker_url, "/v1/draft/enroll", pat)[0]["worker_id"]
            assert enroll_native["worker_id"] == worker_id
            run_plan()
            assert post(worker_url, "/v1/draft/enroll", pat)[0]["ready"]
            run_plan()
            result = post(internal_url, "/v1/status", submit, {"request_id": "one"})[0]
            signed = result["signed"]
            assert hmac.compare_digest(signed["mac"], hmac.digest(signing.encode(), b"pm-verifier-v1\n" + signed["payload"].encode(), "sha256").hex())
            receipt_data = json.loads(signed["payload"])
            assert receipt_data["outcome"] == "passed"
            assert receipt_data["attempt"] == 2
            assert receipt_data["worker_id"].startswith("draft-")
            print("trusted probe, fault cooldown, peer retry and signed L1 passed")
            job.update(request_id="two", delivery_id="two")
            post(internal_url, "/v1/enqueue-lean", submit, payload)
            post(worker_url, "/v1/draft/plan", pat)
            assignment = post(worker_url, "/v1/claim", pat)[0]
            lease = assignment["lease"]
            renewal = dict(request_id="two", lease_id=lease["lease_id"])
            assert post(worker_url, "/v1/renew", pat, renewal)[0]["worker_id"] == worker_id
            receipt = dict(job, worker_id=worker_id, lease_id=lease["lease_id"], epoch=lease["epoch"],
                           attempt=lease["attempt"], outcome="passed", trusted=True)
            post(worker_url, "/v1/complete", pat, dict(receipt, epoch=lease["epoch"] + 1), 409)
            Host.role = "draft_verifier"
            post(worker_url, "/v1/renew", pat, renewal, 403)
            post(worker_url, "/v1/complete", pat, receipt, 403)
            assert not post(internal_url, "/v1/status", submit, {"request_id": "two"})[0].get("signed")
            enrollment = post(worker_url, "/v1/draft/enroll", pat)[0]
            assert enrollment["worker_id"] == worker_id and not enrollment.get("trusted")
            print("demotion blocks renewal and completion")
        finally:
            for child in reversed(processes):
                child.terminate()
                child.wait(10)
            auth.shutdown()
