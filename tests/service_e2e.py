"""Linux CI: actual server, actual worker, pinned Lean. Only synthetic inputs."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from lean_lanes import run_lanes
from resource_protocol import legacy_matrix, trusted_matrix

server, worker, lean = map(lambda p: str(Path(p).resolve()), sys.argv[1:])
submit, execute, key, key_v2 = [secrets.token_hex(32) for _ in range(4)]


def free_addr():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return "127.0.0.1:" + str(s.getsockname()[1])


def get_healthz(addr):
    with urlopen(f"http://{addr}/healthz", timeout=5) as r:
        assert r.status == 200
        return json.load(r)


def post_with_headers(addr, op, obj, token, expected=200):
    req = Request(
        f"http://{addr}/v1/{op}",
        json.dumps(obj).encode(),
        {"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    try:
        with urlopen(req, timeout=15) as r:
            assert r.status == expected, (op, r.status, expected)
            return json.load(r), dict(r.headers.items())
    except HTTPError as err:
        if err.code != expected:
            raise
        return None, dict(err.headers.items())


def post(addr, op, obj, token, expected=200):
    body, _ = post_with_headers(addr, op, obj, token, expected)
    return body


def start(addr, server_env):
    proc = subprocess.Popen([server], env=server_env)
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"server exited prematurely with code {proc.returncode}")
        try:
            health = get_healthz(addr)
            assert health == {"ok": True}, health
            return proc
        except OSError:
            time.sleep(0.05)
    proc.terminate()
    proc.wait(5)
    raise RuntimeError("server did not start")


def stop(proc, expect_clean=True):
    if proc.poll() is None:
        proc.terminate()
    rc = proc.wait(10)
    if expect_clean:
        assert rc == 0, f"expected clean SIGTERM exit 0, got {rc}"


with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    workspace = root / "workspace"
    plans = root / "plans"
    state = root / "state"
    for directory in [workspace, plans, state]:
        directory.mkdir()
    pin = "leanprover/lean4:v4.36.0"
    (workspace / "lean-toolchain").write_text(pin)
    (workspace / "lake-manifest.json").write_bytes(b"{}")
    (workspace / ".proofmesh-revision").write_text("a" * 40)

    # 1. Non-loopback bind guard must refuse plaintext 0.0.0.0 without explicit opt-in.
    refused_env = dict(
        PM_VERIFY_BIND="0.0.0.0:0",
        PM_VERIFY_STATE=str(state),
        PM_VERIFY_SUBMIT_TOKEN=submit,
        PM_VERIFY_WORKER_TOKEN=execute,
        PM_VERIFY_RECEIPT_KEY=key,
        PM_VERIFY_WORKER_ID="worker",
        PM_VERIFY_CAPABILITY="lean4:l1",
        PM_VERIFY_ENVIRONMENT="lean436",
    )
    refused = subprocess.run([server], env=refused_env, capture_output=True, text=True, timeout=10)
    assert refused.returncode != 0, "expected non-loopback bind to fail closed"
    assert "non-loopback" in refused.stderr, refused.stderr

    addr = free_addr()
    server_env = dict(
        PM_VERIFY_BIND=addr,
        PM_VERIFY_STATE=str(state),
        PM_VERIFY_SUBMIT_TOKEN=submit,
        PM_VERIFY_WORKER_TOKEN=execute,
        PM_VERIFY_RECEIPT_KEY=key,
        PM_VERIFY_RECEIPT_KEY_ID="key-v1",
        PM_VERIFY_WORKER_ID="worker",
        PM_VERIFY_CAPABILITY="lean4:l1",
        PM_VERIFY_ENVIRONMENT="lean436",
    )
    worker_env = dict(
        PM_VERIFY_URL="http://" + addr,
        PM_VERIFY_PLANS=str(plans),
        PM_VERIFY_WORKER_TOKEN=execute,
        PM_VERIFY_WORKER_ID="worker",
        PM_VERIFY_SANDBOX=os.environ.get("PM_VERIFY_SANDBOX", "unsafe-none"),
    )
    legacy_matrix(worker, worker_env)
    observed = root / "lean-argv"
    wrapper = root / "record-lean"
    wrapper.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" >> {shlex.quote(str(observed))}\n'
        f'exec {shlex.quote(lean)} "$@"\n'
    )
    wrapper.chmod(0o700)
    proc = start(addr, server_env)
    try:
        # 2. HTTP status mapping for QueueError: 400 invalid id, 404 unknown job.
        post(addr, "status", {"request_id": "../bad"}, submit, 400)
        post(addr, "status", {"request_id": "missing-e2e-job"}, submit, 404)

        # Exercise a full single-signature glue job beyond the old 16 KiB limit.
        wide = "theorem goal (child : True)" + " " * 33_000 + ": True"
        for n, (signature, proof, outcome) in enumerate([
            ("theorem goal : True", "by trivial", "passed"),
            ("theorem goal : True", "by sorry", "failed"),
            (wide, "by exact child", "passed"),
            (wide, "by exact False", "failed"),
        ]):
            source = f"{signature} := {proof}\n"
            rid = f"e2e-{n}"
            job = dict(
                schema_version=1,
                project_id="sample",
                bench_id="lean4-proof",
                manifest_version="1",
                request_id=rid,
                work_id=rid,
                work_version=1,
                delivery_id=rid,
                environment_id="lean436",
                capability="lean4:l1",
                content_sha256=hashlib.sha256(source.encode()).hexdigest(),
            )
            plan = dict(
                request=job,
                source=source,
                signatures=[signature],
                allowed_imports=[],
                lean=str(wrapper),
                threads=1,
                directory=str(workspace),
                toolchain=pin,
                revision="a" * 40,
                manifest_sha256=hashlib.sha256(b"{}").hexdigest(),
            )
            (plans / (hashlib.sha256(rid.encode()).hexdigest() + ".json")).write_text(
                json.dumps(plan)
            )
            post(addr, "enqueue", job, execute, 401)
            post(addr, "enqueue", job, "incorrect", 401)
            assert post(addr, "enqueue", job, submit)["status"] == "enqueued"
            assert post(addr, "enqueue", job, submit)["status"] == "replayed"
            # 409 Conflict when same request_id has divergent bindings.
            mutated = dict(job, content_sha256="0" * 64)
            post(addr, "enqueue", mutated, submit, 409)
            post(addr, "complete", dict(job, outcome="passed", trusted=True), submit, 401)

            if n == 0:
                trusted_matrix(post, addr, execute, submit, rid)
            subprocess.run(
                [
                    worker,
                    "--service-once",
                    "--capability",
                    "lean4:l1",
                    "--environment",
                    "lean436",
                ],
                env=worker_env,
                check=True,
                timeout=100,
            )
            result, headers = post_with_headers(addr, "status", {"request_id": rid}, submit)
            assert result["state"] == "completed", result
            signed = result["signed"]
            assert signed["kid"] == "key-v1", signed
            hdrs_lower = {k.lower(): v for k, v in headers.items()}
            assert hdrs_lower.get("x-pm-signature-kid") == "key-v1", hdrs_lower
            mac = hmac.digest(
                key.encode(), b"pm-verifier-v1\n" + signed["payload"].encode(), "sha256"
            )
            assert hmac.compare_digest(mac.hex(), signed["mac"])
            receipt = json.loads(signed["payload"])
            assert all(receipt[k] == v for k, v in job.items())
            assert receipt["trusted"] and receipt["outcome"] == outcome, receipt
            # Measurement headers are process-local. Verify them separately from
            # the complete durable status that must survive key rotation below.
            metrics = result.pop("metrics")
            assert type(metrics["queue_wait_ms"]) is int and metrics["queue_wait_ms"] >= 0
            assert "metrics" not in receipt and "compile_ms" not in receipt
            if n == 1:  # rejected by the source guard before invoking Lean
                assert set(metrics) == {"queue_wait_ms"}, metrics
            else:
                assert type(metrics["compile_ms"]) is int
                assert 0 <= metrics["compile_ms"] <= receipt["elapsed_ms"], metrics
                assert 0 < metrics["memory_limit_mb"] <= 1024, metrics
                assert metrics["peak_rss_mb"] == receipt["peak_rss_kb"] / 1024, metrics
                assert "memory_signal" not in metrics, metrics
            if n == 0:
                args = observed.read_text().splitlines()
                assert args[args.index("-M") + 1] == "1024", args
                assert args[args.index("-j") + 1] == "1", args
            print(rid, receipt["outcome"])

        # Non-secret error logging when worker token is rejected.
        bad_token = "bad-secret-canary-" + "x" * 32
        bad_worker = subprocess.run(
            [worker, "--service-once"],
            env=dict(worker_env, PM_VERIFY_WORKER_TOKEN=bad_token),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert bad_worker.returncode != 0
        assert "authentication rejected" in bad_worker.stderr, bad_worker.stderr
        assert bad_token not in bad_worker.stderr

        # 3. Graceful SIGTERM shutdown + key rotation persistence across restart.
        stop(proc, expect_clean=True)
        rotated_env = dict(
            server_env,
            PM_VERIFY_RECEIPT_KEY=key_v2,
            PM_VERIFY_RECEIPT_KEY_ID="key-v2",
        )
        proc = start(addr, rotated_env)
        reloaded, reloaded_headers = post_with_headers(addr, "status", {"request_id": rid}, submit)
        assert "metrics" not in reloaded, reloaded
        assert reloaded == result, (reloaded, result)
        reloaded_hdrs_lower = {k.lower(): v for k, v in reloaded_headers.items()}
        assert reloaded_hdrs_lower.get("x-pm-signature-kid") == "key-v1", reloaded_hdrs_lower
    finally:
        stop(proc, expect_clean=True)

    # 4. Second isolated instance: continuous --service daemon + /v1/renew + Lab Runner Contract v1.
    addr = free_addr()
    runner_state = root / "runner_state"
    runner_state.mkdir()
    runner_script = root / "runner.py"
    runner_script.write_text(
        "import argparse, hashlib, json, pathlib, time\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--job', required=True)\n"
        "p.add_argument('--out', required=True)\n"
        "p.add_argument('--artifacts-dir', required=True)\n"
        "args = p.parse_args()\n"
        "job = json.loads(pathlib.Path(args.job).read_text(encoding='utf-8'))\n"
        "if job['request_id'] == 'e2e-runner-0':\n"
        "    time.sleep(2.5)\n"
        "cfg = json.dumps({'params': job['params'], 'runner_kind': job['runner_kind'], 'schema_version': job['schema_version']}, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()\n"
        "res = {\n"
        "    'schema_version': 1,\n"
        "    'job_id': job['job_id'],\n"
        "    'runner_kind': job['runner_kind'],\n"
        "    'ok': True,\n"
        "    'verdict': 'passed',\n"
        "    'failure_class': None,\n"
        "    'trusted_execution': True,\n"
        "    'config_sha256': hashlib.sha256(cfg).hexdigest(),\n"
        "    'result_sha256': '0' * 64,\n"
        "    'metrics': {'duration_ms': 1},\n"
        "    'artifacts': [],\n"
        "    'diagnostics': 'ok',\n"
        "    'request_id': job['request_id'],\n"
        "    'capability': job['capability'],\n"
        "    'environment_id': job['environment_id'],\n"
        "}\n"
        "core = {k: ({mk: mv for mk, mv in v.items() if mk != 'duration_ms'} if k == 'metrics' else v) for k, v in res.items() if k != 'result_sha256'}\n"
        "res['result_sha256'] = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()\n"
        "pathlib.Path(args.out).write_text(json.dumps(res), encoding='utf-8')\n"
    )
    server_env = dict(
        PM_VERIFY_BIND=addr,
        PM_VERIFY_STATE=str(runner_state),
        PM_VERIFY_SUBMIT_TOKEN=submit,
        PM_VERIFY_WORKER_TOKEN=execute,
        PM_VERIFY_RECEIPT_KEY=key,
        PM_VERIFY_WORKER_ID="runner-worker",
        PM_VERIFY_CAPABILITY="lab725:holdout-check",
        PM_VERIFY_ENVIRONMENT="runner-v1",
        PM_VERIFY_LEASE_TTL_SECS="5",
    )
    runner_heartbeat = root / "worker.heartbeat"
    worker_env = dict(
        PM_VERIFY_URL="http://" + addr,
        PM_VERIFY_PLANS=str(plans),
        PM_VERIFY_WORKER_TOKEN=execute,
        PM_VERIFY_WORKER_ID="runner-worker",
        PM_VERIFY_RUNNER_ALLOWLIST=str(Path(sys.executable).resolve()),
        PM_VERIFY_HEARTBEAT_FILE=str(runner_heartbeat),
        PM_VERIFY_SANDBOX=os.environ.get("PM_VERIFY_SANDBOX", "unsafe-none"),
    )
    proc = start(addr, server_env)
    daemon = subprocess.Popen(
        [
            worker,
            "--service",
            "--poll-ms",
            "100",
            "--renew-secs",
            "1",
            "--capability",
            "lab725:holdout-check",
            "--environment",
            "runner-v1",
        ],
        env=worker_env,
    )
    try:
        for idx in range(2):
            rid = f"e2e-runner-{idx}"
            runner_input = root / f"holdout-{idx}.json"
            runner_job_bytes = json.dumps(
                {
                    "schema_version": 1,
                    "job_id": rid,
                    "runner_kind": "lab_probe",
                    "params": {"candidate": "synthetic"},
                    "timeout_secs": 15,
                    "resource_limits": {
                        "max_memory_mb": 256,
                        "max_cpus": 1,
                        "max_output_bytes": 16384,
                        "network": "none",
                    },
                    "request_id": rid,
                    "capability": "lab725:holdout-check",
                    "environment_id": "runner-v1",
                }
            ).encode()
            runner_input.write_bytes(runner_job_bytes)
            job = dict(
                schema_version=1,
                project_id="sample",
                bench_id="parity-725",
                manifest_version="0.1.0",
                request_id=rid,
                work_id=rid,
                work_version=1,
                delivery_id=rid,
                environment_id="runner-v1",
                capability="lab725:holdout-check",
                content_sha256=hashlib.sha256(runner_job_bytes).hexdigest(),
            )
            plan = dict(
                request=job,
                program=sys.executable,
                args=[str(runner_script)],
                input_file=str(runner_input),
                timeout_secs=15,
                max_output_bytes=16384,
            )
            (plans / (hashlib.sha256(rid.encode()).hexdigest() + ".json")).write_text(
                json.dumps(plan)
            )
            if idx == 0:
                spoof = dict(job, request_id="e2e-spoof", capability="lean4:l1")
                post(addr, "enqueue", spoof, submit, 422)
            assert post(addr, "enqueue", job, submit)["status"] == "enqueued"

            deadline = time.monotonic() + 30
            rres = None
            while time.monotonic() < deadline:
                assert daemon.poll() is None, f"worker daemon exited early: {daemon.returncode}"
                rres = post(addr, "status", {"request_id": rid}, submit)
                if rres["state"] == "completed":
                    break
                time.sleep(0.1)
            assert rres is not None and rres["state"] == "completed", rres
            rsig = rres["signed"]
            assert "kid" not in rsig, rsig
            rmac = hmac.digest(
                key.encode(), b"pm-verifier-v1\n" + rsig["payload"].encode(), "sha256"
            )
            assert hmac.compare_digest(rmac.hex(), rsig["mac"])
            rreceipt = json.loads(rsig["payload"])
            assert (
                rreceipt["capability"] == "lab725:holdout-check"
                and rreceipt["outcome"] == "passed"
            ), rreceipt
            print(rid, rreceipt["outcome"])

        hc_ok = subprocess.run(
            [worker, "--healthcheck", "--max-age", "60"],
            env=dict(PM_VERIFY_HEARTBEAT_FILE=str(runner_heartbeat)),
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert hc_ok.returncode == 0, hc_ok.stderr
        hc_missing = subprocess.run(
            [worker, "--healthcheck"],
            env=dict(PM_VERIFY_HEARTBEAT_FILE=str(root / "missing-heartbeat")),
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert hc_missing.returncode == 1, hc_missing.returncode
        hc_bad_arg = subprocess.run(
            [worker, "--healthcheck", "--max-age", "not-a-number"],
            env=dict(PM_VERIFY_HEARTBEAT_FILE=str(runner_heartbeat)),
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert hc_bad_arg.returncode == 2, hc_bad_arg.returncode
    finally:
        t0 = time.monotonic()
        stop(daemon, expect_clean=True)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.5, f"idle long-poll daemon stop took too long: {elapsed:.2f}s"
        stop(proc, expect_clean=True)

run_lanes(lean, worker, free_addr, start, stop, post)


def run_drain_e2e(worker, free_addr, start, stop, post):
    """Real-process SIGTERM bounded drain, 2nd-SIGTERM force-cancel, and PG reap tests."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plans = root / "plans"
        state = root / "state"
        plans.mkdir()
        state.mkdir()
        submit_tok, worker_tok, rkey = [secrets.token_hex(32) for _ in range(3)]
        started_file = root / "finish.started"
        pid_file = root / "grandchild.pid"
        runner_script = root / "drain_runner.py"
        runner_script.write_text(
            "import argparse, hashlib, json, pathlib, subprocess, time\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--job', required=True)\n"
            "p.add_argument('--out', required=True)\n"
            "p.add_argument('--artifacts-dir', required=True)\n"
            "args = p.parse_args()\n"
            "job = json.loads(pathlib.Path(args.job).read_text(encoding='utf-8'))\n"
            "if job['request_id'] == 'e2e-drain-finish':\n"
            f"    open({str(started_file)!r}, 'w').write('started')\n"
            "    time.sleep(2.5)\n"
            "    cfg = json.dumps({'params': job['params'], 'runner_kind': job['runner_kind'], 'schema_version': job['schema_version']}, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()\n"
            "    res = {\n"
            "        'schema_version': 1, 'job_id': job['job_id'], 'runner_kind': job['runner_kind'],\n"
            "        'ok': True, 'verdict': 'passed', 'failure_class': None, 'trusted_execution': True,\n"
            "        'config_sha256': hashlib.sha256(cfg).hexdigest(), 'result_sha256': '0' * 64,\n"
            "        'metrics': {'duration_ms': 1}, 'artifacts': [], 'diagnostics': 'ok',\n"
            "        'request_id': job['request_id'], 'capability': job['capability'], 'environment_id': job['environment_id'],\n"
            "    }\n"
            "    core = {k: ({mk: mv for mk, mv in v.items() if mk != 'duration_ms'} if k == 'metrics' else v) for k, v in res.items() if k != 'result_sha256'}\n"
            "    res['result_sha256'] = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()\n"
            "    pathlib.Path(args.out).write_text(json.dumps(res), encoding='utf-8')\n"
            "elif job['request_id'] == 'e2e-drain-force':\n"
            "    child = subprocess.Popen(['/bin/sleep', '30'])\n"
            f"    open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
            "    child.wait()\n"
        )
        addr = free_addr()
        srv_env = dict(
            PM_VERIFY_BIND=addr,
            PM_VERIFY_STATE=str(state),
            PM_VERIFY_SUBMIT_TOKEN=submit_tok,
            PM_VERIFY_WORKER_TOKEN=worker_tok,
            PM_VERIFY_RECEIPT_KEY=rkey,
            PM_VERIFY_WORKER_ID="drain-worker",
            PM_VERIFY_CAPABILITY="lab725:holdout-check",
            PM_VERIFY_ENVIRONMENT="runner-v1",
            PM_VERIFY_LEASE_TTL_SECS="5",
        )
        wkr_env = dict(
            PM_VERIFY_URL="http://" + addr,
            PM_VERIFY_PLANS=str(plans),
            PM_VERIFY_WORKER_TOKEN=worker_tok,
            PM_VERIFY_WORKER_ID="drain-worker",
            PM_VERIFY_RUNNER_ALLOWLIST=str(Path(sys.executable).resolve()),
            PM_VERIFY_HEARTBEAT_FILE=str(root / "drain.heartbeat"),
            PM_VERIFY_WAIT_SECS="20",
            PM_VERIFY_SANDBOX=os.environ.get("PM_VERIFY_SANDBOX", "unsafe-none"),
        )
        proc = start(addr, srv_env)
        try:
            def make_job(rid):
                inp = root / f"holdout-{rid}.json"
                job_bytes = json.dumps(
                    {
                        "schema_version": 1,
                        "job_id": rid,
                        "runner_kind": "lab_probe",
                        "params": {"candidate": "drain-test"},
                        "timeout_secs": 30,
                        "resource_limits": {
                            "max_memory_mb": 256,
                            "max_cpus": 1,
                            "max_output_bytes": 16384,
                            "network": "none",
                        },
                        "request_id": rid,
                        "capability": "lab725:holdout-check",
                        "environment_id": "runner-v1",
                    }
                ).encode()
                inp.write_bytes(job_bytes)
                inp_sha = hashlib.sha256(job_bytes).hexdigest()
                job = dict(
                    schema_version=1,
                    project_id="sample",
                    bench_id="parity-725",
                    manifest_version="0.1.0",
                    request_id=rid,
                    work_id=rid,
                    work_version=1,
                    delivery_id=rid,
                    environment_id="runner-v1",
                    capability="lab725:holdout-check",
                    content_sha256=inp_sha,
                )
                plan = dict(
                    request=job,
                    program=sys.executable,
                    args=[str(runner_script)],
                    input_file=str(inp),
                    timeout_secs=30,
                    max_output_bytes=16384,
                )
                (plans / (hashlib.sha256(rid.encode()).hexdigest() + ".json")).write_text(
                    json.dumps(plan)
                )
                assert post(addr, "enqueue", job, submit_tok)["status"] == "enqueued"
                return job

            # A. 1st SIGTERM during active job finishes cleanly and submits valid signed receipt.
            job_a = make_job("e2e-drain-finish")
            daemon_a = subprocess.Popen(
                [
                    worker,
                    "--service",
                    "--poll-ms",
                    "100",
                    "--renew-secs",
                    "1",
                    "--drain-timeout-secs",
                    "30",
                    "--capability",
                    "lab725:holdout-check",
                    "--environment",
                    "runner-v1",
                ],
                env=wkr_env,
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if started_file.is_file():
                        break
                    time.sleep(0.05)
                assert started_file.is_file(), "e2e-drain-finish runner start marker was not written"
                daemon_a.terminate()
                rc = daemon_a.wait(15)
                assert rc == 0, f"drain finish expected exit 0, got {rc}"
                final_a = post(addr, "status", {"request_id": job_a["request_id"]}, submit_tok)
                assert final_a["state"] == "completed", final_a
                receipt_a = json.loads(final_a["signed"]["payload"])
                assert receipt_a["outcome"] == "passed", receipt_a
                print("e2e-drain-finish passed")
            finally:
                if daemon_a.poll() is None:
                    daemon_a.kill()
                    daemon_a.wait(5)

            # B. 2nd SIGTERM escalates to ForceStop, kills/reaps grandchild PG, and sends NO false receipt.
            job_b = make_job("e2e-drain-force")
            daemon_b = subprocess.Popen(
                [
                    worker,
                    "--service",
                    "--poll-ms",
                    "100",
                    "--renew-secs",
                    "1",
                    "--drain-timeout-secs",
                    "30",
                    "--capability",
                    "lab725:holdout-check",
                    "--environment",
                    "runner-v1",
                ],
                env=wkr_env,
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if pid_file.is_file() and pid_file.read_text().strip().isdigit():
                        break
                    time.sleep(0.05)
                assert pid_file.is_file(), "grandchild pid file was not written"
                child_pid = int(pid_file.read_text().strip())
                daemon_b.terminate()
                time.sleep(0.25)
                assert daemon_b.poll() is None, "1st SIGTERM must keep draining active job"
                t0 = time.monotonic()
                daemon_b.terminate()
                rc = daemon_b.wait(10)
                assert rc == 0, f"2nd SIGTERM force stop expected exit 0, got {rc}"
                assert time.monotonic() - t0 < 4.0
                time.sleep(0.1)
                try:
                    os.kill(child_pid, 0)
                    raise AssertionError(f"grandchild pid {child_pid} survived 2nd SIGTERM")
                except ProcessLookupError:
                    pass
                final_b = post(addr, "status", {"request_id": job_b["request_id"]}, submit_tok)
                assert final_b["state"] != "completed", f"must not submit false receipt: {final_b}"
                print("e2e-drain-force passed")
            finally:
                if daemon_b.poll() is None:
                    daemon_b.kill()
                    daemon_b.wait(5)
        finally:
            stop(proc, expect_clean=True)


run_drain_e2e(worker, free_addr, start, stop, post)


def run_trusted_module_probe_e2e():
    """One long-lived worker, with real Lake artifacts and a real retry queue."""
    lake = Path(lean).with_name("lake")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        state = root / "state"
        state.mkdir()
        pin = "leanprover/lean4:v4.36.0"
        (root / "lean-toolchain").write_text(pin)
        (root / ".proofmesh-revision").write_text("b" * 40)
        (root / "lakefile.toml").write_text(
            'name = "probe"\n[[lean_lib]]\nname = "Gone"\n[[lean_lib]]\nname = "Stay"\n'
        )
        for name in ["Gone", "Stay"]:
            (root / f"{name}.lean").write_text(f"theorem marker{name} : True := True.intro\n")
        subprocess.run([lake, "build", "Gone", "Stay"], cwd=root, env={}, check=True, timeout=60)
        manifest = hashlib.sha256((root / "lake-manifest.json").read_bytes()).hexdigest()
        addr = free_addr()
        scope = dict(PM_VERIFY_WORKER_ID="lake-worker", PM_VERIFY_WORKER_TOKEN=execute,
                     PM_VERIFY_CAPABILITY="lean4:l1", PM_VERIFY_ENVIRONMENT="lean436")
        srv_env = dict(scope, PM_VERIFY_BIND=addr, PM_VERIFY_STATE=str(state),
                       PM_VERIFY_SUBMIT_TOKEN=submit, PM_VERIFY_RECEIPT_KEY=key)
        env = dict(scope, PM_VERIFY_URL="http://" + addr, PM_VERIFY_LEAN_BIN=lean,
                   PM_VERIFY_LAKE_BIN=str(lake), PM_VERIFY_LEAN_DIR=td,
                   PM_VERIFY_LEAN_TOOLCHAIN=pin, PM_VERIFY_PROJECT_REVISION="b" * 40,
                   PM_VERIFY_LAKE_MANIFEST_SHA256=manifest, PM_VERIFY_LEAN_MODULES="Gone,Stay",
                   PM_VERIFY_HEARTBEAT_FILE=str(root / "heartbeat"),
                   PM_VERIFY_SANDBOX=os.environ.get("PM_VERIFY_SANDBOX", "unsafe-none"))
        proc = start(addr, srv_env)
        try:
            daemon = subprocess.Popen([worker, "--service", "--poll-ms", "100"], env=env)
            try:
                def run_job(rid, modules, comment="", expect_outage=False, signatures=None):
                    source = "".join(f"import {name}\n" for name in modules)
                    source += comment + "theorem goal : True := by trivial\n"
                    job = dict(schema_version=1, project_id="sample", bench_id="lean4-proof",
                               manifest_version="1", request_id=rid, work_id=rid, work_version=1,
                               delivery_id=rid, environment_id="lean436", capability="lean4:l1",
                               content_sha256=hashlib.sha256(source.encode()).hexdigest())
                    payload = dict(request=job, source=source,
                                   signatures=signatures or ["theorem goal : True"],
                                   allowed_imports=modules, required_modules=modules)
                    assert post(addr, "enqueue-lean", payload, submit)["status"] == "enqueued"
                    deadline = time.monotonic() + 75
                    while time.monotonic() < deadline:
                        assert daemon.poll() is None, daemon.returncode
                        result = post(addr, "status", {"request_id": rid}, submit)
                        if expect_outage and result["state"] == "queued" and result["attempts"] == 1:
                            assert result["scheduling"]["environment_fault_workers"] == ["lake-worker"]
                            return None
                        if result["state"] == "completed":
                            assert not expect_outage, result
                            return json.loads(result["signed"]["payload"])
                        time.sleep(.1)
                    raise AssertionError((rid, result))

                modules = ["Gone", "Stay"]
                simp_rejected = run_job("source-simp", modules, "-- @[simp]\n")
                assert (simp_rejected["outcome"], simp_rejected["failure_class"], simp_rejected["attempt"]) == (
                    "failed", "proof_rejected", 1
                ), simp_rejected
                fault = run_job(
                    "source-env",
                    modules,
                    signatures=["theorem goal : True", "theorem goal : True"],
                )
                assert (fault["outcome"], fault["failure_class"], fault["attempt"]) == (
                    "infra_fault", "environment", 3
                ), fault
                assert run_job("healthy", modules)["outcome"] == "passed"
                (root / ".lake/build/lib/lean/Gone.olean").unlink()
                run_job("lost", modules, expect_outage=True)
                assert run_job("sibling", ["Stay"])["outcome"] == "passed"
                print("trusted L1 source retry and selective module withdrawal OK")
            finally:
                stop(daemon)
        finally:
            stop(proc)


run_trusted_module_probe_e2e()
