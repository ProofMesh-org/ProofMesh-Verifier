"""Isolated v1 lease and receipt checks using real Lean/Lake and synthetic guard/checklemma fixtures."""
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
from urllib.request import Request, urlopen


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run_lanes(lean, worker, free_addr, start, stop, post):
    fixtures = Path(__file__).resolve().parents[1] / "rust/crates/pm-executor/tests/fixtures"
    lake = Path(lean).with_name("lake")
    expected_version = subprocess.check_output([worker, "--version"], text=True, timeout=10).strip()
    for lane, cap in [
        ("CLOSURE_V1", "closure-v1"),
        ("AXIOMS", "axioms"), ("L2", "l2"), ("BUILD_L1", "module-build"),
        ("BUILD_L2", "module-build"), ("CERTIFICATE", "certificate"),
    ]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir()
            pin = "leanprover/lean4:v4.36.0"
            (root / "lean-toolchain").write_text(pin)
            (root / ".proofmesh-revision").write_text("a" * 40)
            (root / "lakefile.toml").write_text('name = "lane"\n[[lean_lib]]\nname = "Example"\n')
            subprocess.run([lake, "update"], cwd=root, env={}, check=True, timeout=30)
            manifest = digest((root / "lake-manifest.json").read_bytes())
            addr = free_addr()
            submit, execute, key = (secrets.token_hex(32) for _ in range(3))
            environment = "lean436:" + lane.lower().replace("_", "-")
            scope = dict(PM_VERIFY_WORKER_ID="demo-" + lane, PM_VERIFY_WORKER_TOKEN=execute,
                         PM_VERIFY_CAPABILITY="lean4:" + cap, PM_VERIFY_ENVIRONMENT=environment)
            server_env = dict(scope, PM_VERIFY_BIND=addr, PM_VERIFY_STATE=str(state),
                              PM_VERIFY_SUBMIT_TOKEN=submit, PM_VERIFY_RECEIPT_KEY=key)
            base = "http://" + addr
            env = dict(scope, PM_VERIFY_URL=base, PM_VERIFY_LEAN_BIN=lean, PM_VERIFY_LAKE_BIN=str(lake),
                       PM_VERIFY_PROJECT_REVISION="a" * 40, PM_VERIFY_LEAN_TOOLCHAIN=pin,
                       PM_VERIFY_LEAN_DIR=str(root), PM_VERIFY_LAKE_MANIFEST_SHA256=manifest,
                       PM_VERIFY_HEARTBEAT_FILE=str(root / "hb"),
                       PM_VERIFY_SANDBOX=os.environ.get("PM_VERIFY_SANDBOX", "unsafe-none"))
            target = "Conjectures.Demo.Test"
            signatures = ["theorem " + target + " : True"]
            imports = []
            source = signatures[0] + " := by trivial\n"
            if lane == "L2":
                imports = ["Conjectures.Demo.A", "Conjectures.Demo.B"]
                env.update(PM_VERIFY_TOOLKIT_BIN=str(fixtures / "toolkit.sh"), PM_VERIFY_TOOLKIT_REPO=td)
                (root / "guard-mode").write_text("success")
            elif lane.startswith("BUILD_"):
                target = "Example"
                signatures = []
                source = "theorem exampleGoal : True := by trivial\n"
                (root / "Example.lean").write_text(source)
                env["PM_VERIFY_BUILD_MODULES"] = target
            elif lane == "CERTIFICATE":
                checker = root / ".lake/build/bin/checklemma"
                checker.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(fixtures / "certificate.sh", checker)
                (root / "scenario").write_text("ok")

            if lane == "CLOSURE_V1":
                cache_dir = tempfile.TemporaryDirectory()
                cache = Path(cache_dir.name).resolve()
                env["PM_CLOSURE_CACHE"] = str(cache)
                path = os.environ.get("PM_CLOSURE_FIXTURE", Path(__file__).with_name("closure.json"))
                doc = json.loads(Path(path).read_text())
                doc.update(toolchain=pin, manifest=manifest, revision="a" * 40)
                target = None
                signatures = [doc["signature"]]
                imports = doc["allowed_imports"]
                source = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))

            def payload_for(rid, code):
                job = dict(schema_version=1, request_id=rid, project_id="alpha", work_id="demo",
                           work_version=1, delivery_id="delivery", bench_id="lean4-proof",
                           manifest_version="1", environment_id=environment, capability="lean4:" + cap,
                           content_sha256=digest(code.encode()))
                return dict(request=job, source=code, signatures=signatures, target_module=target,
                            allowed_imports=imports)

            def once(config, success=True):
                run = subprocess.run([worker, "--service-once"], env=config, timeout=80, capture_output=True)
                assert (run.returncode == 0) == success, (lane, run.stderr)

            def status(rid):
                return post(addr, "status", {"request_id": rid}, submit)

            def check(rid, expected, attempts):
                result = status(rid)
                assert result["state"] == "completed" and result["attempts"] == attempts, (lane, result)
                signed = result["signed"]
                tag = hmac.digest(key.encode(), b"pm-verifier-v1\n" + signed["payload"].encode(), "sha256")
                assert hmac.compare_digest(tag.hex(), signed["mac"])
                receipt = json.loads(signed["payload"])
                assert all(receipt[k] == v for k, v in result["request"].items())
                assert receipt["outcome"] == expected, (lane, receipt)
                assert receipt["trusted"] == (expected != "infra_fault")
                post(addr, "complete", receipt, execute)
                assert status(rid) == result
                return receipt

            proc = start(addr, server_env)
            try:
                data = payload_for("ok", source)
                post(addr, "enqueue", data["request"], submit, 422)
                post(addr, "enqueue-lean", dict(data, lean="/do/not/execute"), submit, 422)
                post(addr, "enqueue-lean", dict(data, source="mismatch"), submit, 400)
                assert post(addr, "enqueue-lean", data, submit)["status"] == "enqueued"
                assert post(addr, "enqueue-lean", data, submit)["status"] == "replayed"
                post(addr, "enqueue-lean", payload_for("ok", source + "\n"), submit, 409)
                # Legacy pollers cannot steal a job, nor can a different worker or tier.
                post(addr, "claim", {}, execute, 422)
                once(dict(env, PM_VERIFY_WORKER_ID="other"), success=False)
                once(dict(env, PM_VERIFY_PROJECT_REVISION="b" * 40), success=False)
                once(dict(env, PM_VERIFY_LAKE_MANIFEST_SHA256="0" * 64), success=False)
                marker = root / ".proofmesh-revision"
                marker.unlink()
                once(env, success=False)
                marker.write_text("a" * 40)
                if lane.startswith("BUILD_"):
                    other = "build-l2" if lane == "BUILD_L1" else "build-l1"
                    once(dict(env, PM_VERIFY_ENVIRONMENT="lean436:" + other), success=False)
                    once(dict(env, PM_VERIFY_BUILD_MODULES="../Example"), success=False)
                if lane == "L2":
                    once(dict(env, PM_VERIFY_TOOLKIT_BIN=""), success=False)
                assert status("ok")["attempts"] == 0
                started = time.monotonic()
                once(env)
                receipt = check("ok", "passed", 1)
                if lane == "CLOSURE_V1":
                    cold = time.monotonic() - started
                    def objects():
                        return {p: p.stat().st_mtime_ns for p in cache.rglob("*.olean")}
                    before = objects()
                    assert len(before) == len(doc["modules"])
                    post(addr, "enqueue-lean", payload_for("warm", source), submit)
                    started = time.monotonic()
                    once(env)
                    warm = check("warm", "passed", 1)
                    assert receipt["detail"].startswith("sha256:") and len(receipt["detail"]) == 71
                    assert warm["detail"] == receipt["detail"]
                    assert objects() == before
                    print(f"closure cold {cold:.3f}s warm {time.monotonic()-started:.3f}s", flush=True)
                if lane == "L2":
                    assert (root / "guard-called").exists()
                if lane.startswith("BUILD_"):
                    assert (root / ".lake/build/lib/lean/Example.olean").stat().st_size
                if lane == "CERTIFICATE":
                    assert receipt["detail"] == "sha256:" + digest(b"KPRF\x01synthetic-Conjectures.Demo.Test")
                with urlopen(Request(base + "/v1/stats", headers={"Authorization": "Bearer " + submit}), timeout=5) as r:
                    row = json.load(r)["workers"][0]
                    assert row["effective_kinds"] == [lane] and row["status"] == "ONLINE"
                    assert row["worker_version"] == expected_version and row["backend"] == "lean", row

                # Negative cases cannot be promoted by a successful L1 compile.
                if lane == "L2":
                    (root / "guard-mode").write_text("reject")
                if lane == "CERTIFICATE":
                    (root / "scenario").write_text("reject")
                bad = source.replace("trivial", "sorry") if lane == "AXIOMS" else source + "\n"
                if lane == "CLOSURE_V1":
                    bad = json.dumps(dict(doc, revision="b" * 40))
                post(addr, "enqueue-lean", payload_for("negative", bad), submit)
                once(env)
                if lane == "AXIOMS":
                    check("negative", "failed", 1)
                else:
                    assert status("negative")["state"] == "queued"
                    once(env)
                    once(env)
                    check("negative", "infra_fault", 3)
                if lane == "CLOSURE_V1":
                    # A malformed generated consumer must finish the queue's retry
                    # cycle with a valid infra receipt, never a proof rejection.
                    broken = doc["consumer"].split(" := by", 1)[0] + " := by exact missingClosureProof\n"
                    post(addr, "enqueue-lean", payload_for("diagnostic", json.dumps(dict(doc, consumer=broken))), submit)
                    for _ in range(3):
                        once(env)
                    fault = check("diagnostic", "infra_fault", 3)
                    assert fault["failure_class"] == "environment", fault
                    assert objects() == before
                if lane.startswith("BUILD_"):
                    assert (root / "Example.lean").read_text() == source
                print(lane, "bound pass, replay, isolation and negative case OK", flush=True)
            finally:
                stop(proc)
                if lane == "CLOSURE_V1":
                    cache_dir.cleanup()
