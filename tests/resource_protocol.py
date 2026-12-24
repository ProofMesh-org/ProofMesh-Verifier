"""Resource negotiation must precede all work, including legacy health challenges."""
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


def legacy_matrix(worker, env):
    for challenge, status, response in (
        ("probe", 404, {}),
        ("canary", 405, {}),
        ("probe", 200, {"protocol": 1, "resource_decline": False}),
        ("canary", 200, {"protocol": 2, "resource_decline": True, "ttl_secs": 90}),
    ):
        calls = []

        class Legacy(BaseHTTPRequestHandler):
            def do_POST(self):
                calls.append(self.path)
                capacity = self.path == "/v1/capacity"
                self.send_response(status if capacity else 200)
                self.end_headers()
                # These old servers prioritize a challenge and penalize its expiry.
                self.wfile.write(json.dumps(response if capacity else {"kind": challenge}).encode())

        with HTTPServer(("127.0.0.1", 0), Legacy) as http:
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            try:
                result = subprocess.run(
                    [worker, "--service-once"],
                    env=dict(env, PM_VERIFY_URL=f"http://127.0.0.1:{http.server_port}"),
                    capture_output=True, text=True, timeout=10,
                )
                assert calls == ["/v1/capacity"], (challenge, calls, result.stderr)
                assert result.returncode == 2 and "upgrade" in result.stderr.lower(), result
            finally:
                http.shutdown()
                thread.join()


def trusted_matrix(post, addr, token, submit, rid):
    report = dict(protocol=1, available_slots=1, config_id="a" * 64, reason="ready", mathlib=True)
    post(addr, "capacity", report, submit, 401)
    capability = post(addr, "capacity", report, token)
    assert capability["protocol"] == 1 and capability["resource_decline"] is True
    assert capability["ttl_secs"] == 90
    claim = post(addr, "resource-claim", {}, token)
    assert claim["request"]["request_id"] == rid
    binding = dict(request_id=rid, lease_id=claim["lease"]["lease_id"])
    decline = dict(binding, reason="permanent")
    post(addr, "decline", decline, submit, 401)
    post(addr, "decline", decline, token)
    post(addr, "decline", decline, token)
    post(addr, "capacity", report, token)
    assert post(addr, "resource-claim", {}, token) is None
    post(addr, "start", binding, token, 409)
    state = post(addr, "status", {"request_id": rid}, submit)
    assert state["state"] == "queued" and state["attempts"] == 0, state
    # A new configuration may claim the job. Replaying the old lease cannot
    # disturb it. The native Worker below supplies its own configuration.
