"""Exercise the anonymous Worker ingress check without a live deployment."""

import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
import threading
import unittest


CHECKER = Path(__file__).resolve().parents[1] / "deploy" / "check-worker-ingress.sh"
NATIVE = (
    "enroll", "capacity", "resource-claim", "dispatch-ack", "start", "decline",
    "claim", "payload", "runner-payload", "renew", "complete",
)
EXPECTED = {("POST", "/v1/" + route): 401 for route in NATIVE}
EXPECTED.update({
    ("GET", "/v1/dispatch-ack"): 405,
    ("POST", "/v1/dispatch-ack/extra"): 404,
    ("GET", "/v1/stats"): 404,
    ("POST", "/v1/status"): 404,
    ("POST", "/v1/enqueue"): 404,
    ("POST", "/v1/workers/unquarantine"): 404,
})


class IngressTest(unittest.TestCase):
    def probe(self, overrides=None, *, disconnect=None):
        requests = []
        codes = {**EXPECTED, **(overrides or {})}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self):
                key = (self.command, self.path)
                requests.append(key)
                if key == disconnect:
                    self.close_connection = True
                    return
                code = codes.get(key, 500)
                if any(h in self.headers for h in (
                    "Authorization", "Cookie", "Transfer-Encoding",
                )) or self.headers.get("Content-Length", "0") != "0":
                    code = 400
                self.send_response(code)
                if code == 307:
                    self.send_header("Location", "/v1/claim")
                self.end_headers()

            do_GET = do_POST = answer

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                result = subprocess.run(
                    ["bash", str(CHECKER), f"http://127.0.0.1:{server.server_port}"],
                    text=True, capture_output=True, timeout=15,
                    env={**os.environ, "NO_PROXY": "*", "no_proxy": "*"},
                )
            finally:
                server.shutdown()
                thread.join()
        self.assertCountEqual(requests, EXPECTED.keys())
        self.assertEqual(result.returncode, int(bool(overrides or disconnect)), result.stdout)
        return result.stdout

    def test_complete_contract(self):
        self.probe()

    def test_old_proxy_still_serves_claim_and_hides_stats(self):
        old = {"claim", "renew", "payload", "complete"}
        missing = {("POST", "/v1/" + r): 404 for r in NATIVE if r not in old}
        missing["GET", "/v1/dispatch-ack"] = 404
        self.probe(missing)

    def test_one_bad_route_fails(self):
        for key, status in EXPECTED.items():
            with self.subTest(route=key):
                self.probe({key: 404 if status != 404 else 200})

    def test_redirect_is_not_followed(self):
        self.probe({("POST", "/v1/capacity"): 307})

    def test_transport_failure_does_not_mask_later_checks(self):
        self.assertIn("transport_error", self.probe(disconnect=("POST", "/v1/start")))


if __name__ == "__main__":
    unittest.main()
