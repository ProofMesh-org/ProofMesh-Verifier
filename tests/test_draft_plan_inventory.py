import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "draft_plan_inventory.py"


def snapshot(**worker):
    row = dict(worker_id="private-id", member_id="private-member", worker_version="4.2.1",
               last_seen=100, last_draft_plan_at=None, draft_plan_active=False, active_jobs=0)
    row.update(worker)
    return dict(total_workers=1, workers=[row], queued_jobs=0, leased_jobs=0,
                draft_plan_requests=2)


class InventoryTests(unittest.TestCase):
    def check(self, *samples, ingress=0, code=1):
        with tempfile.TemporaryDirectory() as root:
            files = []
            for i, sample in enumerate(samples):
                path = Path(root) / str(i)
                path.write_text(json.dumps(sample), encoding="utf-8")
                files.append(path)
            result = subprocess.run(
                [sys.executable, SCRIPT, "staging", "--since", "100", "--until", "200",
                 "--ingress", str(ingress), *files], capture_output=True, text=True, check=False)
        self.assertNotIn("private-", result.stdout + result.stderr)
        self.assertEqual(result.returncode, code, result.stderr)
        if code == 2:
            self.assertFalse(result.stdout)
            return None
        report = json.loads(result.stdout)
        self.assertTrue(report["manual_review_required"])
        return report["findings"]

    def test_historical_use_and_drained_native_jobs(self):
        before = snapshot(active_jobs=1, last_draft_plan_at=99)
        before["leased_jobs"] = 1
        self.assertEqual(self.check(before, snapshot(worker_version="participant-v3.10.0"),
                                    code=0), [])

    def test_counter_changes_even_without_worker_evidence(self):
        end = snapshot()
        end["draft_plan_requests"] = 3
        self.assertEqual(self.check(snapshot(), end, snapshot()),
                         ["counter_decreased", "plan_requests"])
        self.assertEqual(self.check(snapshot(), snapshot(), ingress=1), ["ingress_plan_requests"])

    def test_version_and_plan_activity_are_independent(self):
        for version in ("compat-v3", "3.1", "v3.2.0", "participant-v3.1.9"):
            self.assertEqual(self.check(snapshot(worker_version=version), snapshot()),
                             ["legacy_version"])
        for value in ("private-version", None):
            self.assertEqual(self.check(snapshot(worker_version=value), snapshot()),
                             ["unknown_version"])
        current = snapshot(draft_plan_active=True, last_draft_plan_at=100)
        self.assertEqual(self.check(snapshot(), current), ["active_binding", "recent_plan"])

    def test_drain_and_incomplete_inputs(self):
        for key in ("queued_jobs", "leased_jobs"):
            self.assertEqual(self.check(snapshot(), {**snapshot(), key: 1}), ["drain_required"])
        self.assertEqual(self.check(snapshot(), snapshot(active_jobs=1)), ["drain_required"])
        empty = dict(snapshot(), total_workers=0, workers=[])
        self.assertEqual(self.check(empty, empty), ["incomplete_worker_inventory"])
        self.check(snapshot(), code=2)
        for invalid in ({}, dict(snapshot(), total_workers=2), snapshot(draft_plan_active=None),
                        dict(snapshot(), draft_plan_requests=False), snapshot(active_jobs=-1)):
            self.check(snapshot(), invalid, code=2)


if __name__ == "__main__":
    unittest.main()
