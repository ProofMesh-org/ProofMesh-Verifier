"""Summarize private /v1/stats snapshots offline for the draft plan cutover."""
import argparse
from collections import Counter
import json
import re
import sys


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def version_label(value):
    # This is a self-reported header. Never echo arbitrary strings in a report.
    if value == "compat-v3":
        return value
    if isinstance(value, str) and re.fullmatch(
        r"(?:participant-)?v?[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}", value
    ):
        return value
    return "unknown"


def summarize(stats):
    workers = stats["workers"]
    if not isinstance(workers, list) or len(workers) != count(stats["total_workers"]):
        raise ValueError
    versions = Counter()
    active = jobs = latest = plan_at = 0
    for row in workers:
        if type(row["draft_plan_active"]) is not bool:
            raise ValueError
        active += row["draft_plan_active"]
        jobs += count(row["active_jobs"])
        latest = max(latest, count(row["last_seen"]))
        if row["last_draft_plan_at"] is not None:
            plan_at = max(plan_at, count(row["last_draft_plan_at"]))
        versions[version_label(row["worker_version"])] += 1
    return {
        "versions": dict(versions),
        "latest_seen": latest or None,
        "latest_plan": plan_at or None,
        "active_bindings": active,
        "active_jobs": jobs,
        "queued_jobs": count(stats["queued_jobs"]),
        "leased_jobs": count(stats["leased_jobs"]),
        "plan_requests": count(stats["draft_plan_requests"]),
    }


def inventory(samples, since, until, ingress):
    if not 0 < since < until or ingress < 0 or len(samples) < 2:
        raise ValueError
    findings = set()
    previous = None
    if ingress:
        findings.add("ingress_plan_requests")
    for sample in samples:
        current = sample["plan_requests"]
        if previous is not None and current != previous:
            findings.add("counter_decreased" if current < previous else "plan_requests")
        previous = current
        if not sample["versions"] or not sample["latest_seen"]:
            findings.add("incomplete_worker_inventory")
        for label in sample["versions"]:
            if label == "unknown":
                findings.add("unknown_version")
            if label == "compat-v3" or re.match(r"^(?:participant-)?v?3\.[12](?:\.|$)", label):
                findings.add("legacy_version")
        if (sample["latest_plan"] or 0) >= since:
            findings.add("recent_plan")
        if (sample["latest_seen"] or 0) > until:
            findings.add("check_clock")
        if sample["active_bindings"]:
            findings.add("active_binding")
    if any(samples[-1][key] for key in ("queued_jobs", "leased_jobs", "active_jobs")):
        findings.add("drain_required")
    return sorted(findings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment", choices=["staging", "production"])
    parser.add_argument("--since", type=int, required=True, help="first sample, Unix seconds")
    parser.add_argument("--until", type=int, required=True, help="last sample, Unix seconds")
    parser.add_argument("--ingress", type=int, required=True, help="plan POSTs in window")
    parser.add_argument("snapshots", nargs="+", help="ordered JSON files for one instance")
    args = parser.parse_args()
    try:
        samples = []
        for path in args.snapshots:
            with open(path, encoding="utf-8") as stream:
                samples.append(summarize(json.load(stream)))
        findings = inventory(samples, args.since, args.until, args.ingress)
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        print("Invalid window or incomplete stats. Check inputs privately.", file=sys.stderr)
        return 2
    print(json.dumps(dict(environment=args.environment, since=args.since, until=args.until,
                          ingress=args.ingress, samples=samples, findings=findings,
                          manual_review_required=True), sort_keys=True))
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
