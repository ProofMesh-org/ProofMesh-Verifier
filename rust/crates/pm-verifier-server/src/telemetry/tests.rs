use super::TelemetryTracker;
use pm_verifier_contract::protocol::{FailureClass, Outcome};
use serde_json::json;

#[test]
fn retried_environment_fault_counts_two_attempts_and_one_terminal_job() {
    let mut tracker = TelemetryTracker::default();
    tracker.record_enqueue("job", 100);
    tracker.record_claim("job", 110);
    tracker.record_completion(
        "job",
        "w1",
        None,
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        None,
        None,
        false,
        120,
    );
    tracker.record_claim("job", 130);
    tracker.record_completion(
        "job",
        "w2",
        None,
        Outcome::Passed,
        None,
        None,
        None,
        true,
        140,
    );

    let mut stats = json!({});
    tracker.merge_into_stats(&mut stats, 0, 0, None);
    assert_eq!(stats["attempt_classes"]["environment"], 1);
    assert_eq!(stats["attempt_classes"]["passed"], 1);
    assert_eq!(stats["jobs"]["DONE"], 1);
    assert_eq!(stats["jobs"]["FAILED_ENV"], 0);
}

#[test]
fn retry_wait_excludes_execution_and_preserves_attempt_duration() {
    let mut tracker = TelemetryTracker::default();
    let ids = ["job".to_owned()];
    tracker.record_enqueue("job", 100);
    tracker.record_claim("job", 110);
    tracker.record_enqueue("job", 200); // duplicate while the worker runs
    tracker.record_completion(
        "job",
        "first",
        None,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        None,
        None,
        false,
        180_110,
    );
    tracker.record_enqueue("job", 180_112); // duplicate while queued
    assert_eq!(tracker.max_queued_wait_ms(&ids, 180_115), Some(5));
    tracker.record_claim("job", 180_130);
    let mut stats = json!({});
    tracker.merge_into_stats(&mut stats, 0, 1, None);
    assert_eq!(stats["queue_wait_ms"]["max"], 20);
    assert_eq!(stats["worker_attempt_ms"]["p95"], 180_000);
    assert_eq!(tracker.max_queued_wait_ms(&ids, 180_140), None);
}

#[test]
fn retry_after_restart_uses_the_new_enqueue_and_never_reuses_a_past_wait() {
    let mut tracker = TelemetryTracker::default();
    tracker.record_completion(
        "job",
        "first",
        None,
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        None,
        None,
        false,
        50,
    );
    tracker.record_claim("job", 60);
    // No completion or requeue timestamp was observed for the expired lease.
    tracker.record_claim("job", 90_000);
    assert_eq!(tracker.queue_wait_ms, [10]);
}

#[test]
fn telemetry_tracks_failed_env_latency_and_rss() {
    let mut tracker = TelemetryTracker::default();
    tracker.record_enqueue("req-1", 1_000);
    tracker.record_claim("req-1", 1_250);
    tracker.record_completion(
        "req-1",
        "w1",
        Some("alice"),
        Outcome::Passed,
        None,
        Some(820),
        Some(262_144),
        true,
        2_100,
    );
    tracker.record_enqueue("req-2", 2_000);
    tracker.record_claim("req-2", 2_500);
    tracker.record_completion(
        "req-2",
        "w2",
        Some("bob"),
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        None,
        None,
        true,
        3_100,
    );
    tracker.record_enqueue("req-3", 2_900);
    let max_wait = tracker.max_queued_wait_ms(&["req-3".to_owned()], 3_400);
    assert_eq!(max_wait, Some(500));

    let mut payload = json!({});
    tracker.merge_into_stats(&mut payload, 1, 0, max_wait);
    assert_eq!(payload["jobs"]["DONE"], 1);
    assert_eq!(payload["jobs"]["FAILED_ENV"], 1);
    assert_eq!(payload["attempt_classes"]["passed"], 1);
    assert_eq!(payload["attempt_classes"]["environment"], 1);
    assert_eq!(payload["queued"]["max_wait_ms"], 500);
    assert_eq!(payload["queue_wait_ms"]["max"], 500);
    assert_eq!(payload["worker_attempt_ms"]["samples"], 2);
    assert_eq!(payload["peak_rss_mb"]["samples"], 1);
    assert_eq!(payload["peak_rss_mb"]["max"], 256.0);
}
