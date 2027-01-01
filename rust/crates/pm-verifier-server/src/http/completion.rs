use super::{
    challenge_completion::handle_synthetic_complete, lease::clear_compat_binding,
    lock_worker_dispatch, now, run_blocking, trusted_completion, ApiError, App,
    RESOURCE_CAPACITY_TTL_SECS,
};
use crate::{
    draft_queue::{resource_reason, DraftCompleteOutcome},
    registry::{is_worker_fault, CompatTarget},
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    response::{IntoResponse, Response},
    Json,
};
use pm_verifier_contract::protocol::{Outcome, Receipt, ELAPSED_MS_HEADER, PEAK_RSS_KB_HEADER};
use serde_json::json;

pub(super) async fn complete(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(mut r): Json<Receipt>,
) -> Result<Response, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    // Normalize both wire formats before queue replay comparison and HMAC signing.
    // Older workers sent metrics in the body. Invalid optional headers are ignored.
    let metric = |name: &str| headers.get(name)?.to_str().ok()?.parse::<u64>().ok();
    r.elapsed_ms = r.elapsed_ms.or_else(|| metric(ELAPSED_MS_HEADER));
    r.peak_rss_kb = r.peak_rss_kb.or_else(|| metric(PEAK_RSS_KB_HEADER));
    if r.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_receipt"));
    }

    // Keep synthetic removal and its health transition together. Draft and
    // durable settlements use this same gate through their accounting updates.
    let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    let mut was_compat = false;
    let mut compat_client_sets_memory = false;

    // Translate transitional `/v1/draft/plan` wire worker_id / capability back
    // to canonical worker_id and real capability before any validation/signing.
    {
        let reg = cfg.registry.lock().unwrap();
        if let Some(binding) = reg
            .workers
            .get(&identity.worker_id)
            .and_then(|w| w.compat.as_ref())
        {
            if binding.matches_lease(&r.request_id, &r.lease_id) {
                if !binding.claimed
                    || r.worker_id != binding.wire_worker_id
                    || r.capability != binding.wire_capability
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                r.worker_id = identity.worker_id.clone();
                r.capability = binding.real_capability.clone();
                was_compat = true;
                compat_client_sets_memory = binding.client_sets_memory_mb;
            }
        }
    }

    if r.worker_id != identity.worker_id || r.environment_id != cfg.environment {
        return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
    }

    // 1. Check synthetic (Probe or Canary) completion first.
    let matched_synthetic = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg.workers.get_mut(&identity.worker_id).filter(|w| {
            w.synthetic
                .as_ref()
                .is_some_and(|s| s.request.request_id == r.request_id)
        });
        if let Some(w) = w {
            let synth = w.synthetic.as_ref().unwrap();
            let valid = synth.lease.lease_id == r.lease_id
                && synth.lease.worker_id == r.worker_id
                && synth.lease.epoch == r.epoch
                && synth.lease.attempt == r.attempt
                && synth.lease.expires_at > t
                && synth.started
                && r.matches_request(&synth.request)
                && r.outcome != Outcome::NotRun;
            if !valid {
                return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
            }
            let synth = w.synthetic.take().unwrap();
            if w.compat.as_ref().is_some_and(|b| {
                b.target == CompatTarget::Synthetic && b.matches_lease(&r.request_id, &r.lease_id)
            }) {
                w.compat = None;
            }
            w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            Some(synth)
        } else {
            None
        }
    };

    if let Some(synth) = matched_synthetic {
        return handle_synthetic_complete(
            &cfg,
            &identity,
            synth,
            &r,
            was_compat,
            compat_client_sets_memory,
            t,
        )
        .await;
    }

    let report = crate::telemetry::job::Worker::report(&headers, &r);
    // 2. Draft L1 completion (never touches QueueStore or ReceiptSigner).
    if r.capability == "lean4:l1-draft" {
        if !cfg.supports_draft_queue() {
            return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
        }
        // Publish before a status read can observe settlement. As in claim
        // and stats, take the draft queue before the registry.
        let mut drafts = cfg.draft_queue.lock().unwrap();
        let (outcome, lease_config_id) = drafts.complete(&identity.worker_id, &r, t)?;
        {
            let mut reg = cfg.registry.lock().unwrap();
            let terminal = matches!(outcome, DraftCompleteOutcome::Completed { .. });
            reg.telemetry.drafts.complete_draft(&r, terminal, report);
            drop(drafts);
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                w.record_peak_rss_kb(r.peak_rss_kb);
                w.clear_compat(&r.request_id, &r.lease_id);
                let lease_config_id = lease_config_id.as_deref();
                w.record_check_outcome(r.outcome, r.failure_class, lease_config_id, t);
                if terminal
                    && w.matches_lease_config(lease_config_id)
                    && (w.is_static || !is_worker_fault(r.outcome, r.failure_class))
                {
                    w.jobs_since_canary = w.jobs_since_canary.saturating_add(1);
                }
            }
            reg.telemetry.record_completion(
                &crate::telemetry::draft_key(&r.request_id),
                &identity.worker_id,
                identity.member_id.as_deref(),
                r.outcome,
                r.failure_class,
                r.elapsed_ms,
                r.peak_rss_kb,
                terminal,
                crate::telemetry::now_ms(),
            );
        }
        if matches!(outcome, DraftCompleteOutcome::Requeued) {
            cfg.notify_draft.notify_waiters();
        }
        eprintln!(
            "{}",
            json!({
                "event": "draft_completed",
                "resource_reason": resource_reason(&r),
                "requeued": matches!(outcome, DraftCompleteOutcome::Requeued),
                "peak_rss_kb": r.peak_rss_kb,
                "worker_id": identity.worker_id,
                "member_id": identity.member_id,
                "request_id": r.request_id,
                "attempt": r.attempt,
                "epoch": r.epoch,
                "outcome": r.outcome,
                "failure_class": r.failure_class,
            })
        );
        return Ok(Json(json!({
            "status": match outcome {
                DraftCompleteOutcome::Completed { .. } => "completed",
                DraftCompleteOutcome::Requeued => "requeued",
            },
            "trusted": false,
        }))
        .into_response());
    }

    // 3. Trusted L1 / specialized lane completion.
    if r.capability != cfg.cap {
        return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
    }
    // `not_run` is the offline protocol tool's "未执行" marker (it cannot be trusted).
    // A trusted queue must only settle real execution outcomes: accepting it here
    // would burn an attempt, close the job as Completed, and mint an HMAC-signed
    // receipt for work that never ran. Workers report execution failures as
    // infra_fault (+ failure_class) instead, which the queue requeues while budget
    // remains. DraftQueue rejects `not_run` the same way.
    if r.outcome == Outcome::NotRun {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_receipt"));
    }

    // Mandatory fresh PAT re-verification right before HMAC signing so a
    // revoked or demoted PAT can NEVER mint a signed acceptance receipt.
    let fresh_id = if identity.is_static {
        identity
    } else {
        cfg.auth
            .authenticate_worker(&headers, true)
            .await
            .map_err(|status| ApiError::new(status, "unauthorized"))?
    };
    if !fresh_id.trusted
        || cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
    {
        clear_compat_binding(&cfg, &fresh_id.worker_id, &r.request_id, &r.lease_id);
        return Err(ApiError::new(Code::FORBIDDEN, "untrusted_verdict"));
    }

    // No header from legacy workers: preserve their original failover behavior.
    let retry_same_worker = headers
        .get("x-pm-module-fault")
        .is_some_and(|v| v == "none");
    let worker_id = fresh_id.worker_id.clone();
    let request_id = r.request_id.clone();
    let lease_id = r.lease_id.clone();
    run_blocking(cfg.clone(), move |c| {
        // spawn_blocking can outlive the HTTP request.
        let _dispatch = dispatch;
        trusted_completion::settle(c, &fresh_id, r, retry_same_worker, t, report)
    })
    .await
    .map(IntoResponse::into_response)
    .inspect_err(|err| {
        if matches!(err.status, Code::CONFLICT | Code::FORBIDDEN) {
            clear_compat_binding(&cfg, &worker_id, &request_id, &lease_id);
        }
    })
}
