use super::{
    dispatch::worker_load,
    now, run_blocking,
    trusted_claim::{claim_trusted, TrustedFilter},
    worker_lean_modules, ApiError, App, ClaimMetadata, ClaimedDispatch, ClaimedKind,
    FRESH_AUTH_BEFORE_DISPATCH_MAX_AGE,
};
use crate::{auth::WorkerIdentity, payload::LeanPayload};
use axum::http::{HeaderMap, StatusCode as Code};
use std::{collections::BTreeSet, sync::Arc};
use tokio::sync::OwnedMutexGuard;

mod admission;
mod draft;

use admission::{admit_worker, Admission};
use draft::{claim_draft, DraftClaim};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn claim_once_for_worker_locked(
    cfg: &App,
    identity: &WorkerIdentity,
    headers: &HeaderMap,
    supports_allow_sorry: bool,
    metadata: ClaimMetadata,
    resource_config: Option<(String, bool, u64)>,
    dispatch: &Arc<OwnedMutexGuard<()>>,
    allow_compat_binding: bool,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let resource_mode = metadata.resource_mode;
    let modules = worker_lean_modules(headers)?;
    let ack = metadata.ack;
    // Dispatch serializes claims and settlements. Expiry can only make
    // this initial check conservative.
    let wid = identity.worker_id.clone();
    let load = run_blocking(cfg.clone(), move |c| worker_load(c, &wid)).await?;

    // 1. Reap, touch, check cooldown, and issue synthetic Probe or Canary first.
    let Some(Admission {
        admission_cap,
        generation,
        budget,
        challenge,
        trusted_eligible,
    }) = admit_worker(
        cfg,
        identity,
        metadata,
        &modules,
        resource_config.as_ref(),
        load,
        allow_compat_binding,
    )?
    else {
        return Ok(None);
    };
    if let Some(synth) = challenge {
        return Ok(Some(ClaimedDispatch {
            kind: ClaimedKind::Synthetic,
            request: synth.request,
            lease: synth.lease,
            payload: synth.payload,
        }));
    }

    // 2. Trusted queue (with fresh PAT verification + anti-self-verification).
    let mut trusted_reservation = None;
    let mut trusted_filter = None;
    if trusted_eligible {
        let fresh_id = if identity.is_static {
            identity.clone()
        } else {
            cfg.auth
                .authenticate_worker_with_max_age(headers, FRESH_AUTH_BEFORE_DISPATCH_MAX_AGE)
                .await
                .map_err(|status| ApiError::new(status, "unauthorized"))?
        };
        if !fresh_id.trusted {
            let mut reg = cfg.registry.lock().unwrap();
            reg.touch(&fresh_id, now());
        } else if cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
        {
            return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
        } else {
            let filter = Arc::new(TrustedFilter {
                identity: fresh_id,
                modules: if resource_mode {
                    modules
                } else {
                    BTreeSet::new()
                },
                resources: resource_config.clone(),
            });
            trusted_filter = Some(Arc::clone(&filter));
            // A disconnected client can drop the HTTP future while spawn_blocking
            // still commits a lease. Keep the gate through canary accounting.
            let dispatch = Arc::clone(dispatch);
            let trusted_budget = budget.clone();
            let (claimed, reserved) = run_blocking(cfg.clone(), move |c| {
                let _dispatch = dispatch;
                claim_trusted(
                    c,
                    &filter,
                    trusted_budget,
                    generation,
                    admission_cap,
                    ack,
                    resource_mode,
                )
            })
            .await?;

            trusted_reservation = reserved;
            if let Some((request, lease, payload_opt)) = claimed {
                let payload = match payload_opt {
                    Some(p) => p.for_worker(),
                    None => LeanPayload {
                        request: request.clone(),
                        source: String::new(),
                        signatures: Vec::new(),
                        allowed_imports: Default::default(),
                        required_modules: Default::default(),
                        target_module: None,
                        allow_sorry: false,
                        resource_hint: None,
                        submitter_member_id: None,
                    },
                };
                return Ok(Some(ClaimedDispatch {
                    kind: ClaimedKind::Trusted,
                    request,
                    lease,
                    payload,
                }));
            }
        }
    }

    // 3. Draft L1 memory queue (for draft_verifier and idle trusted workers).
    claim_draft(
        cfg,
        identity,
        dispatch,
        DraftClaim {
            supports_allow_sorry,
            resource_config,
            resource_mode,
            ack,
            generation,
            admission_cap,
            budget,
            trusted_filter,
            trusted_reservation,
        },
    )
    .await
}
