use crate::protocol::{FailureClass, Outcome};
use crate::runner::JsonVal;
use std::collections::BTreeMap;

pub(super) fn parse(
    map: &BTreeMap<String, JsonVal>,
) -> Result<(Outcome, Option<FailureClass>), &'static str> {
    let verdict = match map.get("verdict").and_then(JsonVal::as_str) {
        Some("passed") => Outcome::Passed,
        Some("failed") => Outcome::Failed,
        Some("not_run") => Outcome::NotRun,
        Some("infra_fault") => Outcome::InfraFault,
        _ => return Err("invalid verdict"),
    };

    let failure_class = match map.get("failure_class") {
        Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => match s.as_str() {
            "proof_rejected" => Some(FailureClass::ProofRejected),
            "resource_limit" => Some(FailureClass::ResourceLimit),
            "timeout" => Some(FailureClass::Timeout),
            "environment" => Some(FailureClass::Environment),
            "invalid_input" => Some(FailureClass::InvalidInput),
            _ => return Err("invalid failure_class"),
        },
        _ => return Err("missing or invalid failure_class"),
    };
    Ok((verdict, failure_class))
}

pub(super) fn validate(
    verdict: Outcome,
    failure_class: Option<FailureClass>,
    ok: bool,
    trusted_execution: bool,
) -> Result<(), &'static str> {
    // All 4 `allOf` verdict invariants.
    match verdict {
        Outcome::Passed => {
            if !ok || failure_class.is_some() || !trusted_execution {
                return Err("passed verdict violates allOf invariants");
            }
        }
        Outcome::NotRun => {
            if ok || failure_class.is_some() || trusted_execution {
                return Err("not_run verdict violates allOf invariants");
            }
        }
        Outcome::Failed => {
            if ok || failure_class != Some(FailureClass::ProofRejected) || !trusted_execution {
                return Err("failed verdict violates allOf invariants");
            }
        }
        Outcome::InfraFault => {
            if ok
                || !matches!(
                    failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::Environment
                            | FailureClass::InvalidInput
                    )
                )
            {
                return Err("infra_fault verdict violates allOf invariants");
            }
        }
    }
    Ok(())
}
