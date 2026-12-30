use super::{LeanPayload, RunnerPayload, MAX_RUNNER_PAYLOAD_BYTES};
use pm_verifier_contract::{
    lean::{valid_module_name, valid_signature_sizes, LeanLane},
    protocol::is_valid_sha256_hex,
    runner::ParsedRunnerJob,
};
use sha2::{Digest, Sha256};

const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ALLOWED_IMPORTS: usize = 256;

impl LeanPayload {
    pub fn requires_mathlib(&self) -> bool {
        self.allowed_imports.as_ref().is_none_or(|imports| {
            pm_verifier_contract::protocol::needs_mathlib_in_source(&self.source, imports, true)
        }) || (LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            == Some(LeanLane::Closure)
            && pm_verifier_contract::protocol::closure_needs_mathlib(&self.source))
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.request.validate().map_err(|_| "invalid request")?;
        let lane = LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            .ok_or("unsupported capability for lean payload")?;
        if self.allow_sorry && !lane.is_draft() {
            return Err("allow_sorry is only permitted for lean4:l1-draft");
        }
        if self.resource_hint.is_some_and(|hint| !hint.is_valid()) {
            return Err("invalid resource_hint");
        }
        if let Some(member) = &self.submitter_member_id {
            let trimmed = member.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || trimmed != member
                || !member.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err("invalid submitter_member_id");
            }
        }
        if self.source.is_empty()
            || self.source.len() > MAX_SOURCE_BYTES
            || self.source.as_bytes().contains(&0)
        {
            return Err("invalid lean source");
        }
        let digest = hex::encode(Sha256::digest(self.source.as_bytes()));
        if !is_valid_sha256_hex(&digest) || digest != self.request.content_sha256 {
            return Err("source sha256 mismatch");
        }
        let standalone_l1 =
            matches!(lane, LeanLane::L1 | LeanLane::L1Glue) && self.target_module.is_none();
        if !lane.valid_target(self.target_module.as_deref(), &self.signatures)
            || !valid_signature_sizes(&self.signatures, standalone_l1)
            || self
                .signatures
                .iter()
                .any(|sig| sig.trim().is_empty() || sig.as_bytes().contains(&0))
        {
            return Err("invalid signatures");
        }
        if self.allowed_imports.as_ref().is_some_and(|imports| {
            imports.len() > MAX_ALLOWED_IMPORTS
                || !imports.iter().all(|m| valid_module_name(m))
                || (lane.is_build() && !imports.is_empty())
        }) {
            return Err("invalid allowed_imports");
        }
        if lane == LeanLane::Closure && self.allowed_imports.is_none() {
            return Err("closure requires explicit allowed_imports");
        }
        if (!self.required_modules.is_empty() && self.request.capability != "lean4:l1")
            || !pm_verifier_contract::lean::valid_required_modules(&self.required_modules)
            || (!self.required_modules.is_empty()
                && self
                    .allowed_imports
                    .as_ref()
                    .is_none_or(|imports| !self.required_modules.is_subset(imports)))
        {
            return Err("invalid required_modules");
        }
        Ok(())
    }
}

impl RunnerPayload {
    pub fn validate(&self) -> Result<ParsedRunnerJob, &'static str> {
        self.request.validate().map_err(|_| "invalid request")?;
        if self.request.capability.starts_with("lean4:") {
            return Err("lean4 capability not allowed for runner payload");
        }
        if self.job_json.is_empty()
            || self.job_json.len() > MAX_RUNNER_PAYLOAD_BYTES
            || self.job_json.as_bytes().contains(&0)
        {
            return Err("invalid runner job_json");
        }
        let digest = hex::encode(Sha256::digest(self.job_json.as_bytes()));
        if !is_valid_sha256_hex(&digest) || digest != self.request.content_sha256 {
            return Err("job_json sha256 mismatch");
        }
        pm_verifier_contract::runner::validate_runner_job_json(&self.job_json, Some(&self.request))
    }
}
