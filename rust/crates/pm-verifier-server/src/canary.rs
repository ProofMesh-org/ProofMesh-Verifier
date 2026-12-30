//! Live-corpus sampling negative-canary generator.
//!
//! Generates protocol-indistinguishable failing Lean L1 tasks by sampling
//! recently verified real proofs (with built-in Mathlib seeds for cold start),
//! randomizing the namespace & request identifiers, and injecting one of three
//! provably-failing deterministic mutations:
//! 1. `SorryInjection`: replaces proof body with a `sorry` body (`allow_sorry=false`).
//! 2. `ForbiddenAxiom`: injects `axiom <prefix>_<hex> : False` and closes with it.
//! 3. `TypeMismatch`: replaces proof body with an unshadowable core Lean failing body.
//!
//! Comment masking delegates directly to the canonical UTF-8-byte-preserving
//! lexer (`pm_verifier_contract::lean::mask_comments`), and corpus admission
//! enforces `strict_lean_tokens` while rejecting `ProofMesh.Shared` and
//! `ProofMeshHelpers` blocks so colluding/malicious submissions cannot poison
//! the canary corpus.
//!
//! Any worker reporting `Outcome::Passed` on a negative canary provides
//! zero-false-positive proof of fabrication or broken guard enforcement.

mod mutation;
mod source;
#[cfg(test)]
mod tests;

use crate::payload::LeanPayload;
use mutation::mutate_sample;
use pm_verifier_contract::{
    lean::strict_lean_tokens,
    protocol::{format_lease_id, is_valid_identifier, ExecutionLease, Request},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_CORPUS_SAMPLES: usize = 32;
const MAX_SAMPLE_SOURCE_BYTES: usize = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryKind {
    SorryInjection,
    ForbiddenAxiom,
    TypeMismatch,
}

impl CanaryKind {
    pub const ALL: [Self; 3] = [
        Self::SorryInjection,
        Self::ForbiddenAxiom,
        Self::TypeMismatch,
    ];

    pub fn from_index(idx: usize) -> Self {
        Self::ALL[idx % Self::ALL.len()]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SorryInjection => "sorry_injection",
            Self::ForbiddenAxiom => "forbidden_axiom",
            Self::TypeMismatch => "type_mismatch",
        }
    }
}

#[derive(Clone)]
struct VerifiedSample {
    source: String,
    signatures: Vec<String>,
    allowed_imports: BTreeSet<String>,
    project_id: String,
    work_id: String,
    work_version: u64,
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    u64::from_be_bytes(b)
}

fn cold_start_seeds() -> [VerifiedSample; 3] {
    let imports = BTreeSet::from(["Mathlib".to_owned()]);
    [
        VerifiedSample {
            source: "import Mathlib\nsection\nnamespace ProofMesh.Node_seed01\ntheorem goal (n : Nat) : n + 0 = n := by\n  simp\nend ProofMesh.Node_seed01\nend\n".into(),
            signatures: vec!["theorem goal (n : Nat) : n + 0 = n".into()],
            allowed_imports: imports.clone(),
            project_id: "lean4-arith".into(),
            work_id: "lemma-01".into(),
            work_version: 1,
        },
        VerifiedSample {
            source: "import Mathlib\nsection\nnamespace ProofMesh.Node_seed02\ntheorem goal (a b : Nat) : a + b = b + a := by\n  exact Nat.add_comm a b\nend ProofMesh.Node_seed02\nend\n".into(),
            signatures: vec!["theorem goal (a b : Nat) : a + b = b + a".into()],
            allowed_imports: imports.clone(),
            project_id: "lean4-nat".into(),
            work_id: "step-02".into(),
            work_version: 1,
        },
        VerifiedSample {
            source: "import Mathlib\nsection\nnamespace ProofMesh.Node_seed03\ntheorem goal (p q : Prop) (hp : p) (hq : q) : p ∧ q := by\n  exact And.intro hp hq\nend ProofMesh.Node_seed03\nend\n".into(),
            signatures: vec!["theorem goal (p q : Prop) (hp : p) (hq : q) : p ∧ q".into()],
            allowed_imports: imports,
            project_id: "lean4-prop".into(),
            work_id: "claim-03".into(),
            work_version: 1,
        },
    ]
}

fn derive_canary_work_id(sample: &VerifiedSample, rand_b: u64) -> String {
    let suffix = format!("{:08x}", (rand_b as u32).max(1));
    if let Some((prefix, _)) = sample
        .work_id
        .rsplit_once('-')
        .or_else(|| sample.work_id.rsplit_once('_'))
    {
        if !prefix.is_empty() && prefix.len() <= 55 {
            let candidate = format!("{prefix}-{suffix}");
            if is_valid_identifier(&candidate) {
                return candidate;
            }
        }
    }
    format!("lemma-{suffix}")
}

pub struct CanaryEngine {
    samples: VecDeque<VerifiedSample>,
    seeds: [VerifiedSample; 3],
    cursor: usize,
}

impl Default for CanaryEngine {
    fn default() -> Self {
        Self {
            samples: VecDeque::new(),
            seeds: cold_start_seeds(),
            cursor: 0,
        }
    }
}

impl CanaryEngine {
    /// Record a freshly verified real L1 proof as future canary material.
    /// Rejects samples failing `strict_lean_tokens`, containing `ProofMesh.Shared`
    /// or `ProofMeshHelpers`, or failing mutation across any `CanaryKind`.
    pub fn record_verified_sample(&mut self, payload: &LeanPayload) {
        if payload.allow_sorry
            || !payload.required_modules.is_empty()
            || payload.target_module.is_some()
            || payload.signatures.len() != 1
            || payload.source.len() > MAX_SAMPLE_SOURCE_BYTES
            || payload.source.contains("ProofMesh.Shared")
            || payload.source.contains("ProofMeshHelpers")
            || !strict_lean_tokens(&payload.source).is_empty()
        {
            return;
        }
        let sample = VerifiedSample {
            source: payload.source.clone(),
            signatures: payload.signatures.clone(),
            allowed_imports: payload.allowed_imports.clone().unwrap_or_default(),
            project_id: payload.request.project_id.clone(),
            work_id: payload.request.work_id.clone(),
            work_version: payload.request.work_version,
        };
        if !CanaryKind::ALL
            .iter()
            .all(|&kind| mutate_sample(&sample, kind, "deadbeef", 0).is_some())
        {
            return;
        }
        if self.samples.len() >= MAX_CORPUS_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn generate(
        &mut self,
        worker_id: &str,
        capability: &str,
        environment_id: &str,
        now: u64,
        lease_ttl_secs: u64,
        kind: CanaryKind,
    ) -> (Request, ExecutionLease, LeanPayload) {
        let rand_a = random_u64();
        let rand_b = random_u64();
        let rand_hex = format!("{:08x}", (rand_a as u32).max(1));

        let sample = if !self.samples.is_empty() {
            let idx = self.cursor % self.samples.len();
            self.cursor = self.cursor.wrapping_add(1);
            self.samples[idx].clone()
        } else {
            let idx = self.cursor % self.seeds.len();
            self.cursor = self.cursor.wrapping_add(1);
            self.seeds[idx].clone()
        };

        let (source, signatures) =
            mutate_sample(&sample, kind, &rand_hex, rand_b).unwrap_or_else(|| {
                mutate_sample(&self.seeds[0], kind, &rand_hex, rand_b)
                    .expect("built-in seed mutates")
            });

        let request_id = format!("pmjob-{rand_a:016x}{rand_b:016x}");
        let delivery_id = format!("vj_{rand_b:016x}{rand_a:016x}");
        let work_id = derive_canary_work_id(&sample, rand_b);
        let project_id = if is_valid_identifier(&sample.project_id) {
            sample.project_id.clone()
        } else {
            "lean4-arith".into()
        };
        let content_sha256 = hex::encode(Sha256::digest(source.as_bytes()));

        let request = Request {
            schema_version: 1,
            request_id: request_id.clone(),
            project_id,
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id,
            work_version: sample.work_version.max(1),
            delivery_id,
            capability: capability.to_owned(),
            environment_id: environment_id.to_owned(),
            content_sha256,
        };
        let lease = ExecutionLease {
            lease_id: format_lease_id(rand_a.max(1)),
            request_id,
            worker_id: worker_id.to_owned(),
            epoch: 1,
            attempt: 1,
            acquired_at: now,
            expires_at: now.saturating_add(lease_ttl_secs),
        };
        let payload = LeanPayload {
            request: request.clone(),
            source,
            signatures,
            allowed_imports: Some(sample.allowed_imports),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            resource_hint: None,
            submitter_member_id: None,
        };
        (request, lease, payload)
    }
}
