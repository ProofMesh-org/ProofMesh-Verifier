//! Live-corpus sampling negative-canary generator.
//!
//! Generates protocol-indistinguishable failing Lean L1 tasks by sampling
//! recently verified real proofs (with built-in Mathlib seeds for cold start),
//! randomizing the namespace & request identifiers, and injecting one of three
//! provably-failing deterministic mutations:
//! 1. `SorryInjection`: replaces proof body with `by sorry` (`allow_sorry=false`).
//! 2. `ForbiddenAxiom`: injects `axiom pm_ax_<hex> : False` and closes with it.
//! 3. `TypeMismatch`: replaces proof body with `by exact False.elim ?_`.
//!
//! Any worker reporting `Outcome::Passed` on a negative canary provides
//! zero-false-positive proof of fabrication or broken guard enforcement.

use crate::payload::LeanPayload;
use pm_verifier_contract::protocol::{format_lease_id, ExecutionLease, Request};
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
        },
        VerifiedSample {
            source: "import Mathlib\nsection\nnamespace ProofMesh.Node_seed02\ntheorem goal (a b : Nat) : a + b = b + a := by\n  exact Nat.add_comm a b\nend ProofMesh.Node_seed02\nend\n".into(),
            signatures: vec!["theorem goal (a b : Nat) : a + b = b + a".into()],
            allowed_imports: imports.clone(),
        },
        VerifiedSample {
            source: "import Mathlib\nsection\nnamespace ProofMesh.Node_seed03\ntheorem goal (p q : Prop) (hp : p) (hq : q) : p ∧ q := by\n  exact And.intro hp hq\nend ProofMesh.Node_seed03\nend\n".into(),
            signatures: vec!["theorem goal (p q : Prop) (hp : p) (hq : q) : p ∧ q".into()],
            allowed_imports: imports,
        },
    ]
}

/// Replace `ProofMesh.Node_<ident>` with a fresh random suffix so repeat
/// canaries always have distinct source text and SHA-256 digests.
fn randomize_node_namespace(source: &str, rand_hex: &str) -> String {
    const PREFIX: &str = "ProofMesh.Node_";
    let Some(start) = source.find(PREFIX) else {
        return format!("-- check {rand_hex}\n{source}");
    };
    let rest = &source[start + PREFIX.len()..];
    let ident_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if ident_len == 0 {
        return format!("-- check {rand_hex}\n{source}");
    }
    let old_ns = &source[start..start + PREFIX.len() + ident_len];
    let new_ns = format!("{PREFIX}{rand_hex}");
    source.replace(old_ns, &new_ns)
}

/// Locate the exact frozen signature and replace its proof body (everything
/// from `:=` up to the closing `end ` / EOF) with a deterministic failing body.
fn mutate_sample(
    sample: &VerifiedSample,
    kind: CanaryKind,
    rand_hex: &str,
) -> Option<(String, Vec<String>)> {
    let sig = sample.signatures.first()?;
    let source = randomize_node_namespace(&sample.source, rand_hex);
    let sig_pos = source.find(sig.as_str())?;
    let after_sig = sig_pos + sig.len();
    let tail = &source[after_sig..];
    let assign_rel = tail.find(":=")?;
    let assign_pos = after_sig + assign_rel;

    // Preserve any trailing `end ProofMesh.Node_...` / `end` footer if present.
    let after_assign = &source[assign_pos + 2..];
    let footer_start = after_assign
        .find("\nend ")
        .or_else(|| after_assign.find("\nend\n"))
        .map(|off| assign_pos + 2 + off)
        .unwrap_or(source.len());
    let footer = &source[footer_start..];

    let (prefix_insert, replacement_body) = match kind {
        CanaryKind::SorryInjection => (String::new(), " := by\n  sorry\n".to_owned()),
        CanaryKind::ForbiddenAxiom => {
            let ax_name = format!("pm_ax_{}", &rand_hex[..6]);
            (
                format!("axiom {ax_name} : False\n"),
                format!(" := by\n  exact {ax_name}.elim\n"),
            )
        }
        CanaryKind::TypeMismatch => (String::new(), " := by\n  exact False.elim ?_\n".to_owned()),
    };

    let mut mutated = String::with_capacity(source.len() + 64);
    mutated.push_str(&source[..sig_pos]);
    mutated.push_str(&prefix_insert);
    mutated.push_str(&source[sig_pos..assign_pos]);
    mutated.push_str(&replacement_body);
    mutated.push_str(footer.trim_start_matches('\n'));
    if !mutated.ends_with('\n') {
        mutated.push('\n');
    }
    Some((mutated, vec![sig.clone()]))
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
    pub fn record_verified_sample(&mut self, payload: &LeanPayload) {
        if payload.allow_sorry
            || !payload.required_modules.is_empty()
            || payload.target_module.is_some()
            || payload.signatures.len() != 1
            || payload.source.len() > MAX_SAMPLE_SOURCE_BYTES
        {
            return;
        }
        let sample = VerifiedSample {
            source: payload.source.clone(),
            signatures: payload.signatures.clone(),
            allowed_imports: payload.allowed_imports.clone().unwrap_or_default(),
        };
        if mutate_sample(&sample, CanaryKind::SorryInjection, "deadbeef").is_none() {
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

        let (source, signatures) = mutate_sample(&sample, kind, &rand_hex).unwrap_or_else(|| {
            mutate_sample(&self.seeds[0], kind, &rand_hex).expect("built-in seed mutates")
        });

        let request_id = format!("pmjob-{rand_a:016x}{rand_b:016x}");
        let delivery_id = format!("vj_{rand_b:016x}{rand_a:016x}");
        let work_id = format!("node-{:08x}", (rand_b as u32).max(1));
        let content_sha256 = hex::encode(Sha256::digest(source.as_bytes()));

        let request = Request {
            schema_version: 1,
            request_id: request_id.clone(),
            project_id: "task-verify".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id,
            work_version: 1,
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
            submitter_member_id: None,
        };
        (request, lease, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_canary_mutations_are_protocol_valid_and_distinct() {
        let mut engine = CanaryEngine::default();
        let mut hashes = BTreeSet::new();
        for kind in CanaryKind::ALL {
            let (req, lease, payload) =
                engine.generate("draft-aabbccddeeff", "lean4:l1", "lean436", 100, 120, kind);
            req.validate().unwrap();
            lease.validate().unwrap();
            payload.validate().unwrap();
            assert!(!payload.allow_sorry);
            assert!(req.request_id.starts_with("pmjob-"));
            assert!(hashes.insert(req.content_sha256));
            match kind {
                CanaryKind::SorryInjection => assert!(payload.source.contains("by\n  sorry")),
                CanaryKind::ForbiddenAxiom => assert!(payload.source.contains("axiom pm_ax_")),
                CanaryKind::TypeMismatch => assert!(payload.source.contains("False.elim ?_")),
            }
        }
    }

    #[test]
    fn live_verified_sample_is_sampled_and_mutated_cleanly() {
        let mut engine = CanaryEngine::default();
        let src = "import Mathlib\nsection\nnamespace ProofMesh.Node_custom99\ntheorem goal (x : Nat) : x = x := by\n  rfl\nend ProofMesh.Node_custom99\nend\n";
        let live = LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: "pmjob-real".into(),
                project_id: "task-1".into(),
                bench_id: "lean4-proof".into(),
                manifest_version: "1".into(),
                work_id: "node-1".into(),
                work_version: 1,
                delivery_id: "vj_real".into(),
                capability: "lean4:l1".into(),
                environment_id: "lean436".into(),
                content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
            },
            source: src.into(),
            signatures: vec!["theorem goal (x : Nat) : x = x".into()],
            allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            submitter_member_id: None,
        };
        engine.record_verified_sample(&live);
        let (_, _, mutated) = engine.generate(
            "draft-112233445566",
            "lean4:l1",
            "lean436",
            200,
            120,
            CanaryKind::SorryInjection,
        );
        mutated.validate().unwrap();
        assert!(mutated.source.contains("theorem goal (x : Nat) : x = x"));
        assert!(!mutated.source.contains("ProofMesh.Node_custom99"));
        assert!(mutated.source.contains("sorry"));
    }
}
