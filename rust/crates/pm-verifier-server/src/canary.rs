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

use crate::payload::LeanPayload;
use pm_verifier_contract::{
    lean::{mask_comments, strict_lean_tokens},
    protocol::{format_lease_id, is_valid_identifier, ExecutionLease, Request},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_CORPUS_SAMPLES: usize = 32;
const MAX_SAMPLE_SOURCE_BYTES: usize = 32_768;
const FORBIDDEN_AXIOM_PREFIXES: [&str; 4] = ["aux_fact", "helper_prop", "local_lem", "step_claim"];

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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Mask Lean comments via the canonical UTF-8-byte-preserving lexer in
/// `pm_verifier_contract::lean::mask_comments`, rejecting NUL bytes and
/// ambiguous Lean 4 comment-nesting sequences (`/-/`, `/-/-`, `/--/`, `/-!/`)
/// fail-closed for canary corpus safety.
fn mask_canary_comments(source: &str) -> Option<String> {
    if source.as_bytes().contains(&0)
        || ["/-/", "/-/-", "/--/", "/-!/"]
            .iter()
            .any(|amb| source.contains(amb))
    {
        return None;
    }
    let masked = mask_comments(source)?;
    if masked.len() != source.len() {
        return None;
    }
    Some(masked)
}

/// Yield `(byte_offset, trimmed_segment)` for each Lean command segment split
/// on `\n` and `;` inside comment-masked source. Because `mask_comments`
/// preserves exact UTF-8 byte offsets, `byte_offset` indexes raw `source`.
fn masked_command_segments(masked: &str, base_offset: usize) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut seg_start = 0usize;
    for (idx, b) in masked.bytes().enumerate() {
        if b == b'\n' || b == b';' {
            let raw_seg = &masked[seg_start..idx];
            let trimmed = raw_seg.trim();
            if !trimmed.is_empty() {
                let lead = raw_seg.len() - raw_seg.trim_start().len();
                out.push((base_offset + seg_start + lead, trimmed));
            }
            seg_start = idx + 1;
        }
    }
    if seg_start < masked.len() {
        let raw_seg = &masked[seg_start..];
        let trimmed = raw_seg.trim();
        if !trimmed.is_empty() {
            let lead = raw_seg.len() - raw_seg.trim_start().len();
            out.push((base_offset + seg_start + lead, trimmed));
        }
    }
    out
}

/// Replace `ProofMesh.Node_<ident>` with a fresh random suffix strictly on
/// non-comment identifier-bounded spans so repeat canaries always have distinct
/// source text and SHA-256 digests without touching commented text.
fn randomize_node_namespace(source: &str, rand_hex: &str) -> Option<String> {
    const PREFIX: &str = "ProofMesh.Node_";
    let masked = mask_canary_comments(source)?;
    let mut old_ns: Option<String> = None;
    for (_, seg) in masked_command_segments(&masked, 0) {
        let mut words = seg.split_whitespace();
        if words.next() == Some("namespace") {
            if let Some(ns) = words.next() {
                if let Some(rest) = ns.strip_prefix(PREFIX) {
                    let ident_len = rest.bytes().take_while(|b| is_ident_byte(*b)).count();
                    if ident_len > 0 && ident_len == rest.len() {
                        old_ns = Some(ns.to_owned());
                        break;
                    }
                }
            }
        }
    }
    let Some(old_ns) = old_ns else {
        return Some(format!("-- rev {rand_hex}\n{source}"));
    };
    let new_ns = format!("{PREFIX}{rand_hex}");
    let masked_bytes = masked.as_bytes();
    let mut out = String::with_capacity(source.len() + new_ns.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while let Some(rel) = masked[search..].find(&old_ns) {
        let pos = search + rel;
        let end = pos + old_ns.len();
        let left_ok = pos == 0 || !is_ident_byte(masked_bytes[pos - 1]);
        let right_ok = end == masked_bytes.len() || !is_ident_byte(masked_bytes[end]);
        if left_ok && right_ok {
            out.push_str(&source[cursor..pos]);
            out.push_str(&new_ns);
            cursor = end;
        }
        search = end;
    }
    out.push_str(&source[cursor..]);
    Some(out)
}

/// Locate the unique top-level theorem signature, its `:=` separator, and the
/// exact byte offset of its closing scope footer in comment-masked coordinates
/// (identical UTF-8 byte offsets in raw `source`).
fn locate_top_level_theorem(source: &str, sig: &str) -> Option<(usize, usize, usize)> {
    if sig.trim().is_empty()
        || mask_canary_comments(sig).as_deref() != Some(sig)
        || source.contains('"')
        || source.contains('«')
        || source.contains('»')
        || source.contains("ProofMeshHelpers")
        || source.contains("ProofMesh.Shared")
    {
        return None;
    }
    let masked = mask_canary_comments(source)?;
    if source.matches(sig).count() != 1 || masked.matches(sig).count() != 1 {
        return None;
    }
    let sig_pos = masked.find(sig)?;

    // Signature must begin at a line or `;` command boundary (horizontal whitespace only).
    let boundary = masked[..sig_pos]
        .rfind(['\n', ';'])
        .map(|p| p + 1)
        .unwrap_or(0);
    if !masked[boundary..sig_pos]
        .chars()
        .all(|c| c == ' ' || c == '\t' || c == '\r')
    {
        return None;
    }

    // Track enclosing section/namespace depth and reject any helper/shadowing
    // declarations or `ProofMesh.Shared` blocks prior to the target theorem.
    let mut scope_depth = 0usize;
    for (_, seg) in masked_command_segments(&masked[..sig_pos], 0) {
        let mut words = seg.split_whitespace();
        let Some(first) = words.next() else {
            continue;
        };
        match first {
            "section" | "namespace" => {
                if words.next().is_some_and(|name| {
                    name == "ProofMeshHelpers" || name.starts_with("ProofMesh.Shared")
                }) {
                    return None;
                }
                scope_depth = scope_depth.checked_add(1)?;
            }
            "end" => {
                scope_depth = scope_depth.checked_sub(1)?;
            }
            "import" | "example" => {}
            _ => return None,
        }
    }

    // Locate `:=` strictly in comment-masked source immediately after `sig`.
    let after_sig = sig_pos + sig.len();
    let assign_rel = masked[after_sig..].find(":=")?;
    if !masked[after_sig..after_sig + assign_rel].trim().is_empty() {
        return None;
    }
    let assign_pos = after_sig + assign_rel;

    // Walk remaining command segments (splitting on `\n` and `;`) to find the
    // exact closing `end` that pops `scope_depth -> scope_depth - 1` and verify
    // scope depth reaches 0 cleanly at EOF.
    let mut depth = scope_depth;
    let mut footer_start: Option<usize> = None;
    for (seg_offset, seg) in masked_command_segments(&masked[assign_pos + 2..], assign_pos + 2) {
        let first = seg.split_whitespace().next().unwrap_or("");
        match first {
            "section" | "namespace" => {
                if footer_start.is_some() {
                    return None;
                }
                depth = depth.checked_add(1)?;
            }
            "end" => {
                let prev = depth;
                depth = depth.checked_sub(1)?;
                if footer_start.is_none() && scope_depth > 0 && prev == scope_depth {
                    footer_start = Some(seg_offset);
                }
            }
            _ => {
                if footer_start.is_some() {
                    return None;
                }
            }
        }
    }
    if depth != 0 {
        return None;
    }
    let footer_start = if scope_depth == 0 {
        source.len()
    } else {
        footer_start?
    };
    Some((sig_pos, assign_pos, footer_start))
}

/// Locate the exact frozen signature strictly in comment-masked source and
/// replace its proof body (everything from `:=` up to its closing scope footer)
/// with a deterministic failing body, followed by post-mutation self-verification.
fn mutate_sample(
    sample: &VerifiedSample,
    kind: CanaryKind,
    rand_hex: &str,
    variant_seed: u64,
) -> Option<(String, Vec<String>)> {
    let sig = sample.signatures.first()?;
    let source = randomize_node_namespace(&sample.source, rand_hex)?;
    let (sig_pos, assign_pos, footer_start) = locate_top_level_theorem(&source, sig)?;
    let footer = &source[footer_start..];

    let mut ax_marker: Option<String> = None;
    let mut mismatch_marker: Option<&'static str> = None;
    let (prefix_insert, replacement_body) = match kind {
        CanaryKind::SorryInjection => {
            let body = match variant_seed % 3 {
                0 => " := by\n  sorry\n",
                1 => " := by\n  have _ : True := trivial\n  sorry\n",
                _ => " := by\n  try simp\n  sorry\n",
            };
            (String::new(), body.to_owned())
        }
        CanaryKind::ForbiddenAxiom => {
            let prefix =
                FORBIDDEN_AXIOM_PREFIXES[(variant_seed as usize) % FORBIDDEN_AXIOM_PREFIXES.len()];
            let ax_name = format!("{prefix}_{}", &rand_hex[..6]);
            let insert = format!("axiom {ax_name} : False\n");
            let body = format!(" := by\n  exact {ax_name}.elim\n");
            ax_marker = Some(ax_name);
            (insert, body)
        }
        CanaryKind::TypeMismatch => {
            let (body, marker) = match variant_seed % 3 {
                0 => (" := by\n  done\n", "done"),
                1 => (
                    " := by\n  have h_goal : ∀ (P : Prop), P := ?_\n  exact h_goal _\n",
                    "h_goal",
                ),
                _ => (
                    " := by\n  exact (fun (h : ∀ P : Prop, P) => h _) ?_\n",
                    "∀ P : Prop, P",
                ),
            };
            mismatch_marker = Some(marker);
            (String::new(), body.to_owned())
        }
    };

    let mut mutated = String::with_capacity(source.len() + 96);
    mutated.push_str(&source[..sig_pos]);
    mutated.push_str(&prefix_insert);
    mutated.push_str(&source[sig_pos..assign_pos]);
    mutated.push_str(&replacement_body);
    mutated.push_str(footer.trim_start_matches('\n'));
    if !mutated.ends_with('\n') {
        mutated.push('\n');
    }

    // Post-mutation self-verification in comment-masked coordinates guarantees
    // the injected failure lands outside comments inside the target theorem body.
    let verified = mask_canary_comments(&mutated)?;
    if verified.matches(sig.as_str()).count() != 1 {
        return None;
    }
    let v_sig = verified.find(sig.as_str())?;
    let v_after = v_sig + sig.len();
    let v_assign_rel = verified[v_after..].find(":=")?;
    if !verified[v_after..v_after + v_assign_rel].trim().is_empty() {
        return None;
    }
    let v_body = &verified[v_after + v_assign_rel + 2..];
    match kind {
        CanaryKind::SorryInjection => {
            if !v_body.contains("sorry") {
                return None;
            }
        }
        CanaryKind::ForbiddenAxiom => {
            let ax = ax_marker.as_deref()?;
            if !verified[..v_sig].contains(ax) || !v_body.contains(ax) {
                return None;
            }
        }
        CanaryKind::TypeMismatch => {
            let marker = mismatch_marker?;
            if !v_body.contains(marker) {
                return None;
            }
        }
    }
    Some((mutated, vec![sig.clone()]))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload_with(source: &str, sig: &str) -> LeanPayload {
        LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: "pmjob-real".into(),
                project_id: "proj-goldbach".into(),
                bench_id: "lean4-proof".into(),
                manifest_version: "1".into(),
                work_id: "gap-42".into(),
                work_version: 3,
                delivery_id: "vj_real".into(),
                capability: "lean4:l1".into(),
                environment_id: "lean436".into(),
                content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
            },
            source: source.into(),
            signatures: vec![sig.into()],
            allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            resource_hint: None,
            submitter_member_id: None,
        }
    }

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
            assert_ne!(req.project_id, "task-verify");
            assert!(hashes.insert(req.content_sha256));
            let masked = mask_canary_comments(&payload.source).expect("valid masked canary");
            assert_eq!(masked.len(), payload.source.len());
            match kind {
                CanaryKind::SorryInjection => assert!(masked.contains("sorry")),
                CanaryKind::ForbiddenAxiom => {
                    assert!(FORBIDDEN_AXIOM_PREFIXES
                        .iter()
                        .any(|p| masked.contains(&format!("axiom {p}_"))));
                    assert!(!masked.contains("axiom pm_ax_"));
                }
                CanaryKind::TypeMismatch => {
                    assert!(
                        masked.contains("done")
                            || masked.contains("h_goal")
                            || masked.contains("∀ P : Prop, P")
                    );
                    assert!(!masked.contains("False.elim ?_"));
                }
            }
        }
    }

    #[test]
    fn live_verified_sample_is_sampled_and_mutated_cleanly() {
        let mut engine = CanaryEngine::default();
        let src = "import Mathlib\nsection\nnamespace ProofMesh.Node_custom99\ntheorem goal (x : Nat) : x = x := by\n  rfl\nend ProofMesh.Node_custom99\nend\n";
        let live = sample_payload_with(src, "theorem goal (x : Nat) : x = x");
        engine.record_verified_sample(&live);
        assert_eq!(engine.samples.len(), 1);
        let (req, _, mutated) = engine.generate(
            "draft-112233445566",
            "lean4:l1",
            "lean436",
            200,
            120,
            CanaryKind::SorryInjection,
        );
        mutated.validate().unwrap();
        assert_eq!(req.project_id, "proj-goldbach");
        assert!(req.work_id.starts_with("gap-"));
        assert_eq!(req.work_version, 3);
        let masked = mask_canary_comments(&mutated.source).unwrap();
        assert!(masked.contains("theorem goal (x : Nat) : x = x"));
        assert!(!masked.contains("ProofMesh.Node_custom99"));
        assert!(masked.contains("sorry"));
    }

    #[test]
    fn rejects_commented_sig_decoy_helpers_and_shared_blocks() {
        let mut engine = CanaryEngine::default();
        let sig = "theorem goal (n : Nat) : n = n";
        let poisoned_decoy = concat!(
            "import Mathlib\n",
            "section ProofMeshHelpers\n",
            "/- theorem goal (n : Nat) : n = n :=\nend Fake\n-/\n",
            "end ProofMeshHelpers\n",
            "namespace ProofMesh.Node_p1\n",
            "theorem goal (n : Nat) : n = n := by\n  rfl\n",
            "end ProofMesh.Node_p1\n",
        );
        engine.record_verified_sample(&sample_payload_with(poisoned_decoy, sig));
        assert!(engine.samples.is_empty());

        // Comment decoy even without ProofMeshHelpers must be rejected.
        let bare_decoy = concat!(
            "import Mathlib\n",
            "/- theorem goal (n : Nat) : n = n := by\nend Fake\n-/\n",
            "namespace ProofMesh.Node_p2\n",
            "theorem goal (n : Nat) : n = n := by\n  rfl\n",
            "end ProofMesh.Node_p2\n",
        );
        engine.record_verified_sample(&sample_payload_with(bare_decoy, sig));
        assert!(engine.samples.is_empty());

        // ProofMesh.Shared blocks must be rejected (X02 SEAM-01).
        let shared_block = concat!(
            "import Mathlib\n",
            "namespace ProofMesh.Shared\n",
            "def sneaky : Nat := 1\n",
            "end ProofMesh.Shared\n",
            "namespace ProofMesh.Node_p3\n",
            "theorem goal (n : Nat) : n = n := by\n  rfl\n",
            "end ProofMesh.Node_p3\n",
        );
        engine.record_verified_sample(&sample_payload_with(shared_block, sig));
        assert!(engine.samples.is_empty());

        // Forbidden strict_lean_tokens (e.g. macro/syntax/axiom) must be rejected (X02 SEAM-01).
        let colluding_macro = concat!(
            "import Mathlib\n",
            "-- macro sneaky\n",
            "namespace ProofMesh.Node_p4\n",
            "theorem goal (n : Nat) : n = n := by\n  rfl\n",
            "end ProofMesh.Node_p4\n",
        );
        engine.record_verified_sample(&sample_payload_with(colluding_macro, sig));
        assert!(engine.samples.is_empty());
    }

    #[test]
    fn rejects_basic_lean_ambiguous_comment_nesting() {
        let mut engine = CanaryEngine::default();
        let sig = "theorem goal : True";
        for amb in ["/-/- -/", "/--/", "/-!/", "/-/"] {
            let src = format!(
                "import Mathlib\n{amb}\nnamespace ProofMesh.Node_a\ntheorem goal : True := by\n  trivial\nend ProofMesh.Node_a\n"
            );
            assert!(mask_canary_comments(&src).is_none(), "{amb}");
            engine.record_verified_sample(&sample_payload_with(&src, sig));
            assert!(engine.samples.is_empty(), "{amb}");
        }
    }

    #[test]
    fn catches_midline_semicolon_scope_and_shadowing() {
        let mut engine = CanaryEngine::default();
        let sig = "theorem goal : True";
        let shadowing = concat!(
            "import Mathlib\n",
            "example : True := trivial; def False.elim (x : Nat) : x = x := rfl\n",
            "namespace ProofMesh.Node_s1\n",
            "theorem goal : True := by\n  trivial\n",
            "end ProofMesh.Node_s1\n",
        );
        engine.record_verified_sample(&sample_payload_with(shadowing, sig));
        assert!(engine.samples.is_empty());

        let midline_end = concat!(
            "import Mathlib\n",
            "namespace ProofMesh.Node_s2\n",
            "theorem goal : True := by\n  trivial; end Fake\n",
            "end ProofMesh.Node_s2\n",
        );
        engine.record_verified_sample(&sample_payload_with(midline_end, sig));
        assert!(engine.samples.is_empty());
    }

    #[test]
    fn utf8_comments_preserve_exact_byte_offsets() {
        let mut engine = CanaryEngine::default();
        let sig = "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y";
        let src = concat!(
            "import Mathlib\n",
            "-- ∀ α β : ℕ, α ≤ β ∧ β → α\n",
            "/- 注释 ∀ ℕ ≤ -/\n",
            "section\n",
            "namespace ProofMesh.Node_utf8\n",
            "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y := by\n",
            "  omega\n",
            "end ProofMesh.Node_utf8\n",
            "end\n",
        );
        let live = sample_payload_with(src, sig);
        engine.record_verified_sample(&live);
        assert_eq!(engine.samples.len(), 1);
        for kind in CanaryKind::ALL {
            for seed in 0..4u64 {
                let (mutated, sigs) =
                    mutate_sample(&engine.samples[0], kind, "12345678", seed).unwrap();
                assert_eq!(sigs, vec![sig.to_owned()]);
                assert!(mutated.contains(sig));
                assert!(mutated.contains("end ProofMesh.Node_12345678"));
            }
        }
    }

    #[test]
    fn type_mismatch_variants_pass_strict_lean_tokens() {
        let seed = &cold_start_seeds()[0];
        for variant in 0..3u64 {
            let (mutated, _) =
                mutate_sample(seed, CanaryKind::TypeMismatch, "abcdef01", variant).unwrap();
            assert!(
                strict_lean_tokens(&mutated).is_empty(),
                "variant {variant} failed strict_lean_tokens: {:?}",
                strict_lean_tokens(&mutated)
            );
        }
    }
}
