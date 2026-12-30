use super::{
    source::{locate_top_level_theorem, mask_canary_comments, randomize_node_namespace},
    CanaryKind, VerifiedSample,
};

pub(super) const FORBIDDEN_AXIOM_PREFIXES: [&str; 4] =
    ["aux_fact", "helper_prop", "local_lem", "step_claim"];

/// Locate the exact frozen signature strictly in comment-masked source and
/// replace its proof body (everything from `:=` up to its closing scope footer)
/// with a deterministic failing body, followed by post-mutation self-verification.
pub(super) fn mutate_sample(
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
