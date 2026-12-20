//! Resolve the restricted, line-oriented section layout emitted by the merger.
//! Unknown forms stop before compilation instead of guessing an audit target.
use crate::probe::valid_declaration;

#[derive(Clone, Copy)]
struct Frame<'a> {
    name: &'a str,
    namespace: bool,
}

fn is_node_namespace(name: &str) -> bool {
    name.strip_prefix("ProofMesh.Node_")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

pub(crate) fn resolve<'a>(visible: &'a str, targets: &[&'a str]) -> Option<Vec<String>> {
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut resolved = vec![None; targets.len()];
    for line in visible.lines() {
        let line = line.trim();
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else {
            continue;
        };
        let tokens: Vec<&str> = line
            .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '\'' | '.'))
            .filter(|s| !s.is_empty())
            .collect();
        let in_section = stack.iter().any(|f| !f.namespace);
        let is_single_node_ns = {
            let mut namespaces = stack.iter().filter(|f| f.namespace);
            namespaces
                .next()
                .is_some_and(|f| namespaces.next().is_none() && is_node_namespace(f.name))
        };
        let allowed_instance_head = if !in_section {
            None
        } else if tokens.first() == Some(&"local") && tokens.get(1) == Some(&"instance") {
            Some(1)
        } else if matches!(
            (tokens.first(), tokens.get(1), tokens.get(2)),
            (Some(&"local"), Some(&"noncomputable"), Some(&"instance"))
                | (Some(&"noncomputable"), Some(&"local"), Some(&"instance"))
        ) {
            Some(2)
        } else {
            None
        };
        let is_allowed_private_contract = match (tokens.first(), tokens.get(1), tokens.get(2)) {
            (Some(&"private"), Some(&"abbrev"), Some(&"proofMeshRootFrozenContract")) => true,
            (Some(&"private"), Some(&"abbrev"), Some(&"proofMeshFrozenType")) => is_single_node_ns,
            _ => false,
        };
        const DECL_KEYWORDS: &[&str] = &[
            "def",
            "abbrev",
            "theorem",
            "lemma",
            "instance",
            "structure",
            "inductive",
            "class",
            "open",
            "export",
            "protected",
            "mutual",
            "private",
            "scoped",
            "local",
            "noncomputable",
            "namespace",
            "section",
            "end",
            "example",
            "deriving",
            "universe",
        ];
        if is_allowed_private_contract && tokens[3..].iter().any(|w| DECL_KEYWORDS.contains(w)) {
            return None;
        }
        if let Some(head) = allowed_instance_head {
            if tokens[head + 1..].iter().any(|w| DECL_KEYWORDS.contains(w)) {
                return None;
            }
        }
        for (idx, &word) in tokens.iter().enumerate() {
            match word {
                "namespace" | "section" | "end" if idx != 0 => return None,
                "open" if stack.is_empty() => return None,
                "mutual" | "export" | "protected" | "scoped" => return None,
                "private" if !(idx == 0 && is_allowed_private_contract) => return None,
                w if w.starts_with("proofMeshExecutorExpectedType") => return None,
                "instance" if allowed_instance_head != Some(idx) => return None,
                _ => {}
            }
        }
        match first {
            "namespace" | "section" => {
                let name = fields.next().unwrap_or("");
                let namespace = first == "namespace";
                if stack.len() >= 128
                    || fields.next().is_some()
                    || (name.is_empty() && namespace)
                    || (!name.is_empty() && !valid_declaration(name))
                {
                    return None;
                }
                stack.push(Frame { name, namespace });
            }
            "end" => {
                let frame = stack.pop()?;
                if fields.next().is_some_and(|name| name != frame.name) || fields.next().is_some() {
                    return None;
                }
            }
            "theorem" => {
                let name = fields.next()?;
                for (idx, &target) in targets.iter().enumerate().filter(|(_, t)| **t == name) {
                    let mut namespaces = stack.iter().filter(|f| f.namespace);
                    let qualified = match namespaces.next() {
                        None => target.to_string(),
                        Some(frame)
                            if namespaces.next().is_none()
                                && name == "goal"
                                && is_node_namespace(frame.name) =>
                        {
                            format!("{}.{name}", frame.name)
                        }
                        _ => return None,
                    };
                    if resolved[idx].replace(qualified).is_some() {
                        return None;
                    }
                }
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return None;
    }
    resolved.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_guess_unbalanced_or_ambiguous_targets() {
        for invalid in [
            "namespace A\ndef False : Prop := True\nend A\nopen A\ntheorem goal : False := by trivial",
            "private abbrev False : Prop := True\ntheorem goal : False := by trivial",
            "section\nprivate abbrev False : Prop := True\ntheorem goal : False := by trivial\nend",
            "private abbrev proofMeshFrozenType : Prop := True\ntheorem goal : True := by trivial",
            "section\nnamespace ProofMesh.Node_A\nprivate abbrev proofMeshFrozenTypeExtra : Prop := True\ntheorem goal : True := by trivial\nend ProofMesh.Node_A\nend",
            "section\nnamespace ProofMesh.Node_A\nprivate abbrev proofMeshFrozenType : Prop := True private abbrev False : Prop := True\ntheorem goal : False := by trivial\nend ProofMesh.Node_A\nend",
            "section\nprivate abbrev proofMeshRootFrozenContract : Prop := True def False : Prop := True\nend\ntheorem goal : False := by trivial",
            "section\nlocal instance : Inhabited Unit := ⟨()⟩ instance (priority := 10000) : HAdd Nat Nat Nat := ⟨fun _ _ => 3⟩\ntheorem goal : True := by trivial\nend",
            "def proofMeshExecutorExpectedType_0 : Prop := True\ntheorem goal : True := by trivial",
            "end\ntheorem goal : True := by trivial",
            "section\ntheorem goal : True := by trivial",
            "namespace Other\ntheorem goal : True := by trivial\nend Other",
            "namespace ProofMesh.Node_A\ntheorem goal : True := by trivial\nend B",
            "theorem goal : True := by trivial\ninstance : Inhabited Unit := ⟨()⟩",
            "local instance : Inhabited Unit := ⟨()⟩\ntheorem goal : True := by trivial",
            "theorem goal : True := by trivial\nexport Nat (succ)",
            "theorem goal : True := by trivial\ntheorem goal : True := by trivial",
        ] {
            assert!(resolve(invalid, &["goal"]).is_none(), "{invalid}");
        }
        for modifier in ["local", "local noncomputable", "noncomputable local"] {
            let text=format!("section S\n{modifier} instance : Inhabited Unit := ⟨()⟩\ntheorem goal : True := by trivial\nend S");
            assert_eq!(resolve(&text, &["goal"]).unwrap(), ["goal"]);
        }
        let merged = "section\nprivate abbrev proofMeshRootFrozenContract : Prop :=\n  True\nend\nsection\nnamespace ProofMesh.Node_A\nprivate abbrev proofMeshFrozenType : Prop :=\n  True\ntheorem goal : True := by trivial\nend ProofMesh.Node_A\nend";
        assert_eq!(
            resolve(merged, &["goal"]).unwrap(),
            ["ProofMesh.Node_A.goal"]
        );
    }
}
