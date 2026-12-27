fn space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

// Match the scoped resource options in guard.py. Valid options disappear
// from the token scan but their line breaks still count for diagnostics.
fn mask_options(value: &str, errors: &mut Vec<String>, first_line: usize) -> String {
    let mut masked = String::new();
    let mut cursor = 0;
    let mut counted = 0;
    let mut line = first_line;
    for (start, keyword) in value.match_indices("set_option") {
        let rest = &value[start + keyword.len()..];
        if !rest.starts_with(space) {
            continue;
        }
        let Some((name, rest)) = rest.trim_start_matches(space).split_once(space) else {
            continue;
        };
        let max = match name {
            "maxHeartbeats" => 400_000,
            "maxRecDepth" => 4_096,
            "synthInstance.maxSize" => 256,
            "synthInstance.maxHeartbeats" => 80_000,
            _ => continue,
        };
        let Some((digits, rest)) = rest.trim_start_matches(space).split_once(space) else {
            continue;
        };
        let Some(after) = rest.trim_start_matches(space).strip_prefix("in") else {
            continue;
        };
        if after.starts_with(ascii_word) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if !digits.parse::<u32>().is_ok_and(|n| (1..=max).contains(&n)) {
            line += value[counted..start].matches('\n').count();
            counted = start;
            errors.push(format!(
                "line {line}: set_option {name} {digits} out of allowed range [1, {max}]"
            ));
            continue;
        }
        masked.push_str(&value[cursor..start]);
        cursor = value.len() - after.len();
        masked.extend(value[start..cursor].matches('\n'));
    }
    masked.push_str(&value[cursor..]);
    masked
}

/// Strict single-file token rules, including comments. Unlike gap statements,
/// compiler inputs have not had compact modulo notation normalized.
pub fn strict_lean_tokens(source: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let masked = mask_options(source, &mut errors, 1).replace("@[local simp]", " ");
    for (idx, line) in masked.lines().enumerate() {
        let compact = line
            .as_bytes()
            .windows(2)
            .position(|w| ascii_word(w[0] as char) && w[1] == b'%');
        let token = forbidden_token(line);
        let token = match (compact, token) {
            (Some(i), Some(t)) if line.find(t).is_some_and(|pos| pos <= i) => t,
            (Some(i), _) => &line[i..i + 2],
            (_, Some(t)) => t,
            _ => continue,
        };
        let hint = if token.ends_with('%') {
            " (use Nat.mod a b instead of a%b)"
        } else {
            ""
        };
        errors.push(format!(
            "line {}: \"{token}\" is not allowed in a proof file (code or comment){hint}",
            idx + 1
        ));
    }
    errors
}

fn take_prefix(text: &str, matches: fn(char) -> bool) -> &str {
    let end = text.find(|c| !matches(c)).unwrap_or(text.len());
    &text[..end]
}

// guard.py's forbidden pattern mixes substring, prefix, suffix and whole-word
// rules. Its word boundaries here are ASCII even for Unicode Lean source.
fn forbidden_token(line: &str) -> Option<&str> {
    const SUBSTRINGS: &[&str] = &[
        "\"",
        "«",
        "»",
        "simproc",
        "builtin_",
        "native",
        "bv_decide",
        "ofReduce",
        "reduceNat",
        "reduceBool",
        "RealWorld",
        "BaseIO",
        "include_str",
        "notation",
        "polyrith",
        "initialize",
        "run_cmd",
        "run_tac",
        "run_elab",
        "run_meta",
        "by_elab",
        "unsafe",
        "sorry",
        "$(",
        "%[",
        "@[",
        "register_",
        "declare_",
        "lcProof",
        "lcUnreachable",
        "set_option",
        "binder_predicate",
        "unif_hint",
        "unseal",
        "compile_inductive",
        "irreducible_def",
    ];

    for (i, c) in line.char_indices() {
        let rest = &line[i..];
        if let Some(token) = SUBSTRINGS.iter().find(|s| rest.starts_with(**s)) {
            return Some(token);
        }
        if let Some(tail) = rest.strip_prefix("_root_") {
            if !tail.starts_with(ascii_word) {
                return Some("_root_");
            }
        }
        if ascii_word(c) && !line[..i].ends_with(ascii_word) {
            let name = take_prefix(rest, ascii_word);
            if matches!(
                name,
                "Lean"
                    | "System"
                    | "IO"
                    | "Elab"
                    | "Meta"
                    | "Lake"
                    | "FS"
                    | "Process"
                    | "EIO"
                    | "syntax"
                    | "attribute"
                    | "axiom"
                    | "opaque"
                    | "partial"
                    | "admit"
                    | "implemented_by"
                    | "extern"
                    | "prefix"
                    | "postfix"
                    | "variable"
                    | "add_aesop_rules"
                    | "add_decl_doc"
            ) {
                return Some(name);
            }
            for prefix in ["elab", "macro", "infix"] {
                if name.starts_with(prefix) {
                    return Some(prefix);
                }
            }
        }
        if let Some(cmd) = rest.strip_prefix('#') {
            let name = take_prefix(cmd, |c| c.is_ascii_lowercase() || c == '_');
            if name.len() >= 3 {
                return Some(&rest[..1 + name.len()]);
            }
        }
        if let Some(quote) = rest.strip_prefix("`(") {
            let name = take_prefix(quote, |c| c.is_ascii_lowercase());
            if !name.is_empty() && quote[name.len()..].starts_with('|') {
                return Some(&rest[..2 + name.len() + 1]);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUE_SAMPLE: &str = concat!(
        "import Mathlib\n",
        "\n",
        "theorem sum_mono_example (a b c d : ℕ) (h₁ : a ≤ b) (h₂ : c ≤ d) :\n",
        "    a + c ≤ b + d :=\n",
        "  add_le_add h₁ h₂",
    );

    fn assert_clean(source: &str) {
        assert_eq!(
            strict_lean_tokens(source),
            Vec::<String>::new(),
            "{source:?}"
        );
    }

    fn token_error(line: usize, token: &str) -> String {
        format!("line {line}: \"{token}\" is not allowed in a proof file (code or comment)")
    }

    fn assert_errors(source: &str, expected: &[(usize, &str)]) {
        let expected: Vec<String> = expected
            .iter()
            .map(|&(line, token)| token_error(line, token))
            .collect();
        assert_eq!(strict_lean_tokens(source), expected, "{source:?}");
    }

    #[test]
    fn allows_add_lemmas_and_similar_identifiers() {
        assert_clean(ISSUE_SAMPLE);
        for source in [
            "add_comm h₁ h₂",
            "add_α",
            "theorem comm_example (a b : Nat) : a + b = b + a :=\n  add_comm a b",
            concat!(
                "theorem mono (a b c d : Nat)\n",
                "  (h₁ : a ≤ b) (h₂ : c ≤ d) : a + c ≤ b + d := by\n",
                "  exact\n",
                "    add_le_add h₁ h₂",
            ),
            "my_add_aesop_rules",
            "add_aesop_rules_extra",
            "_add_decl_doc",
            "add_decl_doc_extra",
            "-- add_le_add h₁ h₂",
        ] {
            assert_clean(source);
        }
    }

    #[test]
    fn rejects_add_commands_whole_word_anywhere_with_exact_token_and_line() {
        assert_errors("add_aesop_rules safe Foo", &[(1, "add_aesop_rules")]);
        assert_errors("  add_decl_doc foo", &[(1, "add_decl_doc")]);
        assert_errors("add_decl_doc", &[(1, "add_decl_doc")]);
        assert_errors("local add_aesop_rules safe Foo", &[(1, "add_aesop_rules")]);
        assert_errors("scoped add_decl_doc foo", &[(1, "add_decl_doc")]);
        assert_errors(
            "open X in add_aesop_rules safe Foo",
            &[(1, "add_aesop_rules")],
        );
        assert_errors("/- -/ add_aesop_rules safe Foo", &[(1, "add_aesop_rules")]);
        assert_errors("-- add_aesop_rules safe Foo", &[(1, "add_aesop_rules")]);
        assert_errors("-- add_decl_doc foo", &[(1, "add_decl_doc")]);
        assert_errors(
            "import Mathlib\n\n  add_aesop_rules safe Foo",
            &[(3, "add_aesop_rules")],
        );
        assert_errors("/-- doc -/\nadd_decl_doc foo", &[(2, "add_decl_doc")]);
        assert_errors(
            "True\n\tadd_decl_doc\n  add_aesop_rules",
            &[(2, "add_decl_doc"), (3, "add_aesop_rules")],
        );
    }
}
