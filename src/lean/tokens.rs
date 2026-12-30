fn lean_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn lean_ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn mask_allowed_set_options(value: &str, errors: &mut Vec<String>, first_line: usize) -> String {
    let mut masked = String::new();
    let mut cursor = 0;
    let mut counted = 0;
    let mut line = first_line;
    for (start, keyword) in value.match_indices("set_option") {
        let rest = &value[start + keyword.len()..];
        if !rest.starts_with(lean_space) {
            continue;
        }
        let Some((name, rest)) = rest.trim_start_matches(lean_space).split_once(lean_space) else {
            continue;
        };
        let max = match name {
            "maxHeartbeats" => 400_000,
            "maxRecDepth" => 4_096,
            "synthInstance.maxSize" => 256,
            "synthInstance.maxHeartbeats" => 80_000,
            _ => continue,
        };
        let Some((digits, rest)) = rest.trim_start_matches(lean_space).split_once(lean_space)
        else {
            continue;
        };
        let Some(after) = rest.trim_start_matches(lean_space).strip_prefix("in") else {
            continue;
        };
        if after.starts_with(lean_ascii_word) || !digits.bytes().all(|b| b.is_ascii_digit()) {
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

fn take_prefix(text: &str, matches: fn(char) -> bool) -> &str {
    let end = text.find(|c| !matches(c)).unwrap_or(text.len());
    &text[..end]
}

fn forbidden_lean_token(line: &str) -> Option<&str> {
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
            if !tail.starts_with(lean_ascii_word) {
                return Some("_root_");
            }
        }
        if lean_ascii_word(c) && !line[..i].ends_with(lean_ascii_word) {
            let name = take_prefix(rest, lean_ascii_word);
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

/// Strict single-file Lean token guard (code and comments), shared with
/// `pm-verifier-server` (e.g. canary corpus admission) and `pm-verifier-domain`.
pub fn strict_lean_tokens(source: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let masked = mask_allowed_set_options(source, &mut errors, 1).replace("@[local simp]", " ");
    for (idx, line) in masked.lines().enumerate() {
        let compact = line
            .as_bytes()
            .windows(2)
            .position(|w| lean_ascii_word(w[0] as char) && w[1] == b'%');
        let token = forbidden_lean_token(line);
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
