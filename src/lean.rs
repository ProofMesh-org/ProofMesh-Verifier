//! Shared data-only lane contract. A capability is never an admission grant.
//! BUILD_L1 and BUILD_L2 share the v1 capability but not a signed environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeanLane {
    L1,
    L1Glue,
    L1Draft,
    Axioms,
    L2,
    BuildL1,
    BuildL2,
    Certificate,
    Closure,
}

impl LeanLane {
    pub const ALL: [Self; 8] = [
        Self::L1,
        Self::L1Glue,
        Self::L1Draft,
        Self::Axioms,
        Self::L2,
        Self::BuildL1,
        Self::BuildL2,
        Self::Certificate,
    ];

    pub fn from_scope(capability: &str, environment: &str) -> Option<Self> {
        match capability {
            "lean4:l1" => Some(Self::L1),
            "lean4:l1-glue" => Some(Self::L1Glue),
            "lean4:l1-draft" => Some(Self::L1Draft),
            "lean4:axioms" => Some(Self::Axioms),
            "lean4:l2" => Some(Self::L2),
            "lean4:certificate" => Some(Self::Certificate),
            "lean4:closure-v1" => Some(Self::Closure),
            "lean4:module-build" => match environment.rsplit_once(':') {
                Some((base, "build-l1")) if !base.is_empty() => Some(Self::BuildL1),
                Some((base, "build-l2")) if !base.is_empty() => Some(Self::BuildL2),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L1Glue => "L1_GLUE",
            Self::L1Draft => "L1_MATHLIB",
            Self::Axioms => "AXIOMS",
            Self::L2 => "L2",
            Self::BuildL1 => "BUILD_L1",
            Self::BuildL2 => "BUILD_L2",
            Self::Certificate => "CERTIFICATE",
            Self::Closure => "CLOSURE_V1",
        }
    }

    pub fn capacity_lane(self) -> &'static str {
        match self {
            Self::L1 | Self::L1Glue => "L1",
            Self::L1Draft => "L1_MATHLIB",
            Self::Axioms => "AXIOMS",
            Self::L2 => "L2",
            Self::BuildL1 => "BUILD_L1",
            Self::BuildL2 => "BUILD_L2",
            Self::Certificate => "CERTIFICATE",
            Self::Closure => "CLOSURE_V1",
        }
    }

    pub fn capabilities(self) -> &'static [&'static str] {
        match self {
            Self::L1 => &["lean4:l1"],
            Self::L1Glue => &["lean4:l1-glue"],
            Self::L1Draft => &["lean4:l1-draft"],
            Self::Axioms => &["lean4:axioms"],
            Self::L2 => &["lean4:l2"],
            Self::BuildL1 | Self::BuildL2 => &["lean4:module-build"],
            Self::Certificate => &["lean4:certificate"],
            Self::Closure => &["lean4:closure-v1"],
        }
    }

    pub fn is_l1_family(self) -> bool {
        matches!(self, Self::L1 | Self::L1Glue | Self::L1Draft)
    }

    pub fn is_draft(self) -> bool {
        self == Self::L1Draft
    }

    pub fn is_build(self) -> bool {
        matches!(self, Self::BuildL1 | Self::BuildL2)
    }

    /// A build only references a deployed module. Proof targets come from
    /// the frozen signature and never from a command or executable argument.
    pub fn valid_target(self, target: Option<&str>, signatures: &[String]) -> bool {
        if self.is_l1_family() {
            return !signatures.is_empty() && target.is_none_or(valid_module_name);
        }
        if self == Self::Closure {
            return target.is_none() && signatures.len() == 1;
        }
        let Some(name) = target.filter(|name| valid_module_name(name)) else {
            return false;
        };
        if self.is_build() {
            return signatures.is_empty();
        }
        let [signature] = signatures else {
            return false;
        };
        if signature
            .strip_prefix("theorem ")
            .and_then(|s| s.split_whitespace().next())
            != Some(name)
            || !signature.contains(':')
        {
            return false;
        }
        if self == Self::Axioms {
            return true;
        }
        // Match the independently admitted executor's preflight namespace.
        let mut parts = name.split('.');
        let canonical = parts.next() == Some("Conjectures")
            && (0..2).all(|_| {
                parts.next().is_some_and(|part| {
                    part.starts_with(|c: char| c.is_ascii_uppercase())
                        && part.bytes().all(|b| b.is_ascii_alphanumeric())
                })
            })
            && parts.next().is_none();
        canonical
            && (self != Self::Certificate
                || signature
                    .strip_prefix(&format!("theorem {name} : "))
                    .is_some_and(|prop| !prop.trim().is_empty()))
    }
}

/// Size policy shared by data-only enqueue and local execution. A standalone
/// L1 glue theorem binds every child proposition and the parent in one
/// signature. Keep the old 128 × 16 KiB bound for multi-declaration jobs.
pub fn valid_signature_sizes(signatures: &[impl AsRef<str>], standalone_l1: bool) -> bool {
    let max_bytes = if standalone_l1 && signatures.len() == 1 {
        64 * 1024
    } else {
        16 * 1024
    };
    signatures.len() <= 128 && signatures.iter().all(|s| s.as_ref().len() <= max_bytes)
}

pub fn valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Bounds the exact comma-separated module declaration shared by the L1 scheduler.
pub fn valid_required_modules(modules: &std::collections::BTreeSet<String>) -> bool {
    modules.len() <= 128
        && modules.iter().map(String::len).sum::<usize>() + modules.len().saturating_sub(1) <= 8192
        && modules.iter().all(|m| valid_module_name(m))
}

fn push_masked_spaces(out: &mut String, c: char) {
    for _ in 0..c.len_utf8() {
        out.push(' ');
    }
}

fn is_ident_continue(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '\'' | '!' | '?')
}

/// Match a valid Lean 4 single-character literal (`'a'`, `'\''`, `'\xHH'`, `'\uHHHH'`).
/// Returns its byte length including quotes, or `0` for non-char apostrophes
/// such as Mathlib postfix primes `(f)'` or `'''`.
fn char_literal_len(text: &str) -> usize {
    let b = text.as_bytes();
    if b.first() != Some(&b'\'') {
        return 0;
    }
    let Some(first) = text[1..].chars().next() else {
        return 0;
    };
    if first == '\\' {
        match b.get(2) {
            Some(&b'x') => {
                if b.get(3).is_some_and(u8::is_ascii_hexdigit)
                    && b.get(4).is_some_and(u8::is_ascii_hexdigit)
                    && b.get(5) == Some(&b'\'')
                {
                    6
                } else {
                    0
                }
            }
            Some(&b'u') => {
                if b.get(3..7)
                    .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
                    && b.get(7) == Some(&b'\'')
                {
                    8
                } else {
                    0
                }
            }
            Some(&c) if c != b'\n' && c != b'\r' && b.get(3) == Some(&b'\'') => 4,
            _ => 0,
        }
    } else if matches!(first, '\'' | '\n' | '\r') {
        0
    } else {
        let end = 1 + first.len_utf8();
        if b.get(end) == Some(&b'\'') {
            end + 1
        } else {
            0
        }
    }
}

/// Canonical Lean 4 comment masker matching `Lean.Parser.Basic` (`Basic.lean:578-585`).
///
/// - At `depth == 0`, `/-` always consumes the 3rd character (`/-`, `/--`, `/-!`,
///   `/-/`, `/-/-`, etc.) before entering `finishCommentBlock 1`.
/// - At `depth > 0`, nested `/-` and closing `-/` consume 2 bytes.
/// - Unmatched `-/` at `depth == 0`, unterminated block comments, and unterminated
///   string / raw-string / French-quoted (`«...»`) literals fail closed (`None`).
/// - Every masked character (excluding `\n`) is replaced with `c.len_utf8()` ASCII
///   spaces so `masked.len() == source.len()` ALWAYS holds for UTF-8 sources.
/// - Returns `(masked, line_depths)` where `line_depths[idx]` is the block-comment
///   nesting depth at the end of 0-indexed line `idx`.
pub fn mask_comments_with_line_depths(source: &str) -> Option<(String, Vec<usize>)> {
    let bytes = source.as_bytes();
    let mut vis = String::with_capacity(source.len());
    let mut depths = Vec::new();
    let mut depth = 0usize;
    let mut line_comment = false;
    let mut prev: Option<char> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            vis.push('\n');
            line_comment = false;
            depths.push(depth);
            prev = Some('\n');
            i += 1;
            continue;
        }
        if line_comment {
            let c = source[i..].chars().next().unwrap();
            push_masked_spaces(&mut vis, c);
            prev = Some(c);
            i += c.len_utf8();
            continue;
        }
        if depth == 0 {
            if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
                line_comment = true;
                vis.push_str("  ");
                prev = Some('-');
                i += 2;
                continue;
            }
            if b == b'-' && bytes.get(i + 1) == Some(&b'/') {
                return None;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'-') {
                vis.push_str("  ");
                depth = 1;
                i += 2;
                let third = source[i..].chars().next()?;
                if third == '\n' {
                    vis.push('\n');
                    depths.push(depth);
                } else {
                    push_masked_spaces(&mut vis, third);
                }
                prev = Some(third);
                i += third.len_utf8();
                continue;
            }
            if b == b'r' && !prev.is_some_and(|p| is_ident_continue(p) || p == '»') {
                let mut j = i + 1;
                while bytes.get(j) == Some(&b'#') {
                    j += 1;
                }
                let hashes = j - (i + 1);
                if hashes >= 1 && bytes.get(j) == Some(&b'"') {
                    let mut close = String::with_capacity(1 + hashes);
                    close.push('"');
                    for _ in 0..hashes {
                        close.push('#');
                    }
                    let body_start = j + 1;
                    let rel = source[body_start..].find(&close)?;
                    let end = body_start + rel + close.len();
                    for ch in source[i..end].chars() {
                        vis.push(ch);
                        if ch == '\n' {
                            depths.push(0);
                        }
                    }
                    prev = Some('#');
                    i = end;
                    continue;
                }
            }
            if b == b'"' {
                vis.push('"');
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    let sc = source[i..].chars().next().unwrap();
                    vis.push(sc);
                    i += sc.len_utf8();
                    if sc == '\\' {
                        let esc = source[i..].chars().next()?;
                        vis.push(esc);
                        i += esc.len_utf8();
                        if esc == '\n' {
                            depths.push(0);
                        }
                    } else if sc == '"' {
                        closed = true;
                        break;
                    } else if sc == '\n' {
                        depths.push(0);
                    }
                }
                if !closed {
                    return None;
                }
                prev = Some('"');
                continue;
            }
            if b == b'\'' && !prev.is_some_and(is_ident_continue) {
                let len = char_literal_len(&source[i..]);
                if len > 0 {
                    vis.push_str(&source[i..i + len]);
                    prev = Some('\'');
                    i += len;
                    continue;
                }
            }
            let c = source[i..].chars().next().unwrap();
            if c == '«' {
                vis.push('«');
                i += '«'.len_utf8();
                let mut closed = false;
                while i < bytes.len() {
                    let qc = source[i..].chars().next().unwrap();
                    if qc == '\n' {
                        return None;
                    }
                    vis.push(qc);
                    i += qc.len_utf8();
                    if qc == '»' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return None;
                }
                prev = Some('»');
                continue;
            }
            vis.push(c);
            prev = Some(c);
            i += c.len_utf8();
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'-') {
            depth += 1;
            vis.push_str("  ");
            prev = Some('-');
            i += 2;
        } else if b == b'-' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            vis.push_str("  ");
            prev = Some('/');
            i += 2;
        } else {
            let c = source[i..].chars().next().unwrap();
            push_masked_spaces(&mut vis, c);
            prev = Some(c);
            i += c.len_utf8();
        }
    }
    depths.push(depth);
    debug_assert_eq!(vis.len(), source.len());
    (depth == 0).then_some((vis, depths))
}

/// Mask Lean 4 comments while preserving exact UTF-8 byte offsets (`masked.len() == source.len()`).
pub fn mask_comments(source: &str) -> Option<String> {
    mask_comments_with_line_depths(source).map(|(vis, _)| vis)
}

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

#[cfg(test)]
mod tests {
    use super::LeanLane::*;
    use super::{mask_comments, mask_comments_with_line_depths, strict_lean_tokens};

    #[test]
    fn signature_limits_count_bytes_and_only_expand_single_l1() {
        use super::valid_signature_sizes as valid;
        let mut wide = "α".repeat(32 * 1024);
        assert!(valid(&[wide.as_str()], true));
        assert!(!valid(&[wide.as_str()], false));
        assert!(!valid(&[wide.as_str(), "small"], true));
        wide.push('a');
        assert!(!valid(&[wide], true));
        let old_limit = "a".repeat(16 * 1024);
        assert!(valid(&[old_limit.as_str(); 128], true));
        assert!(valid(&[old_limit.as_str()], false));
        assert!(!valid(&["x"; 129], true));
    }

    #[test]
    fn builds_have_disjoint_environments_and_no_theorem_claims() {
        let lane = |e| super::LeanLane::from_scope("lean4:module-build", e);
        assert_eq!(lane("lean436:build-l1"), Some(BuildL1));
        assert_eq!(lane("lean436:build-l2"), Some(BuildL2));
        for bad in ["lean436", ":build-l2", "prod:build-l1-extra"] {
            assert_eq!(lane(bad), None);
        }
        assert!(BuildL1.valid_target(Some("Example.Module"), &[]));
        assert!(!BuildL2.valid_target(Some("../Example"), &[]));
        assert!(!BuildL1.valid_target(Some("Example"), &["theorem Example : True".into()]));
    }

    #[test]
    fn heavy_proof_targets_are_frozen_and_specific() {
        let target = Some("Conjectures.Demo.Test");
        let signature = ["theorem Conjectures.Demo.Test : True".into()];
        for lane in [Axioms, L2, Certificate] {
            assert!(lane.valid_target(target, &signature));
            assert!(!lane.valid_target(None, &signature));
            assert!(!lane.valid_target(Some("Conjectures.Demo.Other"), &signature));
            assert!(!lane.valid_target(target, &[]));
        }
        assert!(Axioms.valid_target(Some("goal"), &["theorem goal : True".into()]));
        assert!(!L2.valid_target(Some("goal"), &["theorem goal : True".into()]));
        assert!(!Certificate.valid_target(
            target,
            &["theorem Conjectures.Demo.Test (h : True) : True".into()]
        ));
        assert!(L1Draft.is_l1_family() && L1Draft.is_draft());
        assert!(L1Glue.is_l1_family() && !L1Glue.is_draft());
        assert_eq!(
            super::LeanLane::from_scope("lean4:l1-glue", "lean436"),
            Some(L1Glue)
        );
        assert_eq!(L1Glue.name(), "L1_GLUE");
        assert_eq!(L1Glue.capacity_lane(), "L1");
        assert!(L1Glue.valid_target(None, &["theorem goal : True".into()]));
        assert!(!L1Glue.valid_target(None, &[]));
        assert_eq!(
            super::LeanLane::from_scope("lean4:l1-draft", "lean436"),
            Some(L1Draft)
        );
        assert!(L1Draft.valid_target(None, &["theorem goal : True".into()]));
        assert!(!L1Draft.valid_target(None, &[]));
    }

    #[test]
    fn closure_is_an_explicit_non_draft_lane() {
        assert_eq!(
            super::LeanLane::from_scope("lean4:closure-v1", "lean436"),
            Some(Closure)
        );
        assert!(!Closure.is_l1_family());
        assert!(!Closure.is_draft());
        assert!(Closure.valid_target(None, &["theorem exported : True".into()]));
        assert!(!Closure.valid_target(
            Some("PmClosure.Consumer"),
            &["theorem exported : True".into()]
        ));
        assert!(!Closure.valid_target(None, &[]));
        assert_eq!(
            super::LeanLane::from_scope("lean4:closure-v1-extra", "lean436"),
            None
        );
    }

    #[test]
    fn verifier_lanes_contract_matches_lean_lanes_and_parity_capabilities() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../contracts/verifier-lanes-v1.json"))
                .expect("valid verifier-lanes-v1.json");
        assert_eq!(doc["schema_version"].as_u64(), Some(1));

        let lanes = doc["lean_lanes"].as_array().expect("lean_lanes array");
        assert_eq!(lanes.len(), super::LeanLane::ALL.len());
        for (entry, &lane) in lanes.iter().zip(super::LeanLane::ALL.iter()) {
            assert_eq!(entry["lane"].as_str(), Some(lane.name()));
            let cap = entry["capability"].as_str().expect("capability");
            assert_eq!(lane.capabilities(), &[cap]);
            assert_eq!(entry["capacity_lane"].as_str(), Some(lane.capacity_lane()));
            assert_eq!(entry["is_l1_family"].as_bool(), Some(lane.is_l1_family()));
            assert_eq!(entry["is_draft"].as_bool(), Some(lane.is_draft()));
            assert_eq!(
                entry["deployable_specialized"].as_bool(),
                Some(!lane.is_l1_family())
            );
            let env = match entry["build_tier"].as_str() {
                Some(tier) => format!("lean436:{tier}"),
                None => "lean436".to_owned(),
            };
            assert_eq!(super::LeanLane::from_scope(cap, &env), Some(lane));
        }

        let parity: Vec<&str> = doc["parity_capabilities"]
            .as_array()
            .expect("parity_capabilities array")
            .iter()
            .map(|v| v.as_str().expect("string capability"))
            .collect();
        assert_eq!(parity.as_slice(), crate::protocol::PARITY_CAPABILITIES);
        for lane in super::LeanLane::ALL {
            for cap in lane.capabilities() {
                assert!(parity.contains(cap), "missing {cap} in parity_capabilities");
            }
        }
    }

    #[test]
    fn mask_comments_matches_lean4_basic_578_585_rules() {
        // Depth-0 `/-` consumes the 3rd char: `/-/- -/` closes at `-/` leaving code visible!
        let bypass = "/-/- -/ theorem goal : False := sorry";
        let masked = mask_comments(bypass).expect("balanced");
        assert_eq!(masked.len(), bypass.len());
        assert!(masked.contains("theorem goal : False := sorry"));
        assert!(masked.starts_with("        theorem"));

        let import_bypass = "/-/- -/\nimport Evil\n-- -/";
        let (masked_imp, depths) = mask_comments_with_line_depths(import_bypass).expect("balanced");
        assert_eq!(masked_imp.len(), import_bypass.len());
        assert_eq!(depths, vec![0, 0, 0]);
        assert_eq!(masked_imp.lines().nth(1), Some("import Evil"));

        // `/--/` consumes 3rd char `-`, leaving `/` inside depth 1 -> unbalanced!
        assert_eq!(mask_comments("/--/ theorem x : True := trivial"), None);
        assert_eq!(mask_comments("/-/"), None);
        assert_eq!(mask_comments("/--/"), None);
        assert_eq!(mask_comments("/-!/"), None);
        assert_eq!(mask_comments("/-"), None);
        assert_eq!(mask_comments("-/"), None);
        assert_eq!(mask_comments("/- /-/- -/ -/"), None);

        // Single doc comment closed by `-/` (even after `--` inside block comment).
        let doc = "/--/ theorem x : True := trivial -- -/";
        let masked_doc = mask_comments(doc).expect("closed doc comment");
        assert_eq!(masked_doc.len(), doc.len());
        assert!(masked_doc.trim().is_empty());

        // Balanced edge cases per Basic.lean:578-585.
        for balanced in [
            "/-/-/",
            "/- /- -/ -/",
            "/- /--/ -/",
            "/--/- -/ -/",
            "/-! module doc -/",
            "/-- doc comment -/",
        ] {
            let m =
                mask_comments(balanced).unwrap_or_else(|| panic!("expected balanced: {balanced}"));
            assert_eq!(m.len(), balanced.len());
            assert!(m.trim().is_empty(), "{balanced:?} -> {m:?}");
        }
    }

    #[test]
    fn mask_comments_preserves_utf8_byte_lengths_and_offsets() {
        let src = concat!(
            "-- ∀ x : ℕ, ∃ y, x ≤ y → α\n",
            "/- α /- β ∀ ∃ → ≤ ℕ -/ γ -/\n",
            "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y := by\n",
            "  omega\n",
        );
        let masked = mask_comments(src).expect("balanced UTF-8 source");
        assert_eq!(masked.len(), src.len());
        let sig = "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y";
        let pos = masked.find(sig).expect("signature visible");
        assert_eq!(&src[pos..pos + sig.len()], sig);

        // 3rd char after depth-0 `/-` is multi-byte UTF-8 (`α`, 2 bytes).
        let third_utf8 = "/-α/- -/ -/ theorem ok : True := trivial";
        let m = mask_comments(third_utf8).expect("balanced");
        assert_eq!(m.len(), third_utf8.len());
        let p = m.find("theorem ok").unwrap();
        assert_eq!(&third_utf8[p..p + 10], "theorem ok");
    }

    #[test]
    fn mask_comments_handles_strings_chars_raw_strings_and_french_quotes() {
        // Regular string literals with escapes keep `--` and `/-` unmasked.
        let s = "def s := \"-- not \\\" /- comment\" -- real ∀ comment";
        let m = mask_comments(s).expect("balanced string");
        assert_eq!(m.len(), s.len());
        assert!(m.contains("\"-- not \\\" /- comment\""));
        assert!(!m.contains("real"));

        // Char literals (`'a'`, `'\''`, `'"'`) and postfix primes (`(f)'`, `'''`).
        let ch = "def a := 'a'\ndef q := '\\''\ndef d := '\"' -- masked\ndef p := (f)' + '''";
        let mch = mask_comments(ch).expect("balanced chars");
        assert_eq!(mch.len(), ch.len());
        assert!(mch.contains("'\"'"));
        assert!(mch.contains("'''"));
        assert!(!mch.contains("masked"));

        // French quotes `«...»` protect `--` and `/-` inside identifiers.
        let fq = "def «-- /-» : Nat := 1 -- tail";
        let mfq = mask_comments(fq).expect("balanced French quotes");
        assert_eq!(mfq.len(), fq.len());
        assert!(mfq.contains("«-- /-»"));
        assert!(!mfq.contains("tail"));

        // Unterminated string or French quote fails closed.
        assert_eq!(mask_comments("def s := \"unterminated"), None);
        assert_eq!(mask_comments("def «unterminated"), None);
        assert_eq!(mask_comments("def «no\nnewline»"), None);

        // Raw strings `r#"..."#` vs `r"..."` (`hashes == 0`).
        let raw = "def r1 := r#\"\" /- --\"# -- comment";
        let mraw = mask_comments(raw).expect("balanced raw string");
        assert_eq!(mraw.len(), raw.len());
        assert!(mraw.contains("r#\"\" /- --\"#"));
        assert!(!mraw.contains("comment"));
    }

    #[test]
    fn strict_lean_tokens_enforces_whole_word_add_commands() {
        assert!(strict_lean_tokens("theorem t : True := add_le_add").is_empty());
        assert!(strict_lean_tokens("def my_add_aesop_rules := 1").is_empty());
        for bad in [
            "local add_aesop_rules safe Foo",
            "scoped add_decl_doc foo",
            "open X in add_aesop_rules safe Foo",
            "/- -/ add_aesop_rules safe Foo",
            "-- add_decl_doc foo",
        ] {
            assert!(!strict_lean_tokens(bad).is_empty(), "{bad}");
        }
    }
}
