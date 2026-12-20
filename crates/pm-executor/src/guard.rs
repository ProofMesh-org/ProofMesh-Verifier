//! Text-only, single-file input and import-header checks from `proofmesh/guard.py`.
//! This phase does not authorize execution. Callers still need the full guard.
use std::collections::BTreeSet;

pub const MAX_PROOF_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_COMMUNITY_IMPORTS: usize = 32;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportHeader {
    /// In source order, including duplicates, matching the Python guard.
    pub imports: Vec<String>,
    /// Diagnostics from the single-file envelope and import policy only.
    pub errors: Vec<String>,
}

fn ascii_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Default `visible_source` semantics: mask nested and line comments, keeping
/// newlines and Unicode character positions. The import guard deliberately
/// uses the comment-only mode, including when looking at literal text.
pub(crate) fn mask_comments(source: &str) -> Option<String> {
    let mut visible = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut depth = 0;
    let mut line_comment = false;
    while let Some(c) = chars.next() {
        if c == '\n' {
            visible.push('\n');
            line_comment = false;
        } else if line_comment {
            visible.push(' ');
        } else if c == '/' && chars.peek() == Some(&'-') {
            chars.next();
            depth += 1;
            visible.push_str("  ");
        } else if c == '-' && chars.peek() == Some(&'/') {
            if depth == 0 {
                return None;
            }
            chars.next();
            depth -= 1;
            visible.push_str("  ");
        } else if depth != 0 {
            visible.push(' ');
        } else if c == '-' && chars.peek() == Some(&'-') {
            chars.next();
            line_comment = true;
            visible.push_str("  ");
        } else {
            visible.push(c);
        }
    }
    (depth == 0).then_some(visible)
}

fn import_line(line: &str) -> Option<&str> {
    let rest = line.trim_matches([' ', '\t']).strip_prefix("import")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let name = rest.trim_start_matches([' ', '\t']);
    name.split('.')
        .all(|part| {
            let mut chars = part.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(ascii_ident)
        })
        .then_some(name)
}

fn contains_import(line: &str) -> bool {
    line.match_indices("import").any(|(start, word)| {
        !line[..start].chars().next_back().is_some_and(ascii_ident)
            && !line[start + word.len()..]
                .chars()
                .next()
                .is_some_and(ascii_ident)
    })
}

fn base_import(name: &str) -> bool {
    matches!(name, "Mathlib" | "Main" | "Statements")
        || ["Mathlib.", "Lib.", "New."]
            .iter()
            .any(|p| name.starts_with(p))
}

/// Match the prefix of Python `check_lean_source(..., single_file=True)`
/// through its last import diagnostic. `None` disables the allowlist, as in
/// Python; an empty allowlist permits only baseline modules. Community limits
/// apply in both cases. An invalid limit is a caller configuration error.
pub fn check_import_header(
    source: &str,
    allowed: Option<&BTreeSet<String>>,
    target: Option<&str>,
    max_community_imports: usize,
) -> Result<ImportHeader, &'static str> {
    if !(1..=1024).contains(&max_community_imports) {
        return Err("max_community_imports must be an integer from 1 to 1024");
    }
    let mut result = ImportHeader::default();
    if source.is_empty() {
        result.errors.push("proof file is empty".into());
        return Ok(result);
    }
    if source.len() > MAX_PROOF_BYTES {
        result.errors.push(format!(
            "proof file exceeds {MAX_PROOF_BYTES} bytes (2 MiB)"
        ));
        return Ok(result);
    }
    if source.contains('\0') {
        result.errors.push("proof file holds a NUL byte".into());
    }
    let mut chars = source.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' && chars.peek() == Some(&'\n') {
            continue;
        }
        if matches!(c, '\0'..='\x08' | '\x0b'..='\x1f' | '\x7f') {
            result
                .errors
                .push("proof file holds control characters".into());
            break;
        }
    }
    let invisible = |c| {
        matches!(c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    if source.chars().any(invisible) {
        result
            .errors
            .push("proof file holds invisible or direction-changing characters".into());
    }
    let masked = mask_comments(source);
    if masked.is_none() {
        result
            .errors
            .push("unbalanced comment in proof file".into());
    }
    let mut header_lines = 0;
    for (idx, line) in masked.as_deref().unwrap_or(source).split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        // Python str.strip() also recognizes the four ASCII information separators.
        if !line
            .chars()
            .all(|c| c.is_whitespace() || matches!(c, '\x1c'..='\x1f'))
        {
            let Some(name) = import_line(line) else {
                break;
            };
            result.imports.push(name.to_owned());
            if let Some(allowed) = allowed {
                let listed = allowed.contains(name)
                    || (allowed.contains("ResearchSupport.GRH")
                        && name.starts_with("ResearchSupport.GRHSource."));
                if Some(name) == target || (!base_import(name) && !listed) {
                    result
                        .errors
                        .push(format!("line {}: import {name} is not allowed", idx + 1));
                }
            }
        }
        header_lines += 1;
    }
    let community: BTreeSet<_> = result
        .imports
        .iter()
        .filter(|name| name.starts_with("Conjectures."))
        .collect();
    if community.len() > max_community_imports {
        result.errors.push(format!(
            "community imports ({}) exceed limit of {max_community_imports}",
            community.len()
        ));
    }
    for (idx, line) in source.split('\n').enumerate().skip(header_lines) {
        if contains_import(line) {
            result.errors.push(format!(
                "line {}: the word \"import\" appears after the import header lines",
                idx + 1
            ));
        }
    }
    Ok(result)
}
