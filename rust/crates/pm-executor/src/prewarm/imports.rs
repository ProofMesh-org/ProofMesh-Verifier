use crate::guard;
use std::collections::BTreeSet;

/// Checks whether `source` is eligible for a parent prewarmed with
/// `prewarm_imports` (sorted, non-empty).
///
/// If eligible, returns a transformed source where every leading `import <mod>`
/// line is replaced by an empty line (preserving exact 1-based line numbers for
/// `<stdin>:L:C` diagnostics and frozen-binding insertion).
/// Returns `None` if imports do not match `prewarm_imports` exactly or if any
/// import line contains comments or unexpected trailing tokens (fail-closed to
/// cold `lean --stdin`).
pub fn strip_exact_prewarm_imports(source: &str, prewarm_imports: &[String]) -> Option<String> {
    if prewarm_imports.is_empty() {
        return None;
    }
    let header =
        guard::check_import_header(source, None, None, guard::MAX_COMMUNITY_IMPORTS).ok()?;
    if !header.errors.is_empty() || header.imports.is_empty() {
        return None;
    }
    let expected: BTreeSet<&str> = prewarm_imports.iter().map(String::as_str).collect();
    let actual: BTreeSet<&str> = header.imports.iter().map(String::as_str).collect();
    if actual != expected {
        return None;
    }

    let (masked, line_depths) = guard::mask_comments_with_line_depths(source)?;
    let raw_lines: Vec<&str> = source.split_inclusive('\n').collect();
    let masked_lines: Vec<&str> = masked.split('\n').collect();
    let mut out = String::with_capacity(source.len());
    let mut in_header = true;
    let mut stripped_count = 0usize;

    for (idx, raw_chunk) in raw_lines.iter().enumerate() {
        if !in_header {
            out.push_str(raw_chunk);
            continue;
        }
        let depth = *line_depths.get(idx)?;
        let vis = masked_lines.get(idx).copied().unwrap_or("").trim();
        if vis.is_empty() {
            out.push_str(raw_chunk);
            continue;
        }
        if vis
            .strip_prefix("import")
            .is_some_and(|rest| rest.starts_with([' ', '\t']))
        {
            // Refuse to strip if a comment or extra content shares this line.
            if depth != 0 {
                return None;
            }
            let raw_trimmed = raw_chunk.trim_end_matches(['\r', '\n']).trim();
            let mut parts = raw_trimmed.split_whitespace();
            if parts.next() != Some("import") {
                return None;
            }
            let mut mods_on_line = 0usize;
            for name in parts {
                if !expected.contains(name) {
                    return None;
                }
                mods_on_line += 1;
            }
            if mods_on_line == 0 {
                return None;
            }
            stripped_count += mods_on_line;
            if raw_chunk.ends_with('\n') {
                out.push('\n');
            }
        } else {
            in_header = false;
            out.push_str(raw_chunk);
        }
    }

    if stripped_count != header.imports.len() {
        return None;
    }
    Some(out)
}
