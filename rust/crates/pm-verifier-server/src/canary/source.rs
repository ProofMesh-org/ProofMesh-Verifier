use pm_verifier_contract::lean::mask_comments;

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Mask Lean comments via the canonical UTF-8-byte-preserving lexer in
/// `pm_verifier_contract::lean::mask_comments`, rejecting NUL bytes and
/// ambiguous Lean 4 comment-nesting sequences (`/-/`, `/-/-`, `/--/`, `/-!/`)
/// fail-closed for canary corpus safety.
pub(super) fn mask_canary_comments(source: &str) -> Option<String> {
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
pub(super) fn randomize_node_namespace(source: &str, rand_hex: &str) -> Option<String> {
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
pub(super) fn locate_top_level_theorem(source: &str, sig: &str) -> Option<(usize, usize, usize)> {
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
