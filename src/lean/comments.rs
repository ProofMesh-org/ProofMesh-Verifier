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
