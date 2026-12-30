/// Admission depends on permitted imports even when the submitted text does
/// not currently use them. Callers with missing metadata must assume Mathlib.
pub fn needs_mathlib<'a>(imports: impl IntoIterator<Item = &'a String>) -> bool {
    imports
        .into_iter()
        .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
}

/// Conservative Mathlib detection over both declared imports and comment-masked
/// Lean source. Callers with missing metadata or unbalanced comments assume Mathlib.
pub fn needs_mathlib_in_source<'a>(
    source: &str,
    imports: impl IntoIterator<Item = &'a String>,
    metadata_known: bool,
) -> bool {
    if !metadata_known {
        return true;
    }
    if needs_mathlib(imports) {
        return true;
    }
    let Some(visible) = crate::lean::mask_comments(source) else {
        // An invalid source must never be admitted with an understated heap.
        return true;
    };
    visible.lines().any(|line| {
        let line = line.trim_start();
        line.strip_prefix("import")
            .and_then(|rest| rest.strip_prefix([' ', '\t']))
            .is_some_and(|rest| {
                rest.split_whitespace()
                    .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
            })
    })
}

/// Conservatively inspect module and consumer Lean source inside closure JSON.
pub fn closure_needs_mathlib(source: &str) -> bool {
    fn has_mathlib(src: &str) -> bool {
        needs_mathlib_in_source(src, std::iter::empty(), true)
    }
    serde_json::from_str::<serde_json::Value>(source).is_ok_and(|value| {
        let Some(doc) = value.as_object() else {
            return false;
        };
        doc.get("policy").and_then(serde_json::Value::as_str) == Some("closure-v1")
            && (doc
                .get("modules")
                .and_then(serde_json::Value::as_array)
                .is_none_or(|modules| {
                    modules.iter().any(|module| {
                        module
                            .get("source")
                            .and_then(serde_json::Value::as_str)
                            .is_none_or(has_mathlib)
                    })
                })
                || doc
                    .get("consumer")
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(has_mathlib))
    })
}
