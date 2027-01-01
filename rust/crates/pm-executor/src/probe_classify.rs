//! Shared resource-limit and OOM/signal failure classification for both cold
//! `lean --stdin` probes and prewarmed `fork()` children.

pub(crate) const TIME_LIMIT: &str = "compiler process exceeded its sandbox time budget";
pub(crate) const THREAD_LIMIT: &str = "failed to create thread: Resource temporarily unavailable";
pub(crate) const MEMORY_LIMIT: &str = "Lean reached its configured memory limit (-M)";

// Match the verifier's direct process signals and the corresponding shell exit codes.
pub(crate) fn resource_failure_code(code: Option<i32>, diagnostic: &str) -> Option<&'static str> {
    match code {
        Some(137) => return Some("compiler process killed by sandbox OOM or SIGKILL (exit 137)"),
        Some(124 | 143) => return Some(TIME_LIMIT),
        Some(1 | 134) if thread_abort(diagnostic) => return Some(THREAD_LIMIT),
        Some(134) if diagnostic.lines().any(lean_memory_abort) => return Some(MEMORY_LIMIT),
        Some(134) if diagnostic.lines().any(bad_alloc_abort) => {
            return Some("compiler aborted with std::bad_alloc (out of memory)");
        }
        _ => {}
    }
    let text = diagnostic.to_ascii_lowercase();
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices("out of memory")
        .any(|(i, m)| !text[..i].ends_with(word) && !text[i + m.len()..].starts_with(word))
        .then_some("compiler reported out of memory")
}

// A source error quoting memory_exception is not a runtime abort.
fn lean_memory_abort(line: &str) -> bool {
    line.strip_prefix(concat!(
        "libc++abi: terminating due to uncaught exception of type lean::memory_exception: ",
        "excessive memory consumption detected at '",
    ))
    .and_then(|s| s.strip_suffix("' (potential solution: increase memory consumption threshold)"))
    .is_some_and(|site| !site.is_empty() && !site.contains(['\'', '\r']))
}

fn bad_alloc_abort(line: &str) -> bool {
    let trimmed = line.trim_end_matches('\r');
    trimmed
        == "libc++abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc"
        || trimmed == "terminate called after throwing an instance of 'std::bad_alloc'"
}

// Only accept the complete runtime report, never a quotation in a source
// diagnostic, extra output, or an unrelated EAGAIN.
fn thread_abort(diagnostic: &str) -> bool {
    let message = diagnostic.trim_end_matches(['\r', '\n']);
    message == THREAD_LIMIT
        || message.strip_prefix("lean::exception: ") == Some(THREAD_LIMIT)
        || message.strip_prefix(
            "libc++abi: terminating due to uncaught exception of type lean::exception: ",
        ) == Some(THREAD_LIMIT)
}
