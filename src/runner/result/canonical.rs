use crate::runner::{write_canonical_json, JsonVal};
use std::collections::BTreeMap;

pub(super) fn core_bytes(mut map: BTreeMap<String, JsonVal>, input_len: usize) -> Vec<u8> {
    // Lexeme-preserving canonical core payload for `result_sha256`:
    // drop `result_sha256` and `metrics.duration_ms`, sort object keys by Unicode scalar
    // value (`BTreeMap`) and `artifacts` by `name`.
    map.remove("result_sha256");
    if let Some(JsonVal::Object(metrics_map)) = map.get_mut("metrics") {
        metrics_map.remove("duration_ms");
    }
    if let Some(JsonVal::Array(items)) = map.get_mut("artifacts") {
        items.sort_by(|a, b| {
            let name_a = a
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let name_b = b
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            name_a.cmp(name_b)
        });
    }
    let mut core_bytes = Vec::with_capacity(input_len);
    write_canonical_json(&JsonVal::Object(map), &mut core_bytes);
    core_bytes
}
