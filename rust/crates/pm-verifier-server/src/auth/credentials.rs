use axum::http::{header, HeaderMap, StatusCode as Code};
use serde_json::Value;

pub fn extract_bearer(headers: &HeaderMap) -> Result<&str, Code> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|tok| !tok.is_empty())
        .ok_or(Code::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(Code::UNAUTHORIZED);
    }
    Ok(value)
}

pub fn parse_health_identity(health: &Value) -> Result<(String, bool), Code> {
    if health.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(Code::UNAUTHORIZED);
    }
    let member_id = health
        .get("member_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or(Code::FORBIDDEN)?
        .to_owned();

    let mut roles = Vec::new();
    if let Some(arr) = health.get("roles").and_then(Value::as_array) {
        for item in arr {
            if let Some(role) = item.as_str() {
                roles.push(role.to_ascii_lowercase());
            }
        }
    }
    if let Some(role) = health.get("role").and_then(Value::as_str) {
        let lower = role.to_ascii_lowercase();
        if !roles.contains(&lower) {
            roles.push(lower);
        }
    }

    let trusted = roles.iter().any(|r| r == "trusted_verifier");
    let draft = roles
        .iter()
        .any(|r| r == "draft_verifier" || r == "verifier");
    if !trusted && !draft {
        return Err(Code::FORBIDDEN);
    }
    Ok((member_id, trusted))
}
