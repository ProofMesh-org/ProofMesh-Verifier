use super::{LEASE_ID_LEN, LEASE_ID_PREFIX, MAX_IDENTIFIER_LEN};

/// Canonical protocol identifier: `1..=128` ASCII bytes, starting with
/// `[A-Za-z0-9]`, containing only `[A-Za-z0-9_.:-]`, and forbidding `".."`.
pub fn is_valid_protocol_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=MAX_IDENTIFIER_LEN).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !value.contains("..")
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(c))
}

/// Validate protocol identifier strings (`1..=128` ASCII bytes).
pub fn is_valid_identifier(value: &str) -> bool {
    is_valid_protocol_identifier(value)
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Format an opaque, bounded lease identifier (`lease-<16 lowercase hex>`).
pub fn format_lease_id(seq: u64) -> String {
    format!("{LEASE_ID_PREFIX}{seq:016x}")
}

/// Parse and validate an opaque lease identifier, returning its sequence number.
pub fn parse_lease_id_seq(value: &str) -> Option<u64> {
    if value.len() != LEASE_ID_LEN {
        return None;
    }
    let hex = value.strip_prefix(LEASE_ID_PREFIX)?;
    if !hex
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let seq = u64::from_str_radix(hex, 16).ok()?;
    (seq >= 1).then_some(seq)
}

pub fn is_valid_lease_id(value: &str) -> bool {
    parse_lease_id_seq(value).is_some()
}
