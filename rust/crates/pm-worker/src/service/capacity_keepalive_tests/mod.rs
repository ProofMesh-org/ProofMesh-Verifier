use super::*;
use crate::service::capacity_keepalive::{
    announce_capacity, compute_capacity_keepalive_interval, CapacityKeepalive,
    CapacityKeepaliveLoop, KeepaliveStep, CAPACITY_SEQ_HEADER,
};

fn parse_seq_header(raw: &str) -> (&str, u64) {
    let (boot_id, seq) = raw.split_once(':').expect("expected <boot_id>:<seq>");
    assert!(!boot_id.is_empty());
    assert!(boot_id.bytes().all(|b| b.is_ascii_alphanumeric()));
    (boot_id, seq.parse::<u64>().expect("numeric seq"))
}

// Keep the existing test names by sharing this module across files.
include!("refresh_and_renewal.rs");
include!("drain_and_ordering.rs");
include!("tres_negotiation.rs");
