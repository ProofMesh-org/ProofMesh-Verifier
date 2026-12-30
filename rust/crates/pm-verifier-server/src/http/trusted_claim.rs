use crate::auth::WorkerIdentity;
use std::collections::BTreeSet;

mod eligibility;
mod selection;
mod transaction;

pub(super) use selection::count_trusted_submitters;
pub(super) use transaction::claim_trusted;

/// Keep both scans bound to the same freshly authenticated identity and
/// capabilities. Each scan gets its own queue-consistent submitter snapshot.
pub(super) struct TrustedFilter {
    pub(super) identity: WorkerIdentity,
    pub(super) modules: BTreeSet<String>,
    pub(super) resources: Option<(String, bool, u64)>,
}

/// Checks shared by a live claim and the search for a larger retry tier.
/// No sidecar reads while inspecting borrowed registry entries.
pub(super) struct TrustedPlacement<'a> {
    pub(super) id: &'a str,
    pub(super) member: Option<&'a str>,
    pub(super) modules: &'a BTreeSet<String>,
    pub(super) config: Option<&'a str>,
}
