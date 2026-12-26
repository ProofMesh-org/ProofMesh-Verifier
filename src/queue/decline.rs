use super::{is_valid_identifier, QueueError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const BACKOFF_SECS: u64 = 30;
// Bound raw configuration identifiers to 8 × 128 bytes per worker and job.
const MAX_EXCLUDED_CONFIGS: usize = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decline {
    pub(super) lease_id: String,
    retry_at: u64,
    // Keep the original slot so older snapshots retain their exclusion.
    excluded_config: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    other_excluded_configs: BTreeSet<String>,
    // A legacy exclusion without a count represents one permanent decline.
    // Explicit zero breaks the streak without forgetting the exclusions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) count: Option<u32>,
}

impl Decline {
    pub(super) fn valid(&self) -> bool {
        self.other_excluded_configs.len() < MAX_EXCLUDED_CONFIGS
            && self
                .other_excluded_configs
                .iter()
                .all(|id| is_valid_identifier(id))
            && match &self.excluded_config {
                Some(id) => is_valid_identifier(id) && !self.other_excluded_configs.contains(id),
                None => self.other_excluded_configs.is_empty(),
            }
    }

    pub(super) fn eligible(&self, config: Option<&str>, now: u64) -> bool {
        now >= self.retry_at
            && self.excluded_config.as_deref().is_none_or(|first| {
                config.is_some_and(|id| id != first && !self.other_excluded_configs.contains(id))
            })
    }

    pub(super) fn record(
        previous: Option<Self>,
        lease: &str,
        now: u64,
        incompatible: Option<&str>,
    ) -> Result<Self, QueueError> {
        // Build the replacement before refunding the attempt or clearing the lease.
        let mut next = previous.unwrap_or_default();
        next.lease_id = lease.into();
        if let Some(id) = incompatible {
            let count = if next.excluded_config.is_some() {
                next.count.unwrap_or(1).saturating_add(1)
            } else {
                1
            };
            if next.excluded_config.get_or_insert_with(|| id.into()) != id {
                next.other_excluded_configs.insert(id.into());
                if next.other_excluded_configs.len() >= MAX_EXCLUDED_CONFIGS {
                    return Err(QueueError::CapacityExceeded("excluded_configs"));
                }
            }
            next.count = Some(count);
        } else {
            next.count = Some(0);
        }
        next.retry_at = if next.count == Some(1) {
            now
        } else {
            now.saturating_add(BACKOFF_SECS)
        };
        Ok(next)
    }
}
