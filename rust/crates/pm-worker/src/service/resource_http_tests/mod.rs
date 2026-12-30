use super::*;
use std::sync::mpsc;

// Keep the existing test names by sharing this module across files.
include!("fixtures.rs");
include!("admission.rs");
include!("drain_before_start.rs");
include!("drain_active_job.rs");
include!("renew_and_complete.rs");
include!("shutdown_deadlines.rs");
include!("response_failures.rs");
include!("module_measurement.rs");
include!("lease_expiry.rs");
