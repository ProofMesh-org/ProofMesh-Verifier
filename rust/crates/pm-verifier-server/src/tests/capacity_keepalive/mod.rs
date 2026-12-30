use super::*;

mod lifecycle;
mod report_order;
mod runner;
mod stale_leases;

// Keep the test entry points here so their fully qualified names stay stable.
#[tokio::test]
async fn claim_start_payload_renew_complete_keep_capacity_alive_without_churn() {
    lifecycle::check_active_capacity().await;
}

#[tokio::test]
async fn stale_invalid_or_demoted_leases_never_extend_expired_capacity_and_draining_stays_zero() {
    stale_leases::check_expiry_and_draining().await;
}

#[tokio::test]
async fn stale_out_of_order_capacity_keepalive_never_overwrites_downgrade_or_draining_and_restart_recovers(
) {
    report_order::check_stale_reports_and_restart().await;
}
