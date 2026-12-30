#[path = "capacity_keepalive_tests/mod.rs"]
mod capacity_keepalive_tests;
#[path = "completion_compat.rs"]
mod completion_compat;
#[path = "contention_tests.rs"]
mod contention_tests;
#[path = "failover_tests.rs"]
mod failover_tests;
#[path = "probe_422_tests.rs"]
mod probe_422_tests;

// service/tests.rs loads this file by path.
include!("resource_http_tests/mod.rs");
