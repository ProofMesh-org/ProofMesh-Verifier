# Local Lean closure lane

This experimental Linux lane requires an explicitly provisioned trusted server and
static worker with matching `PM_VERIFY_CAPABILITY=lean4:closure-v1` and environment.
Use the existing specialized worker isolation, role tokens, deployed Lean/Lake
baseline and receipt key. Provision `PM_CLOSURE_CACHE` as an absolute canonical
0700 directory owned by the worker, outside the project. Do not share this
directory with submitters or another trust domain. Never distribute its files.

The v1 request digest covers the exact UTF-8 JSON string in the source field.
See `tests/closure.json` for a synthetic example. The caller must additionally
supply toolchain, manifest (lake-manifest.json SHA-256) and revision matching
the measured local baseline. The policy, Host snapshot digest, static allowlist,
ordered source modules, direct dependencies, consumer and frozen signature are
inside the document. The executor checks the redundant outer signature and
allowlist and permits neither a target path nor draft mode. Scope headers and
data-only payload fetch are mandatory. Only the trusted Host may submit plans.
The worker cannot infer node eligibility or authorship from the snapshot hash.

Every direct dependency must precede the module. Names are reserved flat
PmClosure identifiers. The compiler search path includes the complete ancestry.
The local key covers source, ancestor versions and artifact digests plus the
existing overlay runtime baseline. The lane assumes an immutable project
baseline, with no independent mutable extension builds. Increment the project
revision or manifest pin on environment changes. Guard checks run before
preparation. The existing final probe audits the frozen consumer and reachable
axioms. No separate certificate is issued for intermediate declarations.
The HMAC receipt carries the ordered artifact digest in detail. A cache hit
alone cannot produce a pass. Corruption fails closed. Quarantine and replace
the private cache while the worker is stopped. A generated consumer diagnostic
returns an infrastructure failure, never a contributor rejection. After three
retained failed Host request IDs, recovery requires a new frozen generation.
A passing closure receipt still requires an independent whole-file preflight.

## Reproduction

Run the following from this repository, using absolute binary paths and Lean
4.36.0. Set PM_CLOSURE_FIXTURE to a Host-exported diamond to substitute it
for the built-in fixture. The Rust test counts successful dependency compiler
invocations and checks branch invalidation, cache reversion, stale baseline
and corruption. The test is guarded by the `closure-e2e` feature, so the
default workspace suite runs without Lean; enabling the feature requires
`PM_EXECUTOR_LEAN_BIN` and fails if it is missing.

```sh
cargo build -p pm-verifier-server -p pm-worker
PM_EXECUTOR_LEAN_BIN="$LEAN_BIN" PM_CLOSURE_BENCH=1 cargo test -p pm-executor --features closure-e2e --test closure -- --nocapture
python3 tests/service_e2e.py "$BIN/pm-verifier-server" "$BIN/pm-worker" "$LEAN_BIN/lean"
```

A single WSL Debian run with two disjoint four-node cold jobs took 14.23 s
under one cache root and 5.49 s with separate roots. The comparison includes
compiler startup, OS caching and scheduling. It does not isolate lock wait
time or predict production throughput. The exclusive lock also protects
abandoned staging recovery. Keep it until staging ownership and recovery
can safely operate per key. Separate roots duplicate storage and builds.

Roll back by disabling closure dispatch first, draining this queue and
stopping only its worker and server. Legacy L1 and draft lanes have no
closure capability. No storage migration is required.
