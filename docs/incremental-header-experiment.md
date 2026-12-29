# Incremental Mathlib header experiment (#57)

This is an ignored, opt-in experiment for Lean 4.36.0's `--incr-header-save`
and `--incr-load` flags, which Lean labels `EXPERIMENTAL`. It does not change
the verifier's normal path or production defaults.

The fork-based warm-parent path does not pass the real runtime gate. On the
pinned Lean release, `scripts/check_prewarm_parent.sh` observed two threads both
before and after importing `Init` (169 ms), `Mathlib.Data.Nat.Prime.Basic`
(1,118 ms), and `Mathlib` (5,999 ms), despite `LEAN_NUM_THREADS=0`. That native
probe calls its function directly without `lean_run_main`; the extra thread is
present independently of the CLI main thread. `LEAN_MAIN_USE_THREAD=0` did not
change its `Init` result.

## Experiment

[`incremental_header_experiment.rs`](../rust/crates/pm-executor/tests/incremental_header_experiment.rs)
requires Lean/Lake 4.36.0 and the pinned Mathlib v4.36.0 checkout
`fc4f59e577feb1a4956671bc04ac18aaaf8cd842` (manifest SHA-256
`11887e45895bc6c521059db7957e78e9fd7aec1884e8c931db4a42be6c1af9b5`). It
creates a temporary snapshot from the fixed header `import Mathlib`, generates
the matching `.deps` file, marks both files read-only, then builds a temporary
wrapper around the same trusted Lean binary. No snapshot path comes from the
caller.

The test calls real `Verifier::verify` for a valid theorem, a false theorem,
and a theorem under `import Init` that attempts to use a Mathlib-only name. It
runs the same `check_environment` preflight on both sides, alternates run order,
and compares verdict, guard/compiler results, execution class, full diagnostic,
and error digest. The verifier still performs its frozen-signature and
`#print axioms` checks. It checks the snapshot and `.deps` hashes after use.

The files are only marked read-only and checked for changes; this is not an
isolation boundary because the same UID could change permissions. The inputs
are trusted synthetic cases. The `Init` case forces the wrapper to pass a
Mathlib snapshot and tests one attempted cross-header use. It does not establish
that arbitrary snapshot/header combinations are safe. The test exercises only
`SandboxPolicy::Direct { readonly_stdin: true }`, not Bubblewrap or a production
service.

## Reproduce

```sh
git clone --depth 1 --branch v4.36.0 https://github.com/leanprover-community/mathlib4.git /tmp/mathlib4
export PATH=/tmp/lean-4.36.0-linux/bin:$PATH
export XDG_CACHE_HOME=/tmp/mathlib-cache-home
cd /tmp/mathlib4
lake exe cache get
git rev-parse HEAD > .proofmesh-revision
```

From the verifier checkout:

```sh
export PM57_MATHLIB_DIR=/tmp/mathlib4
export PM57_LEAN_BIN=/tmp/lean-4.36.0-linux/bin/lean
export PM57_LAKE_BIN=/tmp/lean-4.36.0-linux/bin/lake
export PM57_EXPERIMENT_RUNS=5
cargo test --locked -p pm-executor --test incremental_header_experiment -- --ignored --nocapture
```

The normal workspace CI compiles this ignored test but does not run the Mathlib
experiment. No snapshot is persisted in the checkout.

## Measurements

The machine had five visible CPUs (four-CPU cgroup quota) and a 16 GiB memory
cgroup. Direct Lean CLI samples used `-M 8192 -j 1`, identical stdin within each
pair, and one unmeasured warm-up per import to keep OS file pages warm. `LEAN_PATH`
was resolved once through the pinned Lake environment; measured samples exclude
preflight time. Wall P50 is the usual median, P95 uses nearest rank, and RSS is
Linux child `ru_maxrss`.

A 20-sample cold-process import baseline measured `Mathlib` at 4,117 ms P50 /
5,153 ms P95 and 7,296,022 / 7,296,460 KiB peak RSS. With identical
full-Mathlib stdin and the header snapshot, the 10-sample direct CLI pair
measured 4,057 / 5,650 ms and 7,289,744 / 7,290,176 KiB without the snapshot,
versus 1,243 / 2,677 ms and 4,385,778 / 4,514,880 KiB with `--incr-load`. The
paired saving was 2,712 ms P50 (range 1,083–4,449 ms). Snapshot generation took
17.0 seconds and produced a 238,622,738-byte snapshot plus a 6,066,851-byte
`.deps` file; both hashes stayed unchanged in the paired run.

The final real `Verifier::verify` integration test ran five pairs per case after
the same preflight. For the valid theorem, cold/snapshot P50/P95 was
5,130/6,448 ms versus 1,507/2,007 ms; RSS was 7,106,800/7,107,244 KiB versus
3,644,720/3,646,004 KiB. The paired saving was 3,580 ms P50 and 5,142 ms P95.
For the false theorem, cold/snapshot P50/P95 was 4,208/6,290 ms versus
1,749/4,382 ms; RSS was 7,108,096/7,108,592 KiB versus 3,648,596/3,760,796
KiB. All paired verdicts, classes, full diagnostics, and error digests matched.
The mismatched header stayed rejected with the same diagnostic, but the
snapshot wrapper was slower (2,328 ms cached P50 versus 296 ms plain), with RSS
3,981,964/3,987,116 KiB cached versus 474,512/475,020 KiB plain.
This final test generated a 238,621,546-byte snapshot and a 6,066,851-byte
`.deps` file; their hashes did not change during reads.

This demonstrates a measurable benefit for one fixed trusted header. It does
not establish production snapshot provisioning or promotion tied to the toolchain,
manifest, project revision, and exact imports, nor Bubblewrap parity. Those
remain necessary before any production use.
