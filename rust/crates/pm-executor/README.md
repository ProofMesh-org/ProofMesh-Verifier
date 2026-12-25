# Local compiler adapters and probes

This crate implements the Linux L1, template, AXIOMS, Lake, overlay, L2, and certificate adapters (see [docs/TRUSTED_LEAN_LANES.md](../../../docs/TRUSTED_LEAN_LANES.md) for lane contracts and [docs/RESOURCE_BUDGET.md](../../../docs/RESOURCE_BUDGET.md) for `#35` / `#36` resource limits). These APIs require an independently admitted and isolated environment. Only use synthetic fixtures in the direct host tests. The caller supplies absolute paths and owns the trusted working directory. The process group receives an empty environment, anonymous stdin, an optional per-process `RLIMIT_AS` ceiling (Lean execution passes `UNLIMITED_ADDRESS_SPACE` and relies on `-M` heap limits plus container cgroup memory ceilings), a deadline, and a shared stdout/stderr budget. Cancellation and timeout terminate the group. Builds sharing a cache must use the same persistent lock path. Other operating systems return an unsupported error.

Run the lifecycle tests from the repository root with `cargo test --locked -p pm-executor`. To compare the same five fixtures with the Python verifier, set `PM_EXECUTOR_LEAN_BIN` to the absolute directory containing Lean and Lake 4.36.0, and `PM_EXECUTOR_PYTHON` to the Python interpreter. Run `cargo test --locked -p pm-executor --test lean_parity -- --ignored`. Only the valid declaration is accepted. The invalid proof, syntax error and placeholder are classified as Lean diagnostics.

### Full Python comparison

Use the [last Engine revision before the Python worker was retired](https://github.com/ProofMesh-org/ProofMesh/tree/05d53faa8c4778925dfb055ba56dea83df8ca566) as the reference.
Set `PYTHONPATH` to that checkout and set both variables above. Run the four opt-in comparisons with

```sh
cargo test --locked -p pm-executor --no-fail-fast \
  --test baseline --test lean_parity --test overlay --test verification \
  -- --ignored --test-threads=1
```

The deliberately unfinished `exact (` fixture reaches the following command.
The comparison checks the Python `#print` and Rust `section` tokens separately
and requires matching source positions, rejection flags and remaining diagnostics.
Other fixtures retain their exact comparison.

## Trusted baseline probes on Linux

`run_baseline_probe` takes the existing `LeanProbe`, limits and cancellation flag and a `TrustedBaseline` supplied by the operator. It checks the canonical `leanprover/lean4:vX.Y.Z` (or `-rcN`) pin, SHA-256 of the exact manifest bytes, and the deployed revision when published. Revision precedence follows the Python verifier: `PROOFMESH_PROJECT_REVISION`, then `PROOFMESH_IMAGE_REVISION`, then `.proofmesh-revision`. A missing revision marker supplies no revision evidence and is accepted for Python compatibility. An unreadable marker fails the check.

The compiler prints `Lean.versionString` during the same invocation that performs the axiom audit. A mismatch or missing measurement is an environment fault. A checked result needs a successful exit and the exact target's accepted axiom report. A placeholder or unapproved axiom fails. Supply a trusted executable and source and hold the workspace immutable for the entire call. This check covers deployment metadata and trusted probe outputs; submission guards, package-content attestation, artifact locking and Worker admission remain the caller's responsibility.

The standard test suite checks missing metadata, byte-level manifest drift, revision mismatch, and incomplete compiler evidence. The following optional test compares Lean 4.36.0 with the Python baseline, self-check and guarded verifier on valid proofs, a rejected proof, a placeholder and an unapproved axiom. It also checks a synthetically incorrect compiler pin.

```sh
PM_EXECUTOR_LEAN_BIN=/absolute/path/to/lean-4.36.0/bin \
  cargo test --locked -p pm-executor --test baseline -- --ignored
```

## Single-file source and import preflight

`guard::check_import_header` inspects UTF-8 text without launching Lean or reading a workspace. It reports single-file size and character errors, ordered imports (including duplicates), and import-policy diagnostics. Use `Some(&allowlist)` and the expected target module to enable allowlist and self-import checks. As in the Python guard, `None` disables those checks. The distinct community-import limit applies either way.

An empty error list covers only this phase. Forbidden tokens, scoped options, theorem and signature checks, fragment hygiene, and multi-file final submission policy still belong to the full guard. The preflight is independent of compiler execution and admission. Run `cargo test --locked -p pm-executor --test guard` for synthetic cases. Set `PM_GUARD_REFERENCE_PYTHON=python3` to compare the same inputs with `proofmesh.guard.check_lean_source` in single-file mode. The comparison checks the import sequence and ordered error strings; it never executes the text as Lean.
