#!/bin/sh
# Synthetic Lean fixture for LEAN_PATH cache tests. Records LEAN_PATH to lean.paths.
set -eu
printf '%s\n' "${LEAN_PATH:-}" >> lean.paths
body=$(/bin/cat)
case "$body" in
  *proofMeshSelfcheck*) printf '%s\n' "'proofMeshSelfcheck' does not depend on any axioms" ;;
  *) printf '%s\n' "'goal' depends on axioms: [propext]" ;;
esac
printf '%s\n' 'ProofMeshSelfcheckLean:4.36.0'
