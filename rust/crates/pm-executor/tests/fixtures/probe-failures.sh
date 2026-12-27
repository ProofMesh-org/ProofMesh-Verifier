#!/bin/sh
# Only emit fixed compiler evidence. Never execute the input.
set -eu
printf "%s\n" "'goal' does not depend on any axioms" "ProofMeshSelfcheckLean:4.36.0"
printf '\n' >&2

if [ -f busy ]; then
    # A child-only backstop if the executor stops enforcing its deadline.
    ulimit -t 5
    : > started
    while :; do :; done
fi
