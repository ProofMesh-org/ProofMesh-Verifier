#!/bin/sh
# Offline synthetic compiler/checker. Never execute input data.
set -eu
mode=$(cat scenario)
case "$1" in
  Conjectures.Demo.Test|--export-kproof|--check-kproof)
    [ -n "$LEAN_SYSROOT" ] && [ -d "$LEAN_SYSROOT" ] || exit 6 ;;
esac
case "$1" in
  --print-prefix)
    if [ "$mode" = bad-prefix ]; then echo relative; else echo "$PWD"; fi ;;
  env)
    if [ "$2" = /usr/bin/printenv ]; then echo "$PWD/base"; exit; fi
    cat >/dev/null
    echo "'Conjectures.Demo.Test' does not depend on any axioms"
    echo 'ProofMeshSelfcheckLean:4.36.0' ;;
  --version) echo 'Lean (version 4.36.0, fixture)' ;;
  -M)
    [ "$2" = 512 ] && [ "$3" = -j ] && [ "$4" = 1 ]
    if [ "$7" = --stdin ]; then
      [ "${LEAN_PATH:-}" = "$PWD/base" ]
      cat >/dev/null
      echo "'Conjectures.Demo.Test' does not depend on any axioms"
      echo 'ProofMeshSelfcheckLean:4.36.0'
      exit 0
    fi
    [ "$7" = -R ] && [ "$9" = -o ]
    echo "$8" > last-root
    printf fixture > "${10}" ;;
  Conjectures.Demo.Test)
    [ "$(cat "$2")" = True ] && [ "$3" = check ]
    case "$mode" in
      duplicate) echo 'MODULES Conjectures.Demo.Test Aux Aux' ;;
      traversal) echo 'MODULES Conjectures.Demo.Test ../bad' ;;
      missing) echo 'MODULES Aux' ;;
      *) echo 'MODULES Conjectures.Demo.Test Aux' ;;
    esac ;;
  --export-kproof)
    case "$mode" in
      symlink) ln -s /dev/null "$3" ;;
      short) printf 'KPRF\001' > "$3" ;;
      malformed) printf 'bad' > "$3" ;;
      *) printf 'KPRF\001synthetic-%s' "$2" > "$3" ;;
    esac ;;
  --check-kproof)
    [ "$#" = 6 ] && [ "$2" = Conjectures.Demo.Test ] && [ "$4" = check ]
    [ -s "$5" ] && [ -s "$6" ]
    case "$mode" in
      reject) exit 7 ;;
      changed) echo extra >> "$6" ;;
      busy) ulimit -t 5; while :; do :; done ;;
    esac ;;
  *) exit 5 ;;
esac
