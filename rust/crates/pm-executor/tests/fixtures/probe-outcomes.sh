#!/bin/sh
input=$(/bin/cat)
abort="libc++abi: terminating due to uncaught exception of type lean::memory_exception: excessive memory consumption detected at 'interpreter' (potential solution: increase memory consumption threshold)"
case "$input" in
  *"#print axioms successful_abort_text"*)
    printf '%s\n' "$abort" "'successful_abort_text' does not depend on any axioms" "ProofMeshSelfcheckLean:4.36.0"
    exit 0 ;;
esac
case "$input" in *Lean.versionString*) echo "ProofMeshSelfcheckLean:4.36.0" ;; esac
case "$input" in
  *"#print axioms category_error"*) printf '%s\n' '<stdin>:1:2: error(lean.unknownIdentifier): categorized failure'; exit 1 ;;
  *"#print axioms wrong_location"*) printf '%s\n' '<stdin>:launcher: error: startup failure'; exit 1 ;;
  *"#print axioms memory_error"*) printf '%s\n' '<stdin>:1:2: error: source failure' 'Out of memory'; exit 1 ;;
  *"#print axioms memory_abort"*) printf '%s\n' "$abort"; exit 134 ;;
  *"#print axioms signal_abort"*) ulimit -c 0; printf '%s\n' "$abort"; kill -ABRT $$ ;;
  *"#print axioms quoted_abort"*) printf '%s\n' "<stdin>:1:2: error: $abort"; exit 134 ;;
  *"#print axioms mentioned_abort"*) printf '%s\n' "<stdin>:1:2: error: $abort"; exit 1 ;;
  *"#print axioms mentioned_memory"*) printf '%s\n' 'note: Lean mentioned lean::memory_exception'; exit 134 ;;
  *"#print axioms silent_failure"*) exit 2 ;;
  *"#print axioms sigkill"*) kill -KILL $$ ;;
  *"#print axioms killed"*) exit 137 ;;
  *"#print axioms timeout"*) exit 124 ;;
  *"#print axioms sigterm"*) kill -TERM $$ ;;
  *"#print axioms goalα"*) printf "%s\n" "'goalα' does not depend on any axioms" ;;
  *) printf '%s\n' 'unexpected synthetic probe input' >&2; exit 99 ;;
esac
