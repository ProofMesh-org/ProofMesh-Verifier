#!/usr/bin/env bash
# Print the original release for the job summary. Keep transfer logs on stderr.
set -euo pipefail
target="$1"
archive="$2"
shift 2
[[ "$target" =~ ^[0-9a-f]{40}$ ]]
git merge-base --is-ancestor "$target" HEAD

for attempt in 1 2; do
  # Recheck after approval and before *each* transfer, including a lost reply.
  current="$(ssh "$@" status)"
  if [[ "$current" == none ]]; then
    # Legacy receivers also returned "none" for inconsistent metadata.
    # A disappeared release between attempts cannot be a first install.
    if [[ "${original:-none}" != none ]] || ! fresh="$(ssh "$@" status-fresh)" || [[ "$fresh" != fresh ]]; then
      echo "Cannot confirm first installation. Check the receiver and live release." >&2
      exit 1
    fi
  elif [[ ! "$current" =~ ^[0-9a-f]{40}$ ]] || ! git merge-base --is-ancestor "$current" "$target"; then
    echo "Cannot verify a forward or same-version deployment. Check the live release and the requested pin." >&2
    exit 1
  fi

  if [[ "$attempt" == 1 ]]; then original="$current"; fi
  echo "Force-upgrading pm-verifier-server: $current -> $target" >&2
  if ssh "$@" "$target" < "$archive" >&2; then
    echo "$original"
    exit 0
  fi
  if [[ "$attempt" == 1 ]]; then
    echo "SSH deployment failed; retrying in 10s..." >&2
    sleep 10
  fi
done
exit 1
