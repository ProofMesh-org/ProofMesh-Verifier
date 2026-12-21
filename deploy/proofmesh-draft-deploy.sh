#!/usr/bin/env bash
# Forced-command receiver for ProofMesh independent volunteer draft service
# (pm-draft-server) staging deploys.
#
# Protocol:
#   SSH_ORIGINAL_COMMAND = "<40-char lowercase hex git SHA>"
#   stdin                = gzipped tar archive containing:
#     bin/pm-draft-server         (x86_64 static ELF binary)
#     bin/pm-draft-server.sha256  ("<hex>  bin/pm-draft-server")
set -euo pipefail
umask 022

BASE_DIR="/opt/proofmesh-draft"
SERVICE_NAME="pm-draft-server.service"
HEALTH_URL="http://127.0.0.1:8792/v1/draft/enroll"
LOCK_FILE="${BASE_DIR}/.deploy-draft.lock"

sha="${SSH_ORIGINAL_COMMAND:-}"
sha="$(printf '%s' "$sha" | tr -d '\r\n')"
if [[ ! "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Rejected deploy: expected 40-char lowercase hex SHA in SSH_ORIGINAL_COMMAND" >&2
  exit 1
fi
short_sha="${sha:0:12}"

mkdir -p "$BASE_DIR"
exec 9>"$LOCK_FILE"
flock -w 120 9

stage="$(mktemp -d "${BASE_DIR}/.draft-stage-${short_sha}-XXXXXX")"
cleanup() {
  rm -rf "$stage"
}
trap cleanup EXIT

echo "==> Extracting pm-draft-server release archive for ${short_sha}..."
tar --no-same-owner --no-same-permissions -xzf - -C "$stage"

for req in "bin/pm-draft-server" "bin/pm-draft-server.sha256"; do
  if [ ! -f "${stage}/${req}" ] || [ -L "${stage}/${req}" ]; then
    echo "Rejected archive: missing regular file ${req}" >&2
    exit 1
  fi
done

expected_sha="$(awk 'NR==1 {print tolower($1)}' "${stage}/bin/pm-draft-server.sha256")"
actual_sha="$(sha256sum "${stage}/bin/pm-draft-server" | awk '{print $1}')"
if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]] || [ "$expected_sha" != "$actual_sha" ]; then
  echo "Rejected archive: pm-draft-server sha256 mismatch" >&2
  exit 1
fi

chmod 0755 "${stage}/bin/pm-draft-server"

ts="$(date -u +%Y%m%dT%H%M%SZ)"
deployed_at="${ts:0:4}-${ts:4:2}-${ts:6:2}T${ts:9:2}:${ts:11:2}:${ts:13:2}Z"

live_bin="${BASE_DIR}/pm-draft-server"
release_file="${BASE_DIR}/pm-draft-server.release"
prev_release_backup="${stage}/prev-pm-draft-server.release"
if [ -f "$release_file" ]; then
  cp -p "$release_file" "$prev_release_backup"
fi

prev_bin=""
if [ -L "$live_bin" ]; then
  prev_bin="$(readlink -f "$live_bin" 2>/dev/null || true)"
elif [ -f "$live_bin" ]; then
  # One-time migration from pre-Action standalone file to managed symlink.
  legacy_backup="${BASE_DIR}/pm-draft-server-legacy-${ts}"
  cp -p "$live_bin" "$legacy_backup"
  chmod 0755 "$legacy_backup"
  prev_bin="$legacy_backup"
elif [ -e "$live_bin" ]; then
  echo "Refusing to replace unexpected path type: $live_bin" >&2
  exit 1
fi

target_bin="${BASE_DIR}/pm-draft-server-${short_sha}-${ts}"
install -o root -g root -m 0755 "${stage}/bin/pm-draft-server" "$target_bin"

echo "==> Switching ${live_bin} -> ${target_bin} (prev: ${prev_bin:-none})"
printf 'sha=%s\ndeployed_at=%s\nbinary=%s\n' "$sha" "$deployed_at" "$target_bin" > "${BASE_DIR}/.pm-draft-server.release.next"
chmod 0644 "${BASE_DIR}/.pm-draft-server.release.next"
mv -Tf "${BASE_DIR}/.pm-draft-server.release.next" "$release_file"
ln -sfn "$target_bin" "${BASE_DIR}/.pm-draft-server.next"
mv -Tf "${BASE_DIR}/.pm-draft-server.next" "$live_bin"

rollback() {
  echo "ERROR: ${SERVICE_NAME} failed health check; rolling back to ${prev_bin:-none}" >&2
  journalctl -u "$SERVICE_NAME" -n 30 --no-pager >&2 || true
  if [ -f "$prev_release_backup" ]; then
    cp -p "$prev_release_backup" "${BASE_DIR}/.pm-draft-server.release.rollback"
    chmod 0644 "${BASE_DIR}/.pm-draft-server.release.rollback"
    mv -Tf "${BASE_DIR}/.pm-draft-server.release.rollback" "$release_file"
  else
    rm -f "$release_file"
  fi
  if [ -n "$prev_bin" ] && [ -x "$prev_bin" ]; then
    ln -sfn "$prev_bin" "${BASE_DIR}/.pm-draft-server.rollback"
    mv -Tf "${BASE_DIR}/.pm-draft-server.rollback" "$live_bin"
    systemctl restart "$SERVICE_NAME" || true
  fi
  exit 1
}

echo "==> Restarting ${SERVICE_NAME}..."
if ! systemctl restart "$SERVICE_NAME"; then
  rollback
fi

healthy=0
for _ in $(seq 1 15); do
  if systemctl is-active --quiet "$SERVICE_NAME"; then
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 -X POST "$HEALTH_URL" || true)"
    if [ "$code" = "401" ]; then
      healthy=1
      break
    fi
  fi
  sleep 1
done

if [ "$healthy" -ne 1 ]; then
  rollback
fi

if [ -n "$prev_bin" ] && [ "$prev_bin" != "$target_bin" ]; then
  ln -sfn "$prev_bin" "${BASE_DIR}/.pm-draft-server.prev.next"
  mv -Tf "${BASE_DIR}/.pm-draft-server.prev.next" "${BASE_DIR}/pm-draft-server.previous"
fi

curr_bin="$(readlink -f "$live_bin" 2>/dev/null || true)"
prev_bin_real="$(readlink -f "${BASE_DIR}/pm-draft-server.previous" 2>/dev/null || true)"
kept=0
while IFS= read -r candidate; do
  [ -n "$candidate" ] || continue
  cand_real="$(readlink -f "$candidate" 2>/dev/null || true)"
  if [ "$cand_real" = "$curr_bin" ] || [ "$cand_real" = "$prev_bin_real" ]; then
    continue
  fi
  kept=$((kept + 1))
  if [ "$kept" -gt 3 ]; then
    rm -f "$candidate"
  fi
done < <(ls -1t "${BASE_DIR}"/pm-draft-server-* 2>/dev/null || true)

echo "==> Deployed pm-draft-server ${short_sha} (${deployed_at}) successfully."
