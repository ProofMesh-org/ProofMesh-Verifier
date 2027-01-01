#!/usr/bin/env bash
# Forced-command receiver for ProofMesh unified verifier server
# (pm-verifier-server) staging/production deploys.
#
# Protocol:
#   SSH_ORIGINAL_COMMAND = "status"
#     Read-only query; prints the deployed SHA or "none" for a fresh install.
#     Exits unsuccessfully if the live binary and release record disagree.
#   SSH_ORIGINAL_COMMAND = "status-fresh"
#     Prints "fresh" only when both the binary and the record are absent.
#   SSH_ORIGINAL_COMMAND = "<40-char lowercase hex git SHA>"
#     Force-deploys stdin gzipped tar archive containing:
#     bin/pm-verifier-server         (x86_64 static ELF binary)
#     bin/pm-verifier-server.sha256  ("<hex>  bin/pm-verifier-server")
set -euo pipefail
umask 022

BASE_DIR="/opt/proofmesh-verifier"
SERVICE_NAME="pm-verifier-server.service"
INTERNAL_HEALTH_URL="http://127.0.0.1:8791/healthz"
WORKER_HEALTH_URL="http://127.0.0.1:8792/v1/claim"
LOCK_FILE="${BASE_DIR}/.deploy-verifier.lock"

cmd="${SSH_ORIGINAL_COMMAND:-}"
cmd="$(printf '%s' "$cmd" | tr -d '\r\n')"
live_bin="${BASE_DIR}/pm-verifier-server"
release_file="${BASE_DIR}/pm-verifier-server.release"
if [[ "$cmd" == status || "$cmd" == status-fresh ]]; then
  if [[ ! -e "$release_file" && ! -L "$release_file" && ! -e "$live_bin" && ! -L "$live_bin" ]]; then
    if [[ "$cmd" == status-fresh ]]; then echo fresh; else echo none; fi
    exit 0
  fi
  if [[ "$cmd" == status-fresh ]]; then exit 1; fi
  if [[ ! -f "$release_file" || ! -L "$live_bin" || ! -x "$live_bin" ]]; then
    echo "Cannot read a consistent verifier release" >&2
    exit 1
  fi
  live_sha="$(awk -F= '$1=="sha" {n++; print tolower(substr($0,5))} END {if(n!=1) exit 1}' "$release_file")"
  binary="$(awk -F= '$1=="binary" {n++; print substr($0,8)} END {if(n!=1) exit 1}' "$release_file")"
  if [[ ! "$live_sha" =~ ^[0-9a-f]{40}$ || "$binary" != "$live_bin-${live_sha:0:12}-"* || "$binary" != "$(readlink "$live_bin")" ]]; then
    echo "Verifier release metadata does not match the live binary" >&2
    exit 1
  fi
  printf '%s\n' "$live_sha"
  exit 0
fi

sha="$cmd"
if [[ ! "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Rejected deploy: expected 'status', 'status-fresh' or 40-char lowercase hex SHA in SSH_ORIGINAL_COMMAND" >&2
  exit 1
fi
short_sha="${sha:0:12}"

mkdir -p "$BASE_DIR"
exec 9>"$LOCK_FILE"
flock -w 120 9

stage="$(mktemp -d "${BASE_DIR}/.verifier-stage-${short_sha}-XXXXXX")"
cleanup() {
  rm -rf "$stage"
}
trap cleanup EXIT

echo "==> Extracting pm-verifier-server release archive for ${short_sha}..."
python3 -c '
import os
import posixpath
import sys
import tarfile

stage = os.path.realpath(sys.argv[1])
allowed_files = {
    "bin/pm-verifier-server",
    "bin/pm-verifier-server.sha256",
}
allowed_dirs = {"bin"}
max_entries = 16
max_bytes = 256 * 1024 * 1024
total_bytes = 0
entries = 0
seen_files = set()

def normalize_member(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise SystemExit(f"Rejected archive: invalid member name {raw_name!r}")
    name = raw_name
    while name.startswith("./"):
        name = name[2:]
    name = name.rstrip("/")
    if not name or name == ".":
        return ""
    norm = posixpath.normpath(name)
    if norm.startswith("/") or norm == ".." or norm.startswith("../"):
        raise SystemExit(f"Rejected archive: path traversal {raw_name!r}")
    return norm

try:
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as tf:
        for member in tf:
            entries += 1
            if entries > max_entries:
                raise SystemExit(f"Rejected archive: too many entries (>{max_entries})")
            norm = normalize_member(member.name)
            if not norm:
                if member.isdir():
                    continue
                raise SystemExit("Rejected archive: non-directory root entry")
            if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                raise SystemExit(f"Rejected archive: forbidden entry type {norm!r}")
            if member.isdir():
                if norm not in allowed_dirs:
                    raise SystemExit(f"Rejected archive: unexpected directory {norm!r}")
                target = os.path.realpath(os.path.join(stage, norm))
                if not target.startswith(stage + os.sep):
                    raise SystemExit(f"Rejected archive: escaped stage dir {norm!r}")
                os.makedirs(target, mode=0o755, exist_ok=True)
                continue
            if norm not in allowed_files:
                raise SystemExit(f"Rejected archive: unexpected file {norm!r}")
            if norm in seen_files:
                raise SystemExit(f"Rejected archive: duplicate file {norm!r}")
            seen_files.add(norm)
            if member.size < 0 or total_bytes + member.size > max_bytes:
                raise SystemExit("Rejected archive: decompressed size exceeds 256 MiB cap")
            parent = os.path.join(stage, os.path.dirname(norm))
            os.makedirs(parent, mode=0o755, exist_ok=True)
            dest = os.path.realpath(parent)
            if dest != stage and not dest.startswith(stage + os.sep):
                raise SystemExit(f"Rejected archive: escaped parent {norm!r}")
            out_path = os.path.join(dest, os.path.basename(norm))
            src = tf.extractfile(member)
            if src is None:
                raise SystemExit(f"Rejected archive: unreadable file {norm!r}")
            written = 0
            fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    written += len(chunk)
                    if total_bytes > max_bytes:
                        raise SystemExit("Rejected archive: decompressed stream exceeds 256 MiB cap")
                    out.write(chunk)
            if written != member.size:
                raise SystemExit(f"Rejected archive: truncated member {norm!r}")
except tarfile.TarError as exc:
    raise SystemExit(f"Rejected archive: invalid gzip/tar stream ({exc})") from exc
' "$stage"

if [ -n "$(find "$stage" \( -type l -o ! \( -type d -o -type f \) \) -print -quit)" ]; then
  echo "Rejected archive: non-regular file or symlink detected in stage" >&2
  exit 1
fi

for req in "bin/pm-verifier-server" "bin/pm-verifier-server.sha256"; do
  if [ ! -f "${stage}/${req}" ] || [ -L "${stage}/${req}" ]; then
    echo "Rejected archive: missing regular file ${req}" >&2
    exit 1
  fi
done

expected_sha="$(awk 'NR==1 {print tolower($1)}' "${stage}/bin/pm-verifier-server.sha256")"
actual_sha="$(sha256sum "${stage}/bin/pm-verifier-server" | awk '{print $1}')"
if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]] || [ "$expected_sha" != "$actual_sha" ]; then
  echo "Rejected archive: pm-verifier-server sha256 mismatch" >&2
  exit 1
fi

chmod 0755 "${stage}/bin/pm-verifier-server"

ts="$(date -u +%Y%m%dT%H%M%SZ)"
deployed_at="${ts:0:4}-${ts:4:2}-${ts:6:2}T${ts:9:2}:${ts:11:2}:${ts:13:2}Z"

prev_release_backup="${stage}/prev-pm-verifier-server.release"
if [ -f "$release_file" ]; then
  cp -p "$release_file" "$prev_release_backup"
fi

prev_bin=""
if [ -L "$live_bin" ]; then
  prev_bin="$(readlink -f "$live_bin" 2>/dev/null || true)"
elif [ -f "$live_bin" ]; then
  legacy_backup="${BASE_DIR}/pm-verifier-server-legacy-${ts}"
  cp -p "$live_bin" "$legacy_backup"
  chmod 0755 "$legacy_backup"
  prev_bin="$legacy_backup"
elif [ -e "$live_bin" ]; then
  echo "Refusing to replace unexpected path type: $live_bin" >&2
  exit 1
fi

target_bin="${BASE_DIR}/pm-verifier-server-${short_sha}-${ts}"
install -o root -g root -m 0755 "${stage}/bin/pm-verifier-server" "$target_bin"

echo "==> Switching ${live_bin} -> ${target_bin} (prev: ${prev_bin:-none})"
printf 'sha=%s\ndeployed_at=%s\nbinary=%s\n' "$sha" "$deployed_at" "$target_bin" > "${BASE_DIR}/.pm-verifier-server.release.next"
chmod 0644 "${BASE_DIR}/.pm-verifier-server.release.next"
mv -Tf "${BASE_DIR}/.pm-verifier-server.release.next" "$release_file"
ln -sfn "$target_bin" "${BASE_DIR}/.pm-verifier-server.next"
mv -Tf "${BASE_DIR}/.pm-verifier-server.next" "$live_bin"

rollback() {
  echo "ERROR: ${SERVICE_NAME} failed health check; rolling back to ${prev_bin:-none}" >&2
  journalctl -u "$SERVICE_NAME" -n 30 --no-pager >&2 || true
  if [ -f "$prev_release_backup" ]; then
    cp -p "$prev_release_backup" "${BASE_DIR}/.pm-verifier-server.release.rollback"
    chmod 0644 "${BASE_DIR}/.pm-verifier-server.release.rollback"
    mv -Tf "${BASE_DIR}/.pm-verifier-server.release.rollback" "$release_file"
  else
    rm -f "$release_file"
  fi
  if [ -n "$prev_bin" ] && [ -x "$prev_bin" ]; then
    ln -sfn "$prev_bin" "${BASE_DIR}/.pm-verifier-server.rollback"
    mv -Tf "${BASE_DIR}/.pm-verifier-server.rollback" "$live_bin"
    systemctl restart "$SERVICE_NAME" || true
  elif [[ -z "$prev_bin" && "$(readlink "$live_bin")" == "$target_bin" ]]; then
    # A failed first install is fresh again only if the failed process stopped.
    # Otherwise leave the link so status refuses to claim an empty installation.
    if systemctl stop "$SERVICE_NAME" &&
        [[ "$(systemctl show --property=ActiveState --value "$SERVICE_NAME")" == inactive ]]; then
      unlink "$live_bin"
    fi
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
    int_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "$INTERNAL_HEALTH_URL" || true)"
    wrk_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 -X POST "$WORKER_HEALTH_URL" || true)"
    if [ "$int_code" = "200" ] && [ "$wrk_code" = "401" ]; then
      healthy=1
      break
    fi
  fi
  sleep 1
done

if [ "$healthy" != "1" ]; then
  rollback
fi

echo "==> Deployed unified pm-verifier-server ${short_sha} (${deployed_at}) cleanly."
