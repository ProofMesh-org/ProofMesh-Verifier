#!/usr/bin/env bash
# Offline production checks. No network, SSH credentials or system services.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init -q
git config user.name test
git config user.email test@example.invalid
commit() {
  git -c commit.gpgsign=false commit --allow-empty -qm "$1"
  git rev-parse HEAD
}
old="$(commit old)"
other="$(commit other)"
git checkout -q --detach "$old"
pin="$(commit pin)"
tip="$(commit tip)"

# "status" and transfer are the only allowed operations. A failed transfer
# may have reached the receiver, so the retry must query the release again.
ssh() {
  [[ "$1" == offline ]] || return 90
  if [[ "$2" == status ]]; then
    cat status
    [[ ! -e unavailable ]]
  elif [[ "$2" == status-fresh ]]; then
    [[ -e fresh ]] || return 1
    echo fresh
  else
    echo "$2" >> transfers
    if [[ -e next ]]; then
      mv next status
      return 1
    fi
  fi
}
sleep() { :; }
export -f ssh sleep
check() {
  local live="$1" target="$2" expect="$3" count="$4" actual
  printf '%s\n' "$live" > status
  : > transfers
  if actual="$(bash "$repo/deploy/production-upload.sh" "$target" /dev/null offline 2>errors)"; then
    [[ "$expect" == allow && "$actual" == "$live" ]]
  else
    [[ "$expect" == block ]]
  fi
  [[ "$(wc -l < transfers)" -eq "$count" ]]
  if [[ "$count" -gt 0 ]]; then
    [[ "$(sort -u transfers)" == "$target" ]]
  fi
}
check none "$tip" block 0
check none "$pin" block 0
touch fresh
check none "$tip" allow 1
check none "$pin" allow 1
echo none > next
check "$old" "$pin" block 1
rm fresh
check "$old" "$pin" allow 1
check "$pin" "$pin" allow 1
check "$tip" "$pin" block 0
check "$other" "$pin" block 0
check "$old" "$other" block 0
check '' "$pin" block 0
check unknown "$pin" block 0
check "${old:0:20}"$'\n'"${old:20}" "$pin" block 0
check 0000000000000000000000000000000000000000 "$pin" block 0
touch unavailable
check "$old" "$pin" block 0
rm unavailable
echo "$pin" > next
check "$old" "$pin" allow 2
echo "$tip" > next
check "$old" "$pin" block 1

# Only the read-only branch runs, pointed at a private fixture directory.
mkdir live
sed 's|^BASE_DIR=.*|BASE_DIR="$PWD/live"|' "$repo/deploy/proofmesh-verifier-deploy.sh" > receiver
status() { SSH_ORIGINAL_COMMAND=status bash receiver; }
reject_status() {
  if status >/dev/null 2>&1; then echo "Accepted inconsistent release" >&2; exit 1; fi
}
[[ "$(status)" == none ]]
[[ "$(SSH_ORIGINAL_COMMAND=status-fresh bash receiver)" == fresh ]]
live="$fixture/live/pm-verifier-server"
binary="$live-${pin:0:12}-20270101T000000Z"
touch "$binary"
chmod +x "$binary"
ln -s "$binary" "$live"
if SSH_ORIGINAL_COMMAND=status-fresh bash receiver; then exit 1; fi
reject_status
echo "sha=invalid" > "$live.release"
reject_status
printf 'sha=%s\nbinary=%s\n' "$tip" "$binary" > "$live.release"
reject_status
printf 'sha=%s\nbinary=%s\n' "$pin" "$binary" > "$live.release"
[[ "$(status)" == "$pin" ]]
echo "sha=$pin" >> "$live.release"
reject_status

# Exercise only the rollback function with disposable links and stub services.
sed -n '/^rollback() {$/,/^}$/p' receiver > rollback.sh
source rollback.sh
SERVICE_NAME=offline
live_bin="$live"
release_file="$live.release"
target_bin="$binary"
prev_bin=''
prev_release_backup=missing
journalctl() { :; }
systemctl() {
  case "$1" in
    stop) touch stopped ;;
    show) [[ -e stopped ]] && echo "$service_state" ;;
    *) exit 2 ;;
  esac
}
service_state=active
if (rollback) 2>/dev/null; then exit 1; fi
reject_status
[[ -e stopped && -L "$live" ]]
rm stopped
service_state=inactive
if (rollback) 2>/dev/null; then exit 1; fi
[[ -e stopped && "$(status)" == none ]]
echo "Production upload checks passed"
