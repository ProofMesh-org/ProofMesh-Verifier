#!/bin/sh
# Synthetic Lake fixture for LEAN_PATH cache tests. Controlled by files in $PWD.
set -eu
printf '%s\n' "$*" >> lake.calls
mode=$(/bin/cat lake-mode)
case "$mode" in
  slow)
    /bin/sleep 5
    exit 0 ;;
  noisy)
    if [ "$1" = env ] && [ "$2" = /usr/bin/printenv ]; then
      printf 'warning: noisy stderr\n/opt/lean/lib/lean\n'
      exit 0
    fi
    if [ "$1" = env ]; then
      shift
      exec "$@"
    fi
    exit 1 ;;
  fail)
    if [ "$1" = env ] && [ "$2" = /usr/bin/printenv ]; then
      printf 'lake: failed to resolve environment\n' >&2
      exit 1
    fi
    if [ "$1" = env ]; then
      shift
      exec "$@"
    fi
    exit 1 ;;
  ok)
    if [ "$1" = env ] && [ "$2" = /usr/bin/printenv ] && [ "$3" = LEAN_PATH ]; then
      /bin/cat resolved-lean-path
      exit 0
    fi
    if [ "$1" = env ]; then
      shift
      LEAN_SYSROOT="$PWD/sysroot"
      export LEAN_SYSROOT
      exec "$@"
    fi
    exit 99 ;;
  *)
    exit 98 ;;
esac
