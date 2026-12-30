#!/usr/bin/env bash
# Anonymous status-only checks. No credentials or job payloads.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && $2 != --plan-retired ) ]]; then
    echo "Usage: bash check-worker-ingress.sh https://worker.example.org [--plan-retired]" >&2
    exit 2
fi
base=$1
if [[ ! "$base" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ && ! "$base" =~ ^http://127\.0\.0\.1:[0-9]+$ ]]; then
    echo "Use a bare HTTPS origin or an HTTP loopback test port." >&2
    exit 2
fi

failed=0
check() {
    local method="$1" path="$2" want="$3" code
    # -q disables local curlrc, and redirects are deliberately not followed.
    if ! code=$(curl -q -sS --connect-timeout 4 --max-time 12 \
        -X "$method" -o /dev/null -w '%{http_code}' "$base$path"); then
        code=transport_error
    fi
    printf '%s %s  %s  expected %s\n' "$method" "$path" "$code" "$want"
    if [[ "$code" != "$want" ]]; then
        failed=1
    fi
}

# Authentication must precede JSON validation on the native Worker listener.
for op in enroll capacity resource-claim dispatch-ack start decline claim payload runner-payload renew complete; do
    check POST "/v1/$op" 401
done
if [[ ${2:-} == --plan-retired ]]; then
    check POST /v1/draft/enroll 401
    check POST /v1/draft/plan 404
fi
check GET /v1/dispatch-ack 405
check POST /v1/dispatch-ack/extra 404
check GET /v1/stats 404
check POST /v1/status 404
check POST /v1/enqueue 404
check POST /v1/workers/unquarantine 404
exit "$failed"
