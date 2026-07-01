#!/usr/bin/env bash
#
# Local smoke test for the lang-kal analysis API.
#
# Builds the api image, runs it on loopback (no TLS/Caddy needed), and asserts
# the auth contract and a real analysis round-trip:
#   * /health          -> 200 WITHOUT a key
#   * /info            -> 401 without a key
#   * /info wrong key  -> 401
#   * /info good key   -> 200
#   * /analyse good key-> 200 with a tokens array
#
# Usage:  deploy/smoke-test.sh
# Requires: docker, curl. Exit code 0 = all assertions passed.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

IMAGE="lang-kal-api:smoke"
NAME="lang-kal-smoke-$$"
PORT="${SMOKE_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"
KEY="smoke-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"

pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; exit 1; }
info() { printf '\033[36m==>\033[0m %s\n' "$1"; }

cleanup() {
	docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

info "Building image ($IMAGE) — first build compiles the FSTs and is slow…"
docker build -f deploy/Dockerfile -t "$IMAGE" .

info "Starting container on ${BASE}"
docker run -d --rm --name "$NAME" \
	-e API_KEY="$KEY" \
	-p "127.0.0.1:${PORT}:8000" \
	"$IMAGE" >/dev/null

info "Waiting for /health…"
for i in $(seq 1 30); do
	if curl -fsS "${BASE}/health" >/dev/null 2>&1; then break; fi
	if [ "$i" = 30 ]; then
		docker logs "$NAME" || true
		fail "service did not become healthy in time"
	fi
	sleep 1
done

# Helper: echo the HTTP status code for a request.
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

info "Assertions"

[ "$(code "${BASE}/health")" = "200" ] \
	&& pass "/health is 200 without a key" \
	|| fail "/health should be 200 without a key"

[ "$(code "${BASE}/info")" = "401" ] \
	&& pass "/info is 401 without a key" \
	|| fail "/info should be 401 without a key"

[ "$(code -H "X-API-Key: wrong-key" "${BASE}/info")" = "401" ] \
	&& pass "/info is 401 with a wrong key" \
	|| fail "/info should be 401 with a wrong key"

[ "$(code -H "X-API-Key: ${KEY}" "${BASE}/info")" = "200" ] \
	&& pass "/info is 200 with the correct key" \
	|| fail "/info should be 200 with the correct key"

ANALYSE="$(curl -fsS "${BASE}/analyse" \
	-H "X-API-Key: ${KEY}" \
	-H 'content-type: application/json' \
	-d '{"text":"Nuummi inuit"}')"
echo "$ANALYSE" | grep -q '"tokens"' \
	&& pass "/analyse returns a tokens array with the correct key" \
	|| fail "/analyse did not return tokens: $ANALYSE"

printf '\n\033[32mAll smoke tests passed.\033[0m\n'
