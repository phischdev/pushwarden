#!/usr/bin/env bash
# Plays through the quickstart in a throwaway project and removes it again. Writes screenshots to e2e/out.
#
# Needs docker, a chromium image (E2E_BROWSER_IMAGE, E2E_BROWSER_BIN) and a folder with puppeteer-core in node_modules (E2E_DEPS).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${E2E_DEPS:?folder that contains node_modules/puppeteer-core}" "${E2E_BROWSER_IMAGE:?}" "${E2E_BROWSER_BIN:?}"
export COMPOSE_PROJECT_NAME=warden-e2e-release COMPOSE_FILE=compose.yaml:e2e/compose.test.yaml
[ ! -e warden.yaml ] && [ ! -e airlock.yaml ] || { echo "warden.yaml or airlock.yaml exists: run this in a fresh copy" >&2; exit 1; }
cleanup() {
  [ $? = 0 ] || docker compose logs --no-color --tail 15 gateway app 2>&1 || true
  docker rm -f wrel-browser > /dev/null 2>&1 || true
  docker compose --profile caddy --profile setup down -v --remove-orphans > /dev/null 2>&1 || true
  rm -f warden.yaml airlock.yaml .airlock.keep .env secrets.env
}
trap cleanup EXIT
cp e2e/warden.test.yaml warden.yaml; cp e2e/airlock.test.yaml airlock.yaml
# E2E_LOCALHOST=1: the same run without domain and Caddy, the browser on the machine itself (localhost:8798).
[ -z "${E2E_LOCALHOST:-}" ] || { sed -i 's/^domain: .*/domain: localhost/; s/^https: .*/https: none/' warden.yaml
  export E2E_ORIGIN=http://localhost:8798 E2E_AGENTS=http://localhost:4111/agents; }
export TOKEN_CLAUDE_CODE TOKEN_CODEX TOKEN_NEWSLETTER_BOT CODE
docker compose build -q app # an older image from another run would not know this configuration
./warden token claude-code > /dev/null 2>&1 || { ./warden token claude-code; exit 1; }
TOKEN_CLAUDE_CODE=$(./warden token claude-code 2> /dev/null)
TOKEN_CODEX=$(./warden token codex 2> /dev/null)
TOKEN_NEWSLETTER_BOT=$(./warden token newsletter-bot 2> /dev/null)
./warden apply
state() { docker compose --profile caddy ps -q | sort | xargs docker inspect -f '{{.Id}} {{.State.StartedAt}}'; }
before=$(state); ./warden apply > /dev/null 2>&1
[ "$before" = "$(state)" ] && echo "PASS  a second apply restarts nothing" || { echo "FAIL  a second apply restarted containers"; exit 1; }
echo "== tools"; ./warden tools github
# the way for servers that only Airlock can ask
eval "$(sed -n '/^offered() {/,/^}/p' warden)"
offered | grep -q merge_pull_request && echo "PASS  the running gateway lists the tools" || { echo "FAIL  no tool list from the gateway"; exit 1; }
# Airlock itself rejects what the renderer lets through: nothing running may change
before=$(state); cp airlock.yaml .airlock.keep; sed -i 's/^  mail: { type: http/  mail: { type: nonsense/' airlock.yaml
if ./warden apply > /dev/null 2>&1; then echo "FAIL  a wrong airlock.yaml was applied"; exit 1; fi
mv .airlock.keep airlock.yaml
[ "$before" = "$(state)" ] && echo "PASS  a wrong airlock.yaml is refused, nothing restarts" || { echo "FAIL  a refused configuration restarted containers"; exit 1; }
browse() {
  CODE=$(./warden passkey 2> /dev/null)
  docker rm -f wrel-browser > /dev/null 2>&1 || true
  net=${COMPOSE_PROJECT_NAME}_edge; [ -z "${E2E_LOCALHOST:-}" ] || net=container:$(docker compose ps -q net)
  docker run -d --rm --name wrel-browser --network "$net" --shm-size 512m --tmpfs /tmp:mode=1777 --entrypoint "$E2E_BROWSER_BIN" "$E2E_BROWSER_IMAGE" \
    --headless=new --no-sandbox --remote-debugging-port=9222 --user-data-dir=/tmp/p --ignore-certificate-errors --no-first-run about:blank > /dev/null
  mkdir -p e2e/out; chmod 777 e2e/out
  docker run --rm --network container:wrel-browser -e CODE -e TOKEN_CLAUDE_CODE -e TOKEN_CODEX -e TOKEN_NEWSLETTER_BOT \
    -e E2E_ORIGIN -e E2E_AGENTS -e NODE_TLS_REJECT_UNAUTHORIZED=0 -e NODE_NO_WARNINGS=1 -v "$PWD/e2e:/e2e:ro" -v "$PWD/e2e/out:/out" -v "$E2E_DEPS:/deps:ro" \
    --entrypoint node warden-gateway /e2e/test.mjs
}
browse
