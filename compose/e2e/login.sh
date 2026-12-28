#!/usr/bin/env bash
# Logins for agents in the Compose setup, from the outside: set up with ./warden login, the agent asks, you approve, the
# agent's browser is logged in. Invented data and a test site only; runs in a throwaway project and removes it again.
#
# Needs docker and the image node:22-bookworm (openssl for the test certificate). Run it in a fresh copy:
# it refuses to start next to a configuration or secrets it did not make (own-files.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
# The test site goes in with the login files only (WARDEN_LOGIN_FILES), it overrides some of their services
export COMPOSE_PROJECT_NAME=warden-e2e-login COMPOSE_FILE=compose.yaml:e2e/compose.test.yaml WARDEN_LOGIN_FILES=e2e/login.test.yaml
dcl() { COMPOSE_FILE=compose.yaml:e2e/compose.test.yaml:login.yaml:login.agents.yaml:e2e/login.test.yaml docker compose "$@"; }
AGENT=e2e-agent AGENT_ADDRESS=10.233.1.10
AGENT_DC=(docker compose -p warden-e2e-login-agent -f login/agent-example.yaml -f e2e/login-agent.test.yaml)
. e2e/own-files.sh
refuse_existing
FAILED=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=$((FAILED + 1)); }
check() { if [[ "$2" == *"$3"* ]]; then pass "$1"; else fail "$1: want $3, got $(head -c 300 <<< "$2")"; fi; }
cleanup() {
  [ $? = 0 ] && [ "$FAILED" = 0 ] || dcl logs --no-color --tail 20 gateway browser-login secret-store login-egress 2>&1 || true
  AGENT=$AGENT AGENT_ADDRESS=$AGENT_ADDRESS "${AGENT_DC[@]}" down -v > /dev/null 2>&1 || true
  [ ! -f login.agents.yaml ] || dcl --profile setup down -v --remove-orphans > /dev/null 2>&1 || true
  docker compose --profile setup down -v --remove-orphans > /dev/null 2>&1 || true
  remove_own_files
}
trap cleanup EXIT
cp e2e/warden.login.test.yaml warden.yaml; cp e2e/airlock.login.test.yaml airlock.yaml

echo "== invented test data"
mkdir -p e2e/login-data; chmod 777 e2e/login-data
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/e2e/login-data:/d" node:22-bookworm@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e sh -c '
  set -e; pw="CANARY-$(openssl rand -hex 9)"
  printf "{\"password\":\"%s\",\"totpSeed\":\"\",\"passkeys\":{}}" "$pw" > /d/site.json
  printf "{\"name\":\"shop\",\"login\":{\"uris\":[{\"uri\":\"https://shop.test/login\"}],\"username\":\"testbot\",\"password\":\"%s\"}}" "$pw" > /d/item.json
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=shop.test -addext "subjectAltName=DNS:shop.test" -keyout /d/tls.key -out /d/tls.crt 2>/dev/null
  chmod 644 /d/*; openssl x509 -in /d/tls.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 > /d/spki'
export E2E_SPKI; E2E_SPKI=$(cat e2e/login-data/spki)

# warden-app does the setup; an older image from another run would not know this configuration
docker compose build -q app
echo "== ./warden login init"
./warden login init
# Settings of this test: its own subnets, and an address of "this server" in the test range that the browser must avoid
sed -i 's/^LOGIN_NET=.*/LOGIN_NET=10.232/; s/^LOGIN_SERVER_ADDRESSES=.*/LOGIN_SERVER_ADDRESSES=11.232.0.99/' login.env
echo "$AGENT $AGENT_ADDRESS" >> login.agents
for n in LOGIN_TOKEN STORE_TOKEN; do grep -q "^$n=" secrets.env || fail "init puts $n into secrets.env"; done
grep -q LOGIN_SERVICE_TOKEN secrets.env && fail "init wrote a token for the agent browser-login; Warden issues it" || pass "no token of its own for the agent browser-login"
lines=$(wc -l < secrets.env); ./warden login init 2> /dev/null
[ "$lines" = "$(wc -l < secrets.env)" ] && pass "a second init changes nothing" || fail "a second init added tokens again"
check "on refuses before airlock.yaml knows the login" "$(cp airlock.yaml .airlock.keep; sed -i '/browser-login/d' airlock.yaml; ./warden login on 2>&1 || true; mv .airlock.keep airlock.yaml)" "needs the parts"

echo "== ./warden login entry"
./warden login entry add < e2e/login-data/item.json
check "entry list" "$(./warden login entry list)" shop

echo "== ./warden login on"
TOKEN=$(./warden token "$AGENT" 2> /dev/null)
./warden login on
check "login.agents.yaml has the agent's network" "$(cat login.agents.yaml)" "name: warden-login-$AGENT"
up=$(dcl ps --format '{{.Service}} {{.Health}}')
for s in secret-store browser-login login-browser-net; do check "$s is healthy" "$(grep "^$s " <<< "$up")" healthy; done
for s in login-browser login-browser-cdp login-egress; do check "$s runs" "$up" "$s"; done
check "the login browser keeps its sandbox" "$(dcl top login-browser)" "--type=zygote --headless"
[[ "$(dcl top login-browser)" != *" --no-sandbox"* ]] && pass "no --no-sandbox" || fail "the login browser runs without sandbox"

echo "== the agent's browser (login/agent-example.yaml)"
AGENT=$AGENT AGENT_ADDRESS=$AGENT_ADDRESS "${AGENT_DC[@]}" up -d --wait --wait-timeout 60 > /dev/null 2>&1 || AGENT=$AGENT AGENT_ADDRESS=$AGENT_ADDRESS "${AGENT_DC[@]}" up -d
# What the agent sends: plain MCP over HTTP to the gateway, its token, nothing else
bot() { docker run --rm --network "$1" -v "$PWD/../login/e2e/bot:/bot:ro" warden-login "${@:2}" < /dev/null; }
call() { bot warden-e2e-login_edge /bot/mcp.mjs "http://net:4111/agents/$AGENT/mcp" "$TOKEN" "$@"; }
gw() { dcl exec -T -u 10011 gateway node -e 'const k=require("fs").readFileSync("/config/management","utf8").trim();const [m,p]=process.argv.slice(1);fetch("http://127.0.0.1:4113"+p,{method:m,headers:{authorization:"Bearer "+k,"content-type":"application/json"},...(m==="POST"?{body:"{}"}:{})}).then(async r=>console.log(await r.text()))' "$@"; }
# The first pending request: "id tool". Asked inside the gateway, as the app does it
pending() {
  local o; for _ in $(seq 120); do
    o=$(dcl exec -T -u 10011 gateway node -e 'const k=require("fs").readFileSync("/config/management","utf8").trim();fetch("http://127.0.0.1:4113/hitl/pending",{headers:{authorization:"Bearer "+k}}).then(r=>r.json()).then(l=>l[0]&&console.log(l[0].id,l[0].tool))' 2> /dev/null || true)
    [ -n "$o" ] && { echo "$o"; return; }; sleep .5
  done
}
agent_page() { bot "warden-login-$AGENT" -e "import('/bot/cdp.mjs').then(async m=>{const c=await m.connect('http://$AGENT_ADDRESS:9223');const s=await c.attach((await c.pages())[0].targetId);await c.send('Page.enable',{},s);await c.send('Page.navigate',{url:'$1'},s);await new Promise(r=>setTimeout(r,1000));console.log((await c.send('Runtime.evaluate',{expression:'location.href+\" \"+document.title',returnByValue:true},s)).result?.value);process.exit(0)})"; }

for _ in $(seq 60); do tools=$(call list '{}'); [[ "$tools" == *browser-login_elevated_login* ]] && break; sleep 1; done
# Airlock names tools by service and level: browser-login_read_find, browser-login_elevated_login; both ask
check "the agent sees find" "$tools" "browser-login_read_find"
check "the agent sees login" "$tools" "browser-login_elevated_login"
[[ "$tools" != *secrets* ]] && pass "the store is not listed for the agent" || fail "the agent sees the store: $tools"
check "the agent's browser is not logged in yet" "$(agent_page https://shop.test/account)" "/login"

echo "== find asks, until it is on allow for this agent"
find() { call browser-login_read_find '{"query":"shop","_airlock":{"reason":"e2e"}}' 120000; }
find > e2e/login-data/find-denied.out &
p=$(pending); check "find waits for you" "$p" "browser-login/find"
gw POST "/hitl/deny/${p%% *}" > /dev/null; wait
[[ "$(cat e2e/login-data/find-denied.out)" != *shop.test* ]] && pass "denied: the agent learns nothing" || fail "a denied find answered: $(cat e2e/login-data/find-denied.out)"
find > e2e/login-data/find.out &
p=$(pending); gw POST "/hitl/approve/${p%% *}" > /dev/null; wait
check "approved: name and website" "$(cat e2e/login-data/find.out)" '200 {'
sed -i "s|$AGENT: { services: \[browser-login\],|& allow: [\"browser-login:read\"],|" airlock.yaml; grep -q 'e2e-agent.*browser-login:read' airlock.yaml && ./warden apply > /dev/null
for _ in $(seq 60); do [[ "$(call list '{}')" == *browser-login_elevated_login* ]] && break; sleep 1; done
found=$(find); check "on allow: find runs by itself" "$found" '200 {'
# find answers with the arguments for login; Airlock wants a reason for a call that asks
args=$(bot none -e 'const a=JSON.parse(process.argv[1]);a._airlock={reason:"Log in to the test shop."};console.log(JSON.stringify(a))' "${found#200 }")

echo "== denied: no login"
call browser-login_elevated_login "$args" 120000 > e2e/login-data/denied.out &
p=$(pending); check "the login waits for you" "$p" "browser-login"
gw POST "/hitl/deny/${p%% *}" > /dev/null; wait
[[ "$(cat e2e/login-data/denied.out)" != *logged_in* ]] && pass "denied: no login ($(head -c 120 e2e/login-data/denied.out))" || fail "a denied login went through"
check "  and still logged out" "$(agent_page https://shop.test/account)" "/login"
got=$(call secrets/get '{"name":"shop"}'); [[ "$got" != *CANARY* && "$got" != *'"jwe"'* ]] && pass "the store refuses the agent itself ($(head -c 120 <<< "$got"))" || fail "the agent got a secret: $got"

echo "== approved: logged in"
call browser-login_elevated_login "$args" 180000 > e2e/login-data/approved.out &
p=$(pending); check "the login waits for you" "$p" "browser-login"
gw POST "/hitl/approve/${p%% *}" > /dev/null; wait
check "approved login" "$(cat e2e/login-data/approved.out)" "logged_in"
check "the agent's browser is logged in" "$(agent_page https://shop.test/account)" "Welcome"
[[ "$(cat e2e/login-data/*.out)" != *CANARY* ]] && pass "the password never reached the agent" || fail "the password reached the agent"

echo "== ./warden login off"
./warden login off
check "login containers are gone" "$(dcl ps --format '{{.Service}}' | tr '\n' ' ')" "gateway"
[[ "$(dcl ps --format '{{.Service}}')" != *browser-login* ]] && pass "browser-login stopped" || fail "browser-login still runs"
check "the gateway still answers" "$(call list '{}')" "200"

echo "failed: $FAILED"; exit $((FAILED > 0))
