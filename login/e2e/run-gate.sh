#!/usr/bin/env bash
# Who may do what, and where the secrets turn up
. "$(dirname "$0")/lib.sh"; stop_approver; fresh; ids() { jq -r .id <<<"$1"; };
if [ "${PART:-1}" = 1 ]; then
echo "== gate"
LOGIN='{"entry":"simple","website":"https://shop.test"}'; tenmin='{"grant":{"scope":"call","duration_ms":600000}}'
no_grants() { for id in $(mg GET /hitl/grants | jq -r '.grants[].id'); do mg DELETE /hitl/grants/$id >/dev/null; done; }
check "agent-a sees" "$(call agent-a "$H" list)" "200 browser-login_find, browser-login_login, secrets_search"
check "agent-a asks the store directly" "$(call agent-a "$H" secrets/get "$LOGIN")" "not available"
same "find: exact name and website" "$(call agent-a "$H" browser-login/find '{"query":"SIMPLE"}')" "200 $LOGIN"
check "other agent has no browser" "$(login other "$O" simple)" no_browser_for_agent
check "other claims to be agent-a" "$(bot /bot/spoof.mjs $X/other/mcp "$O" simple agent-a)" no_browser_for_agent
check "a website that is no origin" "$(call agent-a "$H" browser-login/login '{"entry":"simple","website":"https://shop.test/x"}' 8000)" nvalid
same "  nobody was asked for any of this" "$(mg GET /hitl/pending)" "[]"
g0=$(gets); login agent-a "$H" simple > /tmp/wl1 & p=$(pending)
same "approver sees the agent" "$(jq -r .agentId <<<"$p")" agent-a; same "  the login" "$(jq -r '.tool//.toolName' <<<"$p")" browser-login/login; same "  entry and website, nothing else" "$(jq -cS .args <<<"$p")" "$LOGIN"
mg POST /hitl/deny/$(ids "$p") '{}' >/dev/null; wait; check "denied" "$(cat /tmp/wl1)" "200 "; same "  the store was never asked" "$(($(gets)-g0))" 0
login agent-a "$H" simple > /tmp/wl1 & p=$(pending); mg POST /hitl/approve/$(ids "$p") "$tenmin" >/dev/null; wait
same "approved for this login for 10 min" "$(cat /tmp/wl1)" "200 logged_in"; same "  one question, one read" "$(($(gets)-g0))" 1
same "same login again, no question" "$(login agent-a "$H" simple)" "200 logged_in"
login agent-a "$H" late 8000 > /tmp/wl1 & p=$(pending); check "other entry asks again" "$p" '"entry":"late"'; wait
sleep 2; [ -n "$p" ] || p='nothing was pending'; check "agent hangs up: request is gone" "${p:0:7} $(mg GET /hitl/pending)" '{"id":" []'
T=$(cat data/third.token); login third "$T" simple 8000 > /tmp/wl1 & p=$(pending); same "third agent is asked for separately" "$(jq -r .agentId <<<"$p")" third; wait; sleep 1; no_grants
echo "== what the agent claims is compared with the vault"
claim() { g0=$(gets); call agent-a "$H" browser-login/login "$1" > /tmp/wl1 & p=$(pending); mg POST /hitl/approve/$(ids "$p") '{}' >/dev/null; wait; }
claim '{"entry":"simple","website":"https://evil.test"}'; same "wrong website, approved" "$(cat /tmp/wl1)" "200 entry_changed [isError]"; same "  the store was never asked" "$(($(gets)-g0))" 0
claim '{"entry":"SIMPLE","website":"https://shop.test"}'; same "a search term instead of the name" "$(cat /tmp/wl1)" "200 entry_changed [isError]"; same "  the store was never asked" "$(($(gets)-g0))" 0
echo "== only a rule for exactly this login covers it"
rule() { mg POST /hitl/rules "{\"effect\":\"$1\",\"who\":[$2],\"what\":[$3],\"duration_ms\":600000${4:-}}"; }
asked() { login "${1:-agent-a}" "${2:-$H}" simple 6000 > /tmp/wl1 & p=$(pending); wait; sleep 1; [ -n "$p" ] && echo asked || cat /tmp/wl1; }
who='{"kind":"agent","agent":"agent-a"}'; all='{"kind":"everyone"}'; no_grants
for w in "$who" "$all"; do for t in '{"kind":"everything"}' '{"kind":"tool","tool":"browser-login/login"}'; do
  check "rule made: $(jq -r .kind <<<"$w"), $(jq -r .kind <<<"$t")" "$(rule allow "$w" "$t")" '"id"'; same "  still asks" "$(asked)" asked; no_grants
done; done
login agent-a "$H" simple > /tmp/wl1 & p=$(pending); check "this login, for everyone" "$(rule allow "$all" '{"kind":"call"}' ",\"request\":\"$(ids "$p")\"")" '"id"'; wait
same "  covers the request" "$(cat /tmp/wl1)" "200 logged_in"; same "  and another agent" "$(login third "$T" simple)" "200 logged_in"
login agent-a "$H" late 6000 > /tmp/wl1 & p=$(pending); check "  but no other entry" "$p" '"entry":"late"'; wait; sleep 1
check "a block may be broad" "$(rule deny "$who" '{"kind":"everything"}')" '"id"'; g0=$(gets); r=$(asked); same "  nobody is asked, nothing is read" "$([ "$r" != asked ] && [[ "$r" != *logged_in* ]] && echo blocked) $(($(gets)-g0))" "blocked 0"; no_grants
echo "== browser-login taken over: its token opens nothing by itself"
S=$(cat data/service.token); ref=$(call browser-login "$S" secrets/resolve '{"name":"simple"}'); ref=${ref#200 }; check "control: it may ask" "$ref" '"entry_id"'
get() { call browser-login "$S" secrets/get "$ref" 20000 "${1:-}"; }
by='{"agent":"agent-a","tool":"browser-login/login","args":'$LOGIN'}'
same "without a receipt" "$(get)" "200 not_covered [isError]"
check "with an invented receipt" "$(get '{"dev.airlock/receipt":"00000000-0000-4000-8000-000000000000"}')" not_covered
same "claiming what covers it" "$(get "{\"dev.airlock/approvedCall\":$by}")" "200 not_covered [isError]"
same "after all the logins above, still" "$(get)" "200 not_covered [isError]"
echo "== login on a fixed allow is no approval"
g0=$(gets); check "agent with a fixed allow" "$(login fixed "$(cat data/fixed.token)" simple)" "not_approved"; same "  the store was never asked" "$(($(gets)-g0))" 0
echo "== rogue browser of an agent"
g=$(login rogue "$(cat data/rogue.token)" simple 60000 & p=$(pending); [ -n "$p" ] && mg POST /hitl/approve/$(ids "$p") '{}' >/dev/null; wait); same "rogue agent gets nothing" "$g" "200 session_not_transferable [isError]"
check "  control: its fake browser was reached" "$($DC logs bot)" "rogue websocket reached"
same "service still runs, never restarted" "$(docker inspect wl-browser-login-1 -f '{{.State.Running}} {{.RestartCount}}')" "true 0"
echo "== around Airlock"
for c in secret-store browser-login login-browser-net login-egress; do n=$(docker inspect wl-$c-1 -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}')
  for ip in $n; do [ -n "$n" ] || same "addresses of $c" none some; for port in 8080 9223 3128; do check "bot -> $c $ip:$port" "$(bot -e "const s=require('net').connect($port,'$ip');s.setTimeout(700);s.on('connect',()=>{console.log('OPEN');process.exit()});for(const e of['error','timeout'])s.on(e,()=>{console.log('closed');process.exit()})")" closed; done; done; done
check "store without token" "$($DC exec -T airlock node -e 'fetch("http://secret-store:8080/mcp",{method:"POST"}).then(r=>console.log(r.status))' </dev/null)" 401
fi; if [ "${PART:-2}" = 2 ]; then
fresh
echo "== login browser and the network"
NODE=node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
at() { docker run --rm --network "container:wl-$1-1" -e NODE_TLS_REJECT_UNAUTHORIZED=0 -v "$PWD/bot:/bot:ro" $NODE node --no-warnings -e "$2"; }
nav() { at login-browser-net "import('/bot/cdp.mjs').then(async m=>{const c=await m.connect('http://127.0.0.1:9222');const {targetId}=await c.send('Target.createTarget',{url:'about:blank'});const s=await c.attach(targetId);const r=await c.send('Page.navigate',{url:'$1'},s);console.log(r.errorText??'LOADED');await c.send('Target.closeTarget',{targetId});process.exit(0)})"; }
refused() { $DC logs --no-log-prefix login-egress | grep -F "\"$1\"" | jq -r .reason | tail -1; }
same "public site" "$(nav https://shop.test/login)" LOADED
same "private site: control, egress itself can reach it" "$(at login-egress 'fetch("https://inside.test/").then(async r=>console.log(await r.text()),e=>console.log(e.cause?.code))')" INSIDE
check "  login browser cannot" "$(nav https://inside.test/)" net::ERR; same "  because" "$(refused inside.test:443)" "not a public address"
for u in 10.87.0.10:443 127.0.0.1:443 localhost:9222 secret-store:8080 shop.test:8443; do check "login browser -> $u" "$(nav https://$u/)" net::ERR; same "  because" "$(refused $u)" "not a name on port 443"; done
# the host itself is closed by nix/login-firewall.nix, which has a test of its own
for t in "shop.test's server 11.231.0.10 8443" "internet 1.1.1.1 443"; do set -- $t; p=${!#}; h=${@:$#-1:1}
  same "around the proxy: $t" "$(at login-browser-net "const s=require('net').connect($p,'$h');s.setTimeout(1500);s.on('connect',()=>{console.log('OPEN');process.exit()});for(const e of['error','timeout'])s.on(e,()=>{console.log('closed');process.exit()})")" closed; done
same "  control: the proxy is open" "$(at login-browser-net "require('net').connect(3128,'login-egress').on('connect',()=>{console.log('OPEN');process.exit()}).on('error',()=>{console.log('closed');process.exit()})")" OPEN
r=$(IN login-browser sh -c 'for p in /proc/[0-9]*; do readlink $p/exe | grep -q chrom && tr "\0" " " < $p/cmdline 2>/dev/null | grep -q -- "--type=renderer" && { [ "$(readlink $p/ns/user)" = "$(readlink /proc/self/ns/user)" ] && echo plain || echo boxed; }; done | sort | uniq -c | tr -s " \n" " "')
check "Chromium's renderers run in its own sandbox" "$r" boxed; same "  and none without" "$(grep -c plain <<<"$r")" 0
echo "== three rejections pause the entry"
approver 400 & for i in 1 2 3; do login agent-a "$H" injection >/dev/null; done; check "fourth try" "$(login agent-a "$H" injection)" paused_after_failures
n() { $DC logs --no-log-prefix site | grep -c '"what":"password","result":false'; }; a=$(n); w=; for i in 1 2 3 4 5; do login agent-a "$H" parallel >/dev/null & w="$w $!"; done; wait $w; same "five at once: passwords sent" "$(($(n)-a))" 3
echo "== secrets elsewhere, while a spy watches the agent's browser"
agent_page https://shop.test/login clear >/dev/null; spy() { bot /bot/eavesdropper.mjs http://10.231.2.10:9223 live; }; spy > /tmp/wl2 & spy=$!
( for _ in $(seq 25); do IN browser-login sh -c 'for i in 1 2 3 4; do cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null; sleep .3; done' | tr '\0' '\n'; ps -eo args; done > /tmp/wlp ) &
for e in simple totp passkey; do same "login $e" "$(login agent-a "$H" "$e")" "200 logged_in"; done; bot -e "require('fs').writeFileSync('/tmp/spy-stop','')"; wait $spy; same "spy saw" "$(jq -c .passwordSeen /tmp/wl2)" "[]"; same "  it watched the hand-over tabs" "$([ "$(jq .tabs /tmp/wl2)" -ge 4 ] && echo yes)" yes
spy > /tmp/wl2 & spy=$!; sleep 2; bot /bot/eavesdropper.mjs http://10.231.2.10:9223 control; bot -e "require('fs').writeFileSync('/tmp/spy-stop','')"; wait $spy; same "  control: it would have noticed" "$(jq -c '.passwordSeen|sort' /tmp/wl2)" '["field","network","script"]'
hits() { [ "$(wc -c < "$1")" -gt 12 ] || { echo "empty capture"; return; }; local n=0 v; while read -r v; do n=$((n + $(grep -caF -- "$v" "$1"))); done < <(jq -r '.[]' data/canaries.json); echo "$n hits"; }
$DC logs > /tmp/wll 2>&1; same "logs of all containers" "$(hits /tmp/wll)" "0 hits"; same "process lists and environments" "$(hits /tmp/wlp)" "0 hits"; check "  control: the service is in them" "$(grep -m1 -a OWN_BROWSER /tmp/wlp)" OWN_BROWSER
$DC exec -T -u root airlock sh -c 'cat /data/*' </dev/null > /tmp/wla; same "Airlock audit log" "$(hits /tmp/wla)" "0 hits"; same "  control: entry name is in it" "$([ "$(grep -ac '"name":"passkey"' /tmp/wla)" -gt 0 ] && echo yes)" yes
for c in browser-login secret-store airlock login-browser login-egress chromium-agent bot; do IN $c sh -c 'set -e; cd /proc/1/root; d=; for x in etc/hostname tmp home root var run data profile dev/shm; do [ -e $x ] && d="$d $x"; done; find $d -xdev -type f -size -60M ! -path "run/*token*" ! -path "run/*key*" ! -name vault.jwe -exec cat {} + 2>/dev/null || true' > /tmp/wlf; same "files in $c ($(($(wc -c < /tmp/wlf)/1024)) KB)" "$(grep -qaE '^[0-9a-f]{12}$' /tmp/wlf && hits /tmp/wlf || echo 'not captured')" "0 hits"; done
jq -r .password data/canaries.json > /tmp/wlf; same "control: search works" "$(hits /tmp/wlf)" "1 hits"; rm -f /tmp/wl1 /tmp/wl2 /tmp/wlp /tmp/wll /tmp/wla /tmp/wlf; stop_approver
echo "== crash of the login browser"
kill_browser() { IN login-browser sh -c 'kill -9 $(for p in /proc/[0-9]*; do tr "\\0" " " < $p/cmdline 2>/dev/null | grep -q -- "--remote-debugging-port" && ! tr "\\0" " " < $p/cmdline | grep -q -- --type= && basename $p; done)'; }
a=$(docker inspect -f '{{.RestartCount}}' wl-login-browser-1); approver 60 & kill_browser 2>/dev/null; sleep 8
same "Docker restarted it" "$(($(docker inspect -f '{{.RestartCount}}' wl-login-browser-1)>a))" 1; same "logins work again" "$(login agent-a "$H" simple)" "200 logged_in"; stop_approver
fi; echo "failed: $FAILED"; exit $((FAILED > 0))
