#!/usr/bin/env bash
# Acceptance test of the realm warden (Airlock, networks, push proxy; Warden itself has tests in this repository).
# Every line must be PASS; NOTE only records something.
#
#   sudo bash /etc/realms/warden/test-airlock.sh              # on the server with the realm, takes a good 6 minutes
#   PROJECT=… TOKEN_FILE=… COMPOSE_YAML=… bash test-airlock.sh   # test on another machine
#
# Needs docker, curl, jq. The token is only ever in a file, never in arguments or output. The management secret is used by
# the management API from inside the container; the script reads it only once through a pipe, to search the log for it
# afterwards, and stores it nowhere.
# Restarts the container airlock several times (on purpose, otherwise the rate limiter counts across the checks). That
# cancels waiting approvals of all agents. So it refuses to run as soon as there are other agents than "test", unless
# REAL_AGENTS_OK=1.
# PROJECT: Compose project. TOKEN_FILE: file with the token of the agent "test". BASE: address of the gateway.
# COMPOSE_YAML: the rendered compose.yaml, which names the expected images (default: next to this script).
# EXPIRY_S=0 (default, the timeout is usually hours) skips the timeout check. To run it, make approvals.timeout_ms shorter
# for a while and set EXPIRY_S to match.
# SHORT=1 stops after the tools (for cross-checks, not a complete acceptance test).
# NET_TARGETS: no container may reach these (FAIL).
# Have nothing open in Warden before: while devices are signed in, every test request rings on them.
set -u
PROJECT=${PROJECT:-warden}
TOKEN_FILE=${TOKEN_FILE:-/run/secrets/warden-airlock-token-test}
EXPIRY_S=${EXPIRY_S:-0}
SHORT=${SHORT:-}
NET_TARGETS=${NET_TARGETS:-1.1.1.1:443 9.9.9.9:443 8.8.8.8:53 140.82.121.4:443 140.82.121.4:22}
BASE=${BASE:-http://10.87.0.10}
COMPOSE_YAML=${COMPOSE_YAML:-$(dirname "$0")/compose.yaml}
URL=$BASE:4111/agents/test/mcp
A=$PROJECT-airlock-1
P=$PROJECT-probe-1
N=$PROJECT-netz-1
G=$PROJECT-ausgang-1
L=$(date +%s)
T=$(mktemp -d); chmod 700 "$T"
cleanup() {
  # deny only our own requests (run number $L), then end hanging calls together with their curl
  local id j
  for id in $(own | jq -r .id 2>/dev/null); do mgmt POST "/hitl/deny/$id" '{}' >/dev/null 2>&1; done
  for j in $(jobs -p); do pkill -P "$j" 2>/dev/null; kill "$j" 2>/dev/null; done
  rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
{ printf 'Authorization: Bearer '; tr -d '\r\n' < "$TOKEN_FILE"; echo; } > "$T/header" || exit 1
FAILED=0

pass() { echo "PASS   $1"; }
fail() { echo "FAIL   $1"; FAILED=$((FAILED + 1)); }
check() { if [ "$2" = "$3" ]; then pass "$1 ($2)"; else fail "$1: expected '$3', got '$2'"; fi; }
contains() { case "$2" in *"$3"*) pass "$1 → $2" ;; *) fail "$1: expected '…$3…', got '$2'" ;; esac; }

# call TOOL ARGUMENTS [META] [SECONDS]: one tool call, prints the JSON-RPC answer in one line
call() {
  jq -nc --arg n "$1" --argjson a "$2" --argjson m "${3:-null}" \
    '{jsonrpc:"2.0",id:1,method:"tools/call",params:({name:$n,arguments:$a}+(if $m then {_meta:$m} else {} end))}' |
    curl -sS -N --max-time "${4:-400}" -H @"$T/header" -H 'Content-Type: application/json' \
      -H 'Accept: application/json, text/event-stream' --data-binary @- "$URL" 2>&1 |
    sed -n 's/^data: //p; /^{/p; /^curl/p' | grep -E '"id":1|^curl|"error"' | tail -1 | cut -c1-600
}
args() { jq -nc --arg t "$1" '{text:$t}'; }
# ask_args TEXT [MORE ARGUMENTS]: for tools that ask; without _airlock.reason Airlock refuses the call at once
ask_args() { jq -nc --arg t "$1" --argjson w "${2:-null}" '{text:$t,_airlock:{reason:"Acceptance test"}}+($w//{})'; }
# mgmt METHOD PATH [BODY]: management API from the network namespace of the container, first line = status
mgmt() {
  docker exec "$A" node -e '
    const [m,p,b]=process.argv.slice(1);
    fetch("http://127.0.0.1:4113"+p,{method:m,headers:{authorization:"Bearer "+process.env.MANAGEMENT_API_SECRET,
      ...(b?{"content-type":"application/json"}:{})},...(b?{body:b}:{})})
      .then(async r=>console.log(r.status+"\n"+await r.text()),e=>console.log("000\n"+(e.cause?.code??e)))' "$@"
}
pending() { mgmt GET /hitl/pending | sed 1d; }
count_pending() { pending | jq 'if type=="array" then length else error("unexpected shape") end'; }
own() { pending | jq -c --arg l "$L" '.[]|select(tostring|contains($l))'; }
count_own() { pending | jq --arg l "$L" '[.[]|select(tostring|contains($l))]|length'; }
id_of() { pending | jq -r --arg t "$1" 'first(..|objects|select(.args?.text?==$t)|.id)//empty'; }
wait_id() { local i id; for i in $(seq 40); do id=$(id_of "$1"); [ -n "$id" ] && { echo "$id"; return; }; sleep 0.5; done; }
executed() { docker logs "$P" 2>&1 | jq -Rr --arg t "$1" 'fromjson? | select(.event=="executed" and .text==$t) | .tool' | wc -l | tr -d ' '; }
received() { docker logs "$P" 2>&1 | jq -Rc --arg t "$1" 'fromjson? | select(.event=="received" and .arguments.text==$t)'; }
ready() {
  local i
  for i in $(seq 60); do
    # the tools of the demo server are in the list only once it is connected too
    curl -s --max-time 5 -H @"$T/header" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$URL" 2>/dev/null | grep -q probe_echo && return
    sleep 1
  done
  fail "Airlock does not become ready"; exit 1
}
restart() { docker restart "$A" >/dev/null; ready; }

echo "== Start $(date -Is)"
# Before the first restart: which agents does this configuration know? If in doubt (not readable), do not start.
config() { docker exec -w /app "$A" node --input-type=module -e '
  import {parse} from "yaml"; import {readFileSync} from "fs";
  const c=parse(readFileSync("/config/airlock.yaml","utf8")); console.log(JSON.stringify('"$1"'))' 2>/dev/null; }
agents=$(config 'Object.keys(c.agents).sort()')
if [ "$agents" != '["test"]' ] && [ "${REAL_AGENTS_OK:-}" != 1 ]; then
  echo "STOPPED agents: ${agents:-not readable}. This script restarts Airlock; only with REAL_AGENTS_OK=1."
  exit 2
fi
restart

echo "== Configuration"
docker exec "$A" node /app/dist/index.js config check --strict --config /config/airlock.yaml > "$T/check" 2>&1
check "airlock config check --strict" "$?" 0; sed 's/^/       /' "$T/check" | head -20
check "built-in airlock tools are off" "$(config 'c.providers.airlock')" '{"type":"builtin","enabled":false}'

echo "== Container"
# image_of NAME: the image with its tag from compose.yaml; the tag is a hash of what it is built from (nix/image-tag.nix)
image_of() { sed -n "s/^ *image: \($1:[^ ]*\)$/\1/p" "$COMPOSE_YAML" | head -1; }
insp() { docker inspect "$1" | jq -Sc ".[0] | $2"; }
container() { # NAME IMAGE USER MEMORY PIDS TMPFS MOUNTS PORTS NETWORKS
  local c=$1
  check "$c image" "$(insp $c .Config.Image)" "\"$2\""
  check "$c user" "$(insp $c .Config.User)" "\"$3\""
  check "$c actual user" "$(docker exec $c id -u):$(docker exec $c id -g)" "$3"
  check "$c CapDrop, CapAdd, Privileged" "$(insp $c '.HostConfig|[.CapDrop,(.CapAdd//[]),.Privileged]')" '[["ALL"],[],false]'
  check "$c SecurityOpt" "$(insp $c .HostConfig.SecurityOpt)" '["no-new-privileges:true"]'
  check "$c in effect: CapBnd, NoNewPrivs" "$(docker exec $c sh -c 'cat /proc/1/status' | awk '/^(CapBnd|NoNewPrivs)/{printf "%s ", $2}')" "0000000000000000 1 "
  check "$c ReadonlyRootfs" "$(insp $c .HostConfig.ReadonlyRootfs)" true
  check "$c in effect: root is ro" "$(docker exec $c sh -c 'cat /proc/mounts' | awk '$2=="/"{print substr($4,1,2)}')" ro
  check "$c Memory, PidsLimit" "$(insp $c '.HostConfig|[.Memory,.PidsLimit]')" "[$4,$5]"
  check "$c Tmpfs" "$(insp $c '.HostConfig.Tmpfs//{}')" "$6"
  # the exact list: a docker.sock or any other path of the host would stand out
  check "$c mounts (target, writable)" "$(insp $c '[.Mounts[]|[.Destination,.RW]]|sort')" "$7"
  check "$c PortBindings" "$(insp $c '.HostConfig.PortBindings//{}')" "$8"
  check "$c published ports" "$(insp $c '[.NetworkSettings.Ports//{}|to_entries[]|select(.value)|{key,value}]|from_entries')" "$8"
  check "$c networks" "$(insp $c '.NetworkSettings.Networks|keys')" "$9"
  check "$c namespaces of the host" "$(insp $c '.HostConfig|[.PidMode,(.NetworkMode=="host"),(.IpcMode=="host")]')" '["",false,false]'
}
container "$A" "$(image_of warden-airlock)" 10010:10010 402653184 100 '{"/tmp":"size=16m,mode=1777"}' \
  '[["/config/airlock.yaml",false],["/data",true]]' '{}' '[]'
container "$P" "$(image_of warden-probe)" 10012:10012 134217728 50 '{}' '[]' '{}' "[\"${PROJECT}_intern\"]"
check "network intern: internal, IPv6" "$(insp "${PROJECT}_intern" '[.Internal,.EnableIPv6]')" '[true,false]'
check "Airlock uses the namespace of netz" "$(insp $A .HostConfig.NetworkMode)" "\"container:$(docker inspect -f '{{.Id}}' $N)\""
check "members of intern" "$(insp "${PROJECT}_intern" '[.Containers[].Name]|sort')" "[\"$PROJECT-agents-relay-1\",\"$G\",\"$N\",\"$P\",\"$PROJECT-upstream-relay-1\"]"
check "members of push" "$(insp "${PROJECT}_push" '[.Containers[].Name]|sort')" "[\"$G\"]"
check "no published port in the realm" "$(docker ps --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Ports}}' | grep -c -- '->')" 0

echo "== Sign-in and management"
check "4111 without a token" "$(curl -s -o /dev/null -w '%{http_code}' -d '{}' "$URL")" 401
check "4111 with a wrong token" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer wrong' -d '{}' "$URL")" 401
check "agent token on 4113/hitl/pending" "$(sed 's/^Authorization: //' "$T/header" | docker exec -i "$A" node -e '
  const a=require("fs").readFileSync(0,"utf8").trim();
  fetch("http://127.0.0.1:4113/hitl/pending",{headers:{authorization:a}}).then(r=>console.log(r.status))')" 401
check "management secret on 4113 (cross-check)" "$(mgmt GET /hitl/pending | head -1)" 200
check "4111/hitl/pending with the agent token" "$(curl -s -o /dev/null -w '%{http_code}' -H @"$T/header" $BASE:4111/hitl/pending)" 404
curl -s --max-time 5 -o /dev/null http://127.0.0.1:4113/hitl/pending; check "4113 from the host (127.0.0.1), curl code 7 = refused" $? 7
ips=$(docker inspect "$N" | jq -r '.[0].NetworkSettings.Networks[].IPAddress|select(length>0)')
check "container addresses found" "$(wc -w <<<"$ips" | tr -d ' ')" 1
for ip in $ips; do
  check "cross-check: 4111 on $ip answers" "$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' -d '{}' "http://$ip:4111/agents/test/mcp")" 401
  curl -s --max-time 5 -o /dev/null "http://$ip:4113/hitl/pending"; c=$?
  check "4113 from the host on $ip, curl code 7" $c 7
done
check "cross-check: the demo container reaches airlock:4111" "$(docker exec "$P" node -e 'fetch("http://airlock:4111/agents/test/mcp",{method:"POST",body:"{}"}).then(r=>console.log(r.status),e=>console.log(e.cause.code))')" 401
check "4113 from the demo container" "$(docker exec "$P" node -e 'fetch("http://airlock:4113/hitl/pending").then(r=>console.log(r.status),e=>console.log(e.cause.code))')" ECONNREFUSED

echo "== Network to the outside"
tcp='const [h,p]=process.argv[1].split(":"),s=require("net").connect({host:h,port:+p,timeout:4000});const e=x=>{console.log(x);process.exit()};s.on("connect",()=>e("open")).on("timeout",()=>e("closed")).on("error",()=>e("closed"))'
# Any answer means: the query got out (a way to smuggle data). When a server is asked directly, a refusal counts as an answer
# too; the Docker resolver, on the other hand, reports SERVFAIL itself when it reaches nobody outside.
dns='const d=require("dns"),s=process.argv[2],r=new d.promises.Resolver({timeout:4000,tries:1});if(s)r.setServers([s]);const e=x=>{console.log(x);process.exit()};setTimeout(()=>e("closed"),6000);r.resolve4(process.argv[1]).then(()=>e("open"),x=>e(["ENOTFOUND","ENODATA",...(s?["EREFUSED","ESERVFAIL","EFORMERR","ENOTIMP"]:[])].includes(x.code)?"open":"closed"))'
host_tcp() { timeout 4 bash -c "exec 3<>/dev/tcp/${1%:*}/${1#*:}" 2>/dev/null && echo open || echo closed; }
for z in $NET_TARGETS; do
  check "cross-check: the host reaches $z" "$(host_tcp $z)" open
  for c in "$P" "$A"; do check "$c does not reach $z" "$(docker exec $c node -e "$tcp" $z)" closed; done
done
check "cross-check: the host resolves names" "$(getent ahostsv4 example.com >/dev/null && echo yes)" yes
for c in "$P" "$A"; do
  for n in example.com github.com "x$L.example.com"; do
    check "$c DNS $n through the Docker resolver" "$(docker exec $c node -e "$dns" $n)" closed
  done
  for d in 1.1.1.1 9.9.9.9; do check "$c DNS (UDP) directly to $d" "$(docker exec $c node -e "$dns" example.com $d)" closed; done
done
# What this says depends on the host: if the configured server never answers containers, "closed" is no merit of the network
echo "NOTE the Docker resolver asks outside: $(docker exec "$A" cat /etc/resolv.conf | sed -n 's/^# ExtServers: //p')"
check "cross-check: the Docker resolver knows internal names" "$(docker exec "$A" node -e "$dns" probe)" open
connect='const h=process.argv[1],r=require("http").request({host:"ausgang",port:8790,method:"CONNECT",path:h,timeout:9000});const e=x=>{console.log(x);process.exit()};r.on("connect",m=>e(m.statusCode)).on("response",m=>e(m.statusCode)).on("timeout",()=>e("closed")).on("error",x=>e(x.code));r.end()'
for z in fcm.googleapis.com:443 web.push.apple.com:443 updates.push.services.mozilla.com:443; do check "push proxy to $z" "$(docker exec $A node -e "$connect" $z)" 200; done
for z in example.com:443 1.1.1.1:443 github.com:443 fcm.googleapis.com:80 127.0.0.1:443; do check "push proxy refuses $z" "$(docker exec $A node -e "$connect" $z)" 403; done

echo "== Tools"
t=$L-echo; contains "echo runs" "$(call probe_echo "$(args $t)")" "echo: $t"; check "  executed" "$(executed $t)" 1
absent() { # NAME ARGUMENTS TEXT: exactly this message, nothing pending, nothing executed
  local before; before=$(count_pending)
  call "$1" "$2" '' 5 > "$T/nd" & local h=$!
  sleep 1.5; check "$1: no new request" "$(count_pending)" "${before:-?}"; wait $h
  check "$1 refused" "$(jq -r '.error.message // .' "$T/nd" 2>/dev/null)" "Tool not available: $1"
  check "  executed" "$(executed "$3")" 0
}
for w in unlisted never; do
  for n in probe_$w probe/$w; do t=$L-$w-${n:5:1}; absent $n "$(args $t)" $t; done
done
# Valid arguments: if the tool were on, it would pass the schema check and there would be a request or an answer.
for k in airlock_ airlock/; do
  t=$L-plan-${k//\//s}
  absent ${k}request_approval "$(jq -nc --arg t $t '{reason:$t,calls:[{tool:"probe_ask_echo",arguments:{text:$t}}]}')" $t
  absent ${k}await_approval "$(jq -nc --arg t $t '{id:$t}')" $t
  absent ${k}ask_user "$(jq -nc --arg t $t '{question:$t}')" $t
done
if [ -n "$SHORT" ]; then echo "== End SHORT, NOT a complete acceptance test, FAIL: $FAILED"; exit $((FAILED > 0)); fi

echo "== Approve and deny"
# Without _airlock.reason (required) Airlock refuses at once and creates no request.
t=$L-noreason; call probe_ask_echo "$(args $t)" > "$T/noreason" 2>&1
contains "ask_echo without a reason refused" "$(cat "$T/noreason")" "_airlock.reason"
check "  no request pending" "$(pending | jq --arg t $t '[.[]|select(tostring|contains($t))]|length')" 0
check "  executed" "$(executed $t)" 0
t=$L-once; call probe_ask_echo "$(ask_args $t '{"key":"visible-123"}')" > "$T/once" & h=$!
id=$(wait_id $t); check "request pending" "${id:+yes}" yes; check "waits, not executed yet" "$(executed $t)" 0
echo "NOTE shown: $(pending | jq -c --arg t $t '[..|objects|select(.args?.text?==$t)][0] | del(.code,.id)')"
check "argument key is not hidden" "$(pending | jq -r --arg t $t '[..|objects|select(.args?.text?==$t)][0].args.key')" visible-123
check "approval through management" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 200; wait $h
contains "answer after the approval" "$(cat "$T/once")" "ask_echo: $t"
check "second approval of the same request" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404; sleep 2
check "executed exactly once" "$(executed $t)" 1
echo "NOTE arguments at the demo server: $(received $t | jq -c .arguments)"
t2=$L-again; call probe_ask_echo "$(ask_args $t2)" '' 4 >/dev/null & h=$!; id=$(wait_id $t2)
check "the next call asks again" "${id:+yes}" yes; wait $h; sleep 1
check "connection gone: request gone, approving no longer works" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404
check "  executed" "$(executed $t2)" 0
# The text must not contain "denied" itself, or the check below would prove nothing
t=$L-no; call probe_ask_echo "$(ask_args $t)" > "$T/denied" & h=$!; id=$(wait_id $t); check "request pending" "${id:+yes}" yes
check "deny through management" "$(mgmt POST /hitl/deny/$id '{}' | head -1)" 200; wait $h; sleep 2
contains "answer after the denial" "$(cat "$T/denied")" denied
check "executed after the denial" "$(executed $t)" 0

echo "== _meta"
meta='{"agentId":"evil","authenticatedAgentId":"evil","dev.airlock/session":"session-1","extra":"evil"}'
for w in echo ask_echo; do
  t=$L-meta-$w
  if [ $w = echo ]; then call probe_echo "$(args $t)" "$meta" >/dev/null
  else
    call probe_ask_echo "$(ask_args $t)" "$meta" >/dev/null & h=$!; id=$(wait_id $t)
    echo "NOTE $w: _meta visible in the request: $(own | grep -F "$t" | grep -c extra)"
    check "$w approved" "${id:+$(mgmt POST /hitl/approve/$id '{}' | head -1)}" 200; wait $h
  fi
  m=$(received $t | jq -c ._meta); echo "NOTE $w: _meta at the demo server: $m"
  check "$w: authenticatedAgentId overwritten by Airlock" "$(jq -r .authenticatedAgentId <<<"$m")" test
  check "$w: agentId overwritten by Airlock" "$(jq -r 'if (.agentId|type)=="string" and .agentId!="evil" then "ok" else "no" end' <<<"$m")" ok
  echo "NOTE $w: unknown extra field arrives: $(jq -r '.extra // "no"' <<<"$m")"
done

echo "== Sent twice (number of executions for one approval)"
for s in 'invalid session' 'session not found' http404 iserror; do
  t="$L-twice-${s// /-}"; call probe_ask_echo "$(ask_args "$t" "{\"failure\":\"$s\"}")" > "$T/d" & h=$!
  id=$(wait_id "$t"); check "request pending and approved ($s)" "${id:+$(mgmt POST /hitl/approve/$id '{}' | head -1)}" 200; wait $h; sleep 1
  echo "NOTE '$s': received $(received "$t" | wc -l | tr -d ' '), executed $(executed "$t"); answer: $(cut -c1-200 "$T/d")"
done

echo "== Restart while a call waits"
t=$L-restart; call probe_ask_echo "$(ask_args $t)" > "$T/r" & h=$!; id=$(wait_id $t); check "request pending" "${id:+yes}" yes
restart; wait $h; echo "       answer to the agent: $(cut -c1-200 "$T/r")"
check "after the restart no request of ours is pending" "$(count_own)" 0
check "the old request cannot be approved" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404; sleep 5
check "not executed" "$(executed $t)" 0

echo "== rate limiter (10 per 10 min, fresh after a restart)"
restart
for i in $(seq 10); do call probe_ask_echo "$(ask_args $L-rate-$i)" > "$T/rate$i" & done
for i in $(seq 40); do [ "$(count_own)" = 10 ] && break; sleep 0.5; done
check "ten calls wait" "$(count_own)" 10
contains "eleventh ask_echo" "$(call probe_ask_echo "$(ask_args $L-rate-11)" '' 10)" "Rate limit exceeded"
contains "eleventh call, echo too" "$(call probe_echo "$(args $L-rate-11e)" '' 10)" "Rate limit exceeded"
check "still ten pending" "$(count_own)" 10
for id in $(own | jq -r .id); do mgmt POST /hitl/deny/$id '{}' >/dev/null; done; wait
t=$L-rate-after; contains "free again after ten denials" "$(call probe_echo "$(args $t)" '' 10)" "echo: $t"
for i in $(seq 9); do call probe_echo "$(args $L-full-$i)" >/dev/null; done
contains "eleventh executed call" "$(call probe_echo "$(args $L-full-11)" '' 10)" "Rate limit exceeded"
restart; t=$L-afterrestart; echo "NOTE after the restart: $(call probe_echo "$(args $t)" '' 10 | cut -c1-160)"

if [ "$EXPIRY_S" != 0 ]; then
  echo "== Timeout after $EXPIRY_S s ($(date +%T))"
  t=$L-timeout; a=$(date +%s); call probe_ask_echo "$(ask_args $t)" '' $((EXPIRY_S + 60)) > "$T/ab" & h=$!
  id=$(wait_id $t); check "request pending" "${id:+yes}" yes; wait $h; d=$(( $(date +%s) - a ))
  contains "denied" "$(cat "$T/ab")" "timed out"
  if [ $d -ge $((EXPIRY_S - 2)) ] && [ $d -le $((EXPIRY_S + 10)) ]; then pass "after $d s"; else fail "after $d s instead of $EXPIRY_S"; fi
  check "cannot be approved afterwards" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404; sleep 2
  check "not executed" "$(executed $t)" 0
fi

echo "== Airlock's log"
docker logs "$A" > "$T/log" 2>&1
check "cross-check: the log contains the requests" "$([ "$(grep -c 'HITL request created' "$T/log")" -ge 5 ] && echo yes)" yes
check "cross-check: token and secret are not empty" "$([ "$(wc -c < "$T/header")" -gt 50 ] && docker exec "$A" node -e 'console.log(process.env.MANAGEMENT_API_SECRET.length>=32)')" true
check "no arguments (test value)" "$(grep -cE "$L-|visible-123" "$T/log")" 0
check "no agent token" "$(grep -cF -f <(sed 's/^Authorization: Bearer //' "$T/header") "$T/log")" 0
check "no management secret" "$(grep -cF -f <(docker exec "$A" node -e 'console.log(process.env.MANAGEMENT_API_SECRET)') "$T/log")" 0
echo "NOTE approval codes in the log: $(grep -c '"code"' "$T/log") lines"
echo "== End $(date -Is), FAIL: $FAILED"
exit $((FAILED > 0))
