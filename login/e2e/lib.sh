cd "$(dirname "$0")"; DC="docker compose -p wl --project-directory $PWD --env-file data/compose.env -f data/login.yaml -f data/store.yaml -f compose.yaml $([ ! -f data/bitwarden ] || echo -f compose.bitwarden.yaml)"; FAILED=0
X=http://agents-gate:4111/agents; H=$(cat data/agent-a.token); O=$(cat data/other.token)
bot() { $DC exec -T bot node "$@" </dev/null; }
call() { bot /bot/mcp.mjs "$X/$1/mcp" "$2" "$3" "$4" "${5:-60000}" "${6:-}"; }
# As an agent does it: find for the two arguments, then login. AGENT TOKEN QUERY [TIMEOUT]
login() { local f; f=$(call "$1" "$2" browser-login/find "{\"query\":\"$3\"}"); [[ "$f" == "200 {"* ]] || { echo "$f"; return; }; call "$1" "$2" browser-login/login "${f#200 }" "${4:-60000}"; }
# How often the store was asked for credentials, whatever it answered
gets() { $DC logs --no-log-prefix secret-store | grep -c '"event":"get"'; }
# The shipped images have no shell: look at processes and files of a container from a helper in its PID namespace
IN() { local c=$1; shift; docker run --rm --network none --pid "container:wl-$c-1" --cap-add SYS_PTRACE -u 0:0 node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb "$@" </dev/null; }
# Management API from inside Airlock's own container
mg() { </dev/null $DC exec -T airlock node -e 'const [m,p,b]=process.argv.slice(1);fetch("http://127.0.0.1:4113"+p,{method:m,headers:{authorization:"Bearer "+process.env.MANAGEMENT_API_SECRET,...(b?{"content-type":"application/json"}:{})},...(b?{body:b}:{})}).then(async r=>console.log(await r.text()))' "$@"; }
# Ends approvers inside the container: killing the docker client alone leaves them approving
stop_approver() { $DC exec -T airlock touch /tmp/stop </dev/null; sleep 1; }
# Approves everything that waits, for N seconds, and prints what the approver would see
approver() { </dev/null $DC exec -T airlock node -e 'const fs=require("fs");fs.rmSync("/tmp/stop",{force:true});const h={authorization:"Bearer "+process.env.MANAGEMENT_API_SECRET,"content-type":"application/json"},b="http://127.0.0.1:4113";const end=Date.now()+process.argv[1]*1000;(async()=>{while(Date.now()<end&&!fs.existsSync("/tmp/stop")){for(const r of await (await fetch(b+"/hitl/pending",{headers:h})).json()){await fetch(b+"/hitl/approve/"+r.id,{method:"POST",headers:h,body:"{}"})}await new Promise(r=>setTimeout(r,100))}})()' "$1"; }
pending() { for _ in $(seq 20); do o=$(mg GET /hitl/pending | jq -c '.[0] // empty'); [ -n "$o" ] && { echo "$o"; return; }; sleep .25; done; }
check() { if [[ "$2" == *"$3"* ]]; then printf 'PASS  %-44s %s\n' "$1" "$(head -c 90 <<<"$2" | tr '\n' ' ')"; else printf 'FAIL  %-44s want %s, got %s\n' "$1" "$3" "$(head -c 160 <<<"$2" | tr '\n' ' ')"; FAILED=$((FAILED+1)); fi; }
same() { if [ "$2" = "$3" ]; then printf 'PASS  %-44s %s\n' "$1" "$2"; else printf 'FAIL  %-44s want %s, got %s\n' "$1" "$3" "$2"; FAILED=$((FAILED+1)); fi; }
agent_page() { bot -e "import('/bot/cdp.mjs').then(async m=>{const c=await m.connect('http://10.231.2.10:9223');const s=await c.attach((await c.pages())[0].targetId);const j=e=>c.send('Runtime.evaluate',{expression:e,returnByValue:true},s).then(r=>r.result?.value);if('$2'==='clear')await c.send('Storage.clearCookies');await c.send('Page.enable',{},s);await c.send('Page.navigate',{url:'$1'},s);await new Promise(r=>setTimeout(r,700));console.log(await j('location.href+\" \"+document.title'),'tabs='+(await c.pages()).length);process.exit(0)})"; }
# Failure counters live in memory; a second run within 15 minutes would find the entries paused
fresh() { [ -n "$($DC ps -q browser-login)" ] || { echo 'nothing is running, see up.sh'; exit 1; }; $DC restart browser-login >/dev/null 2>&1; for _ in $(seq 60); do [[ "$(login other "$O" simple)" == *no_browser* ]] && break; sleep 1; done; }
