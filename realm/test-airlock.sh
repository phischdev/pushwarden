#!/usr/bin/env bash
# Abnahme des Realms warden (Airlock, Netze, Ausgang; Warden selbst prüft der Test in seinem Repo). Jede Zeile muss PASS sein; BEFUND hält nur fest.
#
#   sudo bash /etc/realms/warden/test-airlock.sh              # auf dem Server mit dem Realm, dauert gut 6 Minuten
#   PROJEKT=… TOKEN_DATEI=… bash test-airlock.sh              # Test auf einem anderen Rechner
#
# Braucht docker, curl, jq. Das Token steht nur in einer Datei, nie in Argumenten oder Ausgaben. Das Management-
# Geheimnis benutzt die Management-API aus dem Container heraus; das Skript liest es nur einmal durch eine Pipe, um
# das Log danach zu durchsuchen, und legt es nirgends ab.
# Startet den Container airlock mehrfach neu (Absicht, sonst zählt der rate-limiter über die Prüfungen hinweg). Das
# bricht wartende Freigaben aller Agenten ab. Deshalb weigert es sich, sobald es andere Agenten als "test" gibt,
# außer mit ECHTE_AGENTEN_OK=1.
# ABLAUF_S=0 (Standard seit 15.12.2026, Ablauf jetzt 24 h) überspringt die Ablaufprüfung. Zum Prüfen
# approvals.timeout_ms vorübergehend kürzer stellen und ABLAUF_S passend setzen.
# KURZ=1 hört nach den Werkzeugen auf (für Gegenproben, keine vollständige Abnahme).
# NETZ_ZIELE: hier darf kein Container hinkommen (FAIL).
# Vorher in Warden nichts offen haben: solange Geräte angemeldet sind, klingelt jede Test-Anfrage auf diesen Geräten.
set -u
PROJEKT=${PROJEKT:-warden}
TOKEN_DATEI=${TOKEN_DATEI:-/run/secrets/warden-airlock-token-test}
ABLAUF_S=${ABLAUF_S:-0}
KURZ=${KURZ:-}
NETZ_ZIELE=${NETZ_ZIELE:-1.1.1.1:443 9.9.9.9:443 8.8.8.8:53 140.82.121.4:443 140.82.121.4:22}
BASIS=${BASIS:-http://10.87.0.10}
URL=$BASIS:4111/agents/test/mcp
A=$PROJEKT-airlock-1
P=$PROJEKT-probe-1
N=$PROJEKT-netz-1
G=$PROJEKT-ausgang-1
L=$(date +%s)
T=$(mktemp -d); chmod 700 "$T"
aufraeumen() {
  # nur eigene Anfragen ablehnen (Laufnummer $L), dann hängende Aufrufe samt curl beenden
  local id j
  for id in $(eigene | jq -r .id 2>/dev/null); do mgmt POST "/hitl/deny/$id" '{}' >/dev/null 2>&1; done
  for j in $(jobs -p); do pkill -P "$j" 2>/dev/null; kill "$j" 2>/dev/null; done
  rm -rf "$T"
}
trap aufraeumen EXIT
trap 'exit 130' INT TERM HUP
{ printf 'Authorization: Bearer '; tr -d '\r\n' < "$TOKEN_DATEI"; echo; } > "$T/kopf" || exit 1
FEHLER=0

ja() { echo "PASS   $1"; }
nein() { echo "FAIL   $1"; FEHLER=$((FEHLER + 1)); }
pruefe() { if [ "$2" = "$3" ]; then ja "$1 ($2)"; else nein "$1: erwartet '$3', war '$2'"; fi; }
enthaelt() { case "$2" in *"$3"*) ja "$1 → $2" ;; *) nein "$1: erwartet '…$3…', war '$2'" ;; esac; }

# ruf WERKZEUG ARGUMENTE [META] [SEKUNDEN]: ein Werkzeugaufruf, gibt die JSON-RPC-Antwort in einer Zeile aus
ruf() {
  jq -nc --arg n "$1" --argjson a "$2" --argjson m "${3:-null}" \
    '{jsonrpc:"2.0",id:1,method:"tools/call",params:({name:$n,arguments:$a}+(if $m then {_meta:$m} else {} end))}' |
    curl -sS -N --max-time "${4:-400}" -H @"$T/kopf" -H 'Content-Type: application/json' \
      -H 'Accept: application/json, text/event-stream' --data-binary @- "$URL" 2>&1 |
    sed -n 's/^data: //p; /^{/p; /^curl/p' | grep -E '"id":1|^curl|"error"' | tail -1 | cut -c1-600
}
args() { jq -nc --arg t "$1" '{text:$t}'; }
# frag TEXT [WEITERE ARGUMENTE]: für ask-Werkzeuge; ohne _airlock.reason lehnt Airlock den Aufruf gleich ab
frag() { jq -nc --arg t "$1" --argjson w "${2:-null}" '{text:$t,_airlock:{reason:"Abnahme"}}+($w//{})'; }
# mgmt METHODE PFAD [BODY]: Management-API aus dem Netz-Namensraum des Containers, erste Zeile = Status
mgmt() {
  docker exec "$A" node -e '
    const [m,p,b]=process.argv.slice(1);
    fetch("http://127.0.0.1:4113"+p,{method:m,headers:{authorization:"Bearer "+process.env.MANAGEMENT_API_SECRET,
      ...(b?{"content-type":"application/json"}:{})},...(b?{body:b}:{})})
      .then(async r=>console.log(r.status+"\n"+await r.text()),e=>console.log("000\n"+(e.cause?.code??e)))' "$@"
}
offen() { mgmt GET /hitl/pending | sed 1d; }
anzahl_offen() { offen | jq 'if type=="array" then length else error("unerwartete Form") end'; }
eigene() { offen | jq -c --arg l "$L" '.[]|select(tostring|contains($l))'; }
anzahl_eigene() { offen | jq --arg l "$L" '[.[]|select(tostring|contains($l))]|length'; }
id_von() { offen | jq -r --arg t "$1" 'first(..|objects|select(.args?.text?==$t)|.id)//empty'; }
warte_id() { local i id; for i in $(seq 40); do id=$(id_von "$1"); [ -n "$id" ] && { echo "$id"; return; }; sleep 0.5; done; }
ausgefuehrt() { docker logs "$P" 2>&1 | jq -Rr --arg t "$1" 'fromjson? | select(.ereignis=="ausgefuehrt" and .text==$t) | .werkzeug' | wc -l | tr -d ' '; }
empfangen() { docker logs "$P" 2>&1 | jq -Rc --arg t "$1" 'fromjson? | select(.ereignis=="empfangen" and .arguments.text==$t)'; }
bereit() {
  local i
  for i in $(seq 60); do
    # erst wenn auch der Probe-Server verbunden ist, stehen seine Werkzeuge in der Liste
    curl -s --max-time 5 -H @"$T/kopf" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$URL" 2>/dev/null | grep -q probe_echo && return
    sleep 1
  done
  nein "Airlock wird nicht bereit"; exit 1
}
neustart() { docker restart "$A" >/dev/null; bereit; }

echo "== Start $(date -Is)"
# Vor dem ersten Neustart: welche Agenten kennt diese Konfiguration? Im Zweifel (nicht lesbar) nicht anfangen.
konfig() { docker exec -w /app "$A" node --input-type=module -e '
  import {parse} from "yaml"; import {readFileSync} from "fs";
  const c=parse(readFileSync("/config/airlock.yaml","utf8")); console.log(JSON.stringify('"$1"'))' 2>/dev/null; }
agenten=$(konfig 'Object.keys(c.agents).sort()')
if [ "$agenten" != '["test"]' ] && [ "${ECHTE_AGENTEN_OK:-}" != 1 ]; then
  echo "ABBRUCH Agenten: ${agenten:-nicht lesbar}. Das Skript startet Airlock neu; nur mit ECHTE_AGENTEN_OK=1."
  exit 2
fi
neustart

echo "== Konfiguration"
docker exec "$A" node /app/dist/index.js config check --strict --config /config/airlock.yaml > "$T/check" 2>&1
pruefe "airlock config check --strict" "$?" 0; sed 's/^/       /' "$T/check" | head -20
pruefe "eingebaute airlock-Werkzeuge abgeschaltet" "$(konfig 'c.providers.airlock')" '{"type":"builtin","enabled":false}'

echo "== Container"
insp() { docker inspect "$1" | jq -Sc ".[0] | $2"; }
behaelter() { # NAME BILD NUTZER SPEICHER PIDS TMPFS MOUNTS PORTS NETZE
  local c=$1
  pruefe "$c Bild" "$(insp $c .Config.Image)" "\"$2\""
  pruefe "$c User" "$(insp $c .Config.User)" "\"$3\""
  pruefe "$c wirklicher Nutzer" "$(docker exec $c id -u):$(docker exec $c id -g)" "$3"
  pruefe "$c CapDrop, CapAdd, Privileged" "$(insp $c '.HostConfig|[.CapDrop,(.CapAdd//[]),.Privileged]')" '[["ALL"],[],false]'
  pruefe "$c SecurityOpt" "$(insp $c .HostConfig.SecurityOpt)" '["no-new-privileges:true"]'
  pruefe "$c wirksam: CapBnd, NoNewPrivs" "$(docker exec $c sh -c 'cat /proc/1/status' | awk '/^(CapBnd|NoNewPrivs)/{printf "%s ", $2}')" "0000000000000000 1 "
  pruefe "$c ReadonlyRootfs" "$(insp $c .HostConfig.ReadonlyRootfs)" true
  pruefe "$c wirksam: Wurzel ro" "$(docker exec $c sh -c 'cat /proc/mounts' | awk '$2=="/"{print substr($4,1,2)}')" ro
  pruefe "$c Memory, PidsLimit" "$(insp $c '.HostConfig|[.Memory,.PidsLimit]')" "[$4,$5]"
  pruefe "$c Tmpfs" "$(insp $c '.HostConfig.Tmpfs//{}')" "$6"
  # genaue Liste: ein docker.sock oder sonst ein Pfad des Hosts fiele auf
  pruefe "$c Mounts (Ziel, schreibbar)" "$(insp $c '[.Mounts[]|[.Destination,.RW]]|sort')" "$7"
  pruefe "$c PortBindings" "$(insp $c '.HostConfig.PortBindings//{}')" "$8"
  pruefe "$c Ports veröffentlicht" "$(insp $c '[.NetworkSettings.Ports//{}|to_entries[]|select(.value)|{key,value}]|from_entries')" "$8"
  pruefe "$c Netze" "$(insp $c '.NetworkSettings.Networks|keys')" "$9"
  pruefe "$c Namensräume des Hosts" "$(insp $c '.HostConfig|[.PidMode,(.NetworkMode=="host"),(.IpcMode=="host")]')" '["",false,false]'
}
behaelter "$A" warden-airlock:e2057ba-w13 10010:10010 402653184 100 '{"/tmp":"size=16m,mode=1777"}' \
  '[["/config/airlock.yaml",false],["/data",true]]' '{}' '[]'
behaelter "$P" warden-probe:1 10012:10012 134217728 50 '{}' '[]' '{}' "[\"${PROJEKT}_intern\"]"
pruefe "Netz intern: internal, IPv6" "$(insp "${PROJEKT}_intern" '[.Internal,.EnableIPv6]')" '[true,false]'
pruefe "Airlock nutzt den Namensraum von netz" "$(insp $A .HostConfig.NetworkMode)" "\"container:$(docker inspect -f '{{.Id}}' $N)\""
pruefe "Teilnehmer intern" "$(insp "${PROJEKT}_intern" '[.Containers[].Name]|sort')" "[\"$PROJEKT-agents-relay-1\",\"$G\",\"$N\",\"$P\",\"$PROJEKT-upstream-relay-1\"]"
pruefe "Teilnehmer push" "$(insp "${PROJEKT}_push" '[.Containers[].Name]|sort')" "[\"$G\"]"
pruefe "kein veröffentlichter Port im Realm" "$(docker ps --filter "label=com.docker.compose.project=$PROJEKT" --format '{{.Ports}}' | grep -c -- '->')" 0

echo "== Anmeldung und Management"
pruefe "4111 ohne Token" "$(curl -s -o /dev/null -w '%{http_code}' -d '{}' "$URL")" 401
pruefe "4111 mit falschem Token" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer falsch' -d '{}' "$URL")" 401
pruefe "Agent-Token an 4113/hitl/pending" "$(sed 's/^Authorization: //' "$T/kopf" | docker exec -i "$A" node -e '
  const a=require("fs").readFileSync(0,"utf8").trim();
  fetch("http://127.0.0.1:4113/hitl/pending",{headers:{authorization:a}}).then(r=>console.log(r.status))')" 401
pruefe "Management-Geheimnis an 4113 (Gegenprobe)" "$(mgmt GET /hitl/pending | head -1)" 200
pruefe "4111/hitl/pending mit Agent-Token" "$(curl -s -o /dev/null -w '%{http_code}' -H @"$T/kopf" $BASIS:4111/hitl/pending)" 404
curl -s --max-time 5 -o /dev/null http://127.0.0.1:4113/hitl/pending; pruefe "4113 vom Host (127.0.0.1), curl-Code 7 = abgewiesen" $? 7
ips=$(docker inspect "$N" | jq -r '.[0].NetworkSettings.Networks[].IPAddress|select(length>0)')
pruefe "Container-Adressen gefunden" "$(wc -w <<<"$ips" | tr -d ' ')" 1
for ip in $ips; do
  pruefe "Gegenprobe: 4111 über $ip antwortet" "$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' -d '{}' "http://$ip:4111/agents/test/mcp")" 401
  curl -s --max-time 5 -o /dev/null "http://$ip:4113/hitl/pending"; c=$?
  pruefe "4113 vom Host über $ip, curl-Code 7" $c 7
done
pruefe "Gegenprobe: Probe-Container erreicht airlock:4111" "$(docker exec "$P" node -e 'fetch("http://airlock:4111/agents/test/mcp",{method:"POST",body:"{}"}).then(r=>console.log(r.status),e=>console.log(e.cause.code))')" 401
pruefe "4113 vom Probe-Container" "$(docker exec "$P" node -e 'fetch("http://airlock:4113/hitl/pending").then(r=>console.log(r.status),e=>console.log(e.cause.code))')" ECONNREFUSED

echo "== Netz nach draußen"
tcp='const [h,p]=process.argv[1].split(":"),s=require("net").connect({host:h,port:+p,timeout:4000});const e=x=>{console.log(x);process.exit()};s.on("connect",()=>e("offen")).on("timeout",()=>e("zu")).on("error",()=>e("zu"))'
# Jede Antwort heißt: die Anfrage kam hinaus (Weg zum Ausschleusen). Bei direkter Frage an einen Server zählt auch
# eine Ablehnung als Antwort; der Docker-Resolver meldet SERVFAIL dagegen selbst, wenn er draußen niemanden erreicht.
dns='const d=require("dns"),s=process.argv[2],r=new d.promises.Resolver({timeout:4000,tries:1});if(s)r.setServers([s]);const e=x=>{console.log(x);process.exit()};setTimeout(()=>e("zu"),6000);r.resolve4(process.argv[1]).then(()=>e("offen"),x=>e(["ENOTFOUND","ENODATA",...(s?["EREFUSED","ESERVFAIL","EFORMERR","ENOTIMP"]:[])].includes(x.code)?"offen":"zu"))'
host_tcp() { timeout 4 bash -c "exec 3<>/dev/tcp/${1%:*}/${1#*:}" 2>/dev/null && echo offen || echo zu; }
for z in $NETZ_ZIELE; do
  pruefe "Gegenprobe Host erreicht $z" "$(host_tcp $z)" offen
  for c in "$P" "$A"; do pruefe "$c erreicht $z nicht" "$(docker exec $c node -e "$tcp" $z)" zu; done
done
pruefe "Gegenprobe Host löst Namen auf" "$(getent ahostsv4 example.com >/dev/null && echo ja)" ja
for c in "$P" "$A"; do
  for n in example.com github.com "x$L.example.com"; do
    pruefe "$c DNS $n über den Docker-Resolver" "$(docker exec $c node -e "$dns" $n)" zu
  done
  for d in 1.1.1.1 9.9.9.9; do pruefe "$c DNS (UDP) direkt an $d" "$(docker exec $c node -e "$dns" example.com $d)" zu; done
done
# Aussagekraft hängt am Host: beantwortet der eingetragene Server Container gar nicht, ist "zu" keine Leistung des Netzes
echo "BEFUND Docker-Resolver fragt draußen: $(docker exec "$A" cat /etc/resolv.conf | sed -n 's/^# ExtServers: //p')"
pruefe "Gegenprobe: Docker-Resolver kennt interne Namen" "$(docker exec "$A" node -e "$dns" probe)" offen
connect='const h=process.argv[1],r=require("http").request({host:"ausgang",port:8790,method:"CONNECT",path:h,timeout:9000});const e=x=>{console.log(x);process.exit()};r.on("connect",m=>e(m.statusCode)).on("response",m=>e(m.statusCode)).on("timeout",()=>e("zu")).on("error",x=>e(x.code));r.end()'
for z in fcm.googleapis.com:443 web.push.apple.com:443 updates.push.services.mozilla.com:443; do pruefe "Ausgang zu $z" "$(docker exec $A node -e "$connect" $z)" 200; done
for z in example.com:443 1.1.1.1:443 github.com:443 fcm.googleapis.com:80 127.0.0.1:443; do pruefe "Ausgang verweigert $z" "$(docker exec $A node -e "$connect" $z)" 403; done

echo "== Werkzeuge"
t=$L-echo; enthaelt "echo läuft" "$(ruf probe_echo "$(args $t)")" "echo: $t"; pruefe "  ausgeführt" "$(ausgefuehrt $t)" 1
nicht_da() { # NAME ARGUMENTE TEXT: genau die Meldung, nichts offen, nichts ausgeführt
  local davor; davor=$(anzahl_offen)
  ruf "$1" "$2" '' 5 > "$T/nd" & local h=$!
  sleep 1.5; pruefe "$1: keine neue Anfrage" "$(anzahl_offen)" "${davor:-?}"; wait $h
  pruefe "$1 abgelehnt" "$(jq -r '.error.message // .' "$T/nd" 2>/dev/null)" "Tool not available: $1"
  pruefe "  ausgeführt" "$(ausgefuehrt "$3")" 0
}
for w in unlisted never; do
  for n in probe_$w probe/$w; do t=$L-$w-${n:5:1}; nicht_da $n "$(args $t)" $t; done
done
# Gültige Argumente: wäre das Werkzeug an, käme es durch die Schemaprüfung und es gäbe eine Anfrage oder Antwort.
for k in airlock_ airlock/; do
  t=$L-plan-${k//\//s}
  nicht_da ${k}request_approval "$(jq -nc --arg t $t '{reason:$t,calls:[{tool:"probe_ask_echo",arguments:{text:$t}}]}')" $t
  nicht_da ${k}await_approval "$(jq -nc --arg t $t '{id:$t}')" $t
  nicht_da ${k}ask_user "$(jq -nc --arg t $t '{question:$t}')" $t
done
if [ -n "$KURZ" ]; then echo "== Ende KURZ, KEINE vollständige Abnahme, FAIL: $FEHLER"; exit $((FEHLER > 0)); fi

echo "== Freigeben und ablehnen"
# Ohne _airlock.reason lehnt Airlock sofort ab (Pflichtfeld), es entsteht keine Anfrage.
t=$L-ohnegrund; ruf probe_ask_echo "$(args $t)" 2>&1 > "$T/ohnegrund"
enthaelt "ask_echo ohne Grund abgelehnt" "$(cat "$T/ohnegrund")" "_airlock.reason"
pruefe "  keine Anfrage offen" "$(offen | jq --arg t $t '[.[]|select(tostring|contains($t))]|length')" 0
pruefe "  ausgeführt" "$(ausgefuehrt $t)" 0
t=$L-einmal; ruf probe_ask_echo "$(frag $t '{"key":"sichtbar-123"}')" > "$T/einmal" & h=$!
id=$(warte_id $t); pruefe "Anfrage offen" "${id:+ja}" ja; pruefe "hängt, noch nicht ausgeführt" "$(ausgefuehrt $t)" 0
echo "BEFUND Anzeige: $(offen | jq -c --arg t $t '[..|objects|select(.args?.text?==$t)][0] | del(.code,.id)')"
pruefe "Argument key ungeschwärzt" "$(offen | jq -r --arg t $t '[..|objects|select(.args?.text?==$t)][0].args.key')" sichtbar-123
pruefe "Freigabe über Management" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 200; wait $h
enthaelt "Antwort nach Freigabe" "$(cat "$T/einmal")" "ask_echo: $t"
pruefe "zweite Freigabe derselben Anfrage" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404; sleep 2
pruefe "genau einmal ausgeführt" "$(ausgefuehrt $t)" 1
echo "BEFUND Argumente beim Probe-Server: $(empfangen $t | jq -c .arguments)"
t2=$L-wieder; ruf probe_ask_echo "$(frag $t2)" '' 4 >/dev/null & h=$!; id=$(warte_id $t2)
pruefe "nächster Aufruf fragt wieder" "${id:+ja}" ja; wait $h; sleep 1
pruefe "Verbindung weg: Anfrage weg, Freigabe geht nicht mehr" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404
pruefe "  ausgeführt" "$(ausgefuehrt $t2)" 0
t=$L-nein; ruf probe_ask_echo "$(frag $t)" > "$T/nein" & h=$!; id=$(warte_id $t); pruefe "Anfrage offen" "${id:+ja}" ja
pruefe "Ablehnen über Management" "$(mgmt POST /hitl/deny/$id '{}' | head -1)" 200; wait $h; sleep 2
enthaelt "Antwort nach Ablehnung" "$(cat "$T/nein")" denied
pruefe "nach Ablehnung ausgeführt" "$(ausgefuehrt $t)" 0

echo "== _meta"
meta='{"agentId":"boese","authenticatedAgentId":"boese","dev.airlock/session":"sitzung-1","zusatz":"boese"}'
for w in echo ask_echo; do
  t=$L-meta-$w
  if [ $w = echo ]; then ruf probe_echo "$(args $t)" "$meta" >/dev/null
  else
    ruf probe_ask_echo "$(frag $t)" "$meta" >/dev/null & h=$!; id=$(warte_id $t)
    echo "BEFUND $w: _meta in der Anzeige sichtbar: $(eigene | grep -F "$t" | grep -c zusatz)"
    pruefe "$w freigegeben" "${id:+$(mgmt POST /hitl/approve/$id '{}' | head -1)}" 200; wait $h
  fi
  m=$(empfangen $t | jq -c ._meta); echo "BEFUND $w: _meta beim Probe-Server: $m"
  pruefe "$w: authenticatedAgentId von Airlock überschrieben" "$(jq -r .authenticatedAgentId <<<"$m")" test
  pruefe "$w: agentId von Airlock überschrieben" "$(jq -r 'if (.agentId|type)=="string" and .agentId!="boese" then "ok" else "nein" end' <<<"$m")" ok
  echo "BEFUND $w: unbekanntes Zusatzfeld kommt an: $(jq -r '.zusatz // "nein"' <<<"$m")"
done

echo "== Doppelt senden (Anzahl Ausführungen bei einer Freigabe)"
for s in 'invalid session' 'session not found' http404 iserror; do
  t="$L-doppelt-${s// /-}"; ruf probe_ask_echo "$(frag "$t" "{\"stoerung\":\"$s\"}")" > "$T/d" & h=$!
  id=$(warte_id "$t"); pruefe "Anfrage offen und freigegeben ($s)" "${id:+$(mgmt POST /hitl/approve/$id '{}' | head -1)}" 200; wait $h; sleep 1
  echo "BEFUND '$s': empfangen $(empfangen "$t" | wc -l | tr -d ' '), ausgeführt $(ausgefuehrt "$t"); Antwort: $(cut -c1-200 "$T/d")"
done

echo "== Neustart mitten im Warten"
t=$L-neustart; ruf probe_ask_echo "$(frag $t)" > "$T/r" & h=$!; id=$(warte_id $t); pruefe "Anfrage offen" "${id:+ja}" ja
neustart; wait $h; echo "       Antwort an den Agenten: $(cut -c1-200 "$T/r")"
pruefe "nach Neustart keine eigene Anfrage offen" "$(anzahl_eigene)" 0
pruefe "alte Anfrage nicht freigebbar" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404; sleep 5
pruefe "nicht ausgeführt" "$(ausgefuehrt $t)" 0

echo "== rate-limiter (10 je 10 min, frisch nach Neustart)"
neustart
for i in $(seq 10); do ruf probe_ask_echo "$(frag $L-rate-$i)" > "$T/rate$i" & done
for i in $(seq 40); do [ "$(anzahl_eigene)" = 10 ] && break; sleep 0.5; done
pruefe "zehn Aufrufe warten" "$(anzahl_eigene)" 10
enthaelt "elfter ask_echo" "$(ruf probe_ask_echo "$(frag $L-rate-11)" '' 10)" "Rate limit exceeded"
enthaelt "elfter Aufruf, auch echo" "$(ruf probe_echo "$(args $L-rate-11e)" '' 10)" "Rate limit exceeded"
pruefe "weiterhin zehn offen" "$(anzahl_eigene)" 10
for id in $(eigene | jq -r .id); do mgmt POST /hitl/deny/$id '{}' >/dev/null; done; wait
t=$L-rate-danach; enthaelt "nach zehn Ablehnungen wieder frei" "$(ruf probe_echo "$(args $t)" '' 10)" "echo: $t"
for i in $(seq 9); do ruf probe_echo "$(args $L-voll-$i)" >/dev/null; done
enthaelt "elfter ausgeführter Aufruf" "$(ruf probe_echo "$(args $L-voll-11)" '' 10)" "Rate limit exceeded"
neustart; t=$L-nachneustart; echo "BEFUND nach Neustart: $(ruf probe_echo "$(args $t)" '' 10 | cut -c1-160)"

if [ "$ABLAUF_S" != 0 ]; then
  echo "== Ablauf nach $ABLAUF_S s ($(date +%T))"
  t=$L-ablauf; a=$(date +%s); ruf probe_ask_echo "$(frag $t)" '' $((ABLAUF_S + 60)) > "$T/ab" & h=$!
  id=$(warte_id $t); pruefe "Anfrage offen" "${id:+ja}" ja; wait $h; d=$(( $(date +%s) - a ))
  enthaelt "abgelehnt" "$(cat "$T/ab")" "timed out"
  if [ $d -ge $((ABLAUF_S - 2)) ] && [ $d -le $((ABLAUF_S + 10)) ]; then ja "nach $d s"; else nein "nach $d s statt $ABLAUF_S"; fi
  pruefe "danach nicht freigebbar" "$(mgmt POST /hitl/approve/$id '{}' | head -1)" 404; sleep 2
  pruefe "nicht ausgeführt" "$(ausgefuehrt $t)" 0
fi

echo "== Log von Airlock"
docker logs "$A" > "$T/log" 2>&1
pruefe "Gegenprobe: Log enthält die Anfragen" "$([ "$(grep -c 'HITL request created' "$T/log")" -ge 5 ] && echo ja)" ja
pruefe "Gegenprobe: Token und Geheimnis nicht leer" "$([ "$(wc -c < "$T/kopf")" -gt 50 ] && docker exec "$A" node -e 'console.log(process.env.MANAGEMENT_API_SECRET.length>=32)')" true
pruefe "keine Argumente (Testwert)" "$(grep -cE "$L-|sichtbar-123" "$T/log")" 0
pruefe "kein Agent-Token" "$(grep -cF -f <(sed 's/^Authorization: Bearer //' "$T/kopf") "$T/log")" 0
pruefe "kein Management-Geheimnis" "$(grep -cF -f <(docker exec "$A" node -e 'console.log(process.env.MANAGEMENT_API_SECRET)') "$T/log")" 0
echo "BEFUND Freigabecodes im Log: $(grep -c '"code"' "$T/log") Zeilen"
echo "== Ende $(date -Is), FAIL: $FEHLER"
exit $((FEHLER > 0))
