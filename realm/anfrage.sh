#!/usr/bin/env bash
# Schickt nach einer kurzen Pause eine harmlose Test-Anfrage an Airlock und zeigt, was daraus wurde.
#   sudo bash /etc/realms/warden/anfrage.sh [SEKUNDEN PAUSE] [TEXT]
# Das Token steht nur in einer Datei, nie in Argumenten oder Ausgaben.
set -eu; umask 077
pause=${1:-10}; text=${2:-Hallo, darf ich das?}
kopf=$(mktemp); trap 'rm -f "$kopf"' EXIT
{ printf 'Authorization: Bearer '; cat /run/secrets/warden-airlock-token-test; echo; } > "$kopf"
echo "In $pause Sekunden kommt die Anfrage. App jetzt schließen und Handy sperren."; sleep "$pause"
echo "Anfrage ist raus, warte auf die Entscheidung (höchstens 5 Minuten) …"
antwort=$(jq -nc --arg t "$text" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"probe/ask_echo",arguments:{text:$t,_airlock:{reason:"Gerätetest"}}}}' |
  curl -sS -N --max-time 320 -H @"$kopf" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data-binary @- http://10.87.0.10:4111/agents/test/mcp 2>&1 | sed -n 's/^data: //p; /^{/p; /^curl/p' | tail -1)
case "$antwort" in
  *"ask_echo: "*) echo "Freigegeben, der Aufruf ist gelaufen." ;;
  *denied*) echo "Abgelehnt, der Aufruf ist nicht gelaufen." ;;
  *) echo "Nicht gelaufen: $(cut -c1-300 <<<"$antwort")" ;;
esac
