#!/usr/bin/env bash
# Sends a harmless test request to Airlock after a short pause and shows what became of it.
#   sudo bash /etc/realms/warden/test-request.sh [SECONDS OF PAUSE] [TEXT]
# The token is only ever in a file, never in arguments or output.
set -eu; umask 077
pause=${1:-10}; text=${2:-Hello, may I do this?}
header=$(mktemp); trap 'rm -f "$header"' EXIT
{ printf 'Authorization: Bearer '; cat /run/secrets/warden-airlock-token-test; echo; } > "$header"
echo "The request comes in $pause seconds. Close the app now and lock your phone."; sleep "$pause"
echo "The request is out, waiting for the decision (5 minutes at most) …"
answer=$(jq -nc --arg t "$text" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"probe/ask_echo",arguments:{text:$t,_airlock:{reason:"Device test"}}}}' |
  curl -sS -N --max-time 320 -H @"$header" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data-binary @- http://10.87.0.10:4111/agents/test/mcp 2>&1 | sed -n 's/^data: //p; /^{/p; /^curl/p' | tail -1)
case "$answer" in
  *"ask_echo: "*) echo "Approved, the call ran." ;;
  *denied*) echo "Denied, the call did not run." ;;
  *) echo "It did not run: $(cut -c1-300 <<<"$answer")" ;;
esac
