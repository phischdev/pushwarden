#!/usr/bin/env bash
# STORE=bitwarden ./up.sh first. Setup in a terminal the way a user does it, then logins, restarts and a new master password
. "$(dirname "$0")/lib.sh"; D=$PWD/data; stop_approver; fresh; approver 900 &
I="docker run --rm -e NODE_EXTRA_CA_CERTS=/d/data/tls.crt -v $PWD:/d -u 0:0"
as_agent() { login agent-a "$H" "$1" 120000; }
search() { mg GET /hitl/grants >/dev/null; call agent-a "$H" secrets/search "{\"query\":\"$1\"}" 120000; }
[ -f data/bw-account.json ] || check "test vault filled" "$($I --network wl_vault --tmpfs /tmp local/warden-login-bitwarden:nix /d/fill-vault.mjs 2>&1)" "Imported"
same "before the setup" "$(as_agent simple)" "200 store_needs_setup [isError]"
setup() { # the real script through a real terminal, answering its three questions
  (for v in "$(jq -r .clientId data/bw-account.json)" "$(jq -r .clientSecret data/bw-account.json)" "$1"; do sleep 10; printf '%s\r' "$v"; done; sleep 20) | script -qec "sudo -n unshare -m bash $PWD/setup-here.sh" /dev/null | tr -d '\r' > /tmp/wls; }
setup "$(jq -r .password data/bw-account.json)"; check "setup in a terminal" "$(tail -3 /tmp/wls)" "Done."; check "  key encrypted for this server" "$(tail -3 /tmp/wls)" "credential ok"
hits() { local n=0 v; while read -r v; do n=$((n + $(grep -caF -- "$v" "$1"))); done < <(jq -r '.[]' data/canaries.json data/bw-account.json; $I --entrypoint cat node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb /d/data/run/session/key 2>/dev/null; echo); echo "$n hits"; }
for _ in $(seq 60); do [[ "$(search simple)" == *simple* ]] && break; sleep 1; done
same "search" "$(search sim)" "200 simple"
for e in simple totp passkey; do same "login $e" "$(as_agent $e)" "200 logged_in"; done; same "two entries with one name" "$(as_agent double)" "200 entry_unavailable [isError]"; same "unknown entry" "$(as_agent nothing)" "200 entry_unavailable [isError]"
echo "== lookup as in the CLI (backend.ts, find)"; same "other case" "$(as_agent SIMPLE)" "200 logged_in"
same "page URL, every entry is on shop.test" "$(as_agent https://shop.test/x)" "200 entry_unavailable [isError]"; check "  the CLI found several" "$($DC logs --no-log-prefix --tail 3 secret-store)" ambiguous_entry
same "page URL of another site" "$(as_agent https://elsewhere.test/login)" "200 entry_unavailable [isError]"; check "  the CLI found none" "$($DC logs --no-log-prefix --tail 3 secret-store)" unknown_entry
echo "== a password changed on another device"; same "before" "$(as_agent wrong)" "200 wrong_credentials [isError]"
check "changed there" "$($I --network wl_vault --tmpfs /tmp local/warden-login-bitwarden:nix /d/edit-entry.mjs 2>&1)" edited
same "first login fails, the store syncs" "$(as_agent wrong)" "200 try_again [isError]"; same "second one works" "$(as_agent wrong)" "200 logged_in"
echo "== a setup with a typo"; setup wrong-password; check "says so" "$(tail -4 /tmp/wls)" "Nothing has changed"; same "leaves the connection alone" "$(as_agent simple)" "200 logged_in"
echo "== restarts"; $DC restart secret-store store-egress >/dev/null 2>&1; sleep 8; same "after a restart of the service" "$(as_agent simple)" "200 logged_in"
docker stop wl-vault-1 >/dev/null; same "Bitwarden unreachable: last copy" "$(as_agent simple)" "200 logged_in"; same "  an unknown entry makes it sync" "$(as_agent nothing)" "200 entry_unavailable [isError]"; check "  and it says that this failed" "$($DC logs --no-log-prefix --tail 8 secret-store)" sync_failed; docker start wl-vault-1 >/dev/null; sleep 3
echo "== what can be seen"
same "client_secret in the journal" "$(sudo -n journalctl --since '30 min ago' -o cat 2>/dev/null | grep -cF "$(jq -r .clientSecret data/bw-account.json)")" 0
same "only Bitwarden is reachable" "$(docker run --rm --network container:wl-secret-store-1 local/warden-login:nix -e 'const r=require("http").request({host:"store-egress",port:3128,method:"CONNECT",path:"shop.test:443"});r.on("connect",x=>{console.log(x.statusCode);process.exit()});r.end()')" 502
$DC logs > /tmp/wll 2>&1; same "logs of all containers" "$(hits /tmp/wll)" "0 hits"
(for _ in $(seq 12); do IN secret-store sh -c 'for i in 1 2 3 4; do cat /proc/[0-9]*/cmdline; sleep .3; done' 2>/dev/null | tr '\0' '\n'; ps -eo args; done > /tmp/wlp) & w=$!; as_agent simple >/dev/null; wait $w
same "command lines during a login" "$(hits /tmp/wlp)" "0 hits"; check "  control: the CLI was seen" "$(grep -m1 'list items' /tmp/wlp)" "list"
$I --entrypoint cat node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb /d/data/store/bitwarden/data.json > /tmp/wlf; check "the CLI's data holds the entries" "$(jq -r 'keys[]' /tmp/wlf | grep ciphers)" ciphers; same "passwords in the CLI's data" "$(grep -c CANARY /tmp/wlf)" 0
echo "== new master password"
check "changed" "$($I --network wl_vault local/warden-login:nix /d/change-password.mjs 2>&1)" "changed"
as_agent nothing >/dev/null; same "asks for a new setup" "$(as_agent simple)" "200 store_needs_setup [isError]"
setup "$(jq -r .password data/bw-account.json)"; sleep 8
same "works after it" "$(as_agent simple)" "200 logged_in"
stop_approver; rm -f /tmp/wl[splf] /tmp/wll; echo "failed: $FAILED"; exit $((FAILED > 0))
