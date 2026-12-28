#!/usr/bin/env bash
# What find says when it is on allow: only names and host names may decide it. With both stores; with Bitwarden after run-bitwarden.sh
. "$(dirname "$0")/lib.sh"; fresh
find() { call agent-a "$H" browser-login/find "{\"query\":\"$1\"}" 120000; }
said() { $DC logs --no-log-prefix secret-store | grep '"event":"resolve"' | tail -1 | jq -r .status; }
# make-data.ts, entry "noted": the words are in its username, its notes and the path of its address
none=$(find nothing); same "control: no match" "$none $(said)" "200 entry_unavailable [isError] unknown_entry"
for q in qzerika qz7f3k9 7f3k "noted qz7" "noted qzerika" "simple qz7" "shop.test 7f3" resetpath "noted resetp"; do same "'$q' is like no match" "$(find "$q") $(said)" "$none unknown_entry"; done
echo "== still found"
for q in noted NOTED "ote shop" "shop.test noted"; do same "'$q'" "$(find "$q")" '200 {"entry":"noted","website":"https://shop.test"}'; done
same "a word that others have in their notes" "$(find lat)" '200 {"entry":"late","website":"https://shop.test"}'
same "the page's address" "$(find https://notes.test/any/page)" '200 {"entry":"elsewhere","website":"https://notes.test"}'
same "its host name" "$(find notes.test)" '200 {"entry":"elsewhere","website":"https://notes.test"}'
echo "failed: $FAILED"; exit $((FAILED > 0))
