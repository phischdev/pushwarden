#!/usr/bin/env bash
# find asks like every tool; by a rule or on allow it runs by itself for one agent, and login still asks
. "$(dirname "$0")/lib.sh"; stop_approver; fresh; N=$(cat data/fresh.token); Q='{"query":"simple"}'; FOUND='200 {"entry":"simple","website":"https://shop.test"}'
id() { jq -r .id <<<"$1"; }; asks() { call "$1" "$2" browser-login/find "$Q" "${3:-60000}" > /tmp/wl4 & p=$(pending); }
# A request whose agent hung up is withdrawn, at the latest with the next progress message (15 s). Until then it would be taken for the next one
gone() { for _ in $(seq 40); do [ "$(mg GET /hitl/pending)" = "[]" ] && return; sleep .5; done; echo "a request of an agent that hung up is still open"; }
for i in $(mg GET /hitl/grants | jq -r '.grants[].id'); do mg DELETE /hitl/grants/$i >/dev/null; done
asks fresh "$N"; same "find waits for you" "$(jq -r '.tool//.toolName' <<<"$p")" browser-login/find; same "  with the query" "$(jq -r .args.query <<<"$p")" simple
mg POST /hitl/deny/$(id "$p") '{}' >/dev/null; wait; [[ "$(cat /tmp/wl4)" == *shop.test* ]] && r=told || r=nothing; same "denied: the agent learns" "$r" nothing
asks fresh "$N"; mg POST /hitl/approve/$(id "$p") '{}' >/dev/null; wait; same "approved" "$(cat /tmp/wl4)" "$FOUND"
asks fresh "$N" 6000; same "that was for once: the next one asks" "$([ -n "$p" ] && echo asks)" asks; wait; gone
g=$(call agent-a "$H" browser-login/find "$Q"); same "on allow for one agent: runs by itself" "$g" "$FOUND"; same "  nobody was asked" "$(mg GET /hitl/pending)" "[]"
call agent-a "$H" browser-login/login '{"entry":"simple","website":"https://shop.test"}' 6000 > /tmp/wl4 & p=$(pending); same "  its login still asks" "$(jq -r '.tool//.toolName' <<<"$p")" browser-login/login; wait; gone
asks fresh "$N" 6000; same "  and the other agent's find, too" "$([ -n "$p" ] && jq -r .agentId <<<"$p")" fresh; wait; gone
rule() { mg POST /hitl/rules "{\"effect\":\"allow\",\"who\":[{\"kind\":\"agent\",\"agent\":\"fresh\"}],\"what\":[{\"kind\":\"tool\",\"tool\":\"browser-login/$1\"}],\"duration_ms\":600000}"; }
rule find >/dev/null; g=$(call fresh "$N" browser-login/find "$Q"); same "a rule for find: runs by itself" "$g" "$FOUND"; same "  nobody was asked" "$(mg GET /hitl/pending)" "[]"
rule login >/dev/null; call fresh "$N" browser-login/login '{"entry":"simple","website":"https://shop.test"}' 6000 > /tmp/wl4 & p=$(pending); same "  a rule for login does not cover it, it asks" "$(jq -r '.tool//.toolName' <<<"$p")" browser-login/login; wait; gone
for i in $(mg GET /hitl/grants | jq -r '.grants[].id'); do mg DELETE /hitl/grants/$i >/dev/null; done
asks fresh "$N" 6000; same "rules revoked: find asks again" "$([ -n "$p" ] && echo asks)" asks; wait
rm -f /tmp/wl4; echo "failed: $FAILED"; exit $((FAILED > 0))
