#!/usr/bin/env bash
# Approval after more than 5 minutes: node's fetch gives up after that by default
. "$(dirname "$0")/lib.sh"
login agent-a "$H" simple 500000 > /tmp/wl3 & sleep 330; p=$(pending); mg POST /hitl/approve/$(jq -r .id <<<"$p") '{}' >/dev/null; wait
check "approved after 5.5 minutes" "$(cat /tmp/wl3)" logged_in; rm /tmp/wl3
