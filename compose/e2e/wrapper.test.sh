#!/usr/bin/env bash
# Tests of the ./warden wrapper with a fake docker: which calls it makes and when it fails. Also that run.sh and login.sh
# leave files alone that are not theirs. Needs no docker.
# On macOS, run it with /bin/bash (3.2): that is the bash most people have there.
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
failed=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; failed=1; sed 's/^/      /' "$work/out" "$work/calls"; }

mkdir "$work/bin"
cat > "$work/bin/docker" <<'EOF'
#!/bin/sh
# Fake: logs its arguments. FAKE_* say what the setup container answers and which call fails.
echo "COMPOSE_FILE=$COMPOSE_FILE docker $*" >> "$FAKE_CALLS"
[ -z "${FAKE_FAIL:-}" ] || case "$*" in *$FAKE_FAIL*) exit 1 ;; esac
case "$*" in
  *" setup render "*-draft*) printf '%s' "${FAKE_NAMES:-}" ;;
  *" setup render "*) echo "${FAKE_RESULT:-unchanged}" ;;
  *" setup env "*) echo "WARDEN_ORIGIN=http://localhost:8798" ;;
  "compose ps -q gateway") echo gateway-1 ;;
esac
EOF
chmod +x "$work/bin/docker"
export FAKE_CALLS="$work/calls"

# apply [NAME=value ...]: a run in the folder $work/compose. The wrapper runs in the same bash as this test.
fresh() { rm -rf "$work/compose"; mkdir "$work/compose"; cp "$here/warden" "$work/compose/"; mkdir "$work/compose/login"; cp "$here/login/warden-login" "$work/compose/login/"; touch "$work/compose/warden.yaml" "$work/compose/airlock.yaml"; }
apply() { : > "$work/calls"; env -u COMPOSE_FILE -u WARDEN_BASE_FILES PATH="$work/bin:$PATH" "$@" "$BASH" "$work/compose/warden" apply > "$work/out" 2>&1; }
restarted() { grep -q "compose restart gateway" "$work/calls"; }

fresh
if apply && grep -q "^Running: http://localhost:8798" "$work/out"; then ok "apply works without any \${NAME} in airlock.yaml (bash $BASH_VERSION)"; else bad "apply without \${NAME}"; fi
if apply FAKE_NAMES="A_TOKEN B_TOKEN" && grep -q -- "-e A_TOKEN=placeholder.* -e B_TOKEN=placeholder.* check" "$work/calls"; then ok "names from airlock.yaml reach the check as placeholders"; else bad "placeholders"; fi

if apply && ! restarted; then ok "nothing changed: no restart"; else bad "restart although nothing changed"; fi
if apply FAKE_RESULT=changed && restarted; then ok "changed: the gateway restarts"; else bad "no restart after a change"; fi

for step in "restart gateway" "setup env" "up -d --remove-orphans"; do
  fresh
  if apply FAKE_RESULT=changed FAKE_FAIL="$step"; then bad "'$step' fails, apply reports success"
  elif grep -q "^Running" "$work/out"; then bad "'$step' fails, apply still says Running"
  else ok "'$step' fails: apply fails too"; fi
  if apply && restarted; then ok "  and the next apply restarts the gateway"; else bad "  the next apply forgets the restart"; fi
  if apply && ! restarted; then ok "  only once"; else bad "  restarts again and again"; fi
done

fresh; touch "$work/compose/compose.override.yaml"
if apply && grep -q "^COMPOSE_FILE=compose.yaml:compose.override.yaml docker compose up" "$work/calls"; then ok "compose.override.yaml is used"; else bad "compose.override.yaml is ignored"; fi
if apply COMPOSE_FILE=other.yaml && grep -q "^COMPOSE_FILE=other.yaml docker compose up" "$work/calls"; then ok "an own COMPOSE_FILE wins"; else bad "COMPOSE_FILE"; fi

# refused ARGS...: exit code 2, docker is never called and nothing is written
refused() {
  fresh; : > "$work/calls"
  env -u COMPOSE_FILE -u WARDEN_BASE_FILES PATH="$work/bin:$PATH" "$BASH" "$work/compose/warden" "$@" > "$work/out" 2>&1; local code=$?
  if [ $code = 2 ] && [ ! -s "$work/calls" ] && [ ! -e "$work/compose/secrets.env" ] && grep -q "^usage" "$work/out"; then ok "refused: ./warden $*"; else bad "accepted (exit $code): ./warden $*"; fi
}
refused
refused aply
refused apply --dry-run
refused stop --volumes
refused passkey now
refused token
refused token --agent
refused token claude-code codex
refused tools
refused tools github --all
# The rest is checked by login/warden-login, after ./warden has made secrets.env
refused_login() {
  fresh; touch "$work/compose/login.env" "$work/compose/login.agents.yaml"; : > "$work/calls"
  env -u COMPOSE_FILE -u WARDEN_BASE_FILES PATH="$work/bin:$PATH" "$BASH" "$work/compose/warden" login "$@" > "$work/out" 2>&1; local code=$?
  if [ $code = 2 ] && [ ! -s "$work/calls" ] && [ ! -s "$work/compose/login.env" ]; then ok "refused: ./warden login $*"; else bad "accepted (exit $code): ./warden login $*"; fi
}
refused_login
refused_login of
refused_login init --force
refused_login on now
refused_login off now
refused_login bitwarden https://vault.bitwarden.eu --yes
refused_login entry
refused_login entry lst
refused_login entry list --all
refused_login entry remove
refused_login entry remove shop bank
login() { : > "$work/calls"; env -u COMPOSE_FILE -u WARDEN_BASE_FILES PATH="$work/bin:$PATH" "$BASH" "$work/compose/warden" login "$@" > "$work/out" 2>&1; }
fresh; touch "$work/compose/login.env" "$work/compose/login.agents.yaml"
if login entry remove "my shop" && grep -q "login-vault remove my shop$" "$work/calls"; then ok "login entry remove passes the name on"; else bad "login entry remove"; fi

# The end-to-end tests write into compose/ and clean up there. The fake docker lets them fail early, which cleans up too.
e2e() { : > "$work/calls"; env -u COMPOSE_FILE -u WARDEN_BASE_FILES PATH="$work/bin:$PATH" E2E_DEPS=x E2E_BROWSER_IMAGE=x E2E_BROWSER_BIN=x "$BASH" "$work/compose/e2e/$1" > "$work/out" 2>&1; }
copy() { rm -rf "$work/compose"; mkdir -p "$work/compose/e2e"; cp "$here/warden" "$work/compose/"; cp "$here"/e2e/*.sh "$here"/e2e/*.yaml "$work/compose/e2e/"; }
listing() { (cd "$work/compose" && find . | sort); }
for script in run.sh login.sh; do
  for file in secrets.env .env warden.yaml airlock.yaml login.env login.agents login.agents.yaml e2e/login-data; do
    copy; echo mine > "$work/compose/$file"; before=$(listing)
    if e2e "$script"; then bad "$script runs next to $file"
    elif [ "$(cat "$work/compose/$file" 2> /dev/null)" != mine ] || [ "$before" != "$(listing)" ]; then bad "$script changes files next to $file"
    elif [ -s "$work/calls" ]; then bad "$script calls docker next to $file"
    else ok "$script refuses to run next to $file and leaves it alone"; fi
  done
  copy; echo mine > "$work/compose/compose.override.yaml"; before=$(listing)
  if ! e2e "$script" && [ -s "$work/calls" ] && [ "$before" = "$(listing)" ]; then ok "$script removes what it made, nothing else"; else bad "$script cleanup"; fi
done
exit $failed
