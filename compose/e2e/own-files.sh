# shellcheck shell=bash
# For run.sh and login.sh, sourced in compose/: both write configuration and secrets into this folder and delete them again.
# So they refuse to start when one of these files is already there, and delete only what they made themselves.
# One list for both steps. Everything that ./warden or a test writes into compose/ belongs in here.
OWN_FILES=(warden.yaml airlock.yaml secrets.env .env .env.new .check.log .gateway-stale .airlock.keep
  login.env login.agents login.agents.yaml login.agents.yaml.new e2e/login-data)

refuse_existing() {
  local f found=()
  # -L: a dangling link is somebody's file too. login.env.*: temporary files of ./warden login
  for f in "${OWN_FILES[@]}" login.env.*; do
    if [ -e "$f" ] || [ -L "$f" ]; then found+=("$f"); fi
  done
  [ ${#found[@]} = 0 ] || {
    echo "Already here: ${found[*]}. This test would overwrite and delete them; run it in a fresh copy of the repository." >&2
    exit 1; }
}
remove_own_files() { rm -rf "${OWN_FILES[@]}" login.env.*; }
