# shellcheck shell=bash disable=SC2153
# Body of warden-bitwarden-setup (nix/login-bitwarden.nix sets the variables; login/e2e uses other paths).
[ "$(id -u)" = 0 ] || { echo "Please run this with sudo."; exit 1; }
umask 077
# /run is in memory: the key never touches the disk in plain text
out=$(mktemp -d "$RUN_DIR/setup.XXXXXX"); chown 10016:10016 "$out"
trap 'rm -rf "$out"; docker start "$PROJECT-secret-store-1" >/dev/null' EXIT

# --log-driver none: the CLI shows client_secret while it is typed, otherwise it would end up in the journal
docker run --rm -it --log-driver none --network "${PROJECT}_store-web" --user 10016:10016 --read-only --cap-drop ALL \
  --security-opt no-new-privileges --ulimit core=0 --tmpfs /tmp:mode=1777 -v "$out":/out "${EXTRA[@]}" \
  -e OUT=/out -e HOME=/tmp -e https_proxy=http://store-egress:3128 -e BW_SERVER="$SERVER" \
  local/warden-login-bitwarden:nix src/secret-store/bw-setup.ts

# Encrypt first, then swap everything together. The service is stopped meanwhile, so that no running sync gets in between
systemd-creds encrypt --with-key=host --name=bitwarden-session "$out/key" "$CRED.new"
docker stop "$PROJECT-secret-store-1" >/dev/null
install -m 0600 -o 10016 -g 10016 "$out/data.json" "$DATA_DIR/data.json.next"
mv "$DATA_DIR/data.json.next" "$DATA_DIR/data.json"
mv "$CRED.new" "$CRED"
install -m 0400 -o 10016 -g 10016 "$out/key" "$RUN_DIR/session/key"
echo "Done. The key is stored encrypted on this server."
